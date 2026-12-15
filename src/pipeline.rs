use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::mpsc::sync_channel;
use std::sync::Arc;
use std::thread;
use std::time::Instant;

use crate::batch::{Receiver, Sender, BATCH};
use crate::{now_secs, udp_payload, Metrics};

// Charge large datagrams for multiple slots so they cannot grow a full
// queue to 32,768 x 65,507 bytes. Reuse storage for ordinary shreds.
pub(crate) const SLOTS: usize = 32768;
const SLOT_BYTES: usize = 1536;

struct Packet {
    received: Instant,
    payload: Vec<u8>,
}

pub(crate) fn run(socket: OwnedFd, sender: Sender, metrics: Arc<Metrics>) -> io::Result<()> {
    let (publish, ready) = sync_channel::<Packet>(SLOTS);
    let (recycle, free) = sync_channel::<Vec<u8>>(SLOTS);
    let counters = metrics.clone();
    thread::Builder::new().name("udp-send".into()).spawn(move || {
        let mut batch = Vec::with_capacity(BATCH);
        while let Ok(first) = ready.recv() {
            batch.push(first);
            batch.extend(ready.try_iter().take(BATCH - 1));
            counters.queue_depth.fetch_sub(batch.len() as u64, Relaxed);
            let mut payloads: [&[u8]; BATCH] = [&[]; BATCH];
            let mut slots = 0;
            for (dst, packet) in payloads.iter_mut().zip(&batch) {
                *dst = &packet.payload;
                slots += dst.len().div_ceil(SLOT_BYTES);
            }
            counters.queue_slots.fetch_sub(slots, Relaxed);
            let sent = sender.send(&payloads[..batch.len()]);
            let done = Instant::now();
            counters.packets_forwarded.fetch_add(sent.packets, Relaxed);
            counters.bytes_forwarded.fetch_add(sent.bytes, Relaxed);
            counters.send_errors.fetch_add(sent.errors, Relaxed);
            for packet in batch.drain(..) {
                counters.latency.observe(done.duration_since(packet.received));
                if packet.payload.len() <= SLOT_BYTES {
                    let _ = recycle.try_send(packet.payload);
                }
            }
        }
    })?;

    let mut receiver = Receiver::new();
    loop {
        let frames = match receiver.receive(socket.as_fd()) {
            Ok(frames) => frames,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            // The packet socket stays bound across a link flap. Read again
            // on the same descriptor so capture resumes when the link is up.
            Err(e) if e.raw_os_error() == Some(libc::ENETDOWN) => {
                log::warn!("capture interface down: {e}");
                continue;
            }
            Err(e) => return Err(e),
        };
        let received = Instant::now();
        metrics.last_packet_ts.store(now_secs(), Relaxed);
        for frame in frames.filter(|p| p.len() >= 28) {
            metrics.packets_received.fetch_add(1, Relaxed);
            let Some(data) = udp_payload(frame) else { continue };
            let slots = data.len().div_ceil(SLOT_BYTES);
            // Only this thread adds slots. The sender can only free them.
            if metrics.queue_slots.load(Relaxed) + slots > SLOTS {
                metrics.queue_dropped.fetch_add(1, Relaxed);
                continue;
            }
            let payload = if slots == 1 {
                let mut buf = free.try_recv().unwrap_or_else(|_| Vec::with_capacity(SLOT_BYTES));
                buf.clear();
                buf.extend_from_slice(data);
                buf
            } else {
                data.to_vec()
            };
            let used = metrics.queue_slots.fetch_add(slots, Relaxed) + slots;
            metrics.queue_peak_slots.fetch_max(used, Relaxed);
            let depth = metrics.queue_depth.fetch_add(1, Relaxed) + 1;
            metrics.queue_high_watermark.fetch_max(depth, Relaxed);
            // Each packet reserves at least one slot before publication.
            publish
                .send(Packet { received, payload })
                .map_err(|_| io::Error::other("sender exited"))?;
        }
    }
}

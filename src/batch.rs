use std::io;
use std::mem;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, BorrowedFd};
use std::ptr;

pub(crate) const BATCH: usize = 32;
const MAX_FRAME: usize = u16::MAX as usize;

pub(crate) struct Receiver {
    frames: Vec<u8>,
}

impl Receiver {
    pub(crate) fn new() -> Self {
        Self { frames: vec![0; MAX_FRAME * BATCH] }
    }

    pub(crate) fn receive(
        &mut self,
        fd: BorrowedFd<'_>,
    ) -> io::Result<impl Iterator<Item = &[u8]>> {
        // Empty msghdr fields are null pointers or zero lengths.
        let mut messages: [libc::mmsghdr; BATCH] = unsafe { mem::zeroed() };
        let mut iov = [libc::iovec { iov_base: ptr::null_mut(), iov_len: MAX_FRAME }; BATCH];
        for ((msg, buf), frame) in
            messages.iter_mut().zip(&mut iov).zip(self.frames.as_chunks_mut::<MAX_FRAME>().0)
        {
            buf.iov_base = frame.as_mut_ptr().cast();
            msg.msg_hdr.msg_iov = buf;
            msg.msg_hdr.msg_iovlen = 1;
        }

        // Each message has a distinct writable frame. All pointers stay valid
        // through the syscall. After one packet, drain only what's ready.
        let count = unsafe {
            libc::recvmmsg(
                fd.as_raw_fd(),
                messages.as_mut_ptr(),
                BATCH as _,
                libc::MSG_WAITFORONE,
                ptr::null_mut(),
            )
        };
        if count < 0 {
            return Err(io::Error::last_os_error());
        }
        let lengths = messages.map(|msg| msg.msg_len as usize);
        Ok(self
            .frames
            .as_chunks::<MAX_FRAME>()
            .0
            .iter()
            .zip(lengths)
            .take(count as usize)
            .map(|(frame, len)| &frame[..len]))
    }
}

#[derive(Default)]
pub(crate) struct SendReport {
    pub(crate) packets: u64,
    pub(crate) bytes: u64,
    pub(crate) errors: u64,
}

pub(crate) struct Sender {
    socket: UdpSocket,
    destinations: Vec<libc::sockaddr_in>,
    unsupported: u64,
}

impl Sender {
    pub(crate) fn new(socket: UdpSocket, destinations: Vec<SocketAddr>) -> Self {
        let count = destinations.len();
        let destinations: Vec<_> = destinations
            .into_iter()
            .filter_map(|addr| match addr {
                SocketAddr::V4(addr) => Some(libc::sockaddr_in {
                    sin_family: libc::AF_INET as _,
                    sin_port: addr.port().to_be(),
                    sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(addr.ip().octets()) },
                    sin_zero: [0; 8],
                }),
                SocketAddr::V6(_) => None,
            })
            .collect();
        let unsupported = (count - destinations.len()) as u64;
        Self { socket, destinations, unsupported }
    }

    pub(crate) fn send(&self, payloads: &[&[u8]]) -> SendReport {
        let mut report = SendReport {
            errors: self.unsupported * payloads.len() as u64,
            ..SendReport::default()
        };
        let mut messages: [libc::mmsghdr; BATCH] = unsafe { mem::zeroed() };
        let mut iov = [libc::iovec { iov_base: ptr::null_mut(), iov_len: 0 }; BATCH];
        let mut pending = payloads
            .iter()
            .flat_map(|payload| self.destinations.iter().map(move |dest| (payload, dest)));
        loop {
            let mut count = 0;
            for ((msg, buf), (payload, dest)) in messages.iter_mut().zip(&mut iov).zip(&mut pending)
            {
                buf.iov_base = payload.as_ptr().cast_mut().cast();
                buf.iov_len = payload.len();
                msg.msg_hdr.msg_iov = buf;
                msg.msg_hdr.msg_iovlen = 1;
                msg.msg_hdr.msg_name = ptr::from_ref(dest).cast_mut().cast();
                msg.msg_hdr.msg_namelen = mem::size_of::<libc::sockaddr_in>() as _;
                count += 1;
            }
            if count == 0 {
                return report;
            }
            // A short positive return only accounts for the successful prefix.
            // Resume at the first unsent datagram, even across destination boundaries.
            let mut remaining = &mut messages[..count];
            while !remaining.is_empty() {
                // All iovecs, payloads and addresses remain valid through the call.
                // sendmmsg writes lengths to the headers and only reads the buffers.
                let sent = unsafe {
                    libc::sendmmsg(
                        self.socket.as_raw_fd(),
                        remaining.as_mut_ptr(),
                        remaining.len() as _,
                        0,
                    )
                };
                if sent > 0 {
                    let (done, rest) = remaining.split_at_mut(sent as usize);
                    report.packets += sent as u64;
                    report.bytes += done.iter().map(|m| u64::from(m.msg_len)).sum::<u64>();
                    remaining = rest;
                } else if sent == 0
                    || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted
                {
                    report.errors += 1;
                    remaining = &mut remaining[1..];
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd;
    use std::time::Duration;

    fn socket() -> UdpSocket {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        socket
    }

    #[test]
    fn receives_queued_datagrams_intact_in_order() {
        let input = socket();
        let source = socket();
        let shred = vec![0x42; 1216];
        let payloads: &[&[u8]] = &[b"a", &shred, b"end"];
        for payload in payloads {
            source.send_to(payload, input.local_addr().unwrap()).unwrap();
        }

        let mut receiver = Receiver::new();
        let mut received = Vec::new();
        while received.len() < payloads.len() {
            received.extend(receiver.receive(input.as_fd()).unwrap().map(<[u8]>::to_vec));
        }
        assert_eq!(received, payloads);
    }

    #[test]
    fn sends_each_payload_to_each_destination_in_order() {
        let sinks = [socket(), socket()];
        let tx = socket();
        let source = tx.local_addr().unwrap();
        let sender = Sender::new(tx, sinks.iter().map(|s| s.local_addr().unwrap()).collect());

        let report = sender.send(&[b"a", b"second"]);
        assert_eq!((report.packets, report.bytes, report.errors), (4, 14, 0));
        for sink in sinks {
            let mut buf = [0; 32];
            for payload in [b"a".as_slice(), b"second"] {
                let (len, from) = sink.recv_from(&mut buf).unwrap();
                assert_eq!(from, source);
                assert_eq!(&buf[..len], payload);
            }
        }
    }

    #[test]
    fn a_bad_destination_does_not_duplicate_or_skip_other_sends() {
        let first = socket();
        let last = socket();
        let bad = "127.0.0.1:0".parse().unwrap();
        let sender = Sender::new(
            socket(),
            vec![first.local_addr().unwrap(), bad, last.local_addr().unwrap()],
        );

        let report = sender.send(&[b"x", b"yz"]);
        assert_eq!((report.packets, report.bytes, report.errors), (4, 6, 2));
        for sink in [first, last] {
            let mut buf = [0; 8];
            assert_eq!(sink.recv(&mut buf).unwrap(), 1);
            assert_eq!(buf[0], b'x');
            assert_eq!(sink.recv(&mut buf).unwrap(), 2);
            assert_eq!(&buf[..2], b"yz");
            sink.set_nonblocking(true).unwrap();
            assert_eq!(sink.recv(&mut buf).unwrap_err().kind(), io::ErrorKind::WouldBlock);
        }
    }

    #[test]
    fn counts_each_unsupported_ipv6_destination_as_a_send_error() {
        let sender = Sender::new(socket(), vec!["[::1]:8001".parse().unwrap()]);
        let report = sender.send(&[b"a", b"b"]);
        assert_eq!((report.packets, report.bytes, report.errors), (0, 0, 2));
    }
}

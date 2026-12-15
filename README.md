# shred-fwd

Copies UDP packets received on one port and sends their payload to other hosts.

It was written for Solana shreds. A validator gets them on its TVU port, and you may want the same shreds on a second machine too (an RPC node, a backup validator, a tool that measures them). `shred-fwd` listens with an `AF_PACKET` socket: the kernel hands it a copy of each packet, and the validator's socket still gets the original. The validator needs no change and no restart.

With `--dst-ip` it takes only packets for one IPv4 destination address. Point it at a multicast group and you have a bridge from the group to unicast receivers.

## Usage

```console
# shred-fwd --listen-port 8001 --iface eth0 --dest 192.0.2.10:8001 --dest 192.0.2.11:8001
```

| Option | Default | Meaning |
| --- | --- | --- |
| `--listen-port` | `8001` | UDP destination port to capture. `--src-port` is an older name for it. |
| `--dest` | required | Where to send the payload, as `ip:port`. Give it once per receiver. |
| `--iface` | all interfaces | Capture on this interface only. |
| `--dst-ip` | any | Capture only packets for this IPv4 destination address. |
| `--rcvbuf` | kernel default | Request this many bytes with `SO_RCVBUF` (positive integer). |
| `--metrics-port` | `9400` | Port of the metrics endpoint. |
| `--metrics-bind` | `127.0.0.1` | Address the metrics endpoint listens on. |

`RUST_LOG` sets the log level (`info` if unset).

The process needs `CAP_NET_RAW` to open the packet socket and nothing else, so it can run as an unprivileged user under systemd:

```ini
[Service]
ExecStart=/usr/local/bin/shred-fwd --listen-port 8001 --dest 192.0.2.10:8001
DynamicUser=true
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
Restart=always
```

## Packet handling

A filter in the kernel (classic BPF) passes IPv4 packets that are UDP and have the right destination port, plus the right destination address if you gave one. Packets sent by the host are ignored. For each packet that passes, `shred-fwd` takes the UDP payload and sends it to every `--dest` from one UDP socket, so the receivers see the forwarding host as the source, not the original sender.

Three limits follow from that design:

- IPv4 only.
- Fragmented datagrams are not put back together.
- Don't send to the captured port on the same host: the forwarder would capture what it sent and loop. Use another port there.

## Bursts and buffering

If you omit `--rcvbuf`, Linux uses the system default. Check the effective size in the startup log or `shred_fwd_rcvbuf_bytes`. If you used v0.2.0 on a host with a small default, pass `--rcvbuf 16777216` to keep the previous request. Linux caps the request at `net.core.rmem_max` and reports twice the accepted size for socket accounting. The forwarder warns when the kernel caps a request.

The capture thread uses `recvmmsg` to read up to 32 packets at once. The sender drains the queue in groups of up to 32 packets and uses `sendmmsg` for the copies. Neither thread waits for a full batch.

The queue has 32,768 slots. Each packet takes one slot per 1,536 bytes of payload, rounded up. When the packet won't fit, the forwarder drops that packet and increments `shred_fwd_queue_dropped_total`. A full queue can hold up to 48 MiB of payload. A burst can delay packets even when the queue never fills. To see how full the queue is, divide `shred_fwd_queue_depth_slots` by `shred_fwd_queue_capacity_slots`. Check the latency histogram too.

## Metrics

`http://127.0.0.1:9400/metrics`, in the Prometheus text format:

| Metric | Meaning |
| --- | --- |
| `shred_fwd_packets_received_total` | packets captured |
| `shred_fwd_packets_forwarded_total` | sends that worked (one per packet and destination) |
| `shred_fwd_bytes_forwarded_total` | payload bytes sent |
| `shred_fwd_packets_dropped_total` | kernel drops on the capture socket, sampled once a second even when idle |
| `shred_fwd_last_packet_timestamp_seconds` | unix time of the last captured packet |
| `shred_fwd_rcvbuf_bytes` | effective receive buffer size on the capture socket |
| `shred_fwd_queue_depth_slots` | slots occupied by queued packets |
| `shred_fwd_queue_capacity_slots` | total number of slots in the queue |
| `shred_fwd_queue_high_watermark_slots` | peak number of occupied slots since startup |
| `shred_fwd_queue_depth_packets` | input packets waiting for the sender |
| `shred_fwd_queue_high_watermark_packets` | peak queue depth since startup |
| `shred_fwd_queue_dropped_total` | input packets discarded because the queue lacked space |
| `shred_fwd_send_errors_total` | failed send attempts, counted per destination |
| `shred_fwd_forwarding_latency_seconds` | histogram with one observation per dequeued packet, from return of the receive call through the last send attempt in its batch |

The histogram includes time in the queue. It excludes time in the kernel before capture and time on the network. The forwarder counts a send when the local kernel accepts the datagram.

## Install

Each release has `shred-fwd-<tag>-x86_64-unknown-linux-gnu.tar.gz` and a `.sha256` file next to it. The binary comes from an Ubuntu 24.04 runner and needs glibc 2.39 or newer. The kernel has to be Linux 4.20 or newer, for `PACKET_IGNORE_OUTGOING`.

To build it yourself:

```console
$ cargo build --release
```

The Rust version is pinned in `rust-toolchain.toml`.

## Development

```console
$ cargo fmt --check
$ cargo clippy --all-targets -- -D warnings
$ cargo test --all-targets
```

Cargo tests exercise the BPF filter and use local UDP sockets without privileges.

### Linux integration tests and burst benchmark

Use Python 3.11 or newer, `ip` and `unshare` on a Linux host that allows unprivileged user namespaces. Both scripts require a fresh network namespace with only loopback. Run these commands from the repository root.

```sh
cargo build --release --locked
unshare -Urn sh -ec 'ip link set lo up; BINARY=target/release/shred-fwd python3 tests/forwarder.py'
unshare -Urn sh -ec 'ip link set lo up; python3 scripts/burst.py target/release/shred-fwd --repeat 3' > bursts.csv
```

To compare with v0.2.0, add `--baseline /path/to/old/shred-fwd` after `--repeat 3`. The script requests the same 16 MiB buffer that v0.2.0 used. The script first checks delivery, order and duplicates with real UDP receivers. It then sends 30,000 packets of 1,216 bytes per run to the capture port, with one, three or seven destinations over 60, 120, 240 or 600 ms.

The load test counts local sends. It leaves the receiver sockets bound without draining them. Use `input_missing + queue_dropped_total` to count lost input packets. Check `send_errors_total` separately. Divide `forwarding_latency_seconds_sum` by `forwarding_latency_seconds_count` for mean time in the forwarder. Use `actual_ms` to check the generator kept pace.

## Release

Push a `v*` tag. The release workflow packs the tarball, writes its checksum and attaches both to the GitHub release.

## License

Apache-2.0.

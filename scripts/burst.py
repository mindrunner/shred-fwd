#!/usr/bin/env python3
"""Compare shred-fwd builds in an isolated Linux loopback network."""

import argparse
import csv
import http.client
import itertools
import select
import socket
import subprocess
import sys
import time
from contextlib import ExitStack, closing, contextmanager

HOST = "127.0.0.1"
PORT = 19801
SIZE = 1216
COUNT = 30_000


def parse_metrics(body):
    return {
        name.removeprefix("shred_fwd_"): float(value)
        for line in body.splitlines()
        if line.startswith("shred_fwd_") and "{" not in line
        for name, value in [line.split()]
    }


def metrics(proc):
    for delay in (0.01, 0.02, 0.04, 0.08, 0.16, 0.32, 0.64, 1):
        if proc.poll() is not None:
            raise RuntimeError(f"forwarder exited with status {proc.returncode}")
        try:
            with closing(http.client.HTTPConnection(HOST, 19400, timeout=1)) as conn:
                conn.request("GET", "/metrics")
                response = conn.getresponse()
                if response.status == 200:
                    return parse_metrics(response.read().decode())
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(delay)
    raise RuntimeError("metrics endpoint unavailable")


@contextmanager
def forwarder(command, fanout):
    with ExitStack() as stack:

        def udp(port):
            sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            sock.bind((HOST, port))
            return sock

        udp(PORT)
        sinks = [udp(PORT + 1 + i) for i in range(fanout)]
        source = udp(0)
        source.connect((HOST, PORT))
        args = [*command, "--iface", "lo", "--listen-port", str(PORT), "--metrics-port", "19400"]
        for sink in sinks:
            args.extend(["--dest", f"{HOST}:{sink.getsockname()[1]}"])
        with subprocess.Popen(args) as proc:
            try:
                if metrics(proc)["packets_received_total"]:
                    raise RuntimeError("unexpected traffic before test")
                yield source, sinks, proc
            finally:
                proc.terminate()


def check_delivery(command, fanout):
    # Cross a batch boundary. Each receiver must see every payload in order.
    expected = [bytes([n]) * SIZE for n in range(35)]
    with forwarder(command, fanout) as (source, sinks, _):
        for payload in expected:
            source.send(payload)
        for sink in sinks:
            sink.settimeout(1)
            if [sink.recv(65535) for _ in expected] != expected:
                raise RuntimeError(f"wrong payload or order on {sink.getsockname()}")
        if select.select(sinks, [], [], 0.02)[0]:
            raise RuntimeError("duplicate UDP payload")


def drained(proc, baseline):
    # v0.2.0 samples drops only every 10,000 packets. Wait for stable counters
    # there. On newer builds also wait for the next drop sample if needed.
    previous = metrics(proc)
    quiet_since = time.monotonic()
    deadline = quiet_since + 5
    while time.monotonic() < deadline:
        time.sleep(0.025)
        current = metrics(proc)
        if current != previous:
            quiet_since = time.monotonic()
            previous = current
        elif baseline and time.monotonic() - quiet_since >= 0.1:
            return current
        elif (
            not baseline
            and current["queue_depth_packets"] == 0
            and current["packets_received_total"] + current["packets_dropped_total"] == COUNT
            and current["forwarding_latency_seconds_count"] + current["queue_dropped_total"]
            == current["packets_received_total"]
        ):
            return current
    raise RuntimeError("forwarding did not finish in 5 seconds")


def burst(build, command, fanout, duration):
    baseline = build == "baseline"
    payload = bytes(SIZE)
    with forwarder(command, fanout) as (source, _, proc):
        # Keep destination ports bound. This run measures successful sends only.
        start = time.perf_counter()
        for i in range(COUNT):
            if i % 32 == 0:
                delay = start + duration / 1000 * i / COUNT - time.perf_counter()
                if delay > 0:
                    time.sleep(delay)
            source.send(payload)
        elapsed = time.perf_counter() - start
        m = drained(proc, baseline)

    received = int(m["packets_received_total"])
    forwarded = int(m["packets_forwarded_total"])
    dropped = 0 if baseline else int(m["queue_dropped_total"])
    errors = 0 if baseline else int(m["send_errors_total"])
    if not 0 < received <= COUNT or (received - dropped) * fanout != forwarded + errors:
        raise RuntimeError(f"inconsistent forwarding counters: {m}")
    return dict(
        build=build,
        fanout=fanout,
        duration_ms=duration,
        actual_ms=round(elapsed * 1000, 3),
        packets_received_total=received,
        input_missing=COUNT - received,
        queue_dropped_total=dropped,
        packets_forwarded_total=forwarded,
        send_errors_total=errors,
        rcvbuf_bytes=None if baseline else int(m["rcvbuf_bytes"]),
        queue_high_watermark_packets=None if baseline else int(m["queue_high_watermark_packets"]),
        forwarding_latency_seconds_count=(
            None if baseline else int(m["forwarding_latency_seconds_count"])
        ),
        forwarding_latency_seconds_sum=None if baseline else m["forwarding_latency_seconds_sum"],
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", nargs="?", help="path to the candidate build")
    parser.add_argument("--baseline", help="path to v0.2.0")
    parser.add_argument("--fanout", type=int, nargs="+", choices=(1, 3, 7), default=[1, 3, 7])
    parser.add_argument("--duration-ms", type=int, nargs="+", default=[60, 120, 240, 600])
    parser.add_argument("--repeat", type=int, default=1)
    args = parser.parse_args()
    with open("/proc/self/uid_map") as f:
        uid_map = f.read().split()
    if (
        len(uid_map) != 3
        or uid_map[0] != "0"
        or uid_map[2] != "1"
        or socket.if_nameindex() != [(1, "lo")]
    ):
        parser.error("run under unshare -Urn with only loopback up")
    if min(args.duration_ms) <= 0 or args.repeat <= 0:
        parser.error("durations and repeats must be positive")

    commands = {}
    if args.baseline:
        commands["baseline"] = [args.baseline]
    if args.binary:
        # Match the 16 MiB request hardcoded in v0.2.0.
        commands["candidate"] = [args.binary, "--rcvbuf", "16777216"]
    if not commands:
        parser.error("supply a binary or --baseline")
    for command in commands.values():
        check_delivery(command, max(args.fanout))

    writer = None
    for run, fanout, ms, build in itertools.product(
        range(1, args.repeat + 1), args.fanout, args.duration_ms, commands
    ):
        row = dict(run=run, **burst(build, commands[build], fanout, ms))
        if writer is None:
            writer = csv.DictWriter(sys.stdout, fieldnames=row)
            writer.writeheader()
        writer.writerow(row)
        sys.stdout.flush()


if __name__ == "__main__":
    main()

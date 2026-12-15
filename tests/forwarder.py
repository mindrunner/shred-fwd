"""Run inside an isolated network namespace with only loopback up."""

import http.client
import os
import signal
import socket
import subprocess
import time
import unittest


def metrics():
    client = http.client.HTTPConnection("127.0.0.1", 19400, timeout=1)
    try:
        client.request("GET", "/metrics")
        lines = client.getresponse().read().decode().splitlines()
        return {
            key: float(value)
            for key, value in (
                line.split() for line in lines if line.startswith("shred_fwd_")
            )
        }
    finally:
        client.close()


class Forwarder(unittest.TestCase):
    def setUp(self):
        self.assertEqual(socket.if_nameindex(), [(1, "lo")])

    def start(self, *args, iface="lo"):
        capture = self.enterContext(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        capture.bind(("127.0.0.1", 19801))
        self.source = self.enterContext(
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        )
        self.source.connect(("127.0.0.1", 19801))
        self.sink = self.enterContext(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        self.sink.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1048576)
        self.sink.bind(("127.0.0.1", 19802))
        self.proc = subprocess.Popen(
            [
                os.environ.get("BINARY", "target/debug/shred-fwd"),
                "--iface",
                iface,
                "--src-port",
                "19801",
                "--metrics-port",
                "19400",
                "--dest",
                "127.0.0.1:19802",
                *args,
            ],
            stderr=subprocess.PIPE,
            text=True,
        )
        self.addCleanup(self.stop)
        for delay in (0.01, 0.02, 0.04, 0.08, 0.16, 0.32, 0.64):
            time.sleep(delay)
            self.assertIsNone(self.proc.poll(), "forwarder exited before startup")
            try:
                return metrics()
            except ConnectionRefusedError:
                pass
        self.fail("metrics endpoint did not start")

    def stop(self):
        if self.proc.poll() is not None and self.proc.stderr.closed:
            return
        self.proc.kill()
        self.logs = self.proc.communicate(timeout=3)[1]

    def test_link_flap(self):
        dev = "fwd-test"
        subprocess.run(["ip", "link", "add", dev, "type", "dummy"], check=True)
        self.addCleanup(subprocess.run, ["ip", "link", "del", dev], check=True)
        link = ["ip", "link", "set", dev]
        subprocess.run([*link, "up"], check=True)
        self.start(iface=dev)
        subprocess.run([*link, "down"], check=True)
        time.sleep(0.2)
        self.assertIsNone(self.proc.poll())
        subprocess.run([*link, "up"], check=True)
        self.assertEqual(metrics()["shred_fwd_packets_received_total"], 0)

    def test_idle_drops(self):
        self.start("--rcvbuf", "65536")
        # Pause our child so the kernel must drop packets before the first read.
        self.proc.send_signal(signal.SIGSTOP)
        os.waitpid(self.proc.pid, os.WUNTRACED)
        packet = bytes(60000)
        for _ in range(1000):
            self.source.send(packet)
        self.proc.send_signal(signal.SIGCONT)
        time.sleep(1.3)
        sample = metrics()
        drops = sample["shred_fwd_packets_dropped_total"]
        self.assertGreater(drops, 0)
        self.assertEqual(sample["shred_fwd_packets_received_total"] + drops, 1000)
        time.sleep(1.1)
        self.assertEqual(metrics()["shred_fwd_packets_dropped_total"], drops)

    def test_default_buffer(self):
        with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM) as probe:
            default = probe.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
        self.assertEqual(self.start()["shred_fwd_rcvbuf_bytes"], default)
        self.stop()
        self.assertIn(f"effective={default}", self.logs)

    def test_explicit_buffer(self):
        size = 16777216
        with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM) as probe:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, size)
            effective = probe.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
        self.assertEqual(
            self.start("--rcvbuf", str(size))["shred_fwd_rcvbuf_bytes"], effective
        )
        self.stop()
        self.assertIn(f"requested={size}", self.logs)
        self.assertIn(f"effective={effective}", self.logs)
        if effective < size * 2:
            self.assertIn("rmem_max", self.logs)

    def test_delivery_and_queue(self):
        self.start("--rcvbuf", "1048576")
        self.sink.settimeout(1)
        packets = [bytes([i]) * 1216 for i in range(65)] + [bytes(65507)]
        for packet in packets:
            self.source.send(packet)
        self.assertEqual([self.sink.recv(65535) for _ in packets], packets)
        time.sleep(0.05)
        sample = metrics()
        self.assertEqual(sample["shred_fwd_packets_forwarded_total"], len(packets))
        self.assertEqual(sample["shred_fwd_queue_depth_packets"], 0)
        self.assertGreater(sample["shred_fwd_queue_high_watermark_packets"], 0)
        self.assertEqual(sample["shred_fwd_queue_dropped_total"], 0)

    def test_latency_includes_each_input_once_despite_failed_destination(self):
        self.start("--dest", "127.0.0.1:0")
        self.sink.settimeout(1)
        self.source.send(b"one")
        self.assertEqual(self.sink.recv(16), b"one")
        time.sleep(0.05)
        sample = metrics()
        self.assertEqual(sample["shred_fwd_send_errors_total"], 1)
        self.assertEqual(sample["shred_fwd_packets_forwarded_total"], 1)
        latency = "shred_fwd_forwarding_latency_seconds"
        self.assertEqual(sample[latency + "_count"], 1)
        self.assertGreater(sample[latency + "_sum"], 0)
        self.assertEqual(sample[latency + '_bucket{le="+Inf"}'], 1)

    def test_overload_accounting(self):
        fanout = 128
        self.start(
            "--rcvbuf", "16777216", *(["--dest", "127.0.0.1:19802"] * (fanout - 1))
        )
        packet = bytes(60000)
        # Pace ingress so the capture queue can drain into the slower fan-out.
        for i in range(4000):
            self.source.send(packet)
            if i % 16 == 15:
                time.sleep(0.0003)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            time.sleep(0.1)
            sample = metrics()
            received = sample["shred_fwd_packets_received_total"]
            queued_out = sample["shred_fwd_queue_dropped_total"]
            completed = sample["shred_fwd_forwarding_latency_seconds_count"]
            if (
                received + sample["shred_fwd_packets_dropped_total"] == 4000
                and completed + queued_out == received
            ):
                break
        else:
            self.fail(f"incomplete drop accounting: {sample}")
        self.assertGreater(queued_out, 0, sample)
        self.assertEqual(
            sample["shred_fwd_packets_forwarded_total"], fanout * completed
        )
        self.assertEqual(sample["shred_fwd_queue_depth_packets"], 0)
        # A 60,000-byte datagram takes 40 slots. The next one cannot fit
        # after 819 such packets, even though eight slots remain free.
        self.assertLessEqual(sample["shred_fwd_queue_high_watermark_packets"], 819)
        self.assertEqual(sample["shred_fwd_queue_depth_slots"], 0)
        self.assertEqual(sample["shred_fwd_queue_capacity_slots"], 32768)
        self.assertEqual(sample["shred_fwd_queue_high_watermark_slots"], 32760)


if __name__ == "__main__":
    unittest.main()

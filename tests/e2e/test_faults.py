"""Bad networks and full disks.

A small TCP proxy between sender and receiver cuts, corrupts, stalls or fragments the stream.
"""

import json
import os
import random
import resource
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from harness import TransferTest, free_port, tree_contents, write_random


class Fault:
    """What happens to one connection.

    Positions count the bytes from sender to receiver; `cut_after` is a time in seconds.
    """

    def __init__(self, cut_at=None, cut_after=None, flip_at=None, stall_at=None, fragment=False):
        self.cut_at = cut_at
        self.cut_after = cut_after
        self.flip_at = flip_at
        self.stall_at = stall_at
        self.fragment = fragment


class Proxy:
    """Applies one fault per connection, in order. Later connections are left alone."""

    def __init__(self, target_port, faults):
        self.target_port = target_port
        self.faults = list(faults)
        self.connections = 0
        self.closing = threading.Event()
        self.port = free_port()
        self.listener = socket.create_server(("127.0.0.1", self.port), backlog=16)
        threading.Thread(target=self._accept, daemon=True).start()

    @property
    def address(self):
        return f"127.0.0.1:{self.port}"

    def close(self):
        self.closing.set()
        self.listener.close()

    def _accept(self):
        while True:
            try:
                client, _ = self.listener.accept()
            except OSError:
                return
            fault = self.faults[self.connections] if self.connections < len(self.faults) else Fault()
            self.connections += 1
            try:
                server = socket.create_connection(("127.0.0.1", self.target_port))
            except OSError:
                client.close()
                continue
            for arguments in ((client, server, fault), (server, client, Fault())):
                threading.Thread(target=self._pump, args=arguments, daemon=True).start()
            if fault.cut_after is not None:
                timer = threading.Timer(fault.cut_after, self._cut, args=(client, server))
                timer.daemon = True
                timer.start()

    @staticmethod
    def _cut(*ends):
        for end in ends:
            try:
                end.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass  # already closed

    def _pump(self, source, sink, fault):
        position = 0
        try:
            while True:
                data = bytearray(source.recv(65536))
                if not data:
                    break
                end = position + len(data)
                if fault.flip_at is not None and position <= fault.flip_at < end:
                    data[fault.flip_at - position] ^= 0x10
                if fault.stall_at is not None and end > fault.stall_at:
                    self.closing.wait()  # keep the connection open and silent
                    break
                if fault.cut_at is not None and end > fault.cut_at:
                    sink.sendall(data[: fault.cut_at - position])
                    break
                if fault.fragment:
                    for i in range(0, len(data), 1021):
                        sink.sendall(data[i : i + 1021])
                else:
                    sink.sendall(data)
                position = end
        except OSError:
            pass
        self._cut(source, sink)
        source.close()


class Network(TransferTest):
    def proxied(self, faults, *receive_options):
        self.live = self.receive(*receive_options)
        proxy = Proxy(self.live.port, faults)
        self.addCleanup(proxy.close)
        return proxy

    def test_connection_cut_at_many_points(self):
        write_random(self.source / "f", 20_000_000)
        write_random(self.source / "g", 1000)
        points = random.Random(5)
        # The first connection has to work, or the sender gives up at once. After that, early cuts
        # hit the handshake and the offers, later ones the data.
        cuts = [10_000, 100, 250, 400, 600]
        cuts += [points.randrange(1000, 9_000_000) for _ in range(12)]
        proxy = self.proxied([Fault(cut_at=cut) for cut in cuts])
        result = self.send(proxy, "--streams", "1", "--json")
        events = [json.loads(line) for line in result.stdout.splitlines()]
        # The file may be complete before every cut was used.
        self.assertGreaterEqual(proxy.connections, 8)
        self.assert_same_tree()
        # Orderly disconnects keep everything that arrived, so little is sent twice.
        self.assertLess(events[-1]["bytes_transferred"], 20_000_000 + 40 * (1 << 20))

    def test_a_cut_after_a_long_steady_transfer_is_repaired(self):
        """The time limit for reconnecting starts at the loss, however long the file took so far."""
        write_random(self.source / "f", 40_000_000)
        proxy = self.proxied([Fault(cut_after=2.5)])
        result = self.send(proxy, "--limit", "10M", "--retry", "1")
        self.assertEqual(result.stderr.count("Reconnecting"), 1)
        self.assert_same_tree()

    def test_a_cut_of_the_idle_primary_connection_is_repaired(self):
        """One connection has nothing left to send while another one is busy with a large file."""
        write_random(self.source / "a", 4_000_000)
        write_random(self.source / "b", 40_000_000)
        proxy = self.proxied([Fault(cut_after=3)])
        result = self.send(proxy, "--limit", "10M", "--retry", "1")
        self.assertEqual(result.stderr.count("Reconnecting"), 1)
        self.assertEqual(proxy.connections, 3)
        self.assert_same_tree()

    def test_a_silent_link_is_replaced_when_both_time_limits_are_equal(self):
        """As with the default options, where both are 30 seconds."""
        write_random(self.source / "f", 20_000_000)
        proxy = self.proxied([Fault(stall_at=6_000_000)])
        result = self.send(proxy, "--timeout", "5", "--retry", "5")
        self.assertEqual(result.stderr.count("Reconnecting"), 1)
        self.assert_same_tree()

    def test_a_link_that_never_gets_further_is_given_up(self):
        write_random(self.source / "f", 20_000_000)
        # Less than the receiver keeps, so every attempt starts from zero.
        proxy = self.proxied([Fault(cut_at=2_000_000)] * 100)
        result = self.send(proxy, "--retry", "3", expect=3)
        self.assertGreater(result.stderr.count("Reconnecting"), 2)

    def test_every_file_counts_once_despite_lost_connections(self):
        for i in range(2000):
            write_random(self.source / f"{i % 9}/{i}", 1000 + i)
        # The first cuts hit some files whose result is on its way back to the sender.
        proxy = self.proxied([Fault(cut_after=0.05 + i / 100) for i in range(12)], "--once")
        result = self.send(proxy, "--json")
        self.assertGreater(proxy.connections, 4)
        sent = json.loads(result.stdout.splitlines()[-1])
        received = self.live.wait_for("transfer_finished")
        self.assertEqual((sent["files_received"], sent["files_unchanged"]), (2000, 0))
        self.assertEqual((received["files_received"], received["files_unchanged"]), (2000, 0))
        self.assertEqual(self.live.wait(), 0)
        self.assert_same_tree()

    def test_corrupted_bytes_are_detected_and_sent_again(self):
        write_random(self.source / "f", 20_000_000)
        proxy = self.proxied([Fault(flip_at=at) for at in (900_000, 5_000_000, 300, 50)])
        result = self.send(proxy, "--streams", "1")
        self.assertIn("corrupted or tampered", result.stderr + json.dumps(self.live.events))
        self.assert_same_tree()

    def test_tiny_segments(self):
        write_random(self.source / "f", 5_000_000)
        for i in range(50):
            write_random(self.source / f"{i}", i)
        proxy = self.proxied([Fault(fragment=True)] * 8)
        self.send(proxy)
        self.assert_same_tree()

    def test_a_stalled_connection_is_replaced(self):
        write_random(self.source / "f", 20_000_000)
        proxy = self.proxied([Fault(stall_at=6_000_000)], "--timeout", "60")
        start = time.monotonic()
        # The receiver still believes in the old connection when the sender comes back.
        self.send(proxy, "--streams", "1", "--timeout", "5")
        self.assertLess(time.monotonic() - start, 30)
        self.assert_same_tree()

    def test_receiver_drops_a_silent_sender(self):
        write_random(self.source / "f", 20_000_000)
        proxy = self.proxied([Fault(stall_at=6_000_000)] * 50, "--timeout", "5")
        process = self.sender.start("send", self.source, "--to", proxy.address, "--timeout", "60",
                                    "--streams", "1")
        failure = self.live.wait_for("connection_failed", timeout=20)
        self.assertIn("timed out", failure["reason"])
        process.kill()
        process.communicate()

    def test_giving_up_without_a_receiver(self):
        for name in "fgh":
            write_random(self.source / name, 20_000_000)
        write_random(self.source / "small", 10)
        receiver = self.receive()
        process = self.sender.start("send", self.source, "--to", receiver.address, "--limit",
                                    "5M", "--retry", "2")
        receiver.wait_for("file")
        receiver.kill()
        output, errors = process.communicate(timeout=20)
        self.assertEqual(process.returncode, 3, output)
        # Several connections and several attempts, but one outage.
        self.assertEqual(errors.count("Reconnecting"), 1)

    def test_noise_and_idle_connections_do_not_disturb_the_receiver(self):
        write_random(self.source / "f", 1_000_000)
        receiver = self.receive()
        noise = random.Random(1)
        for i in range(60):
            connection = socket.create_connection(("127.0.0.1", receiver.port))
            self.addCleanup(connection.close)
            if i % 3 == 0:
                continue  # stays open and silent
            prefix = b"LFTP\x00\x01" if i % 3 == 1 else b""
            try:
                connection.sendall(prefix + noise.randbytes(noise.randrange(1, 5000)))
            except OSError:
                pass  # already thrown out
        self.send(receiver)
        self.assert_same_tree()

    def test_a_silent_stranger_does_not_delay_the_end_of_a_single_transfer(self):
        (self.source / "f").write_text("x")
        receiver = self.receive("--once")
        with socket.create_connection(("127.0.0.1", receiver.port)):
            self.send(receiver)
            receiver.wait(timeout=5)  # well below the handshake timeout
        self.assertEqual(receiver.process.returncode, 0)


class Disk(TransferTest):
    def test_write_errors_fail_the_file_and_not_the_transfer(self):
        write_random(self.source / "too-big", 12_000_000)
        write_random(self.source / "small", 1000)

        def limit_file_size():
            resource.setrlimit(resource.RLIMIT_FSIZE, (9_000_000, 9_000_000))

        receiver = self.receive(preexec_fn=limit_file_size)
        result = self.send(receiver, expect=1)
        self.assertIn("too-big: write failed", result.stderr)
        self.assertEqual(sorted(tree_contents(self.destination / "source")), ["small"])
        receiver.stop()
        # With the limit gone, the data that did arrive is used.
        summary = json.loads(self.send(self.receive(), "--json").stdout.splitlines()[-1])
        self.assertLessEqual(summary["bytes_transferred"], 4_000_000)
        self.assert_same_tree()

    def disk(self, variable, macos_type):
        """A directory on a special file system of 32 MB.

        On macOS a disk image is made for the test. Elsewhere mounting needs privileges, so the
        environment variable has to name a mounted one, or the test is skipped.
        """
        if prepared := os.environ.get(variable):
            directory = Path(tempfile.mkdtemp(dir=prepared))
            self.addCleanup(shutil.rmtree, directory)
            return directory
        if sys.platform != "darwin":
            self.skipTest(f"{variable} is not set")
        image, mount = self.base / "disk.dmg", self.base / "disk"
        subprocess.run(["hdiutil", "create", "-size", "32m", "-fs", macos_type, "-volname", "LFT",
                        "-quiet", image], check=True)
        subprocess.run(["hdiutil", "attach", "-nobrowse", "-quiet", "-mountpoint", mount, image],
                       check=True)
        self.addCleanup(subprocess.run, ["hdiutil", "detach", "-force", "-quiet", mount],
                        check=True)
        return mount

    def test_full_disk(self):
        disk = self.disk("LFT_SMALL_DISK", "HFS+J")
        self.destination = disk / "in"
        write_random(self.source / "fits", 12_000_000)
        write_random(self.source / "never-fits", 100_000_000)
        receiver = self.receive()
        result = self.send(receiver, expect=1)
        self.assertIn("never-fits: not enough disk space", result.stderr)
        self.assertEqual(sorted(tree_contents(self.destination / "source")), ["fits"])

        # Two files that fit one by one but not together, arriving at the same time.
        pair = self.base / "pair"
        write_random(pair / "a", 11_000_000)
        write_random(pair / "b", 11_000_001)
        result = self.send(receiver, "--limit", "40M", expect=1, items=[pair])
        self.assertIn("No space left on device", result.stderr)
        self.assertLess(len(tree_contents(self.destination / "pair")), 2)

        # Making room is enough to finish.
        (self.destination / "source/fits").unlink()
        self.send(receiver, items=[pair])
        self.assert_same_tree(pair)
        receiver.stop()

    def test_fat_disk(self):
        """FAT has no permissions, coarse times, no exclusive rename and ignores letter case."""
        self.destination = self.disk("LFT_FAT_DISK", "ExFAT") / "in"
        write_random(self.source / "sub/large", 6_000_000)
        (self.source / "Readme").write_text("mine")
        (self.source / "Readme").chmod(0o400)
        (self.source / "empty").touch()
        receiver = self.receive()
        self.send(receiver)
        summary = json.loads(self.send(receiver, "--json").stdout.splitlines()[-1])
        self.assertEqual((summary["files_unchanged"], summary["bytes_transferred"]), (3, 0))
        for path in self.source.rglob("*"):
            if path.is_file():
                copy = self.destination / "source" / path.relative_to(self.source)
                self.assertEqual(copy.read_bytes(), path.read_bytes())
        receiver.stop()
        self.assertFalse((self.destination / ".lft-partial").exists())

        (self.source / "Readme").rename(self.source / "aside")
        (self.source / "aside").rename(self.source / "README")
        receiver = self.receive("--replace")
        result = self.send(receiver, expect=1)
        self.assertIn("cannot tell this name apart from the existing 'Readme'", result.stderr)
        receiver.stop()

    def test_disk_that_decomposes_accented_names(self):
        """HFS+ stores "é" as "e" and an accent, so names come back different from those sent."""
        self.destination = self.disk("LFT_HFS_DISK", "HFS+J") / "in"
        folder = self.source / "caf\u00e9"
        write_random(folder / "large", 6_000_000)
        (folder / "\u00fcber.txt").write_text("mine")
        (folder / "empty \u00e0").mkdir()
        receiver = self.receive("--replace")
        self.send(receiver)
        summary = json.loads(self.send(receiver, "--json").stdout.splitlines()[-1])
        self.assertEqual((summary["files_unchanged"], summary["bytes_transferred"]), (2, 0))
        copy = self.destination / "source/caf\u00e9"
        self.assertEqual((copy / "large").read_bytes(), (folder / "large").read_bytes())
        self.assertEqual((copy / "\u00fcber.txt").read_text(), "mine")
        self.assertTrue((copy / "empty \u00e0").is_dir())

        # Another letter case is still another name.
        (folder / "\u00fcber.txt").rename(self.source / "aside")
        (self.source / "aside").rename(folder / "\u00dcBER.TXT")
        result = self.send(receiver, expect=1)
        self.assertIn("cannot tell this name apart from the existing", result.stderr)
        self.assertEqual((copy / "\u00fcber.txt").read_text(), "mine")
        receiver.stop()
        self.assertFalse((self.destination / ".lft-partial").exists())


if __name__ == "__main__":
    unittest.main()

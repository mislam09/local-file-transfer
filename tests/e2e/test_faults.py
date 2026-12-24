"""Bad networks.

A small TCP proxy between sender and receiver cuts, corrupts, stalls or fragments the stream.
"""

import json
import random
import shutil
import socket
import threading
import time
import unittest

from harness import TransferTest, free_port, write_random


class Fault:
    """What happens to one connection.

    Positions count the bytes from sender to receiver; `cut_after` is a time in seconds.
    `lose_answer=(position, n)` stops at the nth answer of the receiver after that position. The
    connection is then cut, or with `silently` it stays open.
    """

    def __init__(self, cut_at=None, cut_after=None, flip_at=None, stall_at=None, fragment=False,
                 lose_answer=None, silently=False):
        self.cut_at = cut_at
        self.cut_after = cut_after
        self.flip_at = flip_at
        self.stall_at = stall_at
        self.fragment = fragment
        self.lose_answer = lose_answer
        self.silently = silently
        self.received = 0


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
            for pump, arguments in ((self._pump, (client, server, fault)),
                                    (self._pump_back, (server, client, fault))):
                threading.Thread(target=pump, args=arguments, daemon=True).start()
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
                end = fault.received = position + len(data)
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

    def _pump_back(self, source, sink, fault):
        answers = 0
        try:
            while data := source.recv(65536):
                if fault.lose_answer and fault.received > fault.lose_answer[0]:
                    answers += 1
                    if answers == fault.lose_answer[1]:
                        if fault.silently:
                            self.closing.wait()
                        break
                sink.sendall(data)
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
        result = self.send(proxy, "--limit", "10M", "--retry", "1", "--json")
        events = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual(sum(e["event"] == "reconnecting" for e in events), 1)
        progress = [e["bytes_done"] for e in events if e["event"] == "progress"]
        self.assertEqual(progress, sorted(progress))
        self.assert_same_tree()

    def test_many_cuts_are_repaired_while_the_file_gets_further(self):
        """Together they take longer than --retry, which only limits the time without progress."""
        write_random(self.source / "f", 60_000_000)
        proxy = self.proxied([Fault(cut_at=6_000_000)] * 20)
        result = self.send(proxy, "--retry", "1")
        # The sender pauses for at least a quarter of a second each time.
        self.assertGreaterEqual(result.stderr.count("Reconnecting"), 8)
        self.assert_same_tree()

    def lose_the_last_message(self, *receive_options, silently=False):
        """Everything has arrived by then. Nobody may report a failure or a second transfer."""
        write_random(self.source / "f", 1_000_000)
        # The first answer after the data is the result of the file.
        fault = Fault(lose_answer=(1_000_000, 2), silently=silently)
        proxy = self.proxied([fault], "--timeout", "5", *receive_options)
        self.send(proxy, "--timeout", "5")
        self.assertEqual(proxy.connections, 2)
        self.assertEqual(self.live.stop() if not receive_options else self.live.wait(), 0)
        self.assertEqual(len(self.live.of_type("transfer_started")), 1)
        self.assertEqual(len(self.live.of_type("transfer_finished")), 1)
        self.assert_same_tree()

    def test_a_connection_cut_before_the_last_message(self):
        self.lose_the_last_message()

    def test_a_connection_cut_before_the_last_message_of_a_single_transfer(self):
        self.lose_the_last_message("--once")

    def test_a_connection_silent_before_the_last_message_of_a_single_transfer(self):
        self.lose_the_last_message("--once", silently=True)

    def test_a_cut_of_the_idle_primary_connection_is_repaired(self):
        """One connection has nothing left to send while another one is busy with a large file."""
        write_random(self.source / "a", 4_000_000)
        write_random(self.source / "b", 40_000_000)
        proxy = self.proxied([Fault(cut_after=3)])
        result = self.send(proxy, "--limit", "10M", "--retry", "1")
        self.assertEqual(result.stderr.count("Reconnecting"), 1)
        self.assertEqual(proxy.connections, 3)
        self.assert_same_tree()

    def test_a_cut_is_repaired_after_another_transfer_ended_the_wait(self):
        """With --once, transfers that are already running may still finish, also over a new
        connection."""
        write_random(self.source / "f", 6_000_000)
        write_random(self.base / "small", 10)
        proxy = self.proxied([Fault(cut_after=2)], "--once")
        slow = self.sender.start("send", self.source, "--to", proxy.address, "--limit", "1500K")
        self.live.wait_for("transfer_started")
        self.send(self.live, items=[self.base / "small"])
        output, errors = slow.communicate(timeout=60)
        self.assertEqual(slow.returncode, 0, output + errors)
        self.assertIn("Reconnecting", errors)
        self.assertEqual(self.live.wait(timeout=10), 0)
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
        write_random(self.source / "a-small-one", 10)
        for streams in (1, 4):
            with self.subTest(streams=streams):
                shutil.rmtree(self.destination)
                receiver = self.receive()
                process = self.sender.start("send", self.source, "--to", receiver.address,
                                            "--limit", "5M", "--retry", "1", "--streams", streams)
                receiver.wait_for("file")
                receiver.kill()
                output, errors = process.communicate(timeout=20)
                self.assertEqual(process.returncode, 3, output)
                # However many attempts and connections there were, it is one outage.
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


if __name__ == "__main__":
    unittest.main()

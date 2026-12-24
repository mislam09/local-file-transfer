"""First contact between devices that do not know each other, driven through terminals."""

import os
import pty
import re
import select
import signal
import subprocess
import time
import unittest

from harness import BINARY, Device, Receiver, TransferTest, free_port, tree_contents

CODE = re.compile(r"Code:?\s+(\d{3} \d{3})")


class Terminal:
    """A program attached to its own pseudo-terminal."""

    def __init__(self, device, *arguments):
        self.master, slave = pty.openpty()
        self.process = subprocess.Popen([BINARY, *map(str, arguments)], env=device.environment,
                                        stdin=slave, stdout=slave, stderr=slave,
                                        start_new_session=True)
        os.close(slave)
        self.output = ""

    def read_until(self, pattern, timeout=15):
        deadline = time.monotonic() + timeout
        while not re.search(pattern, self.output):
            self._read(deadline - time.monotonic(), pattern)
        return re.search(pattern, self.output)

    def _read(self, timeout, purpose):
        ready, _, _ = select.select([self.master], [], [], max(timeout, 0))
        if not ready:
            raise AssertionError(f"no {purpose!r} in {self.output!r}")
        try:
            data = os.read(self.master, 4096)
        except OSError:  # Linux reports the closed terminal as an error
            data = b""
        if not data:
            raise AssertionError(f"ended without {purpose!r}: {self.output!r}")
        self.output += data.decode()

    def type(self, text):
        os.write(self.master, text.encode())

    def wait(self, timeout=15):
        try:
            while True:
                self._read(timeout, "end of output")
        except AssertionError as end:
            if "ended without" not in str(end):
                raise
        return self.process.wait(timeout)

    def close(self):
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait()
        os.close(self.master)


class Pairing(TransferTest):
    def setUp(self):
        super().setUp()
        self.stranger = Device(self.base, "stranger")
        self.host = Device(self.base, "host")
        (self.source / "f").write_text("hello")

    def terminal(self, device, *arguments):
        terminal = Terminal(device, *arguments)
        self.addCleanup(terminal.close)
        return terminal

    def meet(self, *receive_options):
        port = free_port()
        receiver = self.terminal(self.host, "receive", self.destination, "--port", port,
                                 *receive_options)
        receiver.read_until("Ctrl-C")
        sender = self.terminal(self.stranger, "send", self.source, "--to", f"127.0.0.1:{port}")
        return sender, receiver, port

    def test_both_users_approve(self):
        sender, receiver, port = self.meet()
        shown_to_sender = sender.read_until(CODE)[1]
        shown_to_receiver = receiver.read_until(CODE)[1]
        self.assertEqual(shown_to_sender, shown_to_receiver)
        self.assertIn(self.host.id, sender.output)
        self.assertIn(self.stranger.id, receiver.output)
        sender.read_until(r"\[y/N\]")
        receiver.read_until(r"\[y/N\]")
        sender.type("y\n")
        receiver.type("y\n")
        self.assertEqual(sender.wait(), 0, sender.output)
        self.assertEqual((self.destination / "source/f").read_text(), "hello")

        # Now both remember each other: no questions, and the name works as an address.
        again = self.stranger.run("send", self.source, "--to", "host")
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertIn("stranger", self.host.run("peers").stdout)
        self.assertIn(f"127.0.0.1:{port}", self.stranger.run("peers").stdout)

    def test_receiver_declines(self):
        sender, receiver, _ = self.meet()
        sender.read_until(r"\[y/N\]")
        receiver.read_until(r"\[y/N\]")
        sender.type("y\n")
        receiver.type("n\n")
        self.assertEqual(sender.wait(), 4)
        self.assertIn("refused", sender.output)
        self.assertEqual(self.host.run("peers").stdout, "")
        self.assertEqual(self.stranger.run("peers").stdout, "")
        self.assertFalse((self.destination / "source").exists())

    def test_sender_declines_after_the_receiver_approved(self):
        sender, receiver, _ = self.meet()
        sender.read_until(r"\[y/N\]")
        receiver.read_until(r"\[y/N\]")
        receiver.type("y\n")
        sender.type("\n")
        self.assertEqual(sender.wait(), 4)
        receiver.read_until("refused the connection")
        self.assertEqual(self.host.run("peers").stdout, "")
        self.assertEqual(self.stranger.run("peers").stdout, "")

    def test_the_question_ends_when_the_sender_has_gone(self):
        """Otherwise nobody else could be approved until somebody answers it."""
        def decline(sender):
            sender.type("\n")
            self.assertEqual(sender.wait(), 4)

        def interrupt(sender):
            sender.process.send_signal(signal.SIGINT)
            self.assertEqual(sender.wait(), 4)

        def approve_and_interrupt(sender):
            sender.type("y\n")
            sender.read_until("Waiting for 'host'")
            sender.process.send_signal(signal.SIGINT)
            self.assertEqual(sender.wait(), 130)

        sender, receiver, port = self.meet()
        for leave in (decline, interrupt, approve_and_interrupt):
            with self.subTest(leave=leave.__name__):
                sender.read_until(r"\[y/N\]")
                receiver.read_until(r"\[y/N\]")
                receiver.output = ""
                leave(sender)
                receiver.read_until("'stranger' .* ended: ")
                receiver.output = ""
                sender = self.terminal(self.stranger, "send", self.source, "--to",
                                       f"127.0.0.1:{port}")
        self.assertEqual(sender.read_until(CODE)[1], receiver.read_until(CODE)[1])
        sender.read_until(r"\[y/N\]")
        receiver.read_until(r"\[y/N\]")
        sender.type("y\n")
        receiver.type("y\n")
        self.assertEqual(sender.wait(), 0, sender.output)

    def test_the_question_ends_when_the_receiver_has_declined(self):
        sender, receiver, _ = self.meet()
        sender.read_until(r"\[y/N\]")
        receiver.read_until(r"\[y/N\]")
        receiver.type("n\n")
        self.assertEqual(sender.wait(), 4)
        self.assertIn("refused the connection", sender.output)

    def test_a_device_that_comes_during_a_question_is_told_so(self):
        sender, receiver, port = self.meet()
        receiver.read_until(r"\[y/N\]")
        other = self.terminal(self.sender, "send", self.source, "--to", f"127.0.0.1:{port}")
        self.assertEqual(other.wait(), 4, other.output)
        self.assertIn("nobody there can approve it now", other.output)
        # The open question is not affected.
        sender.read_until(r"\[y/N\]")
        sender.type("y\n")
        receiver.type("y\n")
        self.assertEqual(sender.wait(), 0, sender.output)

    def test_answer_typed_before_the_question_does_not_count(self):
        port = free_port()
        receiver = self.terminal(self.host, "receive", self.destination, "--port", port)
        receiver.read_until("Ctrl-C")
        receiver.type("y\n")
        time.sleep(0.2)
        sender = self.terminal(self.stranger, "send", self.source, "--to", f"127.0.0.1:{port}")
        sender.read_until(r"\[y/N\]")
        sender.type("y\n")
        receiver.read_until(r"\[y/N\]")
        time.sleep(0.5)
        self.assertIsNone(sender.process.poll())
        self.assertEqual(self.host.run("peers").stdout, "")

    def test_one_side_already_trusts_the_other(self):
        self.stranger.trust(self.host)
        sender, receiver, _ = self.meet()
        self.assertEqual(sender.read_until(CODE)[1], receiver.read_until(CODE)[1])
        self.assertNotIn("[y/N]", sender.output)
        receiver.read_until(r"\[y/N\]")
        receiver.type("y\n")
        self.assertEqual(sender.wait(), 0, sender.output)

    def test_known_only_and_unattended_receivers_refuse(self):
        sender, _, _ = self.meet("--known-only")
        self.assertEqual(sender.wait(), 4)
        self.assertIn("lft peers add NAME " + self.stranger.id, sender.output)

        unattended = Receiver(self.receiver, self.base / "unattended")
        self.addCleanup(unattended.stop)
        result = self.stranger.run("send", self.source, "--to", unattended.address)
        self.assertEqual(result.returncode, 4)
        self.assertEqual(tree_contents(self.base / "unattended"), {})
        self.assertEqual(tree_contents(self.destination), {})

    def test_a_second_device_with_a_known_name_is_pointed_out(self):
        self.host.trust(self.sender)
        impostor = Device(self.base / "other", "laptop")
        receiver = self.terminal(self.host, "receive", self.destination, "--port",
                                 port := free_port())
        receiver.read_until("Ctrl-C")
        self.terminal(impostor, "send", self.source, "--to", f"127.0.0.1:{port}")
        receiver.read_until("A different device named 'laptop' is already trusted")

    def test_a_name_only_reaches_the_device_it_stands_for(self):
        receiver = self.receive()
        self.stranger.trust(self.host, address=receiver.address)
        self.stranger.trust(self.receiver)  # another trusted device answers at that address
        self.receiver.trust(self.stranger)
        result = self.stranger.run("send", self.source, "--to", "host")
        self.assertEqual(result.returncode, 4)
        self.assertIn("expected another device", result.stderr)
        self.assertFalse((self.destination / "source").exists())

    def test_a_send_to_a_new_address_updates_the_name(self):
        receiver = self.receive()
        self.sender.trust(self.receiver, address=f"127.0.0.1:{free_port()}")
        gone = self.sender.run("send", self.source, "--to", self.receiver.name, "--retry", "0")
        self.assertEqual(gone.returncode, 3)
        self.send(receiver)
        again = self.sender.run("send", self.source, "--to", self.receiver.name)
        self.assertEqual(again.returncode, 0, again.stderr)

    def test_removed_devices_are_strangers_again(self):
        receiver = self.receive()
        self.send(receiver)
        self.receiver.run("peers", "remove", "laptop")
        self.send(receiver, expect=4)


if __name__ == "__main__":
    unittest.main()

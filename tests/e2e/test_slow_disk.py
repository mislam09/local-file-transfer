"""A receiving disk that takes longer to flush than the sender waits for a silent peer.

LFT_SLOW_BINARY names a build of the program in which a flush takes a given time.
"""

import os
import time
import unittest

from harness import TransferTest, write_random
from test_faults import Fault, Proxy

TIMEOUT = 5


class SlowDisk(TransferTest):
    def slow_receiver(self, flush_seconds, *arguments):
        self.receiver.binary = os.environ["LFT_SLOW_BINARY"]
        self.receiver.environment["LFT_FLUSH_SECONDS"] = str(flush_seconds)
        return self.receive(*arguments)

    def test_the_sender_waits_while_finished_files_and_the_disk_are_flushed(self):
        for name in "abcd":
            write_random(self.source / name, 5_000_000)
        self.receiver.environment["LFT_FINAL_FLUSH_SECONDS"] = "7"
        receiver = self.slow_receiver(7, "--once")
        result = self.send(receiver, "--timeout", TIMEOUT)
        self.assertNotIn("Reconnecting", result.stderr)
        self.assertEqual(receiver.wait(), 0)
        self.assertEqual(receiver.of_type("connection_failed"), [])
        self.assert_same_tree()

    def test_the_sender_waits_while_a_large_file_is_flushed_in_between(self):
        """It is blocked in a write then, because the receiver does not read."""
        write_random(self.source / "f", 100_000_000)
        receiver = self.slow_receiver(7, "--once")
        result = self.send(receiver, "--timeout", TIMEOUT)
        self.assertNotIn("Reconnecting", result.stderr)
        self.assertEqual(receiver.wait(), 0)
        self.assert_same_tree()

    # In the other tests the flush takes longer than a file waits for an unrelated transfer.

    def test_a_new_connection_waits_until_the_old_one_has_let_go(self):
        for name in "abcd":
            write_random(self.source / name, 5_000_000)
        receiver = self.slow_receiver(13, "--once")
        proxy = Proxy(receiver.port, [Fault(cut_after=2)] * 4)
        self.addCleanup(proxy.close)
        result = self.send(proxy)
        self.assertEqual(result.stderr.count("Reconnecting"), 1)
        self.assertEqual(receiver.wait(), 0)
        self.assert_same_tree()

    def test_sending_again_waits_until_the_stopped_transfer_has_let_go(self):
        write_random(self.source / "f", 300_000)
        receiver = self.slow_receiver(13)
        process = self.sender.start("send", self.source, "--to", receiver.address)
        receiver.wait_for("transfer_started")
        time.sleep(1)  # the receiver is flushing by now
        process.kill()
        process.communicate()
        self.send(receiver)
        self.assert_same_tree()


if __name__ == "__main__":
    unittest.main()

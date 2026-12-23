"""Kills either process with SIGKILL at random moments and checks that nothing is ever wrong.

After every kill, each file under its final name must be complete and correct. At the end the
destination must equal the source. LFT_KILL_ROUNDS and LFT_SEED change the amount and the timing.
"""

import json
import os
import random
import shutil
import time
import unittest

from harness import TransferTest, tree_contents, write_random

ROUNDS = int(os.environ.get("LFT_KILL_ROUNDS", "25"))
SEED = int(os.environ.get("LFT_SEED", "0")) or random.randrange(1 << 32)


class Recovery(TransferTest):
    def make_source(self):
        write_random(self.source / "huge.bin", 90_000_000)
        write_random(self.source / "large.bin", 30_000_000)
        for i in range(400):
            write_random(self.source / f"small/{i % 9}/{i}.bin", i * 101)
        self.expected = tree_contents(self.source)

    def check_published_files(self):
        for name, contents in tree_contents(self.destination / "source").items():
            self.assertIn(name, self.expected)
            self.assertTrue(contents == self.expected[name], f"{name} is wrong")

    def finish(self, receiver):
        result = self.send(receiver, "--json")
        self.assert_same_tree()
        receiver.stop()
        self.assertEqual([p.name for p in self.destination.iterdir()], ["source"])
        return json.loads(result.stdout.splitlines()[-1])

    def test_killing_the_sender(self):
        self.make_source()
        timing = random.Random(SEED)
        receiver = self.receive()
        for _ in range(ROUNDS):
            process = self.sender.start("send", self.source, "--to", receiver.address,
                                        "--limit", "40M")
            time.sleep(timing.uniform(0.0, 0.35))
            process.kill()
            process.communicate()
            self.check_published_files()
        self.finish(receiver)

    def test_killing_the_receiver(self):
        self.make_source()
        timing = random.Random(SEED + 1)
        receiver = self.receive()
        port = receiver.port
        process = self.sender.start("send", self.source, "--to", receiver.address,
                                    "--limit", "20M")
        receiver.wait_for("file")  # only a sender that was connected before reconnects
        kills = 0
        while kills < ROUNDS and process.poll() is None:
            kills += 1
            time.sleep(timing.uniform(0.0, 0.5))
            receiver.kill()
            self.check_published_files()
            receiver = self.receive(port=port)
        output, errors = process.communicate(timeout=120)
        # The sender reconnected by itself every time.
        self.assertEqual(process.returncode, 0, output + errors)
        self.assertGreaterEqual(kills, min(ROUNDS, 10), "too fast to interrupt")
        self.finish(receiver)

    def test_killing_both(self):
        self.make_source()
        timing = random.Random(SEED + 2)
        for _ in range(ROUNDS):
            receiver = self.receive()
            process = self.sender.start("send", self.source, "--to", receiver.address,
                                        "--limit", "40M")
            time.sleep(timing.uniform(0.0, 0.35))
            for victim in timing.sample([receiver, process], 2):
                victim.kill()
                time.sleep(timing.uniform(0, 0.02))
            process.communicate()
            self.check_published_files()
        self.finish(self.receive())

    def interrupt_after(self, received_bytes):
        """Kills both processes once the partial file has reached a size."""
        receiver = self.receive()
        process = self.sender.start("send", self.source, "--to", receiver.address,
                                    "--limit", "50M")
        state = self.destination / ".lft-partial"
        deadline = time.monotonic() + 20
        while sum(p.stat().st_size for p in state.glob("*.part")) < received_bytes:
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.005)
        receiver.kill()
        process.kill()
        process.communicate()
        return next(state.glob("*.part"))

    def test_only_the_missing_part_is_sent(self):
        write_random(self.source / "f", 40_000_000)
        self.interrupt_after(20_000_000)
        receiver = self.receive()
        self.assertEqual(receiver.of_type("listening")[0]["resumable_files"], 1)
        summary = self.finish(receiver)
        self.assertLessEqual(summary["bytes_transferred"], 40_000_000 - 20_000_000 + (4 << 20))
        self.assertGreater(summary["bytes_transferred"], 0)

    def test_a_changed_source_starts_over(self):
        write_random(self.source / "f", 40_000_000)
        self.interrupt_after(20_000_000)
        write_random(self.source / "f", 40_000_000, seed=1)
        self.assertEqual(self.finish(self.receive())["bytes_transferred"], 40_000_000)

    def test_a_changed_source_with_the_same_time_is_noticed(self):
        write_random(self.source / "f", 40_000_000)
        stamp = (self.source / "f").stat().st_mtime_ns
        self.interrupt_after(20_000_000)
        with open(self.source / "f", "r+b") as file:
            file.write(b"changed")
        os.utime(self.source / "f", ns=(stamp, stamp))
        self.assertEqual(self.finish(self.receive())["bytes_transferred"], 40_000_000)

    def test_damaged_partial_data_is_sent_again(self):
        write_random(self.source / "f", 40_000_000)
        partial = self.interrupt_after(20_000_000)
        with open(partial, "r+b") as file:
            file.seek(9_000_000)
            file.write(b"damage")
        summary = self.finish(self.receive())
        # Everything before the checkpoint in front of the damage is kept.
        self.assertGreaterEqual(summary["bytes_transferred"], 40_000_000 - 9_000_000)
        self.assertLess(summary["bytes_transferred"], 40_000_000)

    def test_partial_data_goes_when_the_file_arrived_another_way(self):
        write_random(self.source / "f", 40_000_000)
        self.interrupt_after(20_000_000)
        shutil.copytree(self.source, self.destination / "source", dirs_exist_ok=True)
        self.assertEqual(self.finish(self.receive())["bytes_transferred"], 0)

    def test_clean_removes_partial_data(self):
        write_random(self.source / "f", 40_000_000)
        self.interrupt_after(10_000_000)
        result = self.receiver.run("clean", self.destination)
        self.assertEqual(result.returncode, 0)
        self.assertIn("Deleted 1 unfinished file", result.stdout)
        self.assertFalse((self.destination / ".lft-partial").exists())


if __name__ == "__main__":
    print(f"LFT_SEED={SEED} LFT_KILL_ROUNDS={ROUNDS}", flush=True)
    unittest.main()

"""Transfers between two healthy processes: metadata, conflicts, unusual files, exit codes."""

import json
import os
import signal
import sys
import time
import unittest

from harness import TransferTest, tree_contents, write_random


def write_dated(path, text, seconds):
    """Linux file times are coarse, so files written in quick succession can share one."""
    path.write_text(text)
    os.utime(path, (seconds, seconds))


class Transfer(TransferTest):
    def test_tree_with_metadata(self):
        write_random(self.source / "big.bin", 9_000_001)
        write_random(self.source / "deep/er/exact.bin", 4 * 1024 * 1024)
        (self.source / "deep/empty-dir").mkdir()
        (self.source / "empty").touch()
        (self.source / "ünïcode – 日本.txt").write_text("x")
        (self.source / "run.sh").write_text("#!/bin/sh\n")
        (self.source / "run.sh").chmod(0o750)
        (self.source / "read-only").write_text("r")
        (self.source / "read-only").chmod(0o400)
        os.utime(self.source / "empty", ns=(0, 1_234_567_890_123_456_789))
        for i in range(300):
            write_random(self.source / f"many/{i % 7}/{i}", i * 37)

        receiver = self.receive("--once")
        self.send(receiver)
        self.assertEqual(receiver.wait(), 0)
        self.assert_same_tree()
        target = self.destination / "source"
        umask = os.umask(0)
        os.umask(umask)
        for path in self.source.rglob("*"):
            if path.is_file():
                copy = target / path.relative_to(self.source)
                self.assertEqual(copy.stat().st_mtime_ns, path.stat().st_mtime_ns, path)
                self.assertEqual(copy.stat().st_mode, path.stat().st_mode & ~umask, path)
        self.assertEqual([p.name for p in self.destination.iterdir()], ["source"])

    def test_directories_keep_their_permissions_with_several_streams(self):
        """The files in a directory can overtake the message that brings its permissions."""
        directories = [self.source / f"d{i:03}" for i in range(400)]
        for directory in directories:
            directory.mkdir()
            (directory / "f").write_text("x")
            directory.chmod(0o700)
        receiver = self.receive("--once")
        self.send(receiver, "--streams", "8")
        self.assertEqual(receiver.wait(), 0)
        self.assert_same_tree()
        modes = {d.name: (self.destination / "source" / d.name).stat().st_mode & 0o777
                 for d in directories}
        self.assertEqual({name: oct(mode) for name, mode in modes.items() if mode != 0o700}, {})

    def test_repeating_a_transfer_sends_nothing(self):
        write_random(self.source / "a", 5_000_000)
        write_random(self.source / "b", 10)
        receiver = self.receive()
        self.send(receiver)
        again = self.send(receiver, "--json")
        summary = json.loads(again.stdout.splitlines()[-1])
        self.assertEqual(summary["files_unchanged"], 2)
        self.assertEqual(summary["bytes_transferred"], 0)
        # Same contents with another time: compared by content, still nothing to send.
        os.utime(self.source / "a", ns=(0, 0))
        summary = json.loads(self.send(receiver, "--json").stdout.splitlines()[-1])
        self.assertEqual((summary["files_unchanged"], summary["bytes_transferred"]), (2, 0))

    def test_conflicts_keep_the_existing_file(self):
        write_dated(self.source / "same-size", "new!", 2000)
        (self.source / "other-size").write_text("new content")
        (self.source / "blocked").write_text("x")
        (self.source / "free").write_text("free")
        target = self.destination / "source"
        target.mkdir()
        write_dated(target / "same-size", "old!", 1000)
        (target / "other-size").write_text("old")
        (target / "blocked").mkdir()
        receiver = self.receive()
        result = self.send(receiver, expect=1)
        self.assertIn("3 conflicts", result.stdout)
        self.assertEqual((target / "same-size").read_text(), "old!")
        self.assertEqual((target / "other-size").read_text(), "old")
        self.assertTrue((target / "blocked").is_dir())
        self.assertEqual((target / "free").read_text(), "free")

    def test_replace_overwrites_files_but_not_directories(self):
        write_dated(self.source / "same-size", "new!", 2000)
        (self.source / "other-size").write_text("new content")
        (self.source / "blocked").write_text("x")
        target = self.destination / "source"
        (target / "blocked").mkdir(parents=True)
        write_dated(target / "same-size", "old!", 1000)
        (target / "other-size").write_text("old")
        receiver = self.receive("--replace")
        result = self.send(receiver, expect=1)
        self.assertIn("Sent 2 files, 1 conflict.", result.stdout)
        self.assertEqual((target / "same-size").read_text(), "new!")
        self.assertEqual((target / "other-size").read_text(), "new content")
        self.assertTrue((target / "blocked").is_dir())

    def test_metadata_of_equal_files_follows_the_source_only_with_replace(self):
        for name in ("script", "touched"):
            write_dated(self.source / name, "same", 1000)
            (self.source / name).chmod(0o644)
        receiver = self.receive()
        self.send(receiver)
        (self.source / "script").chmod(0o755)
        write_dated(self.source / "touched", "same", 2000)
        (self.source / "touched").chmod(0o600)

        def metadata():
            stats = [(self.destination / "source" / name).stat() for name in ("script", "touched")]
            return [(oct(s.st_mode & 0o777), s.st_mtime) for s in stats]

        self.send(receiver)
        self.assertEqual(metadata(), [("0o644", 1000), ("0o644", 1000)])
        receiver.stop()
        receiver = self.receive("--replace")
        result = self.send(receiver)
        self.assertIn("2 already there", result.stdout)
        self.assertEqual(metadata(), [("0o755", 1000), ("0o600", 2000)])

    def test_checksum_finds_silent_differences(self):
        (self.source / "f").write_text("good")
        receiver = self.receive("--replace")
        self.send(receiver)
        copy = self.destination / "source/f"
        stamp = copy.stat().st_mtime_ns
        copy.write_text("evil")
        os.utime(copy, ns=(stamp, stamp))
        self.send(receiver)
        self.assertEqual(copy.read_text(), "evil")
        self.send(receiver, "--checksum")
        self.assertEqual(copy.read_text(), "good")

    def test_links_and_special_files_are_skipped(self):
        (self.source / "real").write_text("x")
        (self.source / "link").symlink_to("/etc/passwd")
        os.mkfifo(self.source / "pipe")
        receiver = self.receive()
        result = self.send(receiver, "--verbose")
        self.assertIn("link: symbolic link", result.stdout)
        self.assertIn("pipe: special file", result.stdout)
        self.assertEqual(sorted(tree_contents(self.destination / "source")), ["real"])

    def test_links_in_the_destination_are_not_followed(self):
        outside = self.base / "outside"
        outside.mkdir()
        (outside / "victim").write_text("safe")
        (self.source / "dir").mkdir()
        (self.source / "dir/victim").write_text("attack")
        target = self.destination / "source"
        target.mkdir()
        (target / "dir").symlink_to(outside)
        receiver = self.receive("--replace")
        self.send(receiver, expect=1)
        self.assertEqual((outside / "victim").read_text(), "safe")

    def test_reserved_names_need_permission(self):
        (self.source / "aux.c").write_text("int x;")
        (self.source / "ok.c").write_text("int y;")
        receiver = self.receive()
        result = self.send(receiver, expect=1)
        self.assertIn("reserved on Windows; lft receive --allow-reserved-names", result.stderr)
        receiver.stop()
        receiver = self.receive("--allow-reserved-names")
        self.send(receiver)
        self.assert_same_tree()

    def test_names_that_differ_only_in_case(self):
        (self.source / "Readme").write_text("first")
        (self.source / "x").touch()
        if (self.source / "README").exists():
            # The source cannot hold both names here, so put the rival at the destination.
            target = self.destination / "source"
            target.mkdir()
            (target / "README").write_text("rival")
            receiver = self.receive("--replace")
            result = self.send(receiver, expect=1)
            self.assertIn("cannot tell this name apart", result.stderr)
            self.assertEqual((target / "README").read_text(), "rival")
        else:
            (self.source / "README").write_text("second")
            receiver = self.receive()
            self.send(receiver)
            self.assert_same_tree()

    def test_several_senders_at_once(self):
        receiver = self.receive()
        processes = []
        for i in range(4):
            root = self.base / f"set{i}"
            write_random(root / "large", 12_000_000, seed=i)
            for j in range(50):
                write_random(root / f"{j}", 1000 + j, seed=i)
            processes.append((root, self.sender.start("send", root, "--to", receiver.address)))
        for root, process in processes:
            output, errors = process.communicate(timeout=60)
            self.assertEqual(process.returncode, 0, output + errors)
            self.assert_same_tree(root)

    def test_two_senders_of_the_same_file_do_not_corrupt_it(self):
        write_random(self.source / "f", 30_000_000)
        receiver = self.receive()
        processes = [self.sender.start("send", self.source, "--to", receiver.address)
                     for _ in range(2)]
        codes = []
        for process in processes:
            process.communicate(timeout=60)
            codes.append(process.returncode)
        self.assertIn(0, codes)
        self.assert_same_tree()

    def test_a_file_that_keeps_changing_is_not_accepted(self):
        write_random(self.source / "log", 30_000_000)
        write_random(self.source / "steady", 1000)
        receiver = self.receive()
        process = self.sender.start("send", self.source, "--to", receiver.address,
                                    "--limit", "40M")
        while process.poll() is None:
            with open(self.source / "log", "ab") as log:
                log.write(b"more")
            time.sleep(0.02)
        output, errors = process.communicate()
        self.assertEqual(process.returncode, 1, output + errors)
        self.assertIn("kept changing", errors)
        self.assertEqual(sorted(tree_contents(self.destination / "source")), ["steady"])

    def test_limit(self):
        write_random(self.source / "f", 3_000_000)
        receiver = self.receive()
        start = time.monotonic()
        self.send(receiver, "--limit", "2M")
        self.assertGreater(time.monotonic() - start, 1.2)
        self.assert_same_tree()

    def peak_memory(self, size):
        """Peak resident memory of sender and receiver in MB for one file of the given size."""
        name = f"zeros-{size}"
        with open(self.source / name, "wb") as file:
            file.truncate(size)
        receiver = self.receive("--once")
        sender = self.sender.start("send", self.source / name, "--to", receiver.address)
        peaks = []
        for process in (sender, receiver.process):
            _, status, usage = os.wait4(process.pid, 0)
            process.returncode = os.waitstatus_to_exitcode(status)
            self.assertEqual(process.returncode, 0)
            peaks.append(usage.ru_maxrss / (1e6 if sys.platform == "darwin" else 1e3))
        sender.communicate()
        receiver.wait()
        self.assertEqual((self.destination / name).stat().st_size, size)
        return peaks

    def test_memory_does_not_grow_with_the_file(self):
        small, large = self.peak_memory(10_000_000), self.peak_memory(600_000_000)
        for before, after in zip(small, large):
            self.assertLess(after, before + 20)

    def test_interrupting_the_sender(self):
        write_random(self.source / "f", 20_000_000)
        receiver = self.receive()
        process = self.sender.start("send", self.source, "--to", receiver.address,
                                    "--limit", "5M")
        time.sleep(1)
        process.send_signal(signal.SIGINT)
        process.communicate(timeout=5)
        self.assertEqual(process.returncode, 130)
        self.assertEqual(tree_contents(self.destination / "source"), {})
        self.assertEqual(receiver.stop(), 0)  # stopping is the normal end of a permanent receiver

    def test_interrupting_a_receiver_that_waits_for_one_transfer(self):
        """A script that continues after "receive --once" must not run with nothing received."""
        idle = self.receive("--once")
        self.assertEqual(idle.stop(), 130)

        write_random(self.source / "f", 20_000_000)
        busy = self.receive("--once")
        process = self.sender.start("send", self.source, "--to", busy.address, "--limit", "5M",
                                    "--retry", "0")
        busy.wait_for("transfer_started")
        time.sleep(1)
        self.assertEqual(busy.stop(), 130)
        process.communicate(timeout=20)
        self.assertEqual(process.returncode, 3)
        self.assertEqual(tree_contents(self.destination / "source"), {})

    def test_interrupting_a_receiver_whose_second_transfer_is_still_running(self):
        write_random(self.source / "f", 20_000_000)
        write_random(self.base / "small", 10)
        receiver = self.receive("--once")
        slow = self.sender.start("send", self.source, "--to", receiver.address, "--limit", "2M",
                                 "--retry", "0")
        receiver.wait_for("transfer_started")
        self.send(receiver, items=[self.base / "small"])
        receiver.wait_for("transfer_finished")
        time.sleep(1.5)  # longer than the receiver stays after a transfer
        self.assertIsNone(receiver.process.poll())
        receiver.process.send_signal(signal.SIGINT)
        self.assertEqual(receiver.wait(timeout=3), 130)
        slow.communicate(timeout=20)
        self.assertEqual(slow.returncode, 3)

    @unittest.skipIf(os.geteuid() == 0, "root can read every file")
    def test_a_single_transfer_fails_when_the_sender_cannot_read_a_file(self):
        (self.source / "ok").write_text("x")
        (self.source / "no").write_text("y")
        (self.source / "no").chmod(0)
        receiver = self.receive("--once")
        self.send(receiver, expect=1)
        self.assertEqual(receiver.wait(), 1)
        finished = receiver.of_type("transfer_finished")[0]
        self.assertEqual((finished["files_received"], finished["files_missing"]), (1, 1))
        self.assertEqual(sorted(tree_contents(self.destination / "source")), ["ok"])

    def test_both_sides_agree_about_a_failed_directory(self):
        (self.source / "empty").mkdir()
        (self.source / "f").write_text("x")
        (self.destination / "source").mkdir()
        (self.destination / "source/empty").write_text("in the way")
        receiver = self.receive("--once")
        result = self.send(receiver, "--json", expect=1)
        self.assertEqual(json.loads(result.stdout.splitlines()[-1])["failed"], 1)
        self.assertEqual(receiver.wait(), 1)
        self.assertEqual(receiver.of_type("transfer_finished")[0]["refused"], 1)


class Usage(TransferTest):
    def test_exit_codes(self):
        cases = [
            (["frobnicate"], 2),
            ([], 2),
            (["send"], 2),
            (["send", self.source], 2),
            (["send", self.base / "missing", "--to", "localhost"], 2),
            (["send", self.source, "--to", "host:port"], 2),
            (["send", self.source, "--to", "localhost", "--streams", "0"], 2),
            (["send", self.source, "--to", "localhost", "--limit", "fast"], 2),
            (["receive", "a", "b"], 2),
            (["receive", self.destination, "--port", "70000"], 2),
            (["send", self.source, "--to", "127.0.0.1:1"], 3),
            (["send", self.source, "--to", "no-such-host.invalid"], 3),
            (["receive", "/dev/null/x"], 5),
            (["clean", self.base / "missing"], 2),
            (["peers", "add", "x", "not-an-id"], 2),
            (["peers", "remove", "nobody"], 2),
            (["--help"], 0),
            (["--version"], 0),
            (["send", "--help"], 0),
        ]
        for arguments, code in cases:
            with self.subTest(arguments=arguments):
                result = self.sender.run(*arguments)
                self.assertEqual(result.returncode, code, result.stderr)
                self.assertTrue(result.stdout if code == 0 else result.stderr or result.stdout)

    def test_a_directory_has_one_receiver(self):
        self.receive()
        second = self.receiver.run("receive", self.destination)
        self.assertEqual(second.returncode, 2)
        self.assertIn("another lft process", second.stderr)

    def test_json_output_is_one_object_per_line(self):
        write_random(self.source / 'quote"d\n', 1000)
        receiver = self.receive()
        result = self.send(receiver, "--json")
        events = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual(events[0]["event"], "connected")
        self.assertEqual(events[-1]["event"], "finished")
        self.assertEqual(result.stderr, "")
        names = [e["path"] for e in receiver.of_type("file")]
        self.assertEqual(names, ['source/quote"d\n'])


if __name__ == "__main__":
    unittest.main()

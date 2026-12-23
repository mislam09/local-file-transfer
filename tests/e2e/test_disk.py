"""Full disks and file systems with their own rules."""

import json
import os
import resource
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from harness import TransferTest, tree_contents, write_random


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
        self.addCleanup(self.detach, mount)
        return mount

    def detach(self, mount):
        """Tries again while a system service is still looking at the new disk."""
        for _ in range(20):
            if subprocess.run(["hdiutil", "detach", "-force", "-quiet", mount]).returncode == 0:
                return
            time.sleep(1)
        self.fail("cannot detach the disk image")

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

    def check_two_forms_of_one_name(self, disk):
        """The same accented name twice, spelled with one character and with two."""
        self.destination = disk / "in"
        one, two = self.base / "one/caf\u00e9.txt", self.base / "two/cafe\u0301.txt"
        for path in (one, two):
            path.parent.mkdir()
        one.write_text("composed")
        two.write_text("decomposed!")
        receiver = self.receive("--replace")
        for _ in range(2):  # files are sent in the order of their names, so the letter "e" is first
            result = self.send(receiver, "--streams", "1", expect=1, items=[one, two])
            self.assertEqual(result.stderr.count("conflict"), 1)
            self.assertEqual(list(tree_contents(self.destination).values()), [b"decomposed!"])
        receiver.stop()

    def test_two_forms_of_a_name_on_a_disk_that_decomposes_them(self):
        self.check_two_forms_of_one_name(self.disk("LFT_HFS_DISK", "HFS+J"))

    def test_two_forms_of_a_name_on_a_disk_that_only_treats_them_as_equal(self):
        self.check_two_forms_of_one_name(self.disk("LFT_APFSX_DISK", "Case-sensitive APFS"))


if __name__ == "__main__":
    unittest.main()

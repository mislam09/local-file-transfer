"""Runs real lft processes against each other for the end-to-end tests.

Only the Python standard library is used. The LFT_BINARY environment variable names the program
under test; LFT_TEST_PORTS can restrict the ports, for example "18300-18339".
"""

import fcntl
import json
import os
import random
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path

BINARY = os.environ.get("LFT_BINARY", "lft")
FIRST_PORT, LAST_PORT = (int(p) for p in os.environ.get("LFT_TEST_PORTS", "18300-18339").split("-"))


_reserved = {}  # port: lock file, held until this process ends


def _reserve(port):
    """Keeps other test processes on this machine away from the port."""
    if port not in _reserved:
        lock = open(Path(tempfile.gettempdir()) / f"lft-test-port-{port}.lock", "w")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            lock.close()
            return False
        _reserved[port] = lock
    return True


def free_port():
    others = [p for p in range(FIRST_PORT, LAST_PORT + 1) if p not in _reserved]
    random.shuffle(others)
    for port in [*_reserved, *others]:
        if not _reserve(port):
            continue
        with socket.socket(socket.AF_INET6) as probe:
            probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                probe.bind(("::", port))
                return port
            except OSError:
                continue
    raise RuntimeError("no free port in the test range")


def write_random(path, size, seed=0):
    path.parent.mkdir(parents=True, exist_ok=True)
    generator = random.Random(f"{seed}:{size}:{path.name}")
    with open(path, "wb") as out:
        while size > 0:
            block = generator.randbytes(min(size, 1 << 20))
            out.write(block)
            size -= len(block)


def tree_contents(root):
    """Maps relative paths to file contents, or to None for directories."""
    contents = {}
    for path in sorted(Path(root).rglob("*")):
        relative = path.relative_to(root)
        if relative.parts[0] == ".lft-partial":
            continue
        contents[str(relative)] = None if path.is_dir() else path.read_bytes()
    return contents


class Device:
    """One configuration directory, that is, one identity with its trusted peers."""

    def __init__(self, base, name):
        self.config = Path(base) / f"config-{name}"
        self.name = name
        self.binary = BINARY
        self.environment = {**os.environ, "LFT_CONFIG_DIR": str(self.config)}
        self.id = self.run("id", "--name", name).stdout.splitlines()[1]

    def run(self, *arguments, timeout=120, **options):
        return subprocess.run([self.binary, *map(str, arguments)], env=self.environment,
                              text=True, capture_output=True, timeout=timeout, **options)

    def start(self, *arguments, **options):
        return subprocess.Popen([self.binary, *map(str, arguments)], env=self.environment,
                                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                **options)

    def trust(self, other, address=None):
        extra = ["--address", address] if address else []
        result = self.run("peers", "add", other.name, other.id, *extra)
        assert result.returncode == 0, result.stderr


class Receiver:
    """A running "lft receive --json" whose events are collected in the background."""

    def __init__(self, device, directory, *arguments, port=None, **options):
        for _ in range(20):
            self.port = port or free_port()
            self.process = device.start("receive", directory, "--port", self.port, "--json",
                                        *arguments, **options)
            self.events = []
            self._changed = threading.Condition()
            self._thread = threading.Thread(target=self._read, daemon=True)
            self._thread.start()
            try:
                self.wait_for("listening")
                return
            except AssertionError:
                # Another test may have taken the port in between, or the old process still has it.
                self.stop()
                time.sleep(0.05)
        raise RuntimeError("the receiver did not start: " + self.errors)

    def _read(self):
        for line in self.process.stdout:
            with self._changed:
                self.events.append(json.loads(line))
                self._changed.notify_all()
        with self._changed:
            self.events.append({"event": "end of output"})
            self._changed.notify_all()

    def of_type(self, *types):
        with self._changed:
            return [event for event in self.events if event["event"] in types]

    def wait_for(self, event_type, timeout=20):
        def found():
            return [e for e in self.events if e["event"] in (event_type, "end of output")]

        with self._changed:
            assert self._changed.wait_for(found, timeout), f"no {event_type} event"
            assert found()[0]["event"] == event_type, "the receiver exited"
            return found()[0]

    @property
    def address(self):
        return f"127.0.0.1:{self.port}"

    def kill(self):
        self.process.kill()
        self._finish()

    def stop(self):
        if self.process.poll() is None:
            self.process.terminate()
        self._finish()
        return self.process.returncode

    def wait(self, timeout=60):
        self.process.wait(timeout)
        self._finish()
        return self.process.returncode

    def _finish(self):
        self.errors = self.process.stderr.read()
        self.process.wait(20)
        self._thread.join(20)
        self.process.stdout.close()
        self.process.stderr.close()


class TransferTest(unittest.TestCase):
    """Provides two devices that trust each other, a source and a destination directory."""

    def setUp(self):
        self.base = Path(tempfile.mkdtemp(prefix="lft-e2e-")).resolve()
        self.addCleanup(self._remove_base)
        self.sender = Device(self.base, "laptop")
        self.receiver = Device(self.base, "studio")
        self.sender.trust(self.receiver)
        self.receiver.trust(self.sender)
        self.source = self.base / "source"
        self.destination = self.base / "destination"
        self.source.mkdir()
        self.destination.mkdir()

    def _remove_base(self):
        for path in self.base.rglob("*"):
            if path.is_dir() and not path.is_symlink():
                path.chmod(0o700)
        shutil.rmtree(self.base)

    def receive(self, *arguments, **options):
        receiver = Receiver(self.receiver, self.destination, *arguments, **options)
        self.addCleanup(lambda: receiver.process.poll() is None and receiver.stop())
        return receiver

    def send(self, receiver, *arguments, expect=0, items=None):
        result = self.sender.run("send", *(items or [self.source]), "--to", receiver.address,
                                 *arguments)
        self.assertEqual(result.returncode, expect, result.stdout + result.stderr)
        return result

    def assert_same_tree(self, source=None, destination=None):
        source = source or self.source
        destination = destination or self.destination / source.name
        expected, actual = tree_contents(source), tree_contents(destination)
        self.assertEqual(sorted(expected), sorted(actual))
        for name, contents in expected.items():
            self.assertTrue(contents == actual[name], f"{name} differs")

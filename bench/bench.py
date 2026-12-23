#!/usr/bin/env python3
"""Measures lft over the loopback interface, next to raw TCP and a plain file copy.

    python3 bench/bench.py build/lft

Loopback has no real network in it. The figures show how much work lft itself does per byte and per
file; on a real network the link is usually the limit. Every case runs several times and the median
is reported. The source is in the page cache; received files are flushed to the drive.
"""

import argparse
import datetime
import json
import os
import platform
import random
import shutil
import socket
import statistics
import subprocess
import tempfile
import threading
import time
from pathlib import Path

BLOCK = 1 << 20
NOISE = random.Random(0).randbytes(BLOCK + 4096)


def write_file(path, size):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as out:
        for i in range(0, size, BLOCK):
            start = (i // BLOCK) % 4096  # no two neighbouring blocks are equal
            out.write(NOISE[start : start + min(BLOCK, size - i)])


def tree_size(root):
    return sum(p.stat().st_size for p in root.rglob("*") if p.is_file())


def peak_rss_mb(usage):
    # ru_maxrss is in bytes on macOS and in kilobytes on Linux.
    return usage.ru_maxrss / (1e6 if platform.system() == "Darwin" else 1e3)


class Bench:
    def __init__(self, binary, base, port):
        self.binary, self.base, self.port = binary, base, port
        self.environments = {}
        ids = {}
        for name in ("sender", "receiver"):
            self.environments[name] = {**os.environ, "LFT_CONFIG_DIR": str(base / f"config-{name}")}
            ids[name] = self.run(name, "id").splitlines()[1]
        self.run("sender", "peers", "add", "receiver", ids["receiver"])
        self.run("receiver", "peers", "add", "sender", ids["sender"])

    def run(self, device, *arguments):
        return subprocess.run([self.binary, *arguments], env=self.environments[device], check=True,
                              capture_output=True, text=True).stdout

    def transfer(self, source, streams):
        """Returns seconds and the peak memory of both processes in MB."""
        destination = self.base / "received"
        receiver = subprocess.Popen(
            [self.binary, "receive", destination, "--port", str(self.port), "--once", "--json"],
            env=self.environments["receiver"], stdout=subprocess.PIPE, text=True)
        assert json.loads(receiver.stdout.readline())["event"] == "listening"
        threading.Thread(target=receiver.stdout.read, daemon=True).start()
        start = time.perf_counter()
        sender = subprocess.Popen(
            [self.binary, "send", source, "--to", f"127.0.0.1:{self.port}", "--streams",
             str(streams)], env=self.environments["sender"], stdout=subprocess.DEVNULL)
        _, status, sender_usage = os.wait4(sender.pid, 0)
        seconds = time.perf_counter() - start
        sender.returncode = os.waitstatus_to_exitcode(status)
        _, status, receiver_usage = os.wait4(receiver.pid, 0)
        receiver.returncode = os.waitstatus_to_exitcode(status)
        assert sender.returncode == 0 and receiver.returncode == 0, "the transfer failed"
        shutil.rmtree(destination)
        return seconds, peak_rss_mb(sender_usage), peak_rss_mb(receiver_usage)

    def raw_tcp(self, source):
        """Sends one file through a socket without encryption, hashing or writing it."""
        listener = socket.create_server(("127.0.0.1", self.port))

        def drain():
            connection, _ = listener.accept()
            buffer = bytearray(BLOCK)
            while connection.recv_into(buffer):
                pass
            connection.sendall(b"!")
            connection.close()

        thread = threading.Thread(target=drain)
        thread.start()
        start = time.perf_counter()
        with socket.create_connection(("127.0.0.1", self.port)) as out, open(source, "rb") as file:
            buffer = bytearray(BLOCK)
            while count := file.readinto(buffer):
                out.sendall(memoryview(buffer)[:count])
            out.shutdown(socket.SHUT_WR)
            out.recv(1)
        seconds = time.perf_counter() - start
        thread.join()
        listener.close()
        return seconds, 0, 0

    def plain_copy(self, source):
        """Reads and writes every file on the same disk and flushes it, without cloning."""
        destination = self.base / "copied"
        files = [source] if source.is_file() else [p for p in source.rglob("*") if p.is_file()]
        start = time.perf_counter()
        for path in files:
            target = destination / path.relative_to(source.parent)
            target.parent.mkdir(parents=True, exist_ok=True)
            with open(path, "rb") as reader, open(target, "wb") as writer:
                while block := reader.read(BLOCK):
                    writer.write(block)
                writer.flush()
                os.fsync(writer.fileno())
        seconds = time.perf_counter() - start
        shutil.rmtree(destination)
        return seconds, 0, 0


def machine():
    if platform.system() == "Darwin":
        cpu = subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True,
                             text=True).stdout.strip()
    else:
        lines = Path("/proc/cpuinfo").read_text().splitlines()
        cpu = next((line.split(": ")[1] for line in lines if line.startswith("model name")),
                   platform.machine())
    return f"{cpu}, {os.cpu_count()} cores, {platform.system()} {platform.release()}"


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("binary", type=Path)
    parser.add_argument("--large-gb", type=float, default=4, help="size of the single large file")
    parser.add_argument("--files", type=int, default=10_000, help="number of 4 kB files")
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--port", type=int, default=18330)
    parser.add_argument("--directory", help="where to put the test data (default: temporary)")
    options = parser.parse_args()

    base = Path(tempfile.mkdtemp(prefix="lft-bench-", dir=options.directory)).resolve()
    try:
        bench = Bench(options.binary.resolve(), base, options.port)
        large = base / "large.bin"
        write_file(large, int(options.large_gb * 1e9))
        medium = base / "medium"
        for i in range(8):
            write_file(medium / f"{i}.bin", 250_000_000)
        small = base / "small"
        for i in range(options.files):
            write_file(small / f"{i % 100}" / f"{i}", 4096)
        os.sync()

        cases = [(f"One {options.large_gb:g} GB file", large, 1, [1]),
                 ("Eight 250 MB files", medium, 8, [1, 2, 4, 8]),
                 (f"{options.files} files of 4 kB", small, options.files, [1, 2, 4, 8])]
        print(f"{machine()}\n{BLOCK >> 20} MiB baseline blocks, {options.runs} runs each, "
              f"{datetime.date.today()}\n")
        print("| Data | Method | Seconds | MB/s | Files/s | Sender RSS | Receiver RSS |")
        print("| --- | --- | ---: | ---: | ---: | ---: | ---: |")
        for title, source, count, stream_counts in cases:
            size = source.stat().st_size if source.is_file() else tree_size(source)
            methods = [(f"lft, {n} stream{'s' * (n > 1)}",
                        lambda n=n: bench.transfer(source, n)) for n in stream_counts]
            methods.append(("plain copy", lambda: bench.plain_copy(source)))
            if source.is_file():
                methods.append(("raw TCP, not stored", lambda: bench.raw_tcp(source)))
            for name, method in methods:
                samples = [method() for _ in range(options.runs)]
                seconds = statistics.median(s[0] for s in samples)
                memory = [max(s[i] for s in samples) for i in (1, 2)]
                memory_text = [f"{m:.1f} MB" if m else "" for m in memory]
                print(f"| {title} | {name} | {seconds:.2f} | {size / seconds / 1e6:.0f} | "
                      f"{count / seconds:.0f} | {memory_text[0]} | {memory_text[1]} |", flush=True)
    finally:
        shutil.rmtree(base)


if __name__ == "__main__":
    main()

# Local File Transfer

`lft` is a command-line program that sends files and directories from one computer straight to
another on the same network. It is for moving large files between your own machines without a cloud
service, a shared drive or an SSH account on the other side.

- Interrupted transfers resume, also after a crash or a pulled cable, and only the missing part is
  sent.
- A file gets its final name only when it is complete and its digest matches the source.
- Connections are encrypted and authenticated. A new device needs your approval on both sides.
- Memory use does not depend on the size of the files.

It runs on macOS and Linux. Windows is not supported.

## Quick start

The [releases page](https://github.com/mislam09/local-file-transfer/releases) has packages for Linux
(x86-64 and arm64, with glibc 2.35 or later) and macOS 15 or later (Intel and Apple silicon). They
need no other software. The macOS program is not notarised, so if you download it with a browser,
run `xattr -d com.apple.quarantine lft` once in the unpacked directory. To unpack and install a
package:

```
tar -xzf lft-*.tar.gz
cd lft-*/
sudo install -m 755 lft /usr/local/bin/lft      # or run ./lft directly
```

To build it yourself you need CMake 3.24 or later, a C++20 compiler (GCC 11 or later, or a current
Clang) and, preferably, libsodium. If libsodium is not installed, the build downloads and compiles a
pinned release, which needs `make`.

```
# macOS:          brew install cmake ninja libsodium
# Debian, Ubuntu: sudo apt install g++ cmake ninja-build libsodium-dev

git clone https://github.com/mislam09/local-file-transfer
cd local-file-transfer
cmake -B build -G Ninja -DLFT_BUILD_TESTS=OFF
cmake --build build
sudo cmake --install build      # or run build/lft directly
```

On the computer that should get the files:

```
$ lft receive incoming
Receiving into /root/incoming as 'studio' on port 18300
  lft send FILE --to 172.17.0.4
Press Ctrl-C to stop.
```

On the other one:

```
$ lft send photos --to 172.17.0.4

First contact with 'studio' at 172.17.0.4:18300
  ID       dq3p-p3hs-urv4-cci2-cfbn-6m5z-hpvk-ipbt-t76g-shxy-dgz2-nn4s-es7q
  Code     341 858
Trust this device only if it shows the same code right now.
Do the codes match? [y/N] y
Sending to 'studio' at 172.17.0.4:18300
 51%  554 MB of 1.08 GB  313 MB/s  0:02 left  0 of 7 files
Sent 7 files. 1.08 GB in 1.6 s, 641 MB/s
```

The receiver asks the same question. After both answers the devices remember each other, and
`lft send photos --to studio` works without an address. The capture above is from two containers on
one machine.

The receiver asks about one new device at a time. While its question is open, it refuses other
devices that it does not know, and they can try again after the answer. The question goes away when
the sender gives up.

The receiver listens on TCP port 18300 (`--port`), which a firewall on that computer has to allow. If
a device gets a new address, send to the address once and its name works again.

If the connection breaks, `lft send` tries for 30 seconds (`--retry`) to get it back, and continues
where it was. A link that only goes silent, like a pulled cable, is noticed after 30 seconds
(`--timeout`). If the connection does not come back in time, or either program was stopped, run the
same command again. A send that cannot connect in the first place fails at once.

If you stop the sender while the link is silent, the receiver can take up to 30 seconds (its own
`--timeout`) to notice. Until then a new attempt can fail with
`another transfer is writing this file`. Run it again after that time.

## Commands

| Command | Purpose |
| --- | --- |
| `lft receive [DIR]` | Wait for files and store them in `DIR` |
| `lft send PATH... --to DEVICE` | Send files and directories |
| `lft id [--name NAME]` | Show this device's name and ID, or change the name |
| `lft peers` | List trusted devices; `peers add NAME ID` and `peers remove NAME` change the list |
| `lft clean [DIR]` | Delete data kept for resuming |

`lft COMMAND --help` lists the options. Some useful ones:

- `receive --replace` replaces existing files that differ. By default they are kept and reported, and
  equal files keep their own permissions and time.
- `receive --once` stops after one transfer. `receive --known-only` never asks about new devices.
- `send --limit 20M` caps the rate at 20 MB per second.
- `send --checksum` compares contents even if size and time match.
- `--json` writes one event per line for scripts. [docs/json.md](docs/json.md) lists the events.

The exit status is 0 when everything arrived or was already there, 1 when something did not, 2 for
wrong usage, 3 for a failed connection, 4 for a device that is not trusted, 5 for a local error and
130 after Ctrl-C. Ctrl-C is the normal way to stop `receive` without `--once` and gives 0 there.

The sender's status is the one to rely on. The receiver does not learn about directories that the
sender could not list. A `receive --once` that was started again during a transfer does not know
which files had arrived before, and gives 1 if there were any.

For a machine without a person in front of it, run `lft id` on both devices and
`lft peers add NAME ID` on each with the other's ID.

## Security

What is protected:

- **Contents, names and sizes of files** are encrypted and authenticated with keys that exist only
  for one connection. The cryptography is libsodium's `crypto_kx`, `crypto_sign`,
  `crypto_generichash` and `crypto_secretstream`.
- **Who you talk to.** Each device has an Ed25519 key, and its ID is that key. On first contact, a
  machine in the middle has a chance of one in a million per attempt to make both codes match. This
  only holds if you compare the codes.
- **The rest of the receiver's disk.** Paths are checked, and symbolic links in the destination are
  never followed.

What is not:

- A trusted device can send you anything, including unwanted or harmful files, and can fill the
  disk. It cannot read your files or list the directory, but it can find out whether a file with a
  given name, size, time or content exists in it.
- An observer on the network sees the addresses, the time and the amount of data. Someone who
  connects to a running `lft receive` learns the device name and ID, and someone who gets you to
  connect to them learns yours.
- Someone on the network can disturb or block transfers, and can trigger approval questions.
- With `--to ADDRESS`, any device you trust may answer at that address. `--to NAME` accepts only
  that one.
- The secret key is stored unencrypted in `~/.config/lft/secret-key`, readable only by you. Anyone
  who copies it can pose as your device.

The design has not been reviewed by an independent expert.

[docs/protocol.md](docs/protocol.md) describes the handshake, the pairing, the message flow, crash
recovery, and what happens with existing files, unusual names, permissions and links.

## Limits

- One file uses one connection. `--streams` only speeds up several files.
- File contents, permission bits and modification times are kept. Symbolic links inside directories,
  special files, extended attributes, ACLs, hard links and holes in sparse files are not.
- Resuming reads the existing part again on both sides to check it. This is usually much faster than
  the network, but not free.
- An existing file with the same size and modification time counts as unchanged unless `--checksum`
  is given.
- Names that Windows reserves, such as `aux.c` or `nul.txt`, are refused unless the receiver runs
  with `--allow-reserved-names`. Names with a backslash are always refused.
- Directories that already exist at the destination keep their permissions, also with `--replace`.
- The list of files is held in memory, so a tree with millions of files needs memory on the sender.
- After its transfer, `receive --once` stays for about one second, or for up to 70 seconds if the
  connection broke at the end, in case the sender missed the last message. It refuses new transfers
  in that time. A script that starts it in a loop should let it exit before the next send, or try a
  refused send again. Transfers that are still running when the first one ends may finish, and it
  waits up to 70 seconds for one that lost its connection.
- There is no device discovery. You need the address once.

## Performance

Measured over loopback on an Apple M6 (12 cores, macOS 27.2) on 2026-12-23 with a release build and
`python3 bench/bench.py build/lft`. Each figure is the median of three runs. The machine was also
doing other work (load average 3 to 7), which moves the figures: in five runs of the script on that
day, four of them with version 0.1.0 and more other work, the 4 GB file gave between 295 and
586 MB/s.

| Data | Method | MB/s | Files/s | Peak memory, sender / receiver |
| --- | --- | ---: | ---: | ---: |
| One 4 GB file | lft | 586 | | 4.5 MB / 4.4 MB |
| | read, write and flush on the same disk | 5544 | | |
| | plain TCP from memory cache, not stored | 8367 | | |
| Eight 250 MB files | lft, 1 stream | 474 | | 4.8 MB / 4.7 MB |
| | lft, 2 streams | 932 | | 6.6 MB / 6.1 MB |
| | lft, 4 streams (default) | 1259 | | 9.6 MB / 9.7 MB |
| | lft, 8 streams | 1556 | | 16.7 MB / 14.2 MB |
| | read, write and flush on the same disk | 6938 | | |
| 5000 files of 4 kB | lft, 1 stream | 8 | 2046 | 5.1 MB / 4.5 MB |
| | lft, 2 streams | 15 | 3612 | 6.6 MB / 5.6 MB |
| | lft, 4 streams (default) | 19 | 4651 | 9.9 MB / 8.3 MB |
| | lft, 8 streams | 20 | 4901 | 17.1 MB / 14.9 MB |
| | read, write and flush on the same disk | 35 | 8459 | |

**These are not network results.** Loopback has no real link, and both ends share one processor. The
figures show the cost of encryption, hashing and storage. They suggest that this machine is fast
enough for a 2.5 Gbit/s link (about 300 MB/s) and not for a 10 Gbit/s link with a single file.

Single runs between two Linux containers on that machine, with an emulated link (`tc netem`) and a
build from shortly before version 0.1.0:

| Link | Data | Streams | Result |
| --- | --- | ---: | ---: |
| 2 ms delay | One 200 MB file | 1 | 179 MB/s |
| 2 ms delay | 4000 files of 3 kB | 1 | 5.2 s |
| 2 ms delay | 4000 files of 3 kB | 4 | 1.9 s |
| 20 ms delay, 0.5% packet loss | One 200 MB file | 1 | about 1.5 MB/s |

The last row is what one TCP connection does when packets get lost, so expect a single large file to
be slow on poor Wi-Fi. No measurements between two physical computers have been made yet.

## Tests

```
cmake -B build -G Ninja -DLFT_BUILD_TESTS=ON
cmake --build build
ctest --test-dir build --output-on-failure -j 4
```

This takes one to two minutes and needs Python 3.9 or later. The end-to-end tests run real processes:
they kill the sender and the receiver with `SIGKILL` at random moments and check every published
file after each kill, put a proxy in between that cuts, corrupts and stalls the connection, delay
the flushes of the receiving disk, fill up a small disk, and write to drives with FAT, HFS+ and
case-sensitive APFS (the last two only on macOS). CI runs all of this on Linux
(x86-64, arm64) and macOS (Intel, Apple silicon). It also runs the tests under AddressSanitizer,
UndefinedBehaviorSanitizer and ThreadSanitizer, and fuzzes the message decoder and the path rules.

## Licence

MIT, see [LICENSE](LICENSE). libsodium (ISC licence) is linked. The tests download doctest (MIT
licence).

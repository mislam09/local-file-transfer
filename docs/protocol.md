# Protocol and file handling

This describes protocol version 1 as implemented in `src/crypto`, `src/proto` and `src/transfer`.
All integers are big-endian. Hashes are BLAKE2b-256 (`crypto_generichash`). Every hash with several
inputs starts with a context label and puts the length in front of each input.

## Connection

The sender connects over TCP. One transfer uses one primary connection and up to 15 more, each with
its own handshake and keys.

```
client -> server   "LFTP", version (2 bytes), ephemeral X25519 key
server -> client   "LFTP", version (2 bytes), ephemeral X25519 key
client -> server   encrypted: device key, signature, device name
server -> client   encrypted: device key, signature, device name
```

1. `crypto_kx` turns the ephemeral keys into one shared secret per direction. The handshake keys are
   keyed hashes of those secrets over both hello messages.
2. Each side signs, with its long-lived Ed25519 key (`crypto_sign`), a hash of both hello messages,
   its role and its device key. The server's signature also covers the client's device key.
3. The traffic keys are keyed hashes of the shared secrets over the whole transcript, including both
   identity messages. If the two sides saw anything different, their keys differ and the first
   record fails.

Ephemeral keys exist only for one connection. A later theft of a device key does not reveal earlier
transfers, and no key or nonce is used again after a reconnect.

Each direction is one `crypto_secretstream_xchacha20poly1305` stream: a 24-byte header, then records
of a 4-byte length and the ciphertext. libsodium handles the nonces and detects changed, dropped,
repeated and reordered records. The last record of a direction carries the final tag, so a cut
connection cannot pass for a finished one. A record holds 1 byte to 256 KiB + 64 bytes of plaintext.
The length is checked before anything else is read, and buffers have a fixed size.

## Authorisation

Each side says whether it trusts the other's device key. If both do, the transfer starts. If one
does not know the other and nobody is there to ask, the connection ends. Otherwise the two sides
agree on a six-digit code:

```
client -> server   hash of (transcript, client nonce)
server -> client   server nonce
client -> server   client nonce
code = hash of (transcript, client nonce, server nonce) mod 1,000,000
```

The commitment comes first. A machine in the middle has a different transcript with each side, and it
has to fix its nonces before it learns the honest ones. It cannot search for a pair that gives equal
codes, so each attempt succeeds with a chance of one in a million, and each attempt puts a question
in front of both users. Both keys are stored only after both users have confirmed.

## Files

The sender offers a path, size, modification time and permission bits. It offers up to 32 files or
4 MiB ahead, so small files do not cost a round trip each. The receiver answers with one of:

- *send from offset N*, with the digest of the N bytes it already has,
- *compare*, when a file of the same size exists,
- a final result: received, unchanged, conflict or failed.

To compare, both sides hash their file. The sender names its digest and the receiver only answers
whether the files are equal, so a sender cannot collect digests of files that it does not have.

To resume, the sender hashes its own first N bytes. If the digests differ, the source has changed
and it starts from zero. After the data it sends the digest of the whole file, and checks that size
and time are still those that it offered. If they are not, it tells the receiver to drop the data
and tries the file again, at most three times.

A side that hashes or waits sends a keep-alive every two seconds. The receiver does so from a
separate thread, because a slow disk can take minutes for one flush. A side that hears nothing for
30 seconds (`--timeout`) closes the connection. A sender that cannot write because the receiver does
not read counts the keep-alives that arrive meanwhile.

The sender replaces a lost connection until it has spent 30 seconds (`--retry`) without one. The
clock starts at the loss and goes back to zero when any stream finishes a file or gets further in one
than before. A link that always breaks at the same point is therefore given up. The transfer ID stays
the same, so the receiver can tell that an entry is offered again because its result was lost, and
counts it once.

The last message can get lost as well. The sender then comes back to a transfer that is over, and the
receiver, which remembers the latest 256, only confirms the end again. For this, `receive --once`
stays for one second after the sender has closed the connection, or for up to 70 seconds if the
connection broke instead. It refuses new transfers in that time.

## Storage

Data goes to `.lft-partial/<key>.part` in the destination. The key is a hash of the sender's device
key and the path, so senders cannot touch each other's partial files. Every 4 MiB the receiver
appends a record to `<key>.journal`: the length so far, the digest of all bytes up to it, and a
checksum of the record.

When a file is offered again, the receiver reads the partial file from the start and compares it with
the records. It keeps the part up to the last record that matches. Nothing depends on the order in
which writes reached the disk. A torn record, a missing block or damaged data only moves the resume
point back.

A finished file is checked against the sender's digest, given its permissions and time, flushed
(`fsync`, or `F_BARRIERFSYNC` on macOS), and renamed to its final name. Without `--replace` the
rename itself refuses to overwrite. FAT and exFAT have no such rename; there the receiver checks
first and then renames, which leaves a tiny gap for other programs. At the end of a transfer the
receiver flushes the file system before it confirms.

Only one connection at a time may work on a file. When a sender reconnects, the receiver may still
be waiting on the old connection. An offer from the same transfer closes that connection, waits until
it has saved its state, however long the disk takes, and only then looks at the file. The same holds
for a new transfer when the old connection is gone. If the old one still works, or is silent and has
not reached its time limit yet, the new offer fails after 10 seconds.

## Paths

The receiver rejects empty and absolute paths, `.` and `..`, empty components, NUL, backslashes,
drive letters, names over 255 bytes, paths over 4096 bytes or 128 levels, and `.lft-partial`. It
also rejects names that Windows reserves, because the destination may be a drive shared with
Windows; `--allow-reserved-names` turns that off. A name of one letter and a colon at the start of a
path counts as a drive letter.

Directories are opened one component at a time with `openat` and `O_NOFOLLOW`. A symbolic link in the
destination therefore stops the file instead of redirecting it. The destination directory itself may
be a link, since the user chose it.

| Case | Behaviour |
| --- | --- |
| File exists with the same size and time | Skipped as unchanged; `--checksum` compares contents instead |
| File exists with the same size, other time | Compared by content; skipped if equal |
| Equal file exists with other permissions or another time | Left as it is; takes over both with `--replace` |
| Different file exists | Kept and reported; replaced with `--replace` |
| Directory, link or special file has the name | Kept and reported, also with `--replace` |
| Name differs from an existing one only by case or Unicode form, and the file system treats them as equal | Kept and reported, also with `--replace` |
| The file system changes the Unicode form of names (HFS+) | Such a name counts as its own, so sending again finds the file |
| Two paths of one transfer become the same file there | The first one is stored, the second one is reported, also with `--replace`. Directories are merged |
| Empty files and directories | Transferred |
| Permissions | The `rwx` bits, reduced by the receiver's umask; set-ID and sticky bits are dropped; the owner keeps full access to directories |
| Directory exists with other permissions | Left as it is, also with `--replace` |
| Modification time | Kept for files, not for directories |
| File system that cannot store permissions or exact times | The contents are kept and the values it refuses are dropped |
| Symbolic links inside a sent directory, sockets, FIFOs, devices | Skipped and counted |
| Symbolic link named on the command line | Its target is sent under the link's name |
| Hard links, sparse files, extended attributes, ACLs | Not preserved; contents are sent in full |

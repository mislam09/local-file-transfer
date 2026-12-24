# JSON output

With `--json`, `lft send` and `lft receive` write one JSON object per line to standard output. The
field `event` names the kind of event. Ignore events and fields that you do not know, because later
versions may add some.

An error that ends the program, such as a refused connection, is not an event. It goes to standard
error as text, and the exit status tells its kind. A send that cannot connect therefore writes
nothing to standard output.

Sizes are in bytes and times in seconds. `reason` is text for people and can change.

## Sender

| Event | Fields |
| --- | --- |
| `connected` | `peer`, `id`, `address` |
| `progress` | `files_done`, `files_total`, `bytes_done`, `bytes_total`, `bytes_transferred`, `bytes_per_second` |
| `file` | `path`, `status`, `size`, `reason` |
| `reconnecting` | `reason` |
| `skipped` | `path`, `reason`: a link or special file, listed at the end |
| `finished` | `files_received`, `files_unchanged`, `conflicts`, `failed`, `skipped`, `bytes_total`, `bytes_transferred`, `seconds` |

## Receiver

| Event | Fields |
| --- | --- |
| `listening` | `port`, `directory`, `name`, `id`, `resumable_files`, `resumable_bytes` |
| `transfer_started` | `peer`, `files`, `bytes` |
| `progress` | `transfers`, `bytes_done`, `bytes_total`, `bytes_transferred`, `bytes_per_second`: all running transfers together |
| `file` | `path`, `status`, `size`, `reason` |
| `connection_failed` | `peer`, `reason` |
| `transfer_finished` | `peer`, `files_received`, `files_unchanged`, `files_missing`, `refused`, `bytes_transferred`, `seconds` |

`progress` comes about four times a second. `status` is `received`, `unchanged`, `conflict` or
`failed`, and `reason` is empty for the first two. A `file` event can also stand for a directory that
could not be created. `bytes_done` includes data that did not need sending, and `bytes_transferred`
is what crossed the network.

`refused` counts the conflicts and failures that the receiver reported, also of directories.
`files_missing` counts the announced files that did not arrive, for whatever reason. A receiver that
was restarted during a transfer also counts those that arrived before.

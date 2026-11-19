# Summary of `src/t3files_m.rs`

## Purpose

File splitting and drain structures for managing outgoing and incoming file transfers.

## Structs

- **`WSFileSplitter`** — Manages a single outgoing file being split into slices for packet payload. Tracks remaining bytes, current slice position, and supports draining completed file data.
- **`WSFileDrain`** — Manages incoming file reconstruction, accumulating payload slices into a complete file buffer.

## Key Methods

- **`WSFileSplitter::new()`** — Create a file splitter with a maximum file length limit.
- **`WSFileSplitter::write_new_rc_file()`** — Set a new file to send from an `Rc<Box<[u8]>>`.
- **`WSFileSplitter::remaining_len_of_send_file()`** — Return remaining bytes to send.
- **`WSFileSplitter::file_to_slices()`** — Fill a gate slice with payload bytes from the current file, advancing the internal position.
- **`WSFileSplitter::i_have_some_send()`** — Check whether there is still data to send.
- **`WSFileSplitter::slices_to_files_as_iter()`** — Iterate over completed file slices, invoking a callback for each.
- **`WSFileDrain::new()`** — Create a file drain with a maximum file length limit.
- **`WSFileDrain::add_payload()`** — Append payload bytes to the accumulating file.
- **`WSFileDrain::take_completed()`** — Retrieve a completed file if all expected bytes have been received.

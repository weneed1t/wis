# Summary of `src/t1dumb_srct.rs`

## Purpose

Test-only debug structures used to inspect wire-format packet state during testing.

## Structs

- **`DumbSrct`** — Debug container holding deserialized wire-format fields extracted from a packet for test assertions (connection ID, sender/receiver IDs, counter, head CRC, nonce, trash, tricky byte, feedback counter/time, payload).

## Key Methods

- **`DumbSrct::new()`** — Construct a `DumbSrct` by parsing all wire-format fields from a packet buffer using a `PackTopology`.

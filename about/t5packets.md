# Summary of `src/t5packets.rs`

## Purpose

Payload adapters and low-level outbound packet construction.

## Enums

- **`PayloadErr`** — Error returned by the payload filler: `NoData`, `GateTooLong`, `GateTooShort`, `FileSplitter`, `FbackQueue`, `WaitQueue`, `WrongSourceKind`.
- **`PayloadSource<'a>`** — Mutable payload source for one real outbound packet: `File` (file splitter), `Fback` (feedback queue with timestamp), or `Resend` (stored retransmission payload).
- **`SendKind`** — Which send path produced a packet: `Data`, `Fback`, or `Resending`.
- **`WhatSend`** — Internal send selector mapping to `SendKind`: `Fback`, `Data`, `DataResending`.

## Structs

- **`SendOutcome`** — Result of building one outbound packet: sent length, is_fake flag, send kind, and next resend time.
- **`SendPlan`** — Internal plan for building a packet: MTU, TTL, ID, tricky byte, packet type group, trim flags, counter, payload lengths, overhead, and fake status.
- **`DebugPackSnapshot`** — Debug-only snapshot of a packet's state (only in `debug_assertions`).

## Key Functions

- **`get_any_payload()`** — Fill a gate slice with payload bytes from the selected source (file, fback, or resend).
- **`fill_from_file()`** — Fill a gate from the file splitter, leaving the file usable if the gate is too long.
- **`fill_from_fback()`** — Fill a gate with the exact fback serialization, leaving the queue intact on mismatch.
- **`fill_from_resend()`** — Fill a gate with a stored retransmission payload, which must match exactly.
- **`build_head_byte()`** — Construct a head byte from is_fake, needs_trim, is_kill, and last_before_close flags.
- **`fill_real_payload()`** — Fill the useful payload through a callback and add padding.
- **`free_payload_zone()`** — Return the payload space left after packet overhead.
- **`capped_real_payload_len()`** — Cap data packet payload to fit the MTU; fback packets use their full length.
- **`debug_assert_counter_parity()`** — Enforce counter parity convention in debug builds.
- **`init_all_pack_to_send_wrapper()`** — Debug wrapper that captures a packet snapshot before calling the real `init_all_pack_to_send()`.

## Methods on `WsConnection`

- **`send_any_pack()`** — Build one outbound packet into the non-allocating send buffer. Determines the send plan, selects topology, computes payload length, and calls `paste_and_send()`.
- **`paste_and_send()`** — Fill the send buffer with payload, clear it, and initialize all packet fields (encrypt, serialize).
- **`get_tb()`** — Get the tricky byte for a given packet type and counter.
- **`get_send_plan()`** — Build an initial `SendPlan` from connection parameters, packet counter, and send kind.

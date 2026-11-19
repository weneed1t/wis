# Summary of `src/t5connecta.rs`

## Purpose

Connection-level send orchestration and public send/receive contracts. Re-exports public types from `t5packets` and implements high-level send APIs.

## Re-exports

- `build_head_byte`, `PayloadErr`, `SendKind`, `SendOutcome` from `t5packets`.
- `PayloadSource`, `WhatSend`, `get_any_payload` (crate-private) from `t5packets`.

## Structs

- **`RecvOutcome`** — Result of processing one inbound packet: completed file, handshake progress, fback processed flag, missing packet detection, and file splitter status.

## Macro

- **`impl_ws_connection!`** — Declarative macro that implements methods on `WsConnection` for all generic type parameter combinations. Used across multiple files for consistent impl blocks.

## Methods on `WsConnection`

- **`send_data()`** — Build one data packet when the file splitter has payload. Checks remaining bytes, ensures wait queue space, builds the packet, advances the data counter, queues it for retransmission, and advances the handshake if applicable.
- **`build_file_data_packet()`** — Build one data packet from the file splitter and capture its useful payload. Temporarily moves the splitter out so the connection can be borrowed mutably.
- **`ensure_wait_queue_has_space()`** — Check that the retransmission queue has room for a new packet.
- **`push_wait_packet()`** — Insert a data packet into the wait queue with its counter and priority.
- **`initialize_initiator_handshake_file()`** — Queue the initiator's first handshake file during construction.
- **`advance_handshake_after_empty_file()`** — Advance the handshake after the last outgoing file byte has been consumed. Handles key installation and role-specific size steps.
- **`queue_handshake_file()`** — Ask the handshake for the next local file and put it into the splitter.
- **`install_handshake_key()`** — Install the new encryption key from the handshake, set old-data boundaries, and replay deferred intermediate packets.
- **`send_fback()`** — Build one feedback packet from the fback queue. Returns `Ok(None)` when the queue is empty and no fake fback was requested.
- **`build_fback_packet()`** — Build one fback packet and restore the queue if the build fails.
- **`send_resending()`** — Retransmit every data packet whose retransmission time has expired. Scans the wait queue, rebuilds each expired packet, and reinserts with incremented attempt count.
- **`resend_due_packets()`** — Inner implementation of resend scanning and rebuilding.
- **`get_queque_process()`** — Add a packet to both the fback and UDP queues simultaneously.
- **`kill()`** — Request a local close. No new files accepted after this call. Idempotent.
- **`paste_file()`** — Create a new file to send. Fails if already killed, handshake incomplete, or file already pending.
- **`check_paste_file()`** — Check whether a file can be inserted (not killed, handshake done, no pending file).

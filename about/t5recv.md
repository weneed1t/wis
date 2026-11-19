# Summary of `src/t5recv.rs`

## Purpose

Inbound packet processing: authenticate first, then commit state.

## Structs

- **`ParsedPacket<'pack, 'topo>`** — Holds one packet whose public fields have already been parsed but not yet authenticated. Contains the packet buffer, topology, identifiers, length, TTL, tricky byte, counter, packet type, and caller time. All values are untrusted candidates until decryption succeeds.

## Key Functions

- **`map_wis_err()`** — Convert a `WisErr<String, String>` to a `WTypeErr`, preserving warning/critical distinction as `PackageDamaged` or `WorkTimeErr`.

## Methods on `WsConnection`

- **`recv_data()`** — Main public entry point for processing one inbound packet. Authenticates the packet, validates flags, routes to data or feedback handler, and returns a `RecvOutcome`. If authentication fails during an unfinished handshake and the intermediate queue has space, the packet is deferred for later retry.
- **`decrypt_incoming()`** — Select the appropriate encryption key and authenticate a packet. Uses the active key for feedback packets and the counter-based key for data packets.
- **`validate_received_flags()`** — Reject invalid flag combinations: `LAST_PACKET_BEFORE_CLOSE` only on feedback packets, `NEDT` (need trim) only on data packets.
- **`recv_data_packet()`** — Apply an authenticated data or fake-data packet. Trims padding if needed, inserts into the UDP reorder queue, updates counters, pushes to the feedback queue, handles kill flags, and drains contiguous reordered packets.
- **`recv_fback_packet()`** — Apply an authenticated feedback packet. Updates feedback counters, removes acknowledged entries from the wait queue, lowers network instability on successful ACKs, handles kill and final close flags.
- **`data_through_close_received()`** — Check whether every data counter through an observed close request has arrived in order.
- **`drain_udp_queue()`** — Drain all contiguous reordered packets from the UDP queue and feed real payloads to the file splitter. Uses a pre-allocated buffer to avoid allocations.
- **`drain_udp_queue_inner()`** — Inner drain implementation split out so the reusable buffer is always restored.
- **`handle_completed_file()`** — Route a completed file into the handshake (if not finished) or into the public outcome queue.
- **`replay_intermediate_packets()`** — Retry packets deferred before the key switch by re-authenticating each one. Errors are best-effort drops.

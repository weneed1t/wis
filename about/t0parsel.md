# Summary of `src/t0parsel.rs`

## Purpose

Wire format codec for the "wis" protocol — public (untrusted) parsing of incoming packets.

## Structs

- **`ParseContext`** — Holds mutable state during the public parsing of a packet buffer, tracking current position, parsed fields, and accumulated metadata.

## Key Functions

- **`parse_packet()`** — Public parser that reads all fields from a raw packet buffer according to a `PackTopology`, producing parsed identifiers, counter, packet type, TTL, tricky byte, and accepted length.
- **`get_all_pub_info_of_package()`** — Top-level entry point: parses public fields from an incoming packet without authentication. Returns a `ParsedInfo` struct with all extracted values.
- **`get_counter()`** — Extract and reconstruct the counter value from parsed packet fields.

## Trait Implementations

- `Default` / `Clone` / `Debug` / `PartialEq` on `ParseContext` and `ParsedInfo`.

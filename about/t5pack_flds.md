# Summary of `src/t5pack_flds.rs`

## Purpose

Public packet metadata parsing and mutable packet field construction.

## Structs

- **`MutCockSuck<Tnoncer, Tcrcser, Tthrasher, FuserLogicBuf, EndCpt>`** — Mutable container holding generators for nonce, CRC, trash content, user buffer, and the end cryptographic struct. Used during packet construction to populate wire-format fields.

## Key Functions

- **`init_all_pack_to_send()`** — Initialize all packet fields (nonce, CRC, counter, IDs, trash, tricky byte, feedback fields) in a buffer using the topology, head byte, counter, packet type, identifiers, tricky byte, TTL, and encryptor. This is the core packet serialization function.
- **`get_pack_len_and_is_fake()`** — Determine the final payload length and whether a packet should be fake, based on connection parameters, force flags, and random configuration.

## Trait Implementations

- `MutCockSuck`: `new()`, `get_mut()` — Accessor for the mutable inner state.

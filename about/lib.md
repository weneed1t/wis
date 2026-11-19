# Summary of `src/lib.rs`

## Purpose

Crate root module for the Wis library — a pure Rust library for secure P2P mesh networking.

## Documentation

- Crate-level documentation describes the library's purpose, architecture overview, and module organization.

## Module Declarations

The crate organizes its source code into the following modules:

- **`t0pology`** — Pack topology constants, structs, and enums defining packet field layouts.
- **`t0grouper`** — PackTopology grouping logic for selecting packet layouts from groups.
- **`t0parsel`** — Wire format codec (wis: messages) for public packet parsing.
- **`t1dumb_srct`** — Test-only debug structures for inspecting wire-format packets.
- **`t1fields`** — Payload mutable view functions and the core encryption/decryption codec.
- **`t1queues`** — Queue data structures and traits (UDP-like, feedback, wait queues).
- **`t3files_m`** — File splitting and drain structures for file transfers.
- **`t4param`** — Connection parameters and random configuration.
- **`t5pack_flds`** — Public packet metadata parsing and mutable field construction.
- **`t5packets`** — Payload adapters and low-level outbound packet construction.
- **`t5conn_new`** — Core `WsConnection` struct, construction, and getters.
- **`t5recv`** — Inbound packet processing: authenticate first, then commit state.
- **`t5connecta`** — Connection-level send orchestration and public send/receive contracts.
- **`w1types`** — Core types, traits, enums shared across the library.
- **`w1utils`** — Utility structs like `SafeBuffer` and padding helpers.
- **`wacross`** — `checked_cast!` macro for safe integer conversions.

## Key Patterns

- All source files use `#![forbid(unsafe_code)]` and strict Clippy lints (no indexing, slicing, unwrap, as_conversions, etc.).
- The `impl_ws_connection!` macro is used across multiple files to implement methods on the generic `WsConnection` type.
- The crate uses zero-allocation send buffers and pre-allocated drain buffers throughout.

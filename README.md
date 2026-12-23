<p align="center">
  <img src="wis_logo.svg" width="128" height="128" alt="Wis logo">
</p>

<h1 align="center">Wis</h1>

**Secure, protocol-agnostic toolkit for building P2P mesh networks over unreliable and reliable transports.**

Wis is a synchronous Rust library that implements the protocol logic between your application and your transport. You provide the bytes transport (UDP, TCP, BLE, radio, an in-memory network, etc.) and the cryptographic/handshake implementations; Wis handles packet construction, parsing, authentication boundaries, fragmentation, acknowledgements, retransmission, reordering, duplicate suppression, TTL, and connection close.

The crate is intended for building custom secure communication and mesh-routing protocols. It has no sockets, no async runtime, no platform-specific code, and forbids unsafe code.

## Documentation

| Document | What it covers |
| --- | --- |
| [Usage guide](docs/USAGE.md) | How to integrate Wis: packet schemes, connection parameters, `wis:` configuration, required traits, validation helpers, connection lifecycle, send/receive loop, relay/forwarding pattern, close, and error handling. |
| [API reference](docs/API.md) | Complete inventory of the high-level crate-root/`prelude` API, `wis::deep` low-level modules, `wis::validation` helpers, exported macros, and key behavioral contracts. |
| [Handshake implementation](docs/HANDSHAKE.md) | Exact `HandMaker`/`EndCryptStuctor` contract, the step sequence, how `WsConnection` drives it, key installation boundaries, failure behavior, and testing limits. |
| [Architecture](docs/ARCHITECTURE.md) | Module map, wire layout, handshake/data/fback/close state, queues, packet parsing and forwarding, scheduling model, and security boundaries. |
| [Testing and verification](docs/TESTING.md) | How to run and verify the normal suite, the mesh256 smoke tests, and the full 256-profile mesh matrix, including the live progress file and expected results. |

Rust API documentation is generated from the source:

```sh
cargo doc --no-deps --open
```

## What Wis provides

- **Packet framing and topology** — `PackTopology` describes the header fields, encrypted payload, head byte, and authentication tag. `GroupTopology` / `PackScheme` allow multiple packet layouts selected by a tricky byte.
- **Configuration** — `ConnectionConfig` and the `wis:` text format (via `parse_connection_config`, `parse_connect_param`, and `serialize_connection_config`) describe protocol topology parameters in addition to the programmatic `WsConnectParamBuilder`.
- **Fragmentation and reassembly** — `WSFileSplitter` (`wis::deep::t3files_m`, also used internally by every connection) splits outgoing byte buffers into packets and reconstructs received files in stream order. Each connection has one active outgoing file and one active incoming file.
- **Reliable delivery over unreliable links** — reorder and duplicate suppression (`WSUdpLike`), unacknowledged-packet tracking (`WSWaitQueue`), resend scheduling, and batched acknowledgements (`WSFbackQueue`).
- **Stream transport support** — `WSTcpLike` reconstructs packet boundaries from a continuous byte stream when the topology includes a `Len` field.
- **Authentication boundary** — `WsConnection::recv_data` authenticates a packet before committing counters, queues, files, or close state. The high-level `parse_packet_with_scheme` wrapper selects the topology and returns a `ParsedPacket` for routing; raw `get_all_pub_info_of_package` (`wis::deep::t5pack_flds`) is available for relays and custom topology selection. Parsed metadata is untrusted until authentication.
- **Pluggable cryptography and handshake** — implement `EncWis`, `EndCryptStuctor`, `Noncer`, `Crcser`, `Randomer`, `Thrasher`, `TrickyBMaker`, and `HandMaker` through traits. No production crypto backend is bundled. `ValidatedAlgorithms::validate` runs the applicable `wis::validation` contract checks once and returns a non-forgeable proof token required by `WsConnection::new`; the same token can be reused for connections with the same configuration, seeds, key, and types.
- **Traffic and topology options** — optional fake packets, payload-length trimming, user/trash fields, head CRC, nonce fields, sender/receiver IDs, connection IDs, TTL, and grouped/permuted packet layouts.
- **Multi-hop support** — TTL updates, header-CRC repair, and public header parsing are available for relays. Only the destination feeds a packet into `recv_data`.
- **Close protocol** — `kill()`, reliable KILL/LAST control packets, retransmission, and `poll_close()` / `is_closed()` lifecycle handling.
- **Two-layer public API** — the crate root and `wis::prelude` expose the high-level API; `wis::deep` exposes low-level modules and structures for advanced users and custom algorithms. See [docs/API.md](docs/API.md).
- **Compile-time ownership selection** — `Rcc<T>` is `WsArc<T>` (`std::sync::Arc<T>`) by default or with `--features arc`, and `WsRc<T>` (`std::rc::Rc<T>`) with `--features rc` for single-threaded or no-atomic targets. The aliases live in `wis::deep::w1rcc` and are re-exported at the root/prelude; raw `Arc`/`Rc` use is confined to that module and tests.

## What Wis does not provide

- Physical network transmission, socket management, or transport buffers.
- A production encryption cipher, authentication tag implementation, key exchange, or RNG.
- Threads, async executors, timers, or event loops. You call the connection from your own scheduler and supply `now` in caller-defined relative units.
- A storage layer, logging, metrics backend, or external application configuration system. Wis does provide a `wis:` text parser/serializer for its own topology, parameter, and seed/identity configuration (`ConnectionConfig`); persistence and policy remain application concerns.
- A guarantee that the protocol or a particular crypto backend is suitable for a specific threat model.

> **Do not use the `wis::deep::t1dumb_srct` dump/test stubs in production.** They exist as deterministic fixtures for tests and the mesh harness, not as secure cryptography, and most of their trait methods panic when compiled outside `cfg(test)`.

## Requirements

- Rust **1.85 or newer** (the crate uses Rust edition 2024).
- Cargo dependency resolution for the current crate manifest; see `Cargo.toml` for the exact dependency set.
- A caller-provided transport and implementations of the Wis traits.
- `#![forbid(unsafe_code)]` and strict Clippy lints are enforced by the crate configuration.
- Shared ownership is selected at compile time: default/`--features arc` uses `Arc`, while `--features rc` uses `Rc` (required on targets without atomic pointer support); the features are mutually exclusive.

## Quick start: run the tests

```sh
# Normal unit/integration tests. The large mesh tests are ignored by default.
cargo test --lib

# Documentation tests and rustdoc generation.
cargo test --doc
cargo doc --no-deps

# Rc-selected build (single-threaded or targets without atomic pointer support).
cargo test --lib --features rc

# Source audit for raw Arc/Rc outside w1rcc and test sources.
scripts/check_no_raw_arc_rc.sh

# Fast mesh256 smoke and contract tests.
cargo test --lib tests_finall::mesh256_

# One full-size profile (800 nodes, 2240 handlers), clean network profile.
cargo test --lib tests_finall::mesh256_test::mesh256_full_single_profile -- --ignored --nocapture

# Full 256-profile mesh matrix. This is a long run (about 14 minutes on the
# development machine with 4 workers); progress is written to
# target/mesh256_progress.json.
cargo test --lib tests_finall::mesh256_test::mesh256_full_256_profiles -- --ignored --nocapture
```

The full matrix test is intentionally fixed at four worker threads. See [Testing and verification](docs/TESTING.md) for the profile definition, progress JSON schema, verification checklist, and measured baseline.

## Minimal usage shape

The short version for an integrator:

1. Choose a `PackTopology` (or a `GroupTopology` / `PackScheme`) and build `WsConnectParam` with `WsConnectParamBuilder`, or load a `ConnectionConfig` from the `wis:` text format.
2. Implement the cryptographic, random, traffic-shaping, handshake, and tricky-byte traits for your application. The `HandMaker` step machine has a precise call contract; read [Handshake implementation](docs/HANDSHAKE.md) before writing it.
3. Build `Seeds` and an `Identified` value whose optional fields match the chosen topology.
4. Create the mandatory one-time `ValidatedAlgorithms::validate(&param, &default_enc_key, &seeds)?` proof token; reuse it for all connections with those same inputs. Then construct a `WsConnection` with `WsConnection::new(&validated, role, &identified)` (`MyRole::Initiator` or `MyRole::Passive`). The token runs the applicable `wis::validation` self-tests once; `new` does not rerun them, but still performs per-connection checks.
5. Drive the connection synchronously:
   - receive transport bytes, parse them with `parse_packet_with_scheme` (or `wis::deep::t5pack_flds::get_all_pub_info_of_package` when selecting topologies manually), and pass the resulting `ParsedPacket` to `recv_data`;
   - use `next_wake_in(now)` to decide when to call `send_data`, `send_resending`, and `send_fback`;
   - use `get_files()` to pull completed incoming files;
   - after the handshake and transfers complete, call `kill()` and keep pumping until `poll_close(now)` / `is_closed()` reports completion.
6. For relay nodes, use `wis::deep::t5pack_flds::get_all_pub_info_of_package` with TTL decrementing, repair any configured head CRC, and forward the packet without calling `recv_data`. Only the destination opens the packet with `recv_data`.

See [docs/USAGE.md](docs/USAGE.md) for the complete flow and code sketches.

## Status and limitations

Wis is a **v0.1.0 implementation under active development**. The core connection, fragmentation, receive/send, TTL, close, and group-topology logic is implemented and heavily tested, including the production-API-driven mesh256 suite. This does **not** mean the library has been independently security-audited or is guaranteed to be production-ready for every environment.

Important limitations to plan for:

- You must supply and validate the production crypto, RNG, handshake, CRC, and tricky-byte implementations. `WsConnection::new` requires a `ValidatedAlgorithms` token produced by `ValidatedAlgorithms::validate`; the underlying `wis::validation` checks cover common contract/security failures for the documented traits, but passing them does not prove cryptographic strength.
- The mesh256 tests use a deterministic simulated network and virtual clock; they do not replace integration or soak tests over real sockets, OS scheduling, and your actual crypto backend.
- The full matrix covers four impairment axes with values `0/1/5/20` (percent-like levels) and fixed profile seeds. It is not an exhaustive search of every possible network failure or time distribution.
- `WsConnection` is single-owner, synchronous state using `WsRc`/`RefCell` internally; it is not designed for concurrent shared access across threads.
- Packet overhead, counter capacity, queue sizes, MTU, TTL width, and maximum file size must be chosen consistently. Invalid combinations are rejected by `PackTopology::new`, `WsConnectParam::new`/builder, or connection construction.
- If a grouped scheme mixes topology variants with and without `TTL`, packets on variants without `TTL` have no hop-lifetime protection and may live forever or loop. Ensure packet lifetime yourself, use only TTL-enabled variants, or set `safe_mesh(true)` on `WsConnectParamBuilder`/`WsConnectParam::new` to reject any scheme where not every variant has a `TTL` field.
- The `PackageDamaged` error is normally a recoverable drop for a damaged, forged, or foreign packet. Other errors (especially failures after a transport callback accepted bytes) are terminal for that connection and require dropping it.
- This repository contains no production cipher implementation and no real-transport integration suite. Validate those layers in your own application tests.

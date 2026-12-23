# Architecture

This document describes the structure of the Wis crate and the protocol model implemented by `WsConnection` and its supporting modules. It complements the integration steps in [USAGE.md](USAGE.md), the complete public API inventory in [API.md](API.md), and the verification instructions in [TESTING.md](TESTING.md).

## 1. Design boundaries

Wis is a protocol engine, not a network stack:

- It does not open sockets, create threads, run timers, or own files.
- It is synchronous and generic over algorithm traits; the application supplies transport bytes and a caller-managed clock value.
- It is `#![forbid(unsafe_code)]` and uses explicit checked conversions/limits in library code.
- Connection state is single-owner and uses `WsRc`/`RefCell` internally (`WsRc` is the explicit `Rc` alias). Bytes may move between threads, but one connection object should stay on its owning thread/event loop.
- The crate has no production crypto backend. The `wis::deep::t1dumb_srct` implementations are deterministic test fixtures only and panic outside `cfg(test)`.

## 2. Module map and API layers

The crate has three public API surfaces:

- **Crate root / `wis::prelude`** — high-level, ready-to-use API: `WsConnection`, configuration and parameter types, packet schemes/topologies, queues, send/receive/scheduler types, errors, validation helpers, and `parse_packet_with_scheme`. `prelude` re-exports the complete root API.
- **`wis::deep`** — public low-level modules listed below for advanced users and custom algorithm implementers. They are not re-exported as top-level modules.
- **`wis::validation`** — algorithm contract/security self-tests, also re-exported at the root and in `prelude`.

All low-level modules are declared under `src/deep.rs` and accessed as `wis::deep::<module>`:

| `wis::deep` module | Main public items | Responsibility |
| --- | --- | --- |
| `murmur3` | `murmurhash3_x64_128` | Standalone MurmurHash3 x64 128-bit helper. |
| `t0config` | `ConnectionConfig`, `SchemeLayout`, `SchemeLayoutMode`, `SchemeFieldList`, `GroupVariantLayout`, `parse_connection_config`, `parse_connect_param`, `serialize_connection_config` | `wis:` text configuration parser, validator, and serializer for topology and connection parameters (also re-exported at the root). |
| `t0parsel` | `Codec`, `Field`, `Value` | Generic `wis:name@type_value;...` scalar codec used by `t0config`. |
| `t0pology` | `PackTopology`, `PackFields`, `MAXIMAL_CRC_LEN`, `MAXIMAL_TTL_LEN`, `MAXIMAL_NONCE_LEN`, `MAXIMAL_NUMS_USER_FIELDS`, `MAX_BUF_SIZE` | Describe and validate a packet layout: field order, positions, lengths, overhead, encrypted region, tag length. |
| `t0grouper` | `GroupTopology`, `PackTypeGroup` | Validate and store a set of compatible topology variants selectable by a tricky byte. |
| `t1fields` | field getters/setters, `payload_sls_mut`, `crypt`, counter/TTL/CRC/user-field helpers | Low-level wire-field encoding/decoding, head CRC, TTL edits, payload views, and in-place encryption/decryption. |
| `t1queues` | `WSUdpLike`, `WSWaitQueue`, `WSFbackQueue`, `WSTcpLike` | Reorder/deduplicate queue, unconfirmed send queue, acknowledgement queue, and stream-to-packet splitter. |
| `t1dumb_srct` | `DumpNonser`, `DumpTricker`, `DumpCrcser`, `DumpThrasher`, `DumpRandomer`, `DumpEnc`, `DumpEndCrypt`, `DumpHandMaker` | Deterministic test-only trait stubs. Not secure; most methods panic outside `cfg(test)`. |
| `t3files_m` | `WSFileSplitter`, `DEFAULT_MAX_RECV_FILE_SIZE` | One-file-at-a-time chunking and reassembly with transactional cursors/bodies and size limits. |
| `t4param` | `WsConnectParam`, `WsConnectParamBuilder`, `RandConfig`, `NeedyParam`, `get_max_len_ctr_len_ttl_len_opt` | Static per-connection configuration, validation, and derived limits. |
| `t5conn_new` | `WsConnection`, `Seeds`, `DATA_START_CTR`, `FBACK_START_CTR`, connection getters | Connection state, construction, generic algorithm owners, and state accessors. |
| `t5connecta` | `send_data`, `send_fback`, `send_resending`, `next_wake_in`, `next_close_in`, `poll_close`, `WakeState`, `WakeDeadline`, `RecvOutcome`, re-exported `SendResult`/`SendOutcome`/`SendKind`/`PayloadErr`, `kill`, `paste_file`, `check_paste_file` | Outbound packet paths, close control, scheduler snapshot, file enqueue, and close requests. |
| `t5coon_d3_rand` | `FakeMode`, `PayloadLengthPolicy`, `PayloadLengthDecision`, `get_pack_len_and_is_fake` | Explicit fake-packet and payload-length/padding decisions. |
| `t5pack_flds` | `parse_packet_with_scheme` (also root), `get_all_pub_info_of_package`, `MutCockSuck`, `init_all_pack_to_send` | High-level topology-selecting public parse wrapper, raw public header parse for relays, and low-level outbound packet serializer. |
| `t5recv` | `ParsedPacket`, `PacketBytes`, `recv_data`, `get_files` | Public parse record, authentication boundary, inbound queues/commit, handshake/file routing, and completed-file pull API. |
| `w1rcc` | `Rcc`, `WsArc`, `WsRc` | Compile-time ownership selection: default/`--features arc` selects `WsArc` (`std::sync::Arc`), `--features rc` selects `WsRc` (`std::rc::Rc`). The only production module allowed to import raw `Arc`/`Rc`. |
| `w1types` | traits (`EncWis`, `HandMaker`, `Noncer`, `Crcser`, `Randomer`, `Thrasher`, `TrickyBMaker`, `EndCryptStuctor`), `PackScheme`, `Identified`, `Ids`, `Ttl`, `MyRole`, `PackType`, `PackTypeGroup`, `HeadByteStruct`, `AtomHandFile`, `Cryptlag`, `StatusDecrypt`, `PackAddedStatus`, `WSQueueState`, `IntermediatePackets`, `ReplaceOnce`, `WTypeErr`, `WisErr`, `hand_maker_tester` (plus compatibility re-export `Rcc`) | Shared types, algorithm contracts, and error categories. |
| `w1utils` | `SafeBuffer`, `Ema`, checked byte/number/bit/padding/splitting helpers | Reusable low-level arithmetic, buffer, encoding, and time-smoothing utilities. |
| `wacross` | macros `checked_cast!`, `math_safe!`, `math_wrapp!` | Checked conversion/arithmetic macros and wrapping arithmetic helpers. |

Implementation-only modules `t5close_state` (`CloseState`) and `t5packets` (send-path result plumbing re-exported through `t5connecta`/root) are crate-private. The `#[macro_export]` macros `checked_cast!`, `math_safe!`, `math_wrapp!`, and `impl_ws_connection!` are available at the crate root; `impl_ws_connection!` is the internal-style macro used to add inherent methods to `WsConnection`, and applications normally do not need to invoke it directly.

### Ownership selection and source boundary

The canonical ownership aliases are defined in `src/w1rcc.rs`:

- `WsArc<T> = std::sync::Arc<T>` on targets with atomic pointer support;
- `WsRc<T> = std::rc::Rc<T>`;
- `Rcc<T>` is `WsArc<T>` by default or with `--features arc`, and `WsRc<T>` with `--features rc`.

The `arc` and `rc` features are mutually exclusive. Targets without atomic pointer support must enable `rc`. Production modules use `WsRc`/`WsArc`/`Rcc` instead of naming the raw standard pointer types; only `src/w1rcc.rs` and test sources may mention raw `Arc`/`Rc`. Run `scripts/check_no_raw_arc_rc.sh` to enforce that boundary.

## 3. Packet model and wire layout

A topology describes this sequence:

```text
[public header fields] [head byte] [encrypted payload] [authentication tag]
 ^ unencrypted/ordered   ^ encrypted + authenticated as part of payload^
```

- **Public header fields** are emitted in the order of the `PackFields` slice. Supported fields are `Counter`, `IdSender`, `IdReceiver`, `IdConnect`, `Len`, `HeadCRC`, `TTL`, `Nonce`, `UserField`, and `TrickyByte`.
- **Head byte** is fixed at `encrypt_start_pos` and is encrypted inside the payload region; it carries control flags such as fake, trim, KILL, and LAST. It is not a public field.
- **Encrypted payload** starts after the head byte and contains file/protocol payload bytes.
- **Authentication tag** occupies the final `tag_len` bytes; `overhead_len()` is public header + one head byte + tag length.

TTL and head CRC are intentional exceptions to ordinary payload authentication:

- TTL changes at every hop and must not invalidate the AEAD tag.
- Head CRC protects header fields on unreliable links and must be repaired after permitted header edits such as a TTL decrement.
- `EncWis` implementations must still authenticate `non_enc_head` as associated data together with `enc_payload`, per the trait contract.

`GroupTopology` stores multiple validated variants in a modulo-indexed table. All variants in a group share field lengths and tag/layout mode, and include a `TrickyByte` at the same position when there is more than one variant. `TrickyBMaker` chooses the outbound selector; `PackScheme::get_topol` and `GroupTopology::get_from_u8` decode it on receive.

## 4. Connection state and lifecycle

`WsConnection` owns or coordinates:

- static `WsConnectParam` (shared as an internal `Rcc`, selected at compile time);
- algorithm implementations and `Seeds`-initialized generators;
- data/fback counters (`my_data`, `my_fback`, `frend_data`, `frend_fback`);
- reorder/deduplicate queue (`udp_queue`), unacknowledged send queue (`wait_queue`), fback queue (`fback_queue`);
- file splitter and completed-file queue;
- handshake state and encrypt/key container (`SymmetricKeys`);
- close controller (`CloseState`);
- scheduler timing state (latency/RTT/jitter/resend EMA) and optional intermediate packet queue.

Lifecycle:

```text
new() --default key--> handshake in progress --new key installed--> established
                                                                       |
                                        paste_file / recv_data / pump  |
                                                                       v
                                        kill() requested --> KILL -> LAST -> closed
```

- `handshake_is_end()` becomes true when the handshake installs the new symmetric key. Before that, `paste_file` and `kill` are rejected; handshake traffic still flows through the same data/fback machinery using the default key.
- Handshake files are opaque application-defined messages driven by `HandMaker`. `next()` peeks size steps; `send()`/`recv()` consume one step; the terminal `EndOfHandMake` is returned once and installs the session key. The sender may install it after its last handshake packet is accepted, before the peer has received that packet. See [HANDSHAKE.md](HANDSHAKE.md) for the exact call order, state-machine contract, and failure semantics.
- `Identified`/topology consistency is checked at construction: `id_conn` is present iff the scheme has `IdConnect`, `my_s_r_id` is present iff sender/receiver fields exist, and sender/receiver IDs must differ.
- `Seeds` fields are conditionally required by the scheme/options (`nonce`, `crc`, `user_field`, `tricky`, `random`), while `handmaker` is always used.

## 5. Outbound path

### File enqueue and splitting

- `paste_file(Rcc<Box<[u8]>>)` transfers ownership of one byte buffer to the splitter. At most one outgoing file is active; `check_paste_file()` reports availability. `max_len_file: None` still makes the connection splitter use its 10 MiB fallback (`WSFileSplitter::DEFAULT_MAX_RECV_FILE_SIZE`).
- Payloads are produced in order. `WSFileSplitter` keeps a committed cursor and a tentative cursor so a failed/skipped real send or fake packet does not advance committed file progress.
- Completion of a real send commits the forward cursor.

### Build and deliver

- `send_data` builds one data (or fake/control) packet per call when there is work. It writes into a reusable connection-owned buffer and invokes your transport callback with the exact valid packet slice.
- The callback is synchronous and non-reentrant. Packet state advances only after the callback accepts the packet; a callback error leaves committed state unchanged (subject to method-specific post-transport caveats documented in source).
- Successful real/fake packets are tracked in the unconfirmed queue under their data counter. Fake packets carry no useful file/fback payload, never invoke the payload source callback, and do not commit file bytes; with `length_trimming_range(Some(_))` they may carry unmarked random filler in the payload area.
- Payload lengths are explicit policy decisions. File Data uses `VaryUseful` and never adds padding or NEDT: with a range it varies its useful chunk length within `min(remaining_file, free_zone)` using the legacy asymmetric formula capped to that maximum. Resend and real Fback use `FixedUsefulWithPadding`: their useful bytes stay exact and a random trailing padding tail may be appended, with NEDT set only when padding is non-empty.
- `length_trimming_range(None)` disables all random length/padding behavior even when a `Randomer` exists for fake-packet probability: Data takes the maximum fit, resend/real Fback are exact, and fake payload is empty.
- `send_fback` serializes acknowledged counters from the fback queue, calls the transport, and consumes the queue only after acceptance. Fback packets are best-effort and never enter the resend queue.
- `send_resending` scans expired entries in the unconfirmed queue, rebuilds them under their original counters, and invokes the callback per packet. Retry attempts/RTO backoff are applied by the connection; a failure after callback acceptance is terminal for the connection.

### Scheduling

`next_wake_in(now)` is the authoritative scheduling snapshot:

- `send`: there is outgoing file data or ready close control;
- `fback`: relative deadline for the next fback batch (`None`, `Some(remaining)`, `Overdue`);
- `resend`: relative deadline for the earliest retransmission;
- `close`: close-related wake deadline (currently `None`; close progress is driven by reliable packets and fback).

`now` and all parameters use caller-defined relative time units. The queue timing fields (`sleep_time_fback`, `rto_noise_filtering`, latency values) and `next_wake_in` must all use the same units.

## 6. Inbound path and authentication boundary

Receiving is deliberately split into public parsing and authenticated commit:

1. **Topology selection**: `PackScheme::OnePack` uses its topology; `PackScheme::GroupPack` reads `tricky_position()` (or `0` when the group has no tricky position) and resolves with `PackScheme::get_topol(tricky, PackTypeGroup::Any)`.
2. **Public parse**: The high-level `parse_packet_with_scheme` wrapper performs topology selection and calls `wis::deep::t5pack_flds::get_all_pub_info_of_package`. The raw function validates header CRC when supplied a CRC generator, reads length-bounded metadata (`Identified`, length, TTL, tricky byte), and edits TTL once when requested. No payload authentication has happened yet. Pass a CRC generator only when the selected topology has `HeadCRC`; for mixed groups or custom routing, select the topology and use the raw function directly.
3. **Parse record**: `ParsedPacket::from_public_parse` (called by both parse paths) wraps the borrowed or owned bytes, topology, metadata, and receive time. The packet bytes remain mutable for in-place decryption.
4. **Authenticate and commit**: `recv_data` reconstructs packet type/counter using current committed peer counters, selects the appropriate key, and authenticates/decrypts. Only after successful authentication does it validate control flags, update reorder/deduplication queues, schedule fbacks, update counters, feed handshake/file reassembly, and advance close state.
5. **Pull files**: completed files are stored in an internal queue and obtained in stream order by `get_files()`.

Invariants:

- Failed authentication produces `WTypeErr::PackageDamaged`; during an unfinished handshake, if `intermediate_questionable_packages_queue` is enabled and has space, an owned copy of the untouched packet is retained for a later retry after key installation. Otherwise it is dropped.
- While `!handshake_is_end()`, every successfully reassembled file is passed to `HandMaker::recv`, not to `get_files()`. A `recv` error or a failure while queueing the next handshake step is terminal after the receive commit. Once the key is installed, completed files are application files.
- Public fields from a failed/queued packet never commit counters, files, or close transitions.
- Data ordering/deduplication uses the reorder queue before processing; out-of-window packets are rejected without state changes.
- Fback processing is idempotent and can process newer acknowledgements after older ones without losing the acknowledgement payloads in the older packet.
- Data packets may rely on an old key while fbacks use the active key; key selection and old/new boundaries are internal connection logic.

### Framing for stream transports

For `tcp_mode = true`, the topology requires a `Len` field. `WSTcpLike` buffers arbitrary stream fragments, reads packet lengths, and yields complete packet buffers. Datagram transports already provide packet boundaries and can pass each datagram directly to `parse_packet_with_scheme` (or topology selection plus raw `get_all_pub_info_of_package`), still copying bytes as needed by your transport adapter.

## 7. Multi-hop relay model

Relays do not instantiate a full connection per forwarded packet. The raw parse API (`wis::deep::t5pack_flds::get_all_pub_info_of_package`) is enough to:

1. select a topology and parse public fields;
2. check/read sender/receiver IDs and `IdConnect` to route;
3. decrement TTL exactly once via `get_all_pub_info_of_package(..., Some((&ttl, true)))`;
4. drop expired packets (`TTL pack is 0`/expired value);
5. if the topology has `HeadCRC`, recompute the header CRC after the TTL change using `wis::deep::t1fields::set_get_head_crc` and the configured `Crcser`;
6. forward raw packet bytes to the next hop.

Only the destination connection calls `recv_data`, where payload authentication and state commit occur. This keeps forwarding cheap and avoids exposing unauthenticated fields to endpoint state.

## 8. Close protocol

`kill()` requests an orderly close after the handshake. KILL and LAST are carried as reliable fake-data control packets through the normal outbound/inbound reliable path, including retransmission and fback acknowledgement. The close controller enforces that:

- close cannot be requested before the handshake installs the traffic key;
- no new application file is accepted after a local kill request;
- KILL/LAST ordering and terminal acknowledgement windows are respected;
- duplicate terminal control packets are handled without reopening state.

The application drives close by continuing the same pump loop (`send_data`, `send_resending`, `send_fback`, `recv_data`, `poll_close`) until `is_closed()` is true. Close-state getters are exposed for observability and tests.

## 9. Queues and memory behavior

- `WSUdpLike` tracks reorder/dedup state over a bounded window; windows are derived from the topology counter width and configured queue capacities.
- `WSWaitQueue` stores unacknowledged reliable packets and their RTO/attempt metadata; `WSFbackQueue` batches acknowledged counters within the overhead budget of one fback packet.
- `WSFileSplitter` keeps at most one active outgoing and one active incoming file; incoming reassembly keeps committed and tentative body state in one transactional slot and moves buffers instead of cloning them. The builder/splitter limits file size (10 MiB fallback) to bound reassembly memory.
- Connection construction preallocates packet and queue buffers sized from MTU/queue settings (for example `vec![0; mtu]` and queue arrays). `WsConnectParam` validation is structural/protocol only and does not enforce a memory cap or reserve a memory budget. Choose `mtu` and queue sizes for your target memory budget: values that pass validation can still cause huge allocations, OOM, or process abort when a connection is constructed.
- Packet fields are checked for arithmetic overflow and bounds; public APIs avoid indexing/unwrap paths in library code.
- `PackTopology`/`WsConnectParam` validation rejects structurally/protocol-invalid combinations at construction rather than deferring errors to packet time; it does not enforce a memory cap.

## 10. Trust and security notes

- The protocol's security depends on the correctness of your `EncWis`, `EndCryptStuctor`, `HandMaker`, `Noncer`, RNG, and key management. The crate provides contracts and plumbing, not audited cryptography.
- `HeadCRC` is a transport corruption check, not a cryptographic authenticator. It does not replace AEAD tags.
- `UserField`/trash bytes are not encrypted by design and must not contain secrets.
- Test stubs in `wis::deep::t1dumb_srct` and test harness handshakes are deterministic, intentionally not secure, and mostly panic outside `cfg(test)`. Use `wis::validation` (`validate_handshake`, `validate_handshake_contract`, `validate_encryption`, and the other `validate_*` helpers) plus your own test vectors for production implementations.
- The mesh256 suite verifies behavior on a deterministic virtual network with production APIs; see [TESTING.md](TESTING.md) for exactly what it does and does not cover.

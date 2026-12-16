# Architecture

This document describes the structure of the Wis crate and the protocol model implemented by `WsConnection` and its supporting modules. It complements the integration steps in [USAGE.md](USAGE.md) and the verification instructions in [TESTING.md](TESTING.md).

## 1. Design boundaries

Wis is a protocol engine, not a network stack:

- It does not open sockets, create threads, run timers, or own files.
- It is synchronous and generic over algorithm traits; the application supplies transport bytes and a caller-managed clock value.
- It is `#![forbid(unsafe_code)]` and uses explicit checked conversions/limits in library code.
- Connection state is single-owner and uses `Rc`/`RefCell` internally. Bytes may move between threads, but one connection object should stay on its owning thread/event loop.
- The crate has no production crypto backend. The `t1dumb_srct` implementations are deterministic test fixtures only.

## 2. Module map

| Module | Main public items | Responsibility |
| --- | --- | --- |
| `t0pology` | `PackTopology`, `PackFields`, `MAXIMAL_*` limits | Describe and validate a packet layout: field order, positions, lengths, overhead, encrypted region, tag length. |
| `t0grouper` | `GroupTopology` | Validate and store a set of compatible topology variants selectable by a tricky byte. |
| `t1fields` | field getters/setters, `crypt`, TTL/CRC/counter/payload helpers | Low-level wire-field encoding/decoding, head CRC, TTL edits, payload views, and in-place encryption/decryption. |
| `t1queues` | `WSUdpLike`, `WSWaitQueue` (`UnconfirmedQueuePackets`), `WSFbackQueue`, `WSTcpLike` (`TcpPackageSplitter`) | Reorder/deduplicate queue, unconfirmed send queue, acknowledgement queue, and stream-to-packet splitter. |
| `t1dumb_srct` | `Dump*` implementations | Deterministic test-only trait stubs. Not secure. |
| `t3files_m` | `WSFileSplitter` | One-file-at-a-time chunking and reassembly with transactional cursors and size limits. |
| `t4param` | `WsConnectParam`, `WsConnectParamBuilder`, `RandConfig`, `NeedyParam` | Static per-connection configuration, validation, and derived limits. |
| `t5conn_new` | `WsConnection`, `Seeds`, `Identified` plumbing, counters | Connection state, construction, generic algorithm owners, scheduling getters, close-state queries. |
| `t5connecta` | `send_data`, `send_fback`, `send_resending`, `next_wake_in`, `WakeState`, `kill`, `poll_close`, `paste_file` | Outbound packet paths, close control, scheduler snapshot, file enqueue, and close requests. |
| `t5recv` | `ParsedPacket`, `PacketBytes`, `RecvOutcome`, `recv_data`, `get_files` | Public parse record, authentication boundary, inbound queues/commit, handshake/file routing, and completed-file pull API. |
| `t5pack_flds` | `get_all_pub_info_of_package`, `MutCockSuck`, `init_all_pack_to_send` | Public header parse for relays/receivers and low-level outbound packet serializer. |
| `t5packets` | `SendResult`, `SendOutcome`, `SendKind`, `PayloadErr` | Internal send-path result and payload-source plumbing (re-exported by `t5connecta` where public). |
| `t5close_state` | `CloseState` (internal) | KILL/LAST close protocol transitions and invariants. |
| `t5coon_d3_rand` | `FakeMode`, fake/length probability helpers | Fake-packet and payload-trimming decisions. |
| `w1types` | traits (`EncWis`, `HandMaker`, `Noncer`, `Crcser`, `Randomer`, `Thrasher`, `TrickyBMaker`, `EndCryptStuctor`), `PackScheme`, `Identified`, `Ids`, `Ttl`, `MyRole`, `PackType`, `WTypeErr`, `WisErr`, `HeadByteStruct`, `hand_maker_tester` | Shared types, contracts, and error categories. |
| `w1utils` | checked casts/helpers, EMA, byte/float utilities | Internal utility functions. |
| `wacross`, `murmur3`, `private_core` | helper/re-export modules | Supporting utilities and compatibility re-exports. |

The public modules are declared in `src/lib.rs`. Top-level re-exports include `WSFbackQueue`, `WSTcpLike as TcpPackageSplitter`, `WSUdpLike`, and `WSWaitQueue as UnconfirmedQueuePackets`.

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

`GroupTopology` stores multiple validated variants in a modulo-indexed table. All variants in a group share field lengths and tag/layout mode, and include a `TrickyByte` at the same position when there is more than one variant. `TrickyBMaker` chooses the outbound selector; `GroupTopology::get_from_u8` decodes it on receive.

## 4. Connection state and lifecycle

`WsConnection` owns or coordinates:

- static `WsConnectParam` (shared as `Rc` inside the connection);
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
- `Identified`/topology consistency is checked at construction: `id_conn` is present iff the scheme has `IdConnect`, `my_s_r_id` is present iff sender/receiver fields exist, and sender/receiver IDs must differ.
- `Seeds` fields are conditionally required by the scheme/options (`nonce`, `crc`, `user_field`, `tricky`, `random`), while `handmaker` is always used.

## 5. Outbound path

### File enqueue and splitting

- `paste_file(Rcc<Box<[u8]>>)` transfers ownership of one byte buffer to the splitter. At most one outgoing file is active; `check_paste_file()` reports availability.
- Payloads are produced in order. `WSFileSplitter` keeps a committed cursor and a tentative cursor so a failed/skipped real send or fake packet does not advance committed file progress.
- Completion of a real send commits the forward cursor.

### Build and deliver

- `send_data` builds one data (or fake/control) packet per call when there is work. It writes into a reusable connection-owned buffer and invokes your transport callback with the exact valid packet slice.
- The callback is synchronous and non-reentrant. Packet state advances only after the callback accepts the packet; a callback error leaves committed state unchanged (subject to method-specific post-transport caveats documented in source).
- Successful real/fake packets are tracked in the unconfirmed queue under their data counter. Fake packets carry no useful file payload and do not commit file bytes.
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

1. **Topology selection**: `OnePack` uses its topology; `GroupPack` reads `tricky_position()` and resolves with `get_from_u8(tricky, PackTypeGroup::Any)`.
2. **Public parse**: `get_all_pub_info_of_package` validates header CRC when supplied a CRC generator, reads length-bounded metadata (`Identified`, length, TTL, tricky byte), and edits TTL once when requested. No payload authentication has happened yet.
3. **Parse record**: `ParsedPacket::from_public_parse` wraps the borrowed or owned bytes, topology, metadata, and receive time. The packet bytes remain mutable for in-place decryption.
4. **Authenticate and commit**: `recv_data` reconstructs packet type/counter using current committed peer counters, selects the appropriate key, and authenticates/decrypts. Only after successful authentication does it validate control flags, update reorder/deduplication queues, schedule fbacks, update counters, feed handshake/file reassembly, and advance close state.
5. **Pull files**: completed files are stored in an internal queue and obtained in stream order by `get_files()`.

Invariants:

- Failed authentication produces `WTypeErr::PackageDamaged`; during an unfinished handshake, if `intermediate_questionable_packages_queue` is enabled and has space, an owned copy of the untouched packet is retained for a later retry after key installation. Otherwise it is dropped.
- Public fields from a failed/queued packet never commit counters, files, or close transitions.
- Data ordering/deduplication uses the reorder queue before processing; out-of-window packets are rejected without state changes.
- Fback processing is idempotent and can process newer acknowledgements after older ones without losing the acknowledgement payloads in the older packet.
- Data packets may rely on an old key while fbacks use the active key; key selection and old/new boundaries are internal connection logic.

### Framing for stream transports

For `tcp_mode = true`, the topology requires a `Len` field. `WSTcpLike` (`TcpPackageSplitter`) buffers arbitrary stream fragments, reads packet lengths, and yields complete packet buffers. Datagram transports already provide packet boundaries and can pass each datagram directly to topology selection/public parse (still copying bytes as needed by your transport adapter).

## 7. Multi-hop relay model

Relays do not instantiate a full connection per forwarded packet. The public parse API is enough to:

1. select a topology and parse public fields;
2. check/read sender/receiver IDs and `IdConnect` to route;
3. decrement TTL exactly once via `get_all_pub_info_of_package(..., Some((&ttl, true)))`;
4. drop expired packets (`TTL pack is 0`/expired value);
5. if the topology has `HeadCRC`, recompute the header CRC after the TTL change using `set_get_head_crc` and the configured `Crcser`;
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
- `WSFileSplitter` keeps at most one active outgoing and one active incoming file; the builder/splitter limits file size (10 MiB fallback) to bound reassembly memory.
- Connection construction preallocates packet and queue buffers sized from MTU/queue settings. Choose them for your target memory budget; the builder rejects inconsistent/oversized combinations.
- `Zone`/packet fields are checked for arithmetic overflow and bounds; public APIs avoid indexing/unwrap paths in library code.
- `PackTopology`/`WsConnectParam` validation rejects invalid combinations at construction rather than deferring errors to packet time.

## 10. Trust and security notes

- The protocol's security depends on the correctness of your `EncWis`, `EndCryptStuctor`, `HandMaker`, `Noncer`, RNG, and key management. The crate provides contracts and plumbing, not audited cryptography.
- `HeadCRC` is a transport corruption check, not a cryptographic authenticator. It does not replace AEAD tags.
- `UserField`/trash bytes are not encrypted by design and must not contain secrets.
- Test stubs in `t1dumb_srct` and test harness handshakes are deterministic and intentionally not secure. Use the `hand_maker_tester` contract check and your own test vectors for production implementations.
- The mesh256 suite verifies behavior on a deterministic virtual network with production APIs; see [TESTING.md](TESTING.md) for exactly what it does and does not cover.

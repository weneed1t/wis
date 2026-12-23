# Wis public API reference

This is the complete inventory of the public Rust API for this repository. It covers the
high-level API at the crate root / `wis::prelude` and the low-level modules under
`wis::deep`. Exact generated signatures and doc comments are available with:

```sh
cargo doc --no-deps --open
```

Wis has two public layers:

- **High-level API** — `use wis::prelude::*;` (or import from `wis::`). Intended for normal
  connections: configuration, packet scheme construction, `WsConnection`, parsing, and
  validation helpers.
- **Deep API** — `wis::deep::<module>`. Intended for relays, custom topology selection,
  direct queue/file manipulation, and custom algorithm implementations. Low-level modules
  are not re-exported as top-level modules.

`wis::validation` is available both as `wis::validation::*` and via the root / prelude. The
process-wide exported macros are available at the crate root (`wis::checked_cast!`,
`wis::math_safe!`, `wis::math_wrapp!`, and `wis::impl_ws_connection!`).

### Compile-time ownership features

Shared ownership is selected at compile time:

- Default, or `--features arc`: `Rcc<T>` is `WsArc<T>` = `std::sync::Arc<T>`.
- `--features rc`: `Rcc<T>` is `WsRc<T>` = `std::rc::Rc<T>`.

The `arc` and `rc` features are mutually exclusive. Targets without atomic pointer support
must enable `rc` (and `WsArc` is unavailable there). Production source should use `Rcc`,
`WsArc`, or `WsRc`; raw `Arc`/`Rc` imports and use are confined to `wis::deep::w1rcc` and
test sources.

## 1. Crate-root and prelude API

Every item below is re-exported at `wis::` and in `wis::prelude` unless noted otherwise.
`wis::prelude::*` also re-exports `validation::*`.

### 1.1 Connection engine

- `WsConnection<Tnoncer, Tthrasher, Tenc, Trander, Tcrcser, Thmaker, Ttricker, FuserLogicBuf, EndCpt>`
  — synchronous per-connection protocol engine. The generic parameters implement the
  algorithm traits in §1.7. The caller owns the transport, clock (`f32` in caller-defined
  relative units), and receive buffer. See `WsConnection::new` and the method groups
  below.
- `Seeds` — initial algorithm seeds:
  - `nonce: Option<Box<[u8]>>` — required when the topology has `Nonce`;
  - `random: Option<Box<[u8]>>` — required when fake packets or trimming are enabled;
  - `user_field: Option<Box<[u8]>>` — required when the topology has `UserField`;
  - `crc: Option<Box<[u8]>>` — required when the topology has `HeadCRC`;
  - `handmaker: Box<[u8]>` — always required handshake seed;
  - `tricky: Option<Box<[u8]>>` — required when tricky-byte selection is needed.
- `DATA_START_CTR: u64 = 0` — initial data counter.
- `FBACK_START_CTR: u64 = 1` — initial feedback counter.
- `ValidatedAlgorithms<'a, Thm, Tcrc, Tenc, End>` — opaque proof token that the
  `HandMaker`, `Crcser` (when the scheme has `HeadCRC`), `EncWis`, and
  `EndCryptStuctor` contracts were validated once for the exact `WsConnectParam`,
  bootstrap key, `Seeds`, and implementation types. It is created only by
  `ValidatedAlgorithms::validate(&param, &default_enc_key, &seeds)` and is required by
  `WsConnection::new`. Its private fields and references prevent using it with other
  parameters, seeds, keys, or algorithm types; one token may be reused for multiple
  connections. There is no global validation cache or `OnceLock`. The token proves that
  contract self-tests ran successfully; it does not prove cryptographic strength.

`WsConnection` methods (available directly on the type; assembled by the internal
`impl_ws_connection!` helper):

| Group | Method | Behavior |
| --- | --- | --- |
| Construction | `new(validated: &ValidatedAlgorithms<'_, Thmaker, Tcrcser, Tenc, EndCpt>, my_role: MyRole, identified: &Identified) -> Result<Self, WisErr<String, String>>` (`Thmaker: Clone`) | Uses the validated parameters, bootstrap key, and seeds without repeating self-tests. Performs per-connection topology/identity/seed consistency checks and creates algorithm state. An initiator also queues its first handshake file. |
| Receive | `recv_data(&mut self, parsed: ParsedPacket<'_, '_>) -> Result<RecvOutcome, WTypeErr>` | Reconstructs counter/type, authenticates first, then commits ordering, fback, handshake, close, and file state. |
| Receive | `get_files(&mut self) -> Vec<Vec<u8>>` | Drains completed user files in stream order. Handshake files are internal. |
| Send | `send_data(&mut self, fake_mode: FakeMode, send_api: impl FnMut(&[u8]) -> Result<(), String>, curent_time: f32) -> Result<SendResult, WTypeErr>` | Sends one data packet or a pending close-control packet. Calls `send_api` exactly once if there is work, with the exact wire bytes. |
| Send | `send_resending(&mut self, send_api: impl FnMut(&[u8]) -> Result<(), String>, curent_time: f32) -> Result<SendResult, WTypeErr>` | Resends one or more due packets from the unconfirmed queue. |
| Send | `send_fback(&mut self, fake_mode: FakeMode, send_api: impl FnMut(&[u8]) -> Result<(), String>, curent_time: f32) -> Result<SendResult, WTypeErr>` | Builds and sends one feedback packet (or fake fback when requested by the mode). |
| Scheduling | `next_wake_in(&self, now: f32) -> WakeState` | Single flow-control snapshot: fback, resend, close deadlines and whether `send_data` has work. |
| Scheduling | `next_close_in(&self, now: f32) -> WakeDeadline` | Current close-path deadline. The present implementation reports `WakeDeadline::None`; close traffic is carried by the normal reliable paths. |
| Close | `kill(&mut self) -> Result<(), WTypeErr>` | Requests local close; rejected before the handshake completes. No new files are accepted afterward. |
| Close | `poll_close(&mut self, now: f32) -> bool` | Refreshes close state and returns whether the connection is fully closed. |
| File | `paste_file(&mut self, file: Rcc<Box<[u8]>>) -> Result<(), WTypeErr>` | Queues one outgoing file buffer (ownership shared through the compile-time selected `Rcc`, default `Arc`, `--features rc` for `Rc`). Rejected before handshake completion, after `kill()`, or when another file is active. |
| File | `check_paste_file(&self) -> bool` | True when a new outgoing file can be queued. |
| Status | `handshake_is_end(&self) -> bool` | True after the final handshake key has been installed. |
| Status | `is_closed(&self) -> bool` | True once the close protocol has completed. |
| Status | `my_role(&self) -> MyRole` | The local role supplied at construction. |
| Status | `connect_param(&self) -> Rcc<WsConnectParam>` | Shared reference-counted effective connection parameters. |
| Status | `identified(&self) -> &Identified` | Local identity/connection identifier record. |
| Counters | `my_ctr_data()`, `my_ctr_fback()`, `frend_ctr_data()`, `frend_ctr_fback()` | Current local/peer data and fback counters. |
| Metrics | `network_latency()`, `network_jitter()`, `network_unstability()` | Current RTT/latency, jitter, and EMA-based resend-share estimates. |
| Close details | `close_request_counter()`, `local_close_requested()`, `close_request_sent_counter()`, `local_last_counter()`, `peer_last_counter()`, `peer_kill_received()`, `peer_kill_accepted()`, `close_ack_pending()`, `close_request_acknowledged()`, `final_close_pending()`, `final_close_sent()`, `final_close_received()` | Read-only close-state diagnostics and transition getters. |

`send_data` and `send_resending` documents include important failure boundaries: after the
transport callback returns `Ok`, a later local bookkeeping failure is terminal; the
connection sets its killed flag and aborts close state, so it must be dropped rather than
replayed.

### 1.2 Packet parsing and receive records

- `parse_packet_with_scheme(metal_id: u64, pack: &mut [u8], scheme: &PackScheme, crc: Option<&mut Tcrc>, ttl: Option<(&Ttl, bool)>, current_time: f32) -> Result<ParsedPacket<'_, '_>, WTypeErr>`
  — selects a topology (`OnePack`, or `GroupPack` by tricky byte) and calls the raw public
  parser. The returned metadata is unauthenticated until `WsConnection::recv_data`.
  - For `GroupPack`, the tricky byte is read at `group.tricky_position()`; when that is
    `None`, byte `0` is used.
  - Pass `Some(&mut crc)` only when the selected topology has a `HeadCRC` field; for a
    mixed group where only some variants have `HeadCRC`, call the raw parser after
    selecting the topology yourself if CRC verification is required.
  - Pass `Some((&ttl, edit))` when the selected topology has `TTL`; omit it for
    topologies without `TTL` (the value is ignored there). `edit = true` applies the
    configured single TTL edit; `edit = false` reads it unchanged.
  - The parser is destructive only in the sense that TTL/CRC editing may modify the
    packet; payload decryption happens later in `recv_data`.
- `ParsedPacket<'pack, 'topo>` — public parse record with fields:
  - `pack: PacketBytes<'pack>`, `topology: Cow<'topo, PackTopology>`,
    `identified: Identified`, `len: usize`, `ttl: Option<u64>`,
    `tricky_byte: Option<u8>`, `current_time: f32`;
  - `from_public_parse(tuple, topology, current_time) -> Self` builds the record from the
    raw parser tuple.
- `PacketBytes<'pack>` — `PackRef(&'pack mut [u8])` (borrowed immediate receive buffer)
  or `PackBox(Box<[u8]>)` (owned deferred packet). Both implement `as_slice()`,
  `as_mut_slice()`, `Clone`, and `PartialEq` (byte comparison).
- `RecvOutcome { handshake_progressed, fback_processed, missing_packet_detected }` —
  report of what the current `recv_data` call did. It is not a scheduling signal.

### 1.3 Outbound reports and scheduling types

- `WakeState { fback: WakeDeadline, resend: WakeDeadline, close: WakeDeadline, send: bool }`
  — scheduling snapshot. `has_work()` is true when `send` is set or any deadline is not
  `None`.
- `WakeDeadline` — `None`, `Some(f32)` (remaining non-negative relative time), or
  `Overdue`. Methods: `is_none()`, `is_overdue()`, `is_some() -> f32` (`Some` returns the
  remaining time, `Overdue` returns `0.0`, `None` returns infinity).
- `SendResult` — `Nothing`, `FakeSent(SendOutcome)`, or `RealSent(SendOutcome)`.
  Methods: `from_outcome`, `from_option`, `outcome`, `into_outcome`, `is_nothing`,
  `is_sent`, `is_fake`.
- `SendOutcome { sent_len, is_fake, sent_kind, reported_next_resend_at }` — report-only
  details of one delivered packet. `reported_next_resend_at` includes the configured
  `sleep_time_fback` and `rto_noise_filtering` guard; use `next_wake_in()` for
  scheduling.
- `SendKind` — `Data`, `Fback`, or `Resending`.
- `PayloadErr` — `NoData`, `GateTooLong { requested, available }`, `GateTooShort {
  requested, available }`, `FileSplitter(String)`, `FbackQueue(String)`,
  `WaitQueue(String)`, `WrongSourceKind { expected, actual }`. Implements `Display`,
  `Error`, and `From<PayloadErr> for WTypeErr`.

### 1.4 Configuration and parameters

- `WsConnectParamBuilder::new(scheme: PackScheme)` — owned builder. Defaults:
  - `mtu = 1400`, `instant_feedback_on_packet_loss = false`;
  - `max_ms_latency = 500.0`, `min_ms_latency = 2.0`, `start_ms_latency = 50.0`,
    `latency_increase_coefficient = 0.2`;
  - `sleep_time_fback = 20.0`, `rto_noise_filtering = 0.0`;
  - `max_len_file = Some(10 * 1024 * 1024)`;
  - `intermediate_questionable_packages_queue = false`, `safe_mesh = false`,
    `tcp_mode = false`;
  - `percent_fake_any_packets = None`, `length_trimming_range = None`, `ttl = None`;
  - queue sizes and `max_num_attempts_resend_package` have no default and must be set.
  Setters: `mtu`, `instant_feedback_on_packet_loss`, `max_ms_latency`, `min_ms_latency`,
  `start_ms_latency`, `latency_increase_coefficient`, `sleep_time_fback`,
  `rto_noise_filtering`, `maximum_length_udp_queue_packages`,
  `maximum_length_fback_queue_packages`, `maximum_length_queue_unconfirmed_packages`,
  `max_num_attempts_resend_package`, `ttl_max_start_cost(Ttl)`,
  `percent_fake_any_packets(Option<f32>)`, `length_trimming_range(Option<usize>)`,
  `intermediate_questionable_packages_queue(bool)`, `safe_mesh(bool)`,
  `tcp_mode(bool)`, `max_len_file(Option<usize>)`.
  `build(self) -> Result<WsConnectParam, String>` validates required fields and the
  structural/protocol constraints below; it does not enforce a memory cap.
- `WsConnectParam` — validated static parameters; `WsConnectParam::new(...)` is the
  low-level constructor with the same arguments as the builder. Getters: `sheme()`,
  `mtu()`, `max_ms_latency()`, `min_ms_latency()`, `start_ms_latency()`,
  `latency_increase_coefficient()`, `max_num_attempts_resend_package()`,
  `sleep_time_fback()`, `rto_noise_filtering()`, `ttl_max_start_cost() -> Option<Ttl>`,
  `maximum_length_udp_queue_packages()`, `maximum_length_fback_queue_packages()`,
  `maximum_length_queue_unconfirmed_packages()`, `percent_fake_any_packets() -> Option<u32>`
  (scaled), `length_trimming_range() -> Option<usize>`,
  `instant_feedback_on_packet_loss()`, `intermediate_questionable_packages_queue()`,
  `safe_mesh() -> bool`, `tcp_mode() -> bool`, `max_len_file() -> Option<usize>`,
  `ctr_max_capacity_real()`, `need_init_random()`.
  Validation rules include: positive queue sizes with
  `fback <= unconfirmed <= udp`, queue/attempt limits within the topology counter capacity,
  fback batch fitting the fback receive buffer at `mtu`, `ttl` present iff the topology has
  `TTL`, `safe_mesh = true` only when every topology variant has `TTL`,
  `tcp_mode = true` only when every topology variant has `Len`,
  `percent_fake_any_packets` in `(0.0, 1.0]`, `length_trimming_range` in `1..=mtu`,
  `max_len_file != Some(0)`, and `min_ms_latency <= start_ms_latency <= max_ms_latency`
  with `latency_increase_coefficient` in `(0.0, 1.0]`.
  **Mixed-TTL warning:** `safe_mesh` defaults to `false`. In that mode a scheme where
  only some topology variants contain `TTL` is still accepted (with `ttl` set because
  at least one variant has `TTL`). Packets on variants without `TTL` have no
  hop-lifetime protection and may live forever or loop in a mesh network; the caller
  must ensure their lifetime, use only TTL-enabled variants, or set `safe_mesh(true)`,
  which hard-rejects any scheme where not every topology variant has a `TTL` field
  (including schemes with no TTL field at all).
  **TCP length requirement:** `tcp_mode` defaults to `false` and is independent of
  `scheme.tcp_mode`. When `tcp_mode = true`, every topology variant must contain a
  `Len` field; mixed groups and schemes without `Len` are rejected because packets
  cannot be delimited in a TCP/stream transport. When `false`, this parameter does
  not require `Len`.
  `max_len_file = None` does not disable the limit in a live connection: its splitter uses
  `WSFileSplitter::DEFAULT_MAX_RECV_FILE_SIZE` (10 MiB).
  Validation is structural/protocol only and does not enforce a hard memory cap or
  reserve a memory budget. `mtu` and the queue sizes drive connection buffer
  preallocation (for example `vec![0; mtu]` and queue arrays), so choose them for the
  target memory budget; values that pass validation can still cause huge allocations,
  OOM, or process abort when a connection is constructed.
- `RandConfig { percent_fake_any_packets: Option<u32>, length_trimming_range: Option<usize> }`
  with `need_use_random() -> bool` — derived randomization configuration.
- `FakeMode` — `Random` (use configured probability), `Real` (force real), or `Fake`
  (force fake). Methods: `from_is_fake`, `forced_is_fake`, `allows_empty_fback`, `resolve`.
  Fake packets carry no useful payload and never invoke the payload source callback.
- `length_trimming_range(None)` disables all random length and padding behavior even if a
  random source exists for fake-packet probability: real Data uses the largest payload
  that fits, resend/real fback payloads are exact, and fake payload area is empty.
  `Some(range)` enables the policy-driven behavior described in §2.12.

`ConnectionConfig` and `wis:` configuration API (also in `wis::deep::t0config`):

- `ConnectionConfig { connect_param: WsConnectParam, default_enc_key: Box<[u8]>, seeds:
  Seeds, scheme_layout: SchemeLayout, percent_fake_any_packets: Option<f32> }` —
  complete parsed configuration, with `to_wis(&self) -> Result<String, String>`.
- `SchemeLayout { tag_len, data_save, tcp_mode, mode: SchemeLayoutMode }`.
- `SchemeLayoutMode` — `One { fields: SchemeFieldList }` or `Group { variants:
  Box<[GroupVariantLayout]> }`.
- `GroupVariantLayout { key: u8, pack_type: PackTypeGroup, fields: SchemeFieldList }`.
- `SchemeFieldList(Box<[PackFields]>)` — ordered, length-aware field list implementing
  `Deref<Target = [PackFields]>`, `From<Box<[PackFields]>>`, `From<Vec<PackFields>>`,
  `From<&[PackFields]>`, and exact length-aware equality; `as_slice()`.
- `parse_connection_config(&str) -> Result<ConnectionConfig, String>` — requires
  `connection.default_enc_key` and `seeds.handmaker`, parses scheme/parameters, verifies
  all fields and builds through the production constructor.
- `parse_connect_param(&str) -> Result<WsConnectParam, String>` — parses only scheme and
  parameter fields; connection/seed fields are allowed but not required.
- `serialize_connection_config(&ConnectionConfig) -> Result<String, String>` — free
  function alias for `ConnectionConfig::to_wis`.

The `wis:` format is `wis:name@type_value;name@type_value;...`. Supported scalar types are
`ff` (f64 as exactly 16 hex chars), `uu` (u64 as 1-8 bytes of even-length hex), `ss`
(non-empty UTF-8 string as even-length hex), `bb` (non-empty bytes as even-length hex),
`b` (one byte, 2 hex chars), and `t` (`true`/`false`). Config keys use the namespaces
`scheme.*`, `param.*`, `connection.*`, and `seeds.*`; unknown keys are rejected. Scheme
keys include `scheme.mode` (`one`/`group`), `scheme.tag_len`, `scheme.data_save`,
`scheme.tcp_mode`, `scheme.one.fields`, and `scheme.group.count`,
`scheme.group.<i>.key`, `scheme.group.<i>.type`, `scheme.group.<i>.fields`. Optional
parameter key `param.safe_mesh` (`t`, default `false`) enables the strict
all-variants-have-TTL check, and optional `param.tcp_mode` (`t`, default `false`)
independently enables the strict all-variants-have-`Len` check; canonical
serialization always emits both. Field lists
are comma-separated tokens `TrickyByte`, `Counter:<n>`, `IdSender:<n>`,
`IdReceiver:<n>`, `IdConnect:<n>`, `Len:<n>`, `HeadCRC:<n>`, `TTL:<n>`, `Nonce:<n>`, and
`UserField:<n>` (order and repeated user fields preserved). Identity values
(`my_metall_id`, `my_s_r_id`, `id_conn`) and `MyRole` are supplied separately to
`WsConnection::new`, together with a `ValidatedAlgorithms` proof token (see §1.8).

### 1.5 Packet schemes and topologies

- `PackScheme` — `OnePack(PackTopology)` or `GroupPack(GroupTopology)`. Methods:
  `get_topol(tbyte, group_pack_type) -> Option<&PackTopology>`, `is_group()`, `is_one()`,
  `all_have_len_field() -> Option<(bool, usize)>` (`Some((true, len))` when every
  variant has `Len`, `Some((false, len))` for mixed groups, `None` without `Len`),
  `data_max_minimal_len()`, `fback_max_minimal_len()`.
- `PackTopology` — validated packet layout. `PackTopology::new(mtu, fields, tcp_mode,
  data_save)` validates field lengths/order and computes field slices. Public methods:
  `tag_len`, `encrypt_start_pos`, `content_start_pos`, `tricky_byte`, `head_byte_pos`,
  `counter_slice`, `idconn_slice`, `id_of_sender_slice`, `ttl_slice`,
  `id_of_receiver_slice`, `len_slice`, `trash_content_slice`, `head_crc_slice`,
  `nonce_slice`, `overhead_len`, `total_head_slice`, `display_layout_with_separators`,
  `is_proto_equal`; test-only `__warning_test_only_force_edit_ctr`,
  `__warning_test_only_force_total_minimum_len_edit`, `__warning_test_only_force_edit_ttl`,
  `__warning_test_only_force_edit_crc`.
- `PackFields` — field declaration enum: `IdSender(usize)`, `IdReceiver(usize)`,
  `IdConnect(usize)`, `Len(usize)`, `Counter(usize)`, `UserField(usize)`,
  `HeadCRC(usize)`, `TTL(usize)`, `Nonce(usize)`, `TrickyByte`. Equality compares kind
  only (length-aware comparisons are done by `SchemeFieldList` and topology validation).
- `GroupTopology` — validated collection of topology variants indexed by tricky byte.
  `GroupTopology::new(...)` validates compatibility. Public methods:
  `get_from_u8`, `fback_max_minimal_len`, `fback_min_minimal_len`,
  `data_max_minimal_len`, `data_min_minimal_len`, `all_have_len_field`,
  `all_have_crc_field`, `all_have_idconn_field`,
  `all_have_id_sender_receiver_fields`, `all_have_ttl_field`, `all_have_counter_field`,
  `all_have_nonce_field`, `tricky_position`, `how_elems_in_me`, `any_have_trash_field`,
  `topol_set`.
- Queue types re-exported at the root: `WSUdpLike`, `WSWaitQueue`, `WSFbackQueue`,
  `WSTcpLike`; see their deep definitions in §2.5.

### 1.6 Core wire/control types

- `Identified { my_metall_id: u64, my_s_r_id: Option<Ids>, id_conn: Option<(u64, MyRole)> }`
  — local/connection public identity and routing metadata.
- `Ids { id_sender: u64, id_receiver: u64 }` — sender/receiver identifiers; must differ.
- `MyRole` — `Initiator` or `Passive`; methods `is_initiator`, `is_passive`,
  `sate_to_bit`, `bit_to_state`.
- `PackType` — `Data` or `Fback`; methods `is_data`, `is_fback`, `sate_to_bit`,
  `bit_to_state`.
- `PackTypeGroup` — `Data`, `Fback`, or `Any` selection class for group variants.
- `Ttl` — configured TTL policy (`max`, `edit`, `start`, `forced_pruning`).
  `Ttl::new(max, edit, start, forced_pruning)` requires `max > start > 0`, `edit != 0`,
  and sufficient field capacity when used in a topology. Getters `max`, `edit`, `start`,
  `forced_pruning`.
- `HeadByteStruct` — one encrypted control byte with bit flags: bit 0 `is_fake`, bit 1
  `need_trim`/NEDT padding marker, bit 2 `is_kill`, bit 3 `last_packet_before_close`,
  bits 4..=7 reserved. `NEDT` is set only on real fixed-useful packets (resend/real fback)
  with a non-empty trailing padding tail; it is clear for file Data and every fake packet.
  On receive, real Data and Fback payloads with `NEDT` have `pad_maker` padding trimmed
  before file reassembly or fback parsing. Constructors `new`, `from_byte`, `to_byte`;
  getters/setters include `is_fake`, `set_is_fake`, `is_kill`, `set_is_kill`,
  `need_trim`, `set_need_trim_is_pad`, `is_last_packet_before_close`,
  `set_last_packet_before_close`, and reserved bit accessors `reserve_3`..`reserve_7` /
  `set_reserve_3`..`set_reserve_7`.
- `AtomHandFile<T>` — handshake step: `InitiatorFileSize(usize)`,
  `PassiveFileSize(usize)`, `EndOfHandMake(T)`; methods `is_initiator`, `is_passive`,
  `is_end`, `size`.
- `Cryptlag` — `Encrypt` or `Decrypt`.
- `StatusDecrypt` — `PackageDamaged` or `DecodedCorrectly`; methods `is_correctly`,
  `is_damaged`.
- `PackAddedStatus` — `WasAdded`, `FbackQueueIsfull`, `UdpQueueCtrIsBig`.
- `WSQueueState` — `ElemIdIsBig`, `ElemIdIsSmall`, `ElemIsAlreadyIn`,
  `SuccessfulInsertion`.
- `IntermediatePackets<T>` — bounded, write-once deferred queue (`new(capacity)`
  requires nonzero, `push`, `take_all` consuming, `len`, `is_empty`, `capacity`,
  `free_space`).
- `ReplaceOnce<T>` — replace-once holder (`new`, `get`, `replace`, `is_replaced`).
- `Rcc<T>` — compile-time selected ownership alias: `WsArc<T>` (`std::sync::Arc<T>`)
  by default or with `--features arc`; `WsRc<T>` (`std::rc::Rc<T>`) with `--features rc`.
  See §2.18.
- `WsArc<T>` — explicit alias for `std::sync::Arc<T>`; available when the target has
  atomic pointer support and re-exported at root/prelude on such targets.
- `WsRc<T>` — explicit alias for `std::rc::Rc<T>`; re-exported at root/prelude.
- `WTypeErr` — protocol/field error: `LenSizeErr(String)`, `CompileFieldsErr(String)`,
  `PackageDamaged(String)`, `WorkTimeErr(String)`; methods `is_len_small_err`,
  `is_none_field`, `err_to_str`, and `Display`/`Error` implementations.
- `WisErr<WarT, CritT>` — warning/critical error wrapper. Methods `is_critical`,
  `is_warning`; for `WisErr<String, String>` also `warning`, `critical`, `message`,
  `Display`, `Error`.

### 1.7 Algorithm traits (root re-exports; detailed contracts in `wis::deep::w1types`)

- `EncWis<T: EndCryptStuctor>`: `new(key, handshake) -> Result<Self, String>`;
  `encrypt(non_enc_head, enc_payload, auth_tag, nonce_countr, nonce) ->
  Result<(), String>`; `decrypt(...) -> Result<StatusDecrypt, String>`.
  The non-encrypted head must be authenticated as AEAD associated data, and only TTL and
  header CRC are intentionally excluded from authentication.
- `EndCryptStuctor`: `get_symmetric_key_byte_vec`, `new`, `set_symmetric_key_byte_vec`.
- `Noncer`: `new(seed)`, `set_nonce(&mut [u8])`.
- `Thrasher<FuserLogicBuf>`: `new(seed)`, `set_user_field(&mut [u8], counter,
  full_len, field_index, topology, Option<&mut FuserLogicBuf>)`.
- `Crcser`: `new(seed)`, `gen_crc(payload, crc_field)`.
- `Randomer`: `new(seed)`, `gen_rand_usize`, `gen_rand_u32`.
- `HandMaker<T>`: `new(my_role, seed)`, `next`, `send`, `recv`; it must satisfy the exact
  step contract documented in `docs/HANDSHAKE.md`.
- `TrickyBMaker<FuserLogicBuf>`: `new(seed, PackScheme)`,
  `get_tricky_byte(pack_type, ctr, Option<&mut FuserLogicBuf>) -> u8`.

### 1.8 Validation and `ValidatedAlgorithms` (`wis::validation` / root / prelude)

`ValidationError(pub String)` is the typed failure result. The individual helpers remain
available for targeted tests; `ValidatedAlgorithms::validate` invokes the applicable ones
once and returns a token required by `WsConnection::new`. None of these checks is a proof of
cryptographic strength.

- `ValidatedAlgorithms::validate(&connect_param, &default_enc_key, &seeds)` — mandatory
  one-time validation gate. It collects every `PackScheme` variant (`OnePack` or all
  present `GroupPack` variants), runs `validate_handshake`, runs `validate_crcser` for each
  unique CRC length only when a CRC field exists (requiring `seeds.crc` in that case),
  runs `validate_encryption` for each unique `(tag_len, nonce presence)` variant with the
  actual key and `Some(seeds.nonce)` or `None` (requiring `seeds.nonce` when a nonce variant
  exists), and runs `validate_end_crypt_stuctor`. It returns `Ok(token)` only if every
  applicable check passes.
  - The token borrows `connect_param`, `default_enc_key`, and `seeds`, binds the exact
    algorithm generic types, and has private fields; safe code outside the crate cannot
    construct or forge it. No production bypass constructor exists.
  - Keep the token where the application configures its algorithms and pass `&token` to
    every `WsConnection::new` using those same inputs. `new` does not rerun these
    self-tests, but still performs ordinary per-connection checks and can fail.
  - The token proves that the documented contract checks ran successfully for those
    inputs and types; it does not prove cryptographic security.
- `validate_end_crypt_stuctor<TEnd>(key)` — default key, install, roundtrip bytes, and
  default-not-equal checks.
- `validate_noncer<TNoncer>(seed, nonce_len)` — consecutive nonce variation (rejects zero
  length and generator failures).
- `validate_crcser<Tcrcser>(seed, crc_len)` — deterministic output and payload
  sensitivity.
- `validate_randomer<Trander>(seed)` — both random methods vary over a short sample.
- `validate_thrasher<TThrasher, FuserLogicBuf>(seed)` — different user-field output for
  different counters (rejects construction/write failures).
- `validate_tricky_byte<TTricky, FuserLogicBuf>(seed, scheme)` — generated tricky bytes
  select a compatible topology for data/fback cases.
- `validate_encryption<Tenc, TEnd>(key, tag_len, nonce)` — roundtrip, changed ciphertext,
  tamper rejection (header, payload, tag, nonce/counter, wrong key), and error behavior.
- `validate_handshake<Thm, TEnd>()` — independent initiator/passive seeds; first step,
  synchronized terminal state, declared sizes, wrong-side send rejection, returned-length
  match, truncated/modified/replayed file rejection, equal non-empty final keys distinct
  from default, post-terminal `None`, and a 100,000-step bound.
- `validate_handshake_contract<Thm, TEnd>()` — legacy alias of
  `wis::deep::w1types::hand_maker_tester`; weaker identical-seed smoke test; see §2.15.

### 1.9 Macros available at crate root

- `checked_cast!(value => TargetType)` → `Result<TargetType, &'static str>` with a default
  error string; `checked_cast!(value => TargetType, err expr)` returns a custom error;
  `checked_cast!(value => TargetType, unwrap)` and `checked_cast!(value => TargetType,
  expect expr)` panic on failure.
- `math_safe!(a, b, add|sub|mul)` — checked integer arithmetic that panics on
  overflow/underflow. Intended for internal invariants/tests.
- `math_wrapp!(a, b, add|sub|mul)` — wrapping integer arithmetic.
- `impl_ws_connection! { ... }` — internal-style macro that adds inherent methods to
  `WsConnection` for the concrete generic parameters; normal applications call the methods
  and do not need to invoke the macro.

## 2. Deep API (`wis::deep`)

All modules below are public only under `wis::deep`; they are not top-level modules. The
table lists every public type/function and the primary responsibility. Use the generated
rustdoc for exact signatures.

### 2.1 `deep::murmur3`

- `murmurhash3_x64_128(key: &[u8], seed: u32) -> [u64; 2]` — MurmurHash3 x64 128-bit
  helper.

### 2.2 `deep::t0parsel`

- `Value` — `Float(f64)`, `Unsigned(u64)`, `String(String)`, `Bytes(Box<[u8]>)`,
  `Byte(u8)`, `Bool(bool)`.
- `Field { name: String, value: Value }`.
- `Codec` — `Codec::parse(input: &str) -> Result<Box<[Field]>, String>` and
  `Codec::serialize(fields: &[Field]) -> Result<String, String>`. Parses/serializes the
  `wis:` scalar format; duplicate field names are rejected, while empty `;` segments are
  ignored.

### 2.3 `deep::t0pology`

- Constants: `MAXIMAL_CRC_LEN = 32`, `MAXIMAL_TTL_LEN = 8`, `MAXIMAL_NONCE_LEN = 32`,
  `MAXIMAL_NUMS_USER_FIELDS`, `MAX_BUF_SIZE`.
- `PackFields`, `PackTopology` and all methods listed in §1.5. `PackTopology::new`
  validates field order, minimum sizes, and layout compatibility; `is_proto_equal`
  compares layout/field semantics.

### 2.4 `deep::t0grouper`

- `GroupTopology` and `PackTypeGroup`; all methods listed in §1.5. `get_from_u8` selects
  a variant for a tricky byte and `PackTypeGroup`; the `all_have_*` methods return
  `Option<(bool, usize)>` where `Some((true, len))` means every variant has the field,
  `Some((false, len))` indicates a mixed group, and `None` means no variant has it.

### 2.5 `deep::t1fields`

Low-level field and crypto helpers. All functions return `Result<_, WTypeErr>` unless
noted.

- `payload_sls_mut(pack, topology) -> &mut [u8]` and `payload_sls(pack, topology) ->
  &[u8]` — payload region views excluding the trailing tag.
- `set_payload(pack, payload, topology)`, `get_payload(pack, pre_created_vec, topology)`.
- `get_tricky_byte(pack, topology)`, `set_tricky_byte(pack, topology, tricky_byte)`.
- `set_get_head_crc(create_new_crc_summ, pack, topology, crcfn) -> bool` — validates or
  writes the header CRC; the CRC field is temporarily zeroed during calculation. When
  `create_new_crc_summ` is `false`, the stored value is compared and not overwritten; when
  `true`, the computed value is installed.
- `set_ttl(pack, topology, ttl, is_start_ttl)`, `get_ttl(pack, topology, ttl)`.
- `set_len(pack, topology, mtu)`, `get_len(pack, topology)`.
- `set_id_conn(pack, topology, id_conn, role)`, `get_id_conn(pack, topology)`.
- `set_id_sender_and_recv(pack, topology, ids)`, `get_id_sender_and_recv(pack, topology)`.
- `set_counter(pack, topology, counter, pack_type)`, `get_counter(pack, topology,
  frend_fback, frend_data)`.
- `set_user_field(pack, topology, counter, full_len, field_gen)`.
- `set_headbyte(pack, topology, head_byte)`, `get_headbyte(pack, topology)`.
- `crypt<Tencrer, Tnoncer, Tend>(pack, topology, enc_mode, enc_struct, countr,
  nonce_gener)` — in-place encryption/decryption; TTL and HeadCRC are zeroed before the
  AEAD call and restored afterward. The original bytes are not preserved on error.
- `pre_alloc(...)` — helper for preallocating send buffers; see rustdoc.

### 2.6 `deep::t1queues`

- `WSTcpLike<Tcrcser>` — stream-to-packet splitter:
  `new(mtu, scheme, crc_seed)`, `split_byte_stream_into_packages(data)`,
  `split_byte_stream_as_iter(data, on_packet)`. It buffers partial stream data and
  verifies configured length/CRC fields as packets become complete.
- `WSUdpLike<T>` — reorder/dedup queue: `new(sizecap)`, `insert(ctr, &item)`,
  `k_add(usize)`, `get_queue(Option<&mut Vec<(u64, T)>>)`, `how_items_in_me`,
  `free_space`, `capacity`, `is_empty`, test-only `test_get_state`, `last_ctr_get`,
  `get_largest_ctr`, `gap_in_queue`.
- `ElemMy<T, P>` — internal/public dictionary element type used by `WSWaitQueue` (fields
  are crate-private; exposed for type compatibility).
- `WSWaitQueue<T, P>` — unconfirmed-packet queue: `new(max_elems)`, `push(id, p_order,
  elem) -> Result<P, WisErr<...>>` (promotes priority to current maximum), `remove(id)`,
  `get_elements_to(limit, Option<&mut Vec<(u64, P, T)>>)`, `elems_in_me`, `is_empty`,
  `capacity`, `max_elem_id_and_p`, `min_elem_id_and_p`.
- `WSFbackQueue<P>` — acknowledgement batch queue: `P_SIZE`, `max_len_from_mtu(
  len_ctr_field, payload_mtu)`, `new(len_ctr_field, max_len, payload_mtu)`, `push`,
  `first_p_in_queue`, `free_space`, `payload_len_in_bytes`, `elems_in_me`, `capacity`,
  `is_empty`, test-only `test_get_state`, `get_ctrs_as_byte_pack_vec(current_time)`,
  `copy_ctrs_pack_to_slice(...)`, `clear()`, `split_byte_ctrs_pack_to_slice(...)`,
  `delete_ctrs_in_byte_pack_from_ws_wait_queue(...)`, `get_min_max_and_first_p()`.

### 2.7 `deep::t1dumb_srct`

- Deterministic test doubles: `DumpNonser`, `DumpTricker<FuserLogicBuf>`, `DumpCrcser`,
  `DumpThrasher<FuserLogicBuf>`, `DumpRandomer`, `DumpEnc`, `DumpEndCrypt`,
  `DumpHandMaker<T>`. Public helper methods include `DumpEnc::get_state`,
  `DumpTricker::set_byte`, `DumpThrasher::get_state`, etc., as visible in rustdoc.
- **Not production cryptography.** These fixtures are intentionally insecure and most
  trait methods panic when compiled outside `cfg(test)`. Tests that use them include the
  library's own test suites; applications must provide real implementations.

### 2.8 `deep::t3files_m`

- `WSFileSplitter` — one-file-at-a-time fragmentation/reassembly:
  `DEFAULT_MAX_RECV_FILE_SIZE = 10 * 1024 * 1024`,
  `new(Option<usize>)` (`None` selects the default limit; `Some(0)` is invalid),
  `write_new_rc_file(Rcc<Box<[u8]>>)`, `file_to_slices(&mut [u8])`,
  `slices_to_files(&[u8])`, `slices_to_files_as_iter(&[u8], on_file)`,
  `len_of_recv_file()`, `len_of_send_file()`, `i_have_some_recv()`,
  `i_have_some_send()`, `remaining_len_of_send_file()`,
  `remaining_len_of_recv_file()`.
- Outbound reads are transactional: `file_to_slices` advances a weak cursor; the caller
  commits after the transport accepts a real packet or aborts on fake/error. `Drain` is
  private; the connection owns the commit/abort protocol.
- Inbound reads are transactional too. Reassembly advances a tentative cursor and working
  body; `commit_recv` moves both into the committed state, while `abort_recv` discards the
  tentative suffix and restores the last committed cursor/body without cloning the file
  buffer. `slices_to_files` commits automatically; `slices_to_files_as_iter` is used by
  the connection, which commits after each accepted packet chunk. A second read before
  commit/abort is rejected. If a callback consumes completed-file bytes (for example with
  `mem::take`), rollback cannot restore a previously committed prefix; connection callers
  must treat callback/commit errors as terminal.

### 2.9 `deep::t4param`

- `RandConfig`, `NeedyParam` (maximum overheads, counter slice length, optional TTL slice
  length, `all_have_ttl` indicating whether every topology variant has a TTL field, and
  `all_have_len` indicating whether every topology variant has a `Len` field),
  `get_max_len_ctr_len_ttl_len_opt(scheme) -> Result<NeedyParam, String>` —
  scheme-derived limits used by `WsConnectParam::new`.
- `WsConnectParam`, `WsConnectParamBuilder` — all getters/setters in §1.4.
- Test-only `base_builder_pub(topo)` and `base_builder_pub_with_scheme(scheme)` (available
  only under `cfg(test)` in this crate) build a small deterministic test configuration.

### 2.10 `deep::t5conn_new`

- `Seeds`, `DATA_START_CTR`, `FBACK_START_CTR`, `WsConnection` — see §1.1.
- `add_two(num: &mut u64) -> Result<(), String>` — increments a counter with overflow
  detection; used by close/control counter handling.
- `WsConnection::new` accepts a `ValidatedAlgorithms` token and all inherent methods are
  implemented across `t5conn_new`, `t5connecta`, and `t5recv` via the internal method
  macro.

### 2.11 `deep::t5connecta`

- `WakeDeadline`, `WakeState`, `RecvOutcome`; re-exports `PayloadErr`, `SendKind`,
  `SendOutcome`, `SendResult` from internal `t5packets`.
- All outbound/inherent methods listed in §1.1: `send_data`, `send_resending`,
  `send_fback`, `next_wake_in`, `next_close_in`, `poll_close`, `kill`, `paste_file`,
  `check_paste_file`.

### 2.12 `deep::t5coon_d3_rand`

- `FakeMode` — see §1.4.
- `PayloadLengthPolicy` — explicit outbound length policy: `Exact` (fixed useful bytes, no
  padding), `VaryUseful` (file Data may vary its useful length, never pads), or
  `FixedUsefulWithPadding` (fixed useful bytes plus an optional random padding tail).
- `PayloadLengthDecision` — validated result with getters `useful_len()`, `final_len()`,
  `is_fake()`, and `needs_padding()`. Invariants: `useful_len <= final_len`; a real packet
  has padding exactly when `final_len > useful_len`; a fake packet has zero useful bytes
  and never sets the padding marker.
- `get_pack_len_and_is_fake(cp, fake_mode, policy, payload_len, overhead_len,
  rand_for_fake, rand_for_range) -> Result<PayloadLengthDecision, String>` — resolves one
  packet's payload layout from the free payload zone (`mtu - overhead_len`):
  - `length_trimming_range = None`: real packets keep their offered length exactly,
    padding is always zero, and fake packets have zero final length; this applies even
    when a `Randomer` exists only for `percent_fake_any_packets`.
  - `Exact`: fixed useful bytes, no padding.
  - `VaryUseful`: picks a useful length with the historical asymmetric formula
    (`range / 2` shrink, `rand % range` growth) evaluated against the free zone and
    capped to the offered useful bytes; final length equals that useful length, so file
    Data never pads or sets NEDT.
  - `FixedUsefulWithPadding`: keeps useful bytes exact and appends
    `rand % min(range, available_free)` trailing padding bytes; zero padding is allowed
    and means no NEDT marker. A zero-useful packet has no padding room and stays exact.
  - Fake modes: zero useful bytes; with a range, the entire payload area is an unmarked
    random filler of length `rand % min(range, free_zone)`. Fake filler never sets NEDT.
  - A useful length larger than the free payload zone is an error. Policies that select a
    random length or padding require `rand_for_range = Some(_)` when a range is set.

### 2.13 `deep::t5pack_flds`

- `get_all_pub_info_of_package<'a, Tcrc>(metal_id: u64, pack: &'a mut [u8], topology:
  &PackTopology, crc: Option<&mut Tcrc>, ttl: Option<(&Ttl, bool)>) ->
  Result<(Identified, usize, Option<u64>, Option<u8>, &'a mut [u8]), WTypeErr>` — raw
  unauthenticated public parser. Returns `(identified, len, ttl, tricky_byte, packet)`;
  `packet` is bounded to `len`. `crc = Some` requires a `HeadCRC` field (otherwise
  `CompileFieldsErr`); `ttl = Some((&ttl, edit))` is required when the topology has TTL and
  ignored otherwise. It does not authenticate the payload.
- `parse_packet_with_scheme(...)` — high-level topology-selecting wrapper described in
  §1.2.
- `MutCockSuck<Tnoncer, Tcrc, Trshr, FuserLogicBuf, Endcpt>` — mutable per-send generator
  state with optional `nonce_gener`, `user_field_gener`, `crc_gener`, `user_buf`, and
  `end_key`.
- `init_all_pack_to_send(...)` — low-level serializer for one outbound packet; writes
  header/tricky/user/TTL fields, encrypts the already-filled payload, and optionally writes
  header CRC. Normal callers use `WsConnection::send_*`.

### 2.14 `deep::t5recv`

- `PacketBytes<'pack>`, `ParsedPacket<'pack, 'topo>` — see §1.2.
- `recv_data` and `get_files` — inherent methods on `WsConnection` described in §1.1.
  `recv_data` treats all parsed metadata as untrusted candidates until authentication
  succeeds, reconstructs counters from committed peer state, validates control flags, and
  only then commits queues/files/counters/close state.
- `ParsedPacket::from_public_parse` — constructs a parsed record from the raw public
  parser tuple.

### 2.15 `deep::w1types`

All core types in §1.6, all algorithm traits in §1.7, and:

- `hand_maker_tester<Thm, T>() -> Result<(), String>` — legacy `HandMaker` smoke helper
  re-exported by `validation` as `validate_handshake_contract`; use
  `validation::validate_handshake` for stronger checks.
- `Identified`, `Ids`, `Ttl`, `AtomHandFile`, `HeadByteStruct`, `PackScheme`,
  `PackTypeGroup`, `PackAddedStatus`, `WSQueueState`, `Cryptlag`, `StatusDecrypt`,
  `WTypeErr`, `WisErr`, `MyRole`, `PackType`, `IntermediatePackets`, `ReplaceOnce`,
  `Rcc` (compatibility re-export; canonical definition in §2.18) — see §1.6.

### 2.16 `deep::w1utils`

Low-level checked utilities:

- `SafeBuffer` — fixed-size last-write buffer: `new`, `write`, `capacity`, `get`,
  `modify`, `get_mut`, `len`, `is_empty`, `clear`.
- `bytes_to_u64`, `u64_to_1_8bytes`, `add_u64_i64`.
- `extract_bits`, `insert_bits` — big-endian bit-field helpers.
- `pad_maker`, `pad_trim`, `pad_maker_vec`, `pad_trim_vec` — inversion-based padding.
- `len_byte_maximal_capacity_check`, `len_u64_as_bytes`.
- `split_by_lengths`, `split_by_positions` — mutable slice partitioning helpers.
- `f32_to_bytes_be`, `bytes_to_f32_be`.
- `check_probability(scaled_prob, random_val)`, `float_to_u32_scaled(val)`.
- `Ema` — exponential moving average (`new`, `next`, `get`; test-only `f_is_initialized`,
  `f_current_avg`, `f_alpha`).
- `fuck_coeff_of_rand_pack_trim(max_len, payload_len, rand_num, rand_range, no_trim)` —
  legacy-compatible random packet-length adjustment wrapper preserving the historical
  asymmetric `range / 2` plus `rand % range` formula; returns a length clamped to
  `[1, max_len]`. Normal send paths use `PayloadLengthPolicy` decisions instead.

### 2.17 `deep::wacross`

- Checked conversion/arithmetic macros are defined here and exported at the crate root:
  `checked_cast!`, `math_safe!`, `math_wrapp!`. See §1.9.

### 2.18 `deep::w1rcc`

Canonical definitions of the shared-ownership aliases; also re-exported at the crate root
and in `wis::prelude` (`Rcc`/`WsRc` always, `WsArc` where the target has atomic pointer
support):

- `WsRc<T> = std::rc::Rc<T>` — explicit non-atomic shared ownership.
- `WsArc<T> = std::sync::Arc<T>` — explicit atomic shared ownership; only available when
  `target_has_atomic = "ptr"`.
- `Rcc<T>` — compile-time selected alias: `WsRc<T>` with `--features rc`, otherwise
  `WsArc<T>` (default or `--features arc`). The two features are mutually exclusive, and
  `--features rc` is required on targets without atomic pointer support.

This is the only production module allowed to import raw `Arc`/`Rc`; use
`scripts/check_no_raw_arc_rc.sh` to audit production sources while exempting this module
and test sources.

## 3. Behavioral contracts and caveats

- **No I/O or runtime.** Wis never opens sockets, spawns threads, or schedules timers.
  The application pumps a synchronous loop using `next_wake_in(now)`, sends bytes returned
  to its transport callback, and feeds received packets into the receive path.
- **Authentication boundary.** Public parsing (including `parse_packet_with_scheme`) is
  not authentication. `WsConnection::recv_data` authenticates the packet before changing
  counters, queues, files, or close state. The head byte is inside the encrypted payload;
  TTL and head CRC are intentionally outside AEAD authentication. `EncWis` implementations
  must authenticate the non-encrypted header as associated data.
- **File limit fallback.** `WSFileSplitter::new(None)` and a connection whose
  `max_len_file` is `None` use the 10 MiB `DEFAULT_MAX_RECV_FILE_SIZE`; `Some(0)` is
  rejected. At most one outgoing file can be active, and completed incoming files are
  pulled only through `get_files()`.
- **Close protocol.** `kill()` is allowed only after `handshake_is_end()`; KILL and LAST
  are reliable fake-data control packets. `poll_close(now)` refreshes state and reports
  completion; `is_closed()` reflects the current close state. `next_close_in(now)`
  currently returns `WakeDeadline::None`; pending close traffic is observed through the
  regular send/resend schedule.
- **Test-only material.** `wis::deep::t1dumb_srct` and the test-only builder helpers
  compile/panic as test fixtures outside `cfg(test)` and must not be used in production.

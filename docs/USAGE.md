# Using Wis

This guide explains how an application integrates Wis and how the pieces fit together. It is a library integration guide, not a specification of a complete deployed protocol: the transport, cryptographic primitives, handshake contents, routing policy, and persistence are supplied by you.

The Rust snippets below are schematic integration examples (they are not compiled as crate doctests). Replace marker names such as `AppConnection`, `MyCrc`, and `Transport` with your implementations; use `cargo doc --no-deps --open` for exact generated signatures. Normal applications can import the high-level API from the crate root or `use wis::prelude::*;`; low-level modules are under `wis::deep::...`. See [API.md](API.md) for the complete public API inventory.

## 1. Add the crate

Wis is currently consumed as a source/path dependency (the package name is `wis`):

```toml
[dependencies]
wis = { path = "../wis" }
```

The crate uses Rust edition 2024, so use Rust 1.85 or newer. It is synchronous and does not start threads or sockets.

### Compile-time ownership selection (`Arc` vs `Rc`)

`Rcc<T>` is the shared-ownership handle used by file and connection-parameter APIs. Select its concrete pointer type when compiling:

- Default, or explicit `--features arc`: `Rcc<T>` is `WsArc<T>`, i.e. `std::sync::Arc<T>`.
- `--features rc`: `Rcc<T>` is `WsRc<T>`, i.e. `std::rc::Rc<T>`.

The `arc` and `rc` features are mutually exclusive. A target without atomic pointer support cannot compile `std::sync::Arc`; enable `rc` there. For a Cargo dependency, select the feature in the manifest:

```toml
[dependencies]
wis = { path = "../wis", features = ["rc"] }
```

The explicit aliases `WsArc<T>` and `WsRc<T>` and the selected `Rcc<T>` are available at the crate root, in `wis::prelude`, and in `wis::deep::w1rcc`; `WsArc` exists only on targets with atomic pointer support. Internal connection state always uses `WsRc`/`RefCell` and must stay on one thread/event loop even in the default `Arc` mode. Production code should use these aliases rather than raw `std::sync::Arc` or `std::rc::Rc`; raw pointer types are confined to `src/w1rcc.rs` and tests (checked by `scripts/check_no_raw_arc_rc.sh`).

## 2. Understand the integration boundary

Wis owns per-connection protocol state:

- packet layout and serialization/parsing;
- counter state and replay/ordering queues;
- file splitting and reassembly;
- fback, resend, and close scheduling;
- handshake file plumbing and key installation state.

Your application owns everything outside that boundary:

- obtaining and framing transport bytes (datagrams or a byte stream);
- choosing how packets are routed between nodes;
- implementing ciphers, authentication, RNG, CRC, tricky-byte selection, and handshake steps;
- writing received files / reading outgoing files;
- providing a monotonic clock value (`now: f32`) in **caller-defined relative units**;
- deciding when to close or drop a connection.

A typical application has a transport adapter plus a map from connection identity to a `WsConnection`, and runs a synchronous loop that moves bytes in both directions and calls the connection's scheduling methods.

## 3. Choose a packet scheme

### Single topology

A packet has this general layout:

```text
[public header fields] [head byte] [encrypted payload] [authentication tag]
```

Use `PackTopology::new` for one layout used by every packet:

```rust
use wis::{PackFields, PackScheme, PackTopology};

let topology = PackTopology::new(
    16, // authentication tag length expected by your EncWis implementation
    &[
        PackFields::Counter(4),
        PackFields::IdConnect(4),
        PackFields::HeadCRC(4),
        PackFields::TTL(4),
    ],
    false, // data_save: false for a channel that may corrupt packets; requires HeadCRC
    false, // tcp_mode: false for packet-oriented transports
)?;

let scheme = PackScheme::OnePack(topology);
```

Key rules enforced by `PackTopology::new`:

- `Counter` is mandatory; its length is 1–8 bytes.
- `IdSender` and `IdReceiver` must either both be present or both be absent, and have equal lengths (1–8 bytes).
- `IdConnect`, `Len`, and `TTL` are 1–8 bytes; `HeadCRC` is 1–32 bytes; `Nonce` is 1–32 bytes.
- `data_save = false` requires `HeadCRC` and is incompatible with `tcp_mode = true`.
- `tcp_mode = true` requires a `Len` field.
- `TrickyByte` is one byte and describes where the selector byte lives in the packet.
- Field order matters: it determines the wire layout.
- `mtu` in the connection parameters must be strictly larger than the scheme overhead so useful payload fits.

### Multiple topology variants

Use `GroupTopology` when different connections or packets use different layouts. Every variant in a group must have the same field lengths and the same tricky-byte position, and all variants must include `TrickyByte` when there is more than one topology.

```rust
use wis::{GroupTopology, PackFields, PackScheme, PackTypeGroup};

let group = GroupTopology::new(
    &[
        (
            vec![
                PackFields::TrickyByte,
                PackFields::Counter(4),
                PackFields::HeadCRC(4),
                PackFields::TTL(4),
            ]
            .into_boxed_slice(),
            PackTypeGroup::Any,
            0,
        ),
        (
            vec![
                PackFields::TrickyByte,
                PackFields::HeadCRC(4),
                PackFields::Counter(4),
                PackFields::TTL(4),
            ]
            .into_boxed_slice(),
            PackTypeGroup::Any,
            1,
        ),
    ],
    16,
    false,
    false,
)?;

let scheme = PackScheme::GroupPack(group);
```

Keep the variants compatible with your `TrickyBMaker` implementation: it selects the byte that `PackScheme::get_topol` / `GroupTopology::get_from_u8` uses to choose a topology. The high-level `parse_packet_with_scheme` wrapper performs topology selection before public parsing. If you call the raw `wis::deep::t5pack_flds::get_all_pub_info_of_package` function, select the topology first: for a `GroupPack`, read the byte at `group.tricky_position()` from the raw packet (or `0` when the group has no tricky position) and call `group.get_from_u8(byte, PackTypeGroup::Any)`; for `OnePack`, the one topology applies to every packet.

> The production `GroupTopology` API is deliberately validated and rejects incompatible field lengths or missing tricky-byte positions. The mesh256 test matrix constructs 255 variants and verifies that all are usable.
>
> **Mixed-TTL mesh warning:** if some topology variants lack a `TTL` field, packets using those variants have no TTL/hop-limit protection and may live forever or loop. You must ensure packet lifetime yourself (for example by another protocol mechanism), use only TTL-enabled variants, or enable `safe_mesh(true)`, which rejects any scheme where not every variant has a `TTL` field.

## 4. Implement the algorithms

Wis is generic over algorithm implementations. The main generic arguments of `WsConnection` are, in order:

1. `Tnoncer: Noncer`
2. `Tthrasher: Thrasher<FuserLogicBuf>`
3. `Tenc: EncWis<EndCpt>`
4. `Trander: Randomer`
5. `Tcrcser: Crcser`
6. `Thmaker: HandMaker<EndCpt>`
7. `Ttricker: TrickyBMaker<FuserLogicBuf>`
8. `FuserLogicBuf: Clone` — your own per-connection traffic-shaping state type (for example `()` if unused)
9. `EndCpt: EndCryptStuctor + Clone`

The traits are re-exported from the crate root and `wis::prelude`, and are also available as `wis::deep::w1types`:

| Trait | Purpose | Important contract |
| --- | --- | --- |
| `EndCryptStuctor` | Container for the session symmetric key. | `new()` represents an uninitialized key and must differ from every real session key. `get_symmetric_key_byte_vec()` returns the exact bytes passed to `EncWis::new`; both sides must finish with byte-for-byte equal, fresh session keys. The library calls only the getter on the terminal value; your `HandMaker` calls `new`/`set_symmetric_key_byte_vec`. |
| `EncWis<T>` | Per-packet encryption and authentication. | `encrypt`/`decrypt` must authenticate `non_enc_head` as AEAD associated data together with `enc_payload`; the head byte is included in the encrypted payload by `crypt_procress`. Only TTL and head CRC are intentionally outside authentication. `decrypt` maps damage to `StatusDecrypt::PackageDamaged` and successful authentication to `DecodedCorrectly`. The same `new(key, None)` constructor receives the bootstrap key and, later, the final handshake key. |
| `HandMaker<T>` | Defines and executes the handshake step machine. | It is a finite sequence of files: `next()` peeks size steps without advancing, while the first `next()` on `EndOfHandMake` returns the final key and consumes the terminal step. `send()`/`recv()` each consume exactly one step; the first step is initiator-owned, only the role named by a size step may send it, and both sides must expose the same logical sequence and produce equal final keys. The library drives all calls; the application must not call the trait methods directly. |
| `Noncer` | Generates per-packet nonce bytes. | It is constructed from `Seeds::nonce` when the topology has a `Nonce` field. Nonces must be unique as required by your cipher. |
| `Crcser` | Header CRC generator/checker. | Used when the topology has `HeadCRC`; must be deterministic for the configured seed. |
| `Randomer` | Random values for fake-packet and length-trimming decisions. | Required when `percent_fake_any_packets` or `length_trimming_range` is configured. Use a secure RNG in production. |
| `Thrasher<B>` | Fills `UserField`/trash content. | Required when the topology contains `UserField`; must write the requested bytes deterministically from its state/seed. |
| `TrickyBMaker<B>` | Selects the tricky byte for a `GroupPack`. | `new(seed, scheme)` and `get_tricky_byte(...)`; the returned byte must select a topology that matches the packet being sent. |

The crate contains `wis::deep::t1dumb_srct` implementations (`DumpNonser`, `DumpCrcser`, `DumpRandomer`, `DumpThrasher`, `DumpEndCrypt`, `DumpHandMaker`, etc.). They are **test fixtures** and intentionally insecure; most trait methods panic when compiled outside `cfg(test)`. Do not ship them in a real product.

The production connection gate is `ValidatedAlgorithms::validate(&param, &default_enc_key, &seeds)` (re-exported from the crate root, `wis::validation`, and `wis::prelude`). It runs `validate_handshake::<MyHandMaker, MyEndCrypt>()`, validates `Crcser` only when the scheme has `HeadCRC` (requiring `seeds.crc` in that case), validates `EncWis` for every unique `(tag_len, nonce)` variant using the real key and `Some(seeds.nonce)` or `None` (requiring `seeds.nonce` when a nonce variant exists), and validates `EndCryptStuctor`. It inspects every variant of `PackScheme`, including all present `GroupPack` variants. Only after all checks pass does it return an opaque, non-forgeable token bound to the exact parameters, seeds, key, and generic implementation types. `WsConnection::new` requires that token and does not rerun the self-tests. Keep the token in application configuration (for example an application-owned `OnceLock`) and reuse it for connections with those same inputs; the library does not use a global registry.

The individual `wis::validation` helpers remain available for targeted tests: `validate_handshake`, `validate_encryption`, `validate_noncer`, `validate_crcser`, `validate_randomer`, `validate_thrasher`, `validate_tricky_byte`, and `validate_end_crypt_stuctor`. `validate_handshake` checks the step machine with independent role seeds, declared file lengths, malformed/replayed file rejection, wrong-side calls, terminal key agreement, and typed `ValidationError`s; it requires the first step on both sides to be `InitiatorFileSize` with equal non-zero sizes. The legacy `validate_handshake_contract` (also `wis::deep::w1types::hand_maker_tester`) is a weaker smoke helper that uses identical seeds. Passing these tests is necessary but not sufficient for cryptographic security: they check the documented contract and common failures, not the strength of your algorithm. See [HANDSHAKE.md](HANDSHAKE.md) for the complete handshake contract and [API.md](API.md) for all validation helpers.

### Handshake implementation essentials

The handshake is not a separate wire protocol implemented by Wis. It is a finite sequence of opaque files carried through the normal reliable data stream under `default_enc_key`:

1. The sequence starts with `InitiatorFileSize`, may contain any number of initiator- and passive-owned size steps, and ends with one `EndOfHandMake`.
2. A handshake file is not a packet. It can be split across many data packets, retransmitted, and reordered; your `send()`/`recv()` see one complete file at a time.
3. `next()` must be a non-mutating peek for size steps. The terminal `EndOfHandMake` is the exception: the first call returns the final key and advances once; later calls return `None`.
4. `send()` must return the exact declared non-empty file bytes, advance one step, and reject peer-owned or terminal steps. The library checks the declared size for `> 0` and against the connection's file-size limit (`max_len_file`, with a 10 MiB splitter fallback when it is `None`); it does not compare the declared size to the bytes you return.
5. `recv()` must validate the exact file, role, order, length, transcript, and authenticity before advancing one step. The passive side's first `recv()` occurs before its first `next()` call, so initialize the maker at step zero.
6. The initiator's first file is queued during construction; the passive queues its first response only after receiving the initiator's file. The sender may install the new key immediately after its last handshake packet is accepted, before the peer has received it.
7. Handshake errors after a live connection has started are terminal, not recoverable packet drops. A malformed handshake file that decrypts successfully causes the connection to be aborted.

Your implementation owns key exchange, authentication, identities, replay protection, and transcript binding. Do not derive a session key from `default_enc_key` or `Seeds::handmaker` alone; use a proper authenticated exchange and bind roles, step labels, identities, and all handshake files into the transcript.

Define your connection type once in your application:

```rust
use wis::{EncWis, EndCryptStuctor, HandMaker, Noncer, Crcser, Randomer, Thrasher, TrickyBMaker, WsConnection};

// Replace these marker names with your implementations.
// type UserState = ();
//
// type AppConnection = WsConnection<
//     MyNoncer,
//     MyThrasher,
//     MyCipher,
//     MyRandomer,
//     MyCrc,
//     MyHandshake,
//     MyTricky,
//     UserState,
//     MySessionKey,
// >;
```

Every generic slot must be a valid type even if a particular feature is disabled by the chosen topology; only the implementations actually required by the configured scheme/options are constructed.

## 5. Build connection parameters

`WsConnectParamBuilder` is the recommended constructor. It validates the relationships between the topology, MTU, queue capacities, counter width, timing values, TTL, and optional random features.

```rust
use wis::{Ttl, WsConnectParamBuilder};

let ttl = Ttl::new(
    1024, // maximum TTL that fits the TTL field
    -1,   // decrement by one per hop
    16,   // initial TTL
    false, // false: invalid/overflow TTL produces an error; true: prune
)?;

let param = WsConnectParamBuilder::new(scheme)
    .mtu(1400)
    .max_ms_latency(500.0)
    .min_ms_latency(2.0)
    .start_ms_latency(50.0)
    .latency_increase_coefficient(0.2)
    .max_num_attempts_resend_package(40)
    .sleep_time_fback(20.0)
    .rto_noise_filtering(0.0)
    .maximum_length_udp_queue_packages(512)
    .maximum_length_fback_queue_packages(32)
    .maximum_length_queue_unconfirmed_packages(512)
    .instant_feedback_on_packet_loss(false)
    .max_len_file(Some(10 * 1024 * 1024))
    .intermediate_questionable_packages_queue(true)
    .safe_mesh(true)                // reject schemes where any variant lacks TTL
    .tcp_mode(false)                // true: reject schemes where any variant lacks Len
    .ttl_max_start_cost(ttl)
    .percent_fake_any_packets(None) // Some(0.1) means 10% fake traffic
    .length_trimming_range(None)    // Some(n) randomizes payload length/padding
    .build()?;
```

Notes that prevent common configuration mistakes:

- The `_ms_` time names are historical. **All time values and the `now` argument are in caller-defined relative units**, not necessarily milliseconds. Use the same units consistently (for example, seconds from `Instant::now()` or a virtual tick clock).
- `min_ms_latency <= start_ms_latency <= max_ms_latency`; all must be positive normal floats.
- `latency_increase_coefficient` is in `(0.0, 1.0]`.
- `sleep_time_fback` is `>= 0` and `<= max_ms_latency`.
- `rto_noise_filtering` is `>= 0` and `<= max_ms_latency / 2`.
- Queue constraints: `maximum_length_fback_queue_packages <= maximum_length_queue_unconfirmed_packages <= maximum_length_udp_queue_packages`; equality is accepted. All must be positive and fit within the topology's counter capacity. The fback queue must also fit in one fback packet at the configured MTU; `build()` returns an error if it is too large rather than silently reducing it. Start with conservative values and use the builder's validation errors to adjust them.
- Validation is structural/protocol only: it does not enforce a hard memory cap or reserve a memory budget. Connection construction preallocates buffers sized from `mtu` and the queue lengths (for example `vec![0; mtu]` and queue arrays), so choosing `mtu` and queue sizes for your target memory budget is the caller's responsibility; values that pass validation can still cause huge allocations, OOM, or process abort when a connection is constructed.
- `percent_fake_any_packets` accepts a fraction in `(0.0, 1.0]`, despite its name. Use `FakeMode::Random` when sending to honor it; `FakeMode::Real` / `FakeMode::Fake` force a behavior.
- `length_trimming_range` is 1..=mtu and requires a `Randomer` and `Seeds::random`. `None` disables all random length/padding behavior even when a random source exists for fake-packet probability. With `Some(n)`, file Data varies only its useful chunk length (never padding/NEDT); resend and real fback keep useful bytes exact and may add a random padding tail with NEDT set only when padding is non-zero; fake Data/fback/close packets carry zero useful bytes and may fill the payload area with unmarked random filler.
- `ttl_max_start_cost(ttl)` is required if and only if the scheme has at least one `TTL` field.
- `safe_mesh(true)` hard-requires every topology variant in the scheme to contain a `TTL` field; `build()` rejects schemes with mixed TTL/no-TTL variants or no TTL field at all. The default `safe_mesh(false)` preserves mixed-TTL acceptance. **If you build a mesh network and some topology variants lack a `TTL` field, you must ensure packets cannot live forever yourself:** those variants have no TTL/hop-limit protection, so packets may live forever or loop. Use only TTL-enabled variants or set `safe_mesh(true)` to reject any such scheme.
- `tcp_mode(true)` hard-requires every topology variant in the scheme to contain a `Len` field; `build()` rejects schemes with mixed Len/no-Len variants or no `Len` field at all. This network-wide setting defaults to `false` and is independent of `scheme.tcp_mode`. Use it when packets travel over a TCP/stream transport and need length-delimited framing; `false` imposes no `Len` requirement.
- `max_len_file` defaults to 10 MiB. `Some(0)` is rejected, and `None` does not disable the limit for a live connection: `WSFileSplitter::new(None)` applies the 10 MiB `DEFAULT_MAX_RECV_FILE_SIZE` fallback. Use a positive explicit limit for bounded memory.
- `intermediate_questionable_packages_queue(true)` keeps packets that failed authentication during an unfinished handshake so they can be retried after a key switch. It is useful on reordering links; it is optional.
- `WsConnectParam` is cheap to clone/share as a configuration object; each connection copies the parameter into an internal `Rcc` (compile-time selected `WsArc` or `WsRc`).

### Parsing configuration from a `wis:` string

High-level configuration types and functions are exported from the crate root (`wis::{ConnectionConfig, parse_connect_param, parse_connection_config, serialize_connection_config}`); their low-level definitions live in `wis::deep::t0config`, using the scalar codec in `wis::deep::t0parsel`. They build the production configuration objects from a `wis:` string:

```rust
use wis::{ConnectionConfig, parse_connect_param, parse_connection_config};

let config: ConnectionConfig = parse_connection_config(&wire_string)?;
let param = &config.connect_param;
let key_bytes = &config.default_enc_key;
let seeds = &config.seeds;

// Or build only WsConnectParam when keys and seeds come from elsewhere:
let param_only = parse_connect_param(&wire_string)?;
```

The parser does not accept identity values: `my_metall_id`, `my_s_r_id`, and `id_conn` are supplied separately when constructing `Identified`. `my_role` is also supplied separately. `default_enc_key` and every `Seeds` field use the codec's byte representation (`bb_<hex>`).

Supported keys are flat and indexed:

- `scheme.mode` — `one` or `group`
- `scheme.tag_len`, `scheme.data_save`, `scheme.tcp_mode`
- `scheme.one.fields` for a single topology
- `scheme.group.count`, `scheme.group.<i>.key`, `scheme.group.<i>.type` (`data`, `fback`, `any`), and `scheme.group.<i>.fields` for grouped topologies (up to 255 variants)
- required parameter keys: `param.maximum_length_udp_queue_packages`, `param.maximum_length_fback_queue_packages`, `param.maximum_length_queue_unconfirmed_packages`, `param.max_num_attempts_resend_package`
- optional parameter keys: `param.mtu`, `param.instant_feedback_on_packet_loss`, `param.max_ms_latency`, `param.min_ms_latency`, `param.start_ms_latency`, `param.latency_increase_coefficient`, `param.sleep_time_fback`, `param.rto_noise_filtering`, `param.max_len_file` (`default`, `none`, or a positive integer), `param.intermediate_questionable_packages_queue`, `param.safe_mesh`, `param.tcp_mode`, `param.percent_fake_any_packets`, `param.length_trimming_range`
- TTL keys (all four if any): `param.ttl.max`, `param.ttl.edit`, `param.ttl.start`, `param.ttl.forced_pruning`
- connection keys: `connection.default_enc_key` (required by `parse_connection_config`), `seeds.handmaker` (required by `parse_connection_config`), and optional `seeds.nonce`, `seeds.random`, `seeds.user_field`, `seeds.crc`, `seeds.tricky`

A field list is a comma-separated string such as `Counter:7,TrickyByte,HeadCRC:4,Len:2,UserField:8`. Supported tokens are `TrickyByte`, `Counter:<n>`, `IdSender:<n>`, `IdReceiver:<n>`, `IdConnect:<n>`, `Len:<n>`, `HeadCRC:<n>`, `TTL:<n>`, `Nonce:<n>`, and `UserField:<n>`. Field order is preserved, and repeated `UserField` tokens are preserved. Empty tokens, including leading, trailing, or consecutive commas, are rejected as syntax errors.

The parser only handles wire syntax, known key names, value shapes, field-list grammar, and required key presence. Protocol validation remains in `PackTopology::new`, `GroupTopology::new`, `Ttl::new`, and `WsConnectParamBuilder::build`. For example, the parser does not check whether a topology needs `Nonce` or whether a queue size fits the counter capacity; those errors still come from the production constructors.

`ConnectionConfig::to_wis()` and `serialize_connection_config()` export a canonical `wis:` string containing all effective parameter values and the parsed scheme layout. Importing that string recreates an equal `ConnectionConfig` and re-exporting it produces the same canonical string.

The `wis:` grammar itself is `wis:name@type_value;...` with scalar value encodings documented in [API.md](API.md) (`wis::deep::t0parsel`). For example, byte fields use `bb_<hex>` and field lists use tokens such as `Counter:7,TrickyByte,HeadCRC:4,Len:2,UserField:8`.

## 6. Build seeds and identity

`Seeds` supplies deterministic/secure startup material for the selected features:

```rust
use wis::Seeds;

let seeds = Seeds {
    nonce: Some(nonce_seed.into()),       // required if topology has Nonce
    random: Some(random_seed.into()),     // required if random features are enabled
    user_field: Some(user_seed.into()),   // required if topology has UserField
    crc: Some(crc_seed.into()),           // required if topology has HeadCRC
    handmaker: handshake_seed.into(),     // always required
    tricky: Some(tricky_seed.into()),     // required if scheme needs TrickyByte
};
```

Use independent, application-appropriate seeds; in production, derive them from secure random key material or a provisioned secret, and never reuse seeds accidentally across independent security domains.

`Identified` must agree with the fields present in the topology:

```rust
use wis::{Identified, Ids, MyRole};

let role = MyRole::Initiator;
let identified = Identified {
    my_metall_id: local_node_id, // local metadata; not transmitted as a packet field
    my_s_r_id: Some(Ids {
        id_sender: local_send_id,
        id_receiver: peer_recv_id,
    }),
    id_conn: Some((session_id, role)),
};
```

- If the topology has no `IdSender`/`IdReceiver`, set `my_s_r_id = None`. If it has them, set `Some(Ids { ... })` and ensure `id_sender != id_receiver`.
- If the topology has no `IdConnect`, set `id_conn = None`; otherwise set `Some((connection_id, role))`.
- `id_conn` carries both the connection identifier and the role (`Initiator`/`Passive`). Peer endpoints must use complementary roles.

## 7. Construct a connection

```rust
use wis::{MyRole, ValidatedAlgorithms, WsConnection};

// One-time validation for these exact parameters, bootstrap key, seeds, and algorithm types.
let validated = ValidatedAlgorithms::<
    MyHandshake<MyEndCrypt>,
    MyCrc,
    MyCipher,
    MyEndCrypt,
>::validate(&param, &default_enc_key, &seeds)?;

// Reuse &validated for every connection with the same validated inputs.
let mut conn = AppConnection::new(&validated, MyRole::Initiator, &identified)?;
```

`ValidatedAlgorithms::validate` must succeed before a connection can be constructed. It checks `HandMaker`, `Crcser` when the scheme has CRC, `EncWis` for every scheme variant with the actual key/tag/nonce configuration, and `EndCryptStuctor`; missing required `seeds.crc` or `seeds.nonce` is an error. The token stores borrows to the exact parameters, seeds, and key and binds the algorithm types; safe code outside the crate cannot forge it. A single token can be reused for multiple connections (including different roles and `Identified` values). `WsConnection::new` reads the parameters, key, and seeds from the token and does not rerun these self-tests, though it still performs per-connection scheme/identity/seed construction checks and can fail. The library does not keep a global validation cache; store the token wherever your application manages configuration.

Construction returns `WisErr<String, String>`:

- `WisErr::Warning` is recoverable within the library's larger algorithms, but construction normally returns `Critical` for non-recoverable configuration errors.
- `WisErr::Critical` means construction failed; do not use a partially built connection.

The initiator starts with its initial handshake file queued internally. Both sides must pump the connection through `send_data`/`send_fback`/`send_resending` and incoming `recv_data` until `conn.handshake_is_end()` becomes true. Handshake files are consumed internally and are never returned by `get_files()`. Before key installation, application data files are rejected by `paste_file`, and `kill()` is rejected. During the handshake, `default_enc_key` is used; when the connection reaches `EndOfHandMake`, it calls `get_symmetric_key_byte_vec()` on your `EndCryptStuctor`, constructs the new cipher with `EncWis::new(key_bytes, None)`, and installs it once. The two sides may install the key at different times. See [HANDSHAKE.md](HANDSHAKE.md) for the full state-machine contract and exact call order.

## 8. Transport adapter and main loop

Wis does not know your transport. A practical adapter has one `send` function per connection that copies packet bytes into the transport immediately, and a receive path that hands a complete packet buffer to the parser.

### Transport callback contract

The callbacks passed to `send_data`, `send_fback`, and `send_resending`:

- receive exactly the valid slice (usually `&bytes[..]`), not a full MTU buffer;
- are called synchronously, at most once per built packet;
- **must copy or consume the bytes before returning** — the connection reuses its internal send buffer;
- **must not borrow the connection or call back into it**;
- return `Err(String)` if the transport rejects the packet; on a pre-transport error the connection preserves its file progress/counters as documented in the method help. A failure after the callback returned `Ok` can be terminal for the connection.

### Receive path

For a packet received from the transport:

```rust
use wis::prelude::*;

fn receive_one(
    conn: &mut AppConnection,
    bytes: &mut [u8],
    scheme: &PackScheme,
    ttl: Option<&Ttl>,
    crc_seed: &[u8],
    local_metall_id: u64,
    now: f32,
) -> Result<(), WTypeErr> {
    // `parse_packet_with_scheme` selects OnePack or GroupPack topology and reads
    // the group's tricky byte. Pass a CRC generator only when the selected
    // topology has HeadCRC. For a mixed group (some variants have CRC, some do
    // not), select the topology and call
    // `wis::deep::t5pack_flds::get_all_pub_info_of_package` directly.
    let mut crc = MyCrc::new(crc_seed).map_err(WTypeErr::WorkTimeErr)?;
    let scheme_has_crc = match scheme {
        PackScheme::OnePack(topology) => topology.head_crc_slice().is_some(),
        PackScheme::GroupPack(group) => {
            matches!(group.all_have_crc_field(), Some((true, _)))
        },
    };
    let crc_arg = if scheme_has_crc { Some(&mut crc) } else { None };

    // If the topology has a TTL field, `Some((&ttl, true))` edits it once.
    // Omitting TTL for such a topology returns CompileFieldsErr; it is ignored
    // by topologies without TTL.
    let ttl_arg = ttl.map(|value| (value, true));

    let parsed = parse_packet_with_scheme(
        local_metall_id,
        bytes,
        scheme,
        crc_arg,
        ttl_arg,
        now,
    )?;

    // Route `parsed.identified` to this connection before calling recv_data.
    // recv_data authenticates the packet before committing state.
    match conn.recv_data(parsed) {
        Ok(_outcome) => {
            // Completed files are pulled separately and in stream order.
            for file in conn.get_files() {
                // Handle the reassembled file bytes.
                let _ = file;
            }
            Ok(())
        },
        Err(WTypeErr::PackageDamaged(_reason)) => {
            // Normal drop path for damaged, forged, duplicated-after-expiry, or
            // foreign packets. Do not advance application state.
            Ok(())
        },
        Err(other) => Err(other), // treat as terminal for this connection
    }
}
```

Important details:

- `parse_packet_with_scheme` selects the topology from the packet scheme and calls the raw `wis::deep::t5pack_flds::get_all_pub_info_of_package` parser. The raw parser checks `HeadCRC` only when given a CRC generator, bounds the packet by the parsed length, reads IDs/TTL/tricky byte, and edits TTL when the boolean flag is `true`. It does **not** authenticate the payload, and its returned fields are candidates until `recv_data` succeeds.
- Supplying `Some(&mut crc)` when the selected topology has no `HeadCRC` returns `CompileFieldsErr`; supply `None` for no-CRC topologies. If the topology contains `TTL`, pass `Some((&ttl, true))`; omitting it returns `CompileFieldsErr`. If the topology has no TTL, pass `None` (the argument is ignored). A TTL error (`PackageDamaged` with `"TTL pack is 0"` in current behavior) is an expiration/drop, not an application failure.
- `recv_data` reconstructs the full counter and packet kind from the compact public counter and committed peer counters; the caller must not pass those explicitly. It checks authentication first, then performs ordering/deduplication, acknowledgement scheduling, file reassembly, handshake progression, and close state transitions.
- `recv_data` may complete files during handshake key retries or deferred-packet replay. Always call `get_files()` after receiving/pumping; do not expect `recv_data` to return file bytes directly.
- A packet rejected with `WTypeErr::PackageDamaged` is normally dropped. On a damaged/corrupted packet, never allow public fields or counters to affect your routing/business state before authentication.
- For a stream transport (TCP-like), set `tcp_mode = true` and include a `Len` field. Feed the continuous byte stream to `WSTcpLike` and pass each complete packet it yields to the receive path.

### Send and scheduler loop

`next_wake_in(now)` is the single scheduling snapshot for a connection. It returns `WakeState { send, fback, resend, close }`, where the deadlines are relative to `now` in your time units:

- `send == true`: call `send_data` (it may send file data, fake data, or close control);
- `fback` is `WakeDeadline::Overdue` or `Some(remaining <= 0.0)`: call `send_fback`;
- `resend` is due: call `send_resending`;
- `poll_close(now)` updates close state and reports `is_closed()`.

A scheduler iteration looks like this:

```rust
use wis::{FakeMode, Rcc, WakeDeadline};

fn pump(conn: &mut AppConnection, now: f32, transport: &mut impl Transport) -> Result<(), String> {
    // Queue a new file only after the handshake and only when the splitter is free.
    if conn.handshake_is_end() && conn.check_paste_file() && have_pending_file() {
        let bytes: Box<[u8]> = next_file_bytes().into_boxed_slice();
        conn.paste_file(Rcc::new(bytes)).map_err(|e| format!("paste_file: {e:?}"))?;
    }

    let wake = conn.next_wake_in(now);

    if wake.send {
        conn.send_data(FakeMode::Real, |packet| transport.send(packet), now)
            .map_err(|e| format!("send_data: {e:?}"))?;
    }

    if is_due(wake.fback) {
        conn.send_fback(FakeMode::Real, |packet| transport.send(packet), now)
            .map_err(|e| format!("send_fback: {e:?}"))?;
    }

    if is_due(wake.resend) {
        conn.send_resending(|packet| transport.send(packet), now)
            .map_err(|e| format!("send_resending: {e:?}"))?;
    }

    conn.poll_close(now);
    for file in conn.get_files() {
        deliver_received_file(file);
    }
    Ok(())
}

fn is_due(deadline: WakeDeadline) -> bool {
    matches!(deadline, WakeDeadline::Overdue)
        || matches!(deadline, WakeDeadline::Some(remaining) if remaining <= 0.0)
}
```

The scheduling loop is intentionally caller-driven:

- `send_data` builds and sends **one** packet per call. Its returned `SendResult` (`Nothing`, `FakeSent`, `RealSent`) reports what happened; do not use `reported_next_resend_at` as a substitute for `next_wake_in`.
- Call `send_fback` when `wake.fback` is due even if no new data is being sent; delayed acknowledgements are what let the peer free its retransmission queue.
- `send_resending` retransmits all packets whose effective resend deadline has passed and respects the configured attempt/RTO behavior.
- `FakeMode::Random` honors the configured fake-packet probability; use `FakeMode::Real` when your application intentionally disables fake traffic, and reserve `FakeMode::Fake` for controlled policies/tests.
- The receive path and the pump path should run in the same single-threaded owner (event loop or dedicated thread) or in a sequence protected by application-level ownership. A `WsConnection` is not a multi-thread shared object.
- `now` must be monotonic and consistent in units; avoid mixing virtual ticks with wall-clock seconds.

## 9. Multiple connections and identity routing

A node may have many simultaneous peers and logical connections. Give each one a distinct `Identified`/`id_conn`/sender-receiver identity and keep an application map keyed, for example, by:

```text
(id_connect, local_role, peer_send_id, local_receive_id)
```

When a packet arrives, public parse gives you `Identified`. Look up the matching connection by `id_conn` and roles, then call `recv_data` only on that connection. Never deliver one packet to two connections or infer a connection from only a raw counter/byte position.

In the mesh256 harness, a node matches incoming packets using `id_connect`, complementary `MyRole`, `id_receiver`, and `id_sender`; the destination node is the only node that calls `recv_data`. You can use the same routing discipline in your own node.

## 10. Relay / multi-hop forwarding pattern

Relay nodes do not need (and should not create) a `WsConnection` just to forward a packet. The production relay pattern uses the low-level `wis::deep::t5pack_flds::get_all_pub_info_of_package` (and `wis::deep::t1fields::set_get_head_crc` to repair the header):

1. Select the topology from the packet scheme (as in the receive path; `parse_packet_with_scheme` can do this for you only if you want to parse and edit TTL in one call, but a relay normally needs the raw mutable packet for forwarding).
2. Call `get_all_pub_info_of_package` with your node's local ID, a `Crcser` when the topology has `HeadCRC`, and `Some((&ttl, true))` when the topology has `TTL`. Pass `None` for CRC when there is no `HeadCRC`; passing `Some` returns `CompileFieldsErr`.
3. Inspect the returned `Identified` fields (`my_s_r_id`, `id_conn`) and decide whether this node is the destination or a relay.
4. If forwarding:
   - require a valid non-zero TTL after decrement;
   - if TTL is exhausted, drop the packet as TTL-expired;
   - if you modified the TTL and the topology has `HeadCRC`, recompute/repair the header CRC. Public parse checks the incoming CRC; changing TTL afterwards requires `set_get_head_crc(true, &mut packet, &topology, |data, out| crc.gen_crc(data, out))` (or equivalent use of production field APIs) so the next node accepts the header. TTL and head CRC are intentionally outside AEAD authentication;
   - forward the packet bytes unchanged apart from permitted header/TTL edits. Do not decrypt or feed relay traffic into `recv_data`.
5. At the destination, perform the normal high-level `parse_packet_with_scheme` (or raw public parse) and call `recv_data` on the matching connection.

The mesh256 suite uses exactly this public parse/TTL/forward split and verifies that every intermediate hop decrements TTL once. Keep one decrement per node per packet and never apply a TTL edit at both source and destination inadvertently.

## 11. Files, TTL, CRC, and fake traffic

### Files

- Outgoing: `paste_file(Rcc<Box<[u8]>>)` requires a completed handshake, a live connection, and no active outgoing file. `Rcc` is compile-time selected as described in [Compile-time ownership selection](#compile-time-ownership-selection-arc-vs-rc): default/`--features arc` uses `Arc`, `--features rc` uses `Rc`. The file is split into connection payloads as `send_data` is pumped. `check_paste_file()` tells you when a new file can be queued. `max_len_file` caps file size; when it is `None`, the splitter still uses the 10 MiB `DEFAULT_MAX_RECV_FILE_SIZE` fallback.
- Incoming: completed files are queued internally and returned in stream order by `get_files()` as `Vec<Vec<u8>>`. They are never returned from `send_*`/`recv_data`; call `get_files()` after receive/pump work.
- The file splitter handles one active outgoing and one active incoming file per connection at a time.

### TTL

- Add `PackFields::TTL(n)` and pass `Ttl::new(max, edit, start, forced_pruning)` to `WsConnectParamBuilder::ttl_max_start_cost`.
- `edit` is normally negative (for example `-1`) for hop decrement. TTL width and max must fit the selected field size.
- Public parse applies one TTL edit per call. Relays must check the decremented value before forwarding and drop expired packets.
- For mesh networks, set `safe_mesh(true)` to require a `TTL` field in every topology variant. With the default `safe_mesh(false)`, schemes where only some variants have `TTL` are still accepted if `ttl_max_start_cost` is set; variants without `TTL` have no hop-lifetime protection and packets may live forever or loop, so the caller must ensure packet lifetime or restrict traffic to TTL-enabled variants.

### HeadCRC

- Use `HeadCRC(n)` when the transport can flip/damage header bytes before authentication or when required by `data_save = false`.
- A `Crcser` and `Seeds::crc` are required when the topology uses `HeadCRC`.
- Public parse verifies CRC if supplied a CRC generator. Repair CRC after modifying fields outside payload encryption, especially TTL on relay hops.

### Fake traffic, padding, and user fields

- `percent_fake_any_packets(Some(f))` with `FakeMode::Random` can emit fake data/fback packets with probability `f` (0 < f <= 1).
- Fake data, fake fback, and KILL/LAST close packets carry zero useful bytes and never invoke payload sources. With `length_trimming_range(Some(n))`, their payload area may be filled with `rand % min(n, free_payload_zone)` unmarked random bytes; NEDT stays clear. Without a range, fake payload area is empty even if a `Randomer` is configured for fake probability.
- `length_trimming_range(Some(n))` enables random payload lengths/padding and needs `Seeds::random` and a `Randomer`. File Data never adds padding or NEDT: it selects a useful chunk length with the historical asymmetric formula (`n / 2` shrink, `rand % n` growth), capped to `min(remaining_file, free_payload_zone)`, and the receiver reassembles the exact file bytes. Resend and real fback keep their useful bytes exact and may append a padding tail of `rand % min(n, available_free)` bytes; NEDT is set only when padding is non-zero, and the receiver trims it before parsing. Zero padding is valid, and a zero-useful fixed packet has no padding room. `length_trimming_range(None)` disables all of this even when a `Randomer` exists for fake packets: Data takes the maximum fit, resend/real fback are exact, and fake payload is empty.
- `UserField(n)` insert non-encrypted trash/user bytes filled by `Thrasher`; useful for traffic mimicry, but not confidential data.
- `GroupPack` + `TrickyByte` + `TrickyBMaker` vary packet layouts. All variants in a group must have compatible field lengths and a common tricky position, and both peers/relays must be able to choose the topology from the packet byte.

## 12. Close lifecycle

Close is an orderly, reliable protocol exchange, not an immediate drop:

1. After the handshake is complete and you have no more application files to send, call `conn.kill()`. It is idempotent, but rejected before the handshake; it prevents new `paste_file` calls.
2. Continue pumping the connection. KILL and LAST are sent through the reliable data path (`send_data` when `wake.send` indicates control is ready, plus `send_resending` for retries) and are acknowledged through fback/close processing.
3. Continue receiving packets and calling `send_fback`/`poll_close(now)` until `conn.is_closed()` is true. Close state getters such as `local_close_requested`, `peer_kill_received`, `is_closed`, `final_close_sent`, and `final_close_received` are available for diagnostics.
4. Do not drop a connection merely because local file transfer finished: the peer may still need retransmissions or close acknowledgement. Conversely, if a terminal `WorkTimeErr` occurs, stop using that connection and drop it; do not attempt to replay a packet whose bytes were already accepted by the transport.

## 13. Error handling summary

- `WTypeErr::PackageDamaged(String)`: normally a recoverable drop. Common causes are corrupted/forged packets, failed header CRC/auth, expired TTL (`"TTL pack is 0"`), or a packet whose public format does not match the configured scheme. Drop the packet without advancing application state.
- `WTypeErr::LenSizeErr` / `CompileFieldsErr`: malformed length or field/topology/identity configuration mismatch. Validate configuration and packet bounds before continuing; a malformed packet should be dropped, while a configuration error should be fixed at construction.
- `WTypeErr::WorkTimeErr`: state/queue/invariant or post-transport failure. Treat it as terminal for that connection unless the specific method documentation says otherwise; drop the connection.
- `WisErr::Warning` / `WisErr::Critical`: construction and lower-level queue/operation results. `Critical` requires discarding the relevant object/connection; never continue with partially initialized state.

## 14. Deployment checklist

Before shipping an integration:

- [ ] Production implementations of every required trait exist; no `wis::deep::t1dumb_srct` dumps are used.
- [ ] `ValidatedAlgorithms::validate` succeeds for your production `HandMaker`, `Crcser`, `EncWis`, and `EndCryptStuctor` types and configuration, and the same token is reused for connections.
- [ ] `EncWis` authenticates AAD/header and payload and rejects tampering; `wis::validation::validate_encryption` passes, handshake keys are equal on both sides, and `wis::validation::validate_handshake` (plus your own protocol vectors) passes. Remember that these self-tests verify contracts and common failures, not cryptographic strength.
- [ ] Packet scheme, `HeadCRC`, `TTL`, `IdConnect`, sender/receiver IDs, and tricky-byte variants match on all peers and relays.
- [ ] MTU, queue sizes, counter width, RTO/timing units, file size limit, and TTL values are validated by the builder on your target configuration.
- [ ] The transport callback copies bytes synchronously and never re-enters the connection.
- [ ] Public parsing is used for routing only; no state is committed from unauthenticated fields.
- [ ] Relay nodes decrement TTL once per hop and repair `HeadCRC` after permitted header changes.
- [ ] Every connection has one owner; `get_files()` is drained in stream order; close is pumped to `is_closed()`.
- [ ] You have real-transport integration/soak tests, not only the deterministic virtual-network tests.

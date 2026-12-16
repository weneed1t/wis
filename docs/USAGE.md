# Using Wis

This guide explains how an application integrates Wis and how the pieces fit together. It is a library integration guide, not a specification of a complete deployed protocol: the transport, cryptographic primitives, handshake contents, routing policy, and persistence are supplied by you.

The Rust snippets below are schematic integration examples (they are not compiled as crate doctests). Replace marker names such as `AppConnection`, `MyCrc`, and `Transport` with your implementations; use `cargo doc --no-deps --open` for exact generated signatures.

## 1. Add the crate

Wis is currently consumed as a source/path dependency (the package name is `wis`):

```toml
[dependencies]
wis = { path = "../wis" }
```

The crate uses Rust edition 2024, so use Rust 1.85 or newer. It is synchronous and does not start threads or sockets.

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
use wis::t0pology::{PackFields, PackTopology};
use wis::w1types::PackScheme;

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
use wis::t0grouper::GroupTopology;
use wis::t0pology::PackFields;
use wis::w1types::{PackScheme, PackTypeGroup};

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

Keep the variants compatible with your `TrickyBMaker` implementation: it selects the byte that `GroupTopology::get_from_u8` uses to choose a topology. On receive, select the topology before public parsing. For a `GroupPack`, read the byte at `group.tricky_position()` from the raw packet and call `group.get_from_u8(byte, PackTypeGroup::Any)`. For `OnePack`, the one topology applies to every packet.

> The production `GroupTopology` API is deliberately validated and rejects incompatible field lengths or missing tricky-byte positions. The mesh256 test matrix constructs 255 variants and verifies that all are usable.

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

The traits are in `wis::w1types`:

| Trait | Purpose | Important contract |
| --- | --- | --- |
| `EndCryptStuctor` | Container for the session symmetric key. | Both sides must finish with byte-for-byte equal keys. It must support clone and key installation (`new`, `set_symmetric_key_byte_vec`, `get_symmetric_key_byte_vec`). |
| `EncWis<T>` | Per-packet encryption and authentication. | `encrypt`/`decrypt` must authenticate `non_enc_head` as AEAD associated data together with `enc_payload`; the head byte is included in the encrypted payload by `crypt_procress`. Only TTL and head CRC are intentionally outside authentication. `decrypt` maps damage to `StatusDecrypt::PackageDamaged` and successful authentication to `DecodedCorrectly`. |
| `HandMaker<T>` | Produces and consumes handshake files. | `next()` peeks the current step and must not advance except for the terminal step; `send()`/`recv()` consume the step and advance. Both roles must follow the same sequence, beginning with `InitiatorFileSize`, and finish with equal `EndOfHandMake` keys. |
| `Noncer` | Generates per-packet nonce bytes. | It is constructed from `Seeds::nonce` when the topology has a `Nonce` field. Nonces must be unique as required by your cipher. |
| `Crcser` | Header CRC generator/checker. | Used when the topology has `HeadCRC`; must be deterministic for the configured seed. |
| `Randomer` | Random values for fake-packet and length-trimming decisions. | Required when `percent_fake_any_packets` or `length_trimming_range` is configured. Use a secure RNG in production. |
| `Thrasher<B>` | Fills `UserField`/trash content. | Required when the topology contains `UserField`; must write the requested bytes deterministically from its state/seed. |
| `TrickyBMaker<B>` | Selects the tricky byte for a `GroupPack`. | `new(seed, scheme)` and `get_tricky_byte(...)`; the returned byte must select a topology that matches the packet being sent. |

The crate contains `wis::t1dumb_srct` implementations (`DumpNonser`, `DumpCrcser`, `DumpRandomer`, `DumpThrasher`, `DumpEndCrypt`, etc.). They are **test fixtures** and intentionally insecure. Do not ship them in a real product.

For handshake implementations, the public helper `wis::w1types::hand_maker_tester::<MyHandMaker, MyEndCrypt>()` checks the `HandMaker` contract in your own tests: step peeking, role ordering, terminal alignment, and equal final keys.

Define your connection type once in your application:

```rust
use wis::t5conn_new::WsConnection;
use wis::w1types::{EncWis, EndCryptStuctor, HandMaker, Noncer, Crcser, Randomer, Thrasher, TrickyBMaker};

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
use wis::t4param::WsConnectParamBuilder;
use wis::w1types::Ttl;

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
    .ttl_max_start_cost(ttl)
    .percent_fake_any_packets(None) // Some(0.1) means 10% fake traffic
    .length_trimming_range(None)    // Some(n) randomizes payload length
    .build()?;
```

Notes that prevent common configuration mistakes:

- The `_ms_` time names are historical. **All time values and the `now` argument are in caller-defined relative units**, not necessarily milliseconds. Use the same units consistently (for example, seconds from `Instant::now()` or a virtual tick clock).
- `min_ms_latency <= start_ms_latency <= max_ms_latency`; all must be positive normal floats.
- `latency_increase_coefficient` is in `(0.0, 1.0]`.
- `sleep_time_fback` is `>= 0` and `<= max_ms_latency`.
- `rto_noise_filtering` is `>= 0` and `<= max_ms_latency / 2`.
- Queue constraints: `maximum_length_fback_queue_packages < maximum_length_queue_unconfirmed_packages <= maximum_length_udp_queue_packages`; all must be positive and fit within the topology's counter capacity. The fback queue must also fit in one fback packet at the configured MTU. Start with conservative values and use the builder's validation errors to adjust them.
- `percent_fake_any_packets` accepts a fraction in `(0.0, 1.0]`, despite its name. Use `FakeMode::Random` when sending to honor it; `FakeMode::Real` / `FakeMode::Fake` force a behavior.
- `length_trimming_range` is 1..=mtu and requires a `Randomer` and `Seeds::random`.
- `ttl_max_start_cost(ttl)` is required if and only if the topology has a `TTL` field.
- `max_len_file` has a 10 MiB default/fallback in the splitter; use a positive explicit limit for bounded memory.
- `intermediate_questionable_packages_queue(true)` keeps packets that failed authentication during an unfinished handshake so they can be retried after a key switch. It is useful on reordering links; it is optional.
- `WsConnectParam` is cheap to clone/share as a configuration object; each connection copies the parameter into an internal `Rc`.

## 6. Build seeds and identity

`Seeds` supplies deterministic/secure startup material for the selected features:

```rust
use wis::t5conn_new::Seeds;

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
use wis::w1types::{Identified, Ids, MyRole};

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
use wis::t5conn_new::WsConnection;
use wis::w1types::MyRole;

let mut conn = AppConnection::new(
    &param,
    &default_enc_key, // bootstrap key used before handshake key installation
    MyRole::Initiator,
    &seeds,
    &identified,
)?;
```

Construction validates the scheme/identity/seed consistency and returns `WisErr<String, String>`:

- `WisErr::Warning` is recoverable within the library's larger algorithms, but construction normally returns `Critical` for non-recoverable configuration errors.
- `WisErr::Critical` means construction failed; do not use a partially built connection.

The initiator starts with its initial handshake file queued internally. Both sides must pump the connection through `send_data`/`send_fback`/`send_resending` and incoming `recv_data`/`get_files` until `conn.handshake_is_end()` becomes true. Before that point, data files are rejected by `paste_file`, and `kill()` is rejected. During the handshake, `default_enc_key` is used; after the final handshake step, the key container installs the symmetric key produced by your `HandMaker` and `EndCryptStuctor`.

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
use wis::t1fields;
use wis::t5pack_flds::get_all_pub_info_of_package;
use wis::t5recv::ParsedPacket;

fn receive_one(
    conn: &mut AppConnection,
    bytes: &mut [u8],
    scheme: &wis::w1types::PackScheme,
    ttl: Option<&wis::w1types::Ttl>,
    crc_seed: &[u8],
    local_metall_id: u64,
    now: f32,
) -> Result<(), wis::w1types::WTypeErr> {
    use wis::w1types::{WTypeErr, Crcser};

    // 1. Select a topology before parsing.
    let topology = match scheme {
        wis::w1types::PackScheme::OnePack(t) => t,
        wis::w1types::PackScheme::GroupPack(group) => {
            let pos = group.tricky_position().ok_or_else(|| {
                WTypeErr::CompileFieldsErr("GroupPack has no tricky_byte".into())
            })?;
            let tricky = *bytes.get(pos).ok_or_else(|| {
                WTypeErr::PackageDamaged("packet shorter than tricky position".into())
            })?;
            group
                .get_from_u8(tricky, wis::w1types::PackTypeGroup::Any)
                .ok_or_else(|| WTypeErr::PackageDamaged("unknown tricky byte".into()))?
        },
    };

    // 2. Public parse: untrusted metadata, head CRC check, TTL update, length bound.
    let mut crc = MyCrc::new(crc_seed).map_err(WTypeErr::WorkTimeErr)?;
    let crc_arg = if topology.head_crc_slice().is_some() {
        Some(&mut crc)
    } else {
        None
    };
    let ttl_arg = ttl.map(|value| (value, true)); // true: decrement/edit TTL once

    let (identified, len, ttl_value, tricky_byte, pack) =
        get_all_pub_info_of_package(local_metall_id, bytes, topology, crc_arg, ttl_arg)?;

    // 3. Hand the parsed packet to the connection. recv_data authenticates it
    // before committing any counter, file, or close state.
    let parsed = ParsedPacket::from_public_parse(
        (identified, len, ttl_value, tricky_byte, pack),
        topology,
        now,
    );

    match conn.recv_data(parsed) {
        Ok(_outcome) => {
            // Completed files are pulled separately and in stream order.
            for file in conn.get_files() {
                // Handle the reassembled file bytes.
                let _ = file;
            }
            Ok(())
        },
        Err(wis::w1types::WTypeErr::PackageDamaged(_reason)) => {
            // Normal drop path for damaged, forged, duplicated-after-expiry, or
            // foreign packets. Do not advance application state.
            Ok(())
        },
        Err(other) => Err(other), // treat as terminal for this connection
    }
}
```

Important details:

- `get_all_pub_info_of_package` checks `HeadCRC` if a CRC generator is supplied, bounds the packet by the parsed length, reads IDs/TTL/tricky byte, and updates TTL when the boolean flag is `true`. It does **not** authenticate the payload and its returned fields are candidates until `recv_data` succeeds.
- If the topology contains `TTL`, pass `Some((&ttl, true))`. If the topology has no TTL, pass `None`. A TTL error (`PackageDamaged` with `"TTL pack is 0"` in current behavior) is an expiration/drop, not an application failure.
- `recv_data` reconstructs the full counter and packet kind from the compact public counter and committed peer counters; the caller must not pass those explicitly. It checks authentication first, then performs ordering/deduplication, acknowledgement scheduling, file reassembly, handshake progression, and close state transitions.
- `recv_data` may complete files during handshake key retries or deferred-packet replay. Always call `get_files()` after receiving/pumping; do not expect `recv_data` to return file bytes directly.
- A packet rejected with `WTypeErr::PackageDamaged` is normally dropped. On a damaged/corrupted packet, never allow public fields or counters to affect your routing/business state before authentication.
- For a stream transport (TCP-like), set `tcp_mode = true` and include a `Len` field. Feed the continuous byte stream to `WSTcpLike` (`wis::TcpPackageSplitter`) and pass each complete packet returned by the splitter to the receive path.

### Send and scheduler loop

`next_wake_in(now)` is the single scheduling snapshot for a connection. It returns `WakeState { send, fback, resend, close }`, where the deadlines are relative to `now` in your time units:

- `send == true`: call `send_data` (it may send file data, fake data, or close control);
- `fback` is `WakeDeadline::Overdue` or `Some(remaining <= 0.0)`: call `send_fback`;
- `resend` is due: call `send_resending`;
- `poll_close(now)` updates close state and reports `is_closed()`.

A scheduler iteration looks like this:

```rust
use std::sync::Arc;
use wis::t5coon_d3_rand::FakeMode;
use wis::t5connecta::WakeDeadline;

fn pump(conn: &mut AppConnection, now: f32, transport: &mut impl Transport) -> Result<(), String> {
    // Queue a new file only after the handshake and only when the splitter is free.
    if conn.handshake_is_end() && conn.check_paste_file() && have_pending_file() {
        let bytes: Box<[u8]> = next_file_bytes().into_boxed_slice();
        conn.paste_file(Arc::from(bytes)).map_err(|e| format!("paste_file: {e:?}"))?;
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

Relay nodes do not need (and should not create) a `WsConnection` just to forward a packet. The production relay pattern is:

1. Select the topology from the packet scheme (as in the receive path).
2. Call `get_all_pub_info_of_package` with your node's local ID, a `Crcser` when the topology has `HeadCRC`, and `Some((&ttl, true))` when the topology has `TTL`.
3. Inspect the returned `Identified` fields (`my_s_r_id`, `id_conn`) and decide whether this node is the destination or a relay.
4. If forwarding:
   - require a valid non-zero TTL after decrement;
   - if TTL is exhausted, drop the packet as TTL-expired;
   - if you modified the TTL and the topology has `HeadCRC`, recompute/repair the header CRC. Public parse checks the incoming CRC; changing TTL afterwards requires `set_get_head_crc(true, &mut packet, &topology, |data, out| crc.gen_crc(data, out))` (or equivalent use of production field APIs) so the next node accepts the header. TTL and head CRC are intentionally outside AEAD authentication;
   - forward the packet bytes unchanged apart from permitted header/TTL edits. Do not decrypt or feed relay traffic into `recv_data`.
5. At the destination, perform the normal public parse and call `recv_data` on the matching connection.

The mesh256 suite uses exactly this public parse/TTL/forward split and verifies that every intermediate hop decrements TTL once. Keep one decrement per node per packet and never apply a TTL edit at both source and destination inadvertently.

## 11. Files, TTL, CRC, and fake traffic

### Files

- Outgoing: `paste_file(Arc<Box<[u8]>>)` requires a completed handshake, a live connection, and no active outgoing file. The file is split into connection payloads as `send_data` is pumped. `check_paste_file()` tells you when a new file can be queued. `max_len_file` caps file size and the splitter has a 10 MiB fallback.
- Incoming: completed files are queued internally and returned in stream order by `get_files()` as `Vec<Vec<u8>>`. They are never returned from `send_*`/`recv_data`; call `get_files()` after receive/pump work.
- The file splitter handles one active outgoing and one active incoming file per connection at a time.

### TTL

- Add `PackFields::TTL(n)` and pass `Ttl::new(max, edit, start, forced_pruning)` to `WsConnectParamBuilder::ttl_max_start_cost`.
- `edit` is normally negative (for example `-1`) for hop decrement. TTL width and max must fit the selected field size.
- Public parse applies one TTL edit per call. Relays must check the decremented value before forwarding and drop expired packets.

### HeadCRC

- Use `HeadCRC(n)` when the transport can flip/damage header bytes before authentication or when required by `data_save = false`.
- A `Crcser` and `Seeds::crc` are required when the topology uses `HeadCRC`.
- Public parse verifies CRC if supplied a CRC generator. Repair CRC after modifying fields outside payload encryption, especially TTL on relay hops.

### Fake traffic, padding, and user fields

- `percent_fake_any_packets(Some(f))` with `FakeMode::Random` can emit fake data/fback packets with probability `f` (0 < f <= 1).
- `length_trimming_range(Some(n))` randomizes packet payload lengths within the valid payload budget and needs `Seeds::random` and a `Randomer`.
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

- [ ] Production implementations of every required trait exist; no `t1dumb_srct` dumps are used.
- [ ] `EncWis` authenticates AAD/header and payload and rejects tampering; handshake keys are equal on both sides and tested with `hand_maker_tester`.
- [ ] Packet scheme, `HeadCRC`, `TTL`, `IdConnect`, sender/receiver IDs, and tricky-byte variants match on all peers and relays.
- [ ] MTU, queue sizes, counter width, RTO/timing units, file size limit, and TTL values are validated by the builder on your target configuration.
- [ ] The transport callback copies bytes synchronously and never re-enters the connection.
- [ ] Public parsing is used for routing only; no state is committed from unauthenticated fields.
- [ ] Relay nodes decrement TTL once per hop and repair `HeadCRC` after permitted header changes.
- [ ] Every connection has one owner; `get_files()` is drained in stream order; close is pumped to `is_closed()`.
- [ ] You have real-transport integration/soak tests, not only the deterministic virtual-network tests.

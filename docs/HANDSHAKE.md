# Handshake (`HandMaker`) implementation guide

This document specifies the contract that a user-supplied `HandMaker` must implement and explains exactly when `WsConnection` calls it. The handshake protocol itself is deliberately not built into Wis: the library transports opaque handshake files, drives the step sequence, and installs the final session key. Your implementation owns the cryptographic key exchange and all authenticity checks inside those files.

The Rust fragments below are schematic and are not compiled doctests. Replace the placeholder cryptography, encoding, and state management with your implementation.

## 1. What Wis does and does not do

Wis provides:

- a mandatory one-time `ValidatedAlgorithms::validate` gate that runs `validate_handshake`
  and the applicable CRC/encryption/key-container contract checks before any connection
  can be constructed;
- a per-connection `Thmaker: HandMaker<EndCpt>` instance created by `WsConnection::new`;
- file fragmentation/reassembly for handshake messages through the normal reliable data stream;
- retransmission, reordering, duplicate suppression, and acknowledgement using the bootstrap key;
- the step-state contract (`next`, `send`, `recv`);
- installation of the final session key and the old/new data-counter boundaries;
- optional deferred retry of packets that could not be decrypted before key installation.

Wis does **not** provide:

- a key-exchange algorithm or a handshake message format;
- identity authentication, certificate validation, signatures, or transcript hashing;
- protection against a man-in-the-middle who knows or can forge traffic under `default_enc_key`;
- validation that the declared file length equals the bytes returned by `send()`;
- recovery from a rejected or malformed handshake file (see [failure behavior](#9-failure-behavior)).

Your `HandMaker` must therefore be a complete, role-aware, authenticated protocol state machine, not only a key generator.

## 2. Roles and the logical step sequence

`MyRole` is `Initiator` or `Passive`, fixed when the connection is constructed. A handshake is a finite, protocol-defined sequence of steps. Each size step is one of two variants:

| Variant | Sender | Receiver | Meaning |
| --- | --- | --- | --- |
| `InitiatorFileSize(n)` | Initiator | Passive | Initiator calls `send()`; passive later calls `recv()` with the resulting file. |
| `PassiveFileSize(n)` | Passive | Initiator | Passive calls `send()`; initiator later calls `recv()` with the resulting file. |
| `EndOfHandMake(key)` | Neither | Neither | Terminal step. No file is sent; both sides must produce equal final symmetric keys. |

The sequence must obey these rules:

1. The first step is `InitiatorFileSize(_)` on both sides. The initiator always sends the first file.
2. The sequence is finite and ends with exactly one `EndOfHandMake(_)` on each side, followed by `None` from every later `next()` call.
3. At every logical step, both roles must be at the same variant. `InitiatorFileSize` always means initiator-to-passive and `PassiveFileSize` always means passive-to-initiator.
4. Consecutive steps may be owned by the same role; strict alternation is not required by the trait. For example, the initiator can send two files before the passive sends a reply, provided both implementations agree on that sequence.
5. The sequence may be generated dynamically from handshake state instead of stored as a fixed array, but both sides must still expose the same variant and compatible content/length at each logical step.
6. The sequence is not globally synchronized in wall-clock time. A sender advances to its next step as soon as its outgoing file has been completely accepted by the transport; the receiver advances only when it has reassembled and accepted that file. Therefore one connection's `next()` may temporarily be one or more steps ahead of the other's.

A simple compatible sequence (the one used by the test fixtures) looks like this:

```text
step 0: InitiatorFileSize(2)   initiator -> passive
step 1: PassiveFileSize(3)     passive   -> initiator
step 2: PassiveFileSize(2)     passive   -> initiator
step 3: InitiatorFileSize(3)   initiator -> passive
step 4: PassiveFileSize(2)     passive   -> initiator
step 5: EndOfHandMake(key)     no file; both sides install the key
```

This particular sequence is only a test fixture. A production protocol can use a different number of steps and different file contents, but it must remain bounded and terminate predictably.

## 3. The `HandMaker<T>` state machine

The trait is:

```rust
pub trait HandMaker<T: Clone + EndCryptStuctor>: Sized {
    fn new(my_role: MyRole, seed: &[u8]) -> Result<Self, String>;
    fn next(&mut self) -> Option<AtomHandFile<T>>;
    fn send(&mut self) -> Result<Rcc<Box<[u8]>>, String>;
    fn recv(&mut self, file: &[u8]) -> Result<(), String>;
}
```

`Rcc<T>` is the compile-time-selected ownership alias: `WsArc<T>` (`std::sync::Arc`) by
default or with `--features arc`, and `WsRc<T>` (`std::rc::Rc`) with `--features rc` (see
[API.md](API.md#218-deepw1rcc)); implementations can construct it with `Rcc::new(bytes)`.

A single connection owns one maker instance. The library calls the methods; your application does not call `next`, `send`, or `recv` directly during normal pumping.

### `new(my_role, seed)`

- Called once during `WsConnection::new` with the connection's `MyRole` and the `Seeds::handmaker` borrowed through the validated token.
- `seed` is opaque seed material supplied by the caller. It is not transmitted automatically and is not required to be identical on both peers. `ValidatedAlgorithms::validate` calls `validate_handshake` once with independent initiator/passive seeds; the legacy `validate_handshake_contract` / `hand_maker_tester` helper only exercises identical seeds.
- Initialize the current step to the first `InitiatorFileSize` step, even on the passive side. The passive connection does not call `next()` at construction before its first receive; its implementation type and first-step contract were already checked when the validation token was created.
- Return `Err(String)` only for unrecoverable initialization failures; construction then fails with `WisErr::Critical`.

### `next()`

`next()` is a **peek** of the current step, with one intentional exception for the terminal step:

- For `InitiatorFileSize` and `PassiveFileSize`, repeated calls must return the same step without advancing or mutating the handshake state. It must be safe to call repeatedly while awaiting a send or receive.
- For `EndOfHandMake`, the first call must construct/populate `T` with the final session key, return `Some(AtomHandFile::EndOfHandMake(T))`, and advance the internal state exactly once. Every subsequent `next()` must return `None`.
- After the handshake is complete, the connection checks `handshake_is_end()` before calling `next()` again, so normal connection flow does not call `next()` after terminal installation. Both validation helpers check the post-terminal `None` behavior.
- Returning `None` before a valid terminal step is a protocol error in the connection's usage and can make the connection stop making progress without installing a key.

### `send()`

`send()` is called only when the current step is a size step owned by this side:

- `InitiatorFileSize(_)` on an initiator, or `PassiveFileSize(_)` on a passive.
- Verify that ownership condition yourself. Calling `send()` for a peer-owned step or for the terminal step must return `Err` and should not advance state.
- Build the complete handshake file for the current step and return its raw bytes in `Rcc<Box<[u8]>>`. The library fragments this file into normal data packets; you do not construct packets.
- The file must be non-empty and no larger than the connection's `max_len_file` limit (the splitter also applies a 10 MiB fallback when `max_len_file` is `None`). The size in the current `AtomHandFile` variant must be the exact byte length of the returned file.
- The library checks the declared size for `> 0` and `<= max_len_file`, but it does **not** compare the declared size with the actual length returned by `send()`. It also does not compare the receiver's declared size with the received file length. Your implementation must enforce both.
- Update the handshake transcript and any key-exchange state, then advance the current step by exactly one. `send()` consumes the step.
- `Err(String)` is treated as terminal by the connection; ideally do not advance on an error, but the library must assume the step may already be consumed.

### `recv(file)`

`recv()` is called when a complete file is reassembled for a step owned by the peer:

- Validate that the current step is peer-owned: `InitiatorFileSize` on the passive side, or `PassiveFileSize` on the initiator side. Reject local-owned steps and terminal steps with `Err`.
- `file` is the exact complete byte payload produced by the peer's `send()`, with the internal file-framing header already removed by `WSFileSplitter`. It is **not** an individual packet and does not include packet headers or tags.
- Check exact length, format, bounds, step/role binding, transcript consistency, and any required authentication (MAC/signature/certificate checks) before updating trusted state.
- Return `Err` for any invalid or unexpected file. Do not panic on peer-controlled bytes and do not allocate unbounded memory from an untrusted length field.
- On success, update the transcript/key-exchange state and advance the current step by exactly one. `recv()` consumes the step.

The connection calls `recv()` **before** calling `next()` for the newly received step. In particular, the passive side receives the initiator's first file without having called `next()` at construction. Your `recv()` must therefore determine the current expected step from its own initialized state.

## 4. How `WsConnection` drives the handshake

The connection's behavior is fixed and should be understood before implementing the trait.

### Construction

1. Before construction, the application calls `ValidatedAlgorithms::validate(&connect_param, &default_enc_key, &seeds)`. For the handshake it runs `validate_handshake::<Thmaker, EndCpt>()`, which requires the first step on both sides to be `InitiatorFileSize(n)` with equal non-zero sizes. The returned token binds the exact parameters, seeds, key, and generic algorithm types.
2. `WsConnection::new(&validated, my_role, &identified)` takes `connect_param`, `default_enc_key`, and `seeds` only from the token. It constructs `Thmaker::new(my_role, &seeds.handmaker)`, initializes the cipher with `default_enc_key`, and creates the key container with that bootstrap key active. It does not repeat the self-tests in `validate_handshake`.
3. For an **initiator**, construction calls `next()`, requires `InitiatorFileSize(_)`, validates the declared length (`> 0` and `<= max_len_file`), calls `send()`, and queues the returned file in the file splitter. It does not put any packet on the wire yet; `send_data` must be pumped to fragment and send the file.
4. For a **passive**, construction does not call `next()` or `send()`. The passive connection waits for the initiator's first file.
5. Any error during initiator handshake initialization makes `WsConnection::new` return `WisErr::Critical`; no usable connection is returned. Passive construction still performs per-connection checks before the first receive/advance interaction, while the handshake contract and first-step requirement were already validated once by the token.

### Outgoing handshake files

- A handshake file is not sent as one packet. It is queued in the same `WSFileSplitter` used for application files and is transmitted by repeated `send_data` calls.
- All handshake packets are encrypted with the current bootstrap key until the new key is installed. The wire packet flow uses the normal reliable path: packets enter the wait queue, are retransmitted by `send_resending`, and are acknowledged through `send_fback`.
- Fake packets do not advance or commit handshake file bytes. Only a real packet accepted by the transport callback commits file progress.
- After the last byte of the outgoing handshake file is committed, `send_data` calls the connection's shared advance routine:
  - if `next()` returns another local-owned size step, it validates and calls `send()` and queues the next file;
  - if `next()` returns a peer-owned size step, nothing is queued and the connection waits for the peer's file;
  - if `next()` returns `EndOfHandMake(key)`, the session key is installed immediately.
- The sender may therefore install the new key immediately after its last handshake packet is accepted by the transport, before the peer has received or acknowledged that packet. Old-key retransmissions remain valid through the outgoing old-data counter boundary; new outgoing data uses the new key for later counters.

### Incoming handshake files

1. `recv_data` authenticates each packet before committing it. Reordered data is reassembled in order; fake payloads do not contribute file bytes.
2. When `WSFileSplitter` completes a file while `!handshake_is_end()`, the connection calls `handshake.recv(&file)` directly (not `next()` first). No application callback is involved and `get_files()` does not return handshake files.
3. After a successful `recv`, the connection calls the same shared advance routine as on send:
   - a local-owned next step causes a response file to be queued immediately via `send()`;
   - a peer-owned next step waits for the next incoming file;
   - `EndOfHandMake(key)` installs the session key immediately.
4. `RecvOutcome::handshake_progressed` is set when a handshake file is consumed and/or the advance routine queues a file or installs the key. It is only an observation flag; the caller still drives the normal send/receive/fback/resend loop.

### Key installation

When `next()` returns `EndOfHandMake(key)`:

1. The connection calls `key.get_symmetric_key_byte_vec()` and constructs the new cipher with `Tenc::new(bytes, None)`. It does **not** call `EndCryptStuctor::new` or `set_symmetric_key_byte_vec` itself, and it does not pass the `EndCryptStuctor` value to `EncWis::new`.
2. The new cipher is installed exactly once. A second installation is an error.
3. The outgoing old-key boundary is the last old-key data counter already sent; the incoming old-key boundary is the last peer data counter accepted before installation (or absent if none was seen). Data packets at or below the corresponding boundary use the old key; later data uses the new key. Fback always uses the currently active key, which is the new key immediately after installation.
4. `handshake_is_end()` becomes `true` at this moment. Only now are `paste_file` and `kill` allowed; inbound KILL/LAST flags are rejected before this point.
5. If `intermediate_questionable_packages_queue` is configured, packets that failed authentication while the handshake was unfinished are taken out and retried with the newly active key. The deferred retry is best-effort; any completed files from a successful retry are placed in the completed-file queue for `get_files()`.

Because the two peers may install the key at different times, a sender can begin sending new-key application data before the peer has installed the key. Reordering can then deliver new-key packets early. The deferred-packet queue and old/new key boundaries are designed for this; see `ARCHITECTURE.md`.

## 5. `EndCryptStuctor` key container

`EndCryptStuctor` is the value type carried by `AtomHandFile::EndOfHandMake`:

```rust
pub trait EndCryptStuctor {
    fn get_symmetric_key_byte_vec(&self) -> Box<[u8]>;
    fn new() -> Self;
    fn set_symmetric_key_byte_vec(&mut self, data: &[u8]) -> Result<(), String>;
}
```

Requirements for a production type:

- `new()` creates a deterministic, uninitialized/default key container. Its `get_symmetric_key_byte_vec()` value must represent "no key" and must not equal any valid session key.
- `set_symmetric_key_byte_vec` is your handshake's way to populate the container (the library does not call it during normal connection operation). Validate key length and reject invalid input.
- `get_symmetric_key_byte_vec` returns the exact bytes that `EncWis::new` will use for the session key. Both roles must produce byte-for-byte identical final keys.
- The final key must be a fresh, high-entropy session key for that connection, derived with appropriate domain separation and transcript binding, not the bootstrap key and not a static constant.
- `EndCryptStuctor` values are cloned in some APIs; cloning must copy the key material without mutating shared state. `Debug` should not print secret keys in production logging if you use it.

## 6. Recommended implementation shape

A minimal state machine tracks at least: role, current step index, current expected step, protocol transcript/key-exchange state, and the final key in `T`. The exact file formats and cryptographic operations are your responsibility.

```rust
use std::marker::PhantomData;
use wis::{AtomHandFile, EndCryptStuctor, HandMaker, MyRole, Rcc};

// Schematic only: replace with real key exchange, transcript, and file codecs.
#[derive(Clone)]
struct MyHandshake<T: EndCryptStuctor + Clone> {
    role: MyRole,
    step: usize,
    // secret/ephemeral state, transcript hash, peer public material, ...
    _key: PhantomData<T>,
}

impl<T: EndCryptStuctor + Clone + std::fmt::Debug> HandMaker<T> for MyHandshake<T> {
    fn new(role: MyRole, seed: &[u8]) -> Result<Self, String> {
        // Initialize role-specific secrets, nonces, and protocol state from a
        // secure source; establish the bounded sequence for this role.
        todo!()
    }

    fn next(&mut self) -> Option<AtomHandFile<T>> {
        // - At a size step: return InitiatorFileSize(n) or PassiveFileSize(n),
        //   matching the role-owned direction of the sequence, without advancing.
        // - At the terminal step: construct T, set the derived session key,
        //   advance once, and return EndOfHandMake(key).
        // - Afterward: return None.
        todo!()
    }

    fn send(&mut self) -> Result<Rcc<Box<[u8]>>, String> {
        // 1. Verify the current step is local-owned and not terminal.
        // 2. Encode the exact non-empty file; verify its length equals the
        //    declared size and obeys the configured maximum.
        // 3. Update transcript/state and advance exactly one step.
        todo!()
    }

    fn recv(&mut self, file: &[u8]) -> Result<(), String> {
        // 1. Verify the current step is peer-owned and not terminal.
        // 2. Bounds-check and validate exact length, format, transcript, and
        //    authentication of peer-controlled bytes. Never panic here.
        // 3. Update transcript/state and advance exactly one step.
        todo!()
    }
}
```

Keep these implementation rules in mind:

- Use explicit domain separation and step/role labels in every message and in the transcript hash so bytes from one step cannot be replayed as another.
- Authenticate the identities and connection context you care about, not only the ephemeral key exchange. A bootstrap key shared by many nodes does not authenticate a particular peer by itself.
- Derive the final symmetric key only after all expected peer material and authentication checks succeed, and make both sides derive the same key from the same transcript.
- Keep the state machine finite and bounded. A malformed peer must cause `recv` to return `Err`, not an infinite loop or unbounded allocation.
- Do not reuse a live `HandMaker` for another connection or clone a live connection to create parallel handshakes unless your protocol explicitly supports duplicated state.

## 7. `EndCryptStuctor` and `EncWis` integration

The bootstrap cipher is constructed at `WsConnection::new` with `default_enc_key`. At key installation the connection constructs the new cipher with `Tenc::new(session_key_bytes, None)`. Your `EncWis` implementation must therefore:

- accept the bootstrap key and the final session key through the same `new(key, handshake)` API;
- authenticate the packet header as associated data and the payload as documented in `USAGE.md`;
- return `DecodedCorrectly` only after verifying authentication, and `PackageDamaged` for damaged/forged ciphertext;
- use exactly the key bytes obtained from `EndCryptStuctor::get_symmetric_key_byte_vec()`, without additional handshake side effects or hidden key transformation.

The `EndCryptStuctor` itself is not the traffic cipher. It is only the key-container value used by your handshake step machine.

## 8. Testing your handshake

Use the public validation helpers from your own tests:

```rust
// Stronger contract and security checks (typed ValidationError; no panics).
wis::validation::validate_handshake::<MyHandshake<MyEndKey>, MyEndKey>()?;

// Legacy smoke helper (re-exported alias of wis::deep::w1types::hand_maker_tester).
wis::validation::validate_handshake_contract::<MyHandshake<MyEndKey>, MyEndKey>()?;
```

Both require `MyHandshake<MyEndKey>: HandMaker<MyEndKey> + Clone`; the legacy helper additionally requires `MyEndKey: EndCryptStuctor + Clone + Debug`.

The mandatory production path is:

```rust
use wis::ValidatedAlgorithms;

let validated = ValidatedAlgorithms::<MyHandshake<MyEndKey>, MyCrc, MyCipher, MyEndKey>::validate(
    &param,
    &default_enc_key,
    &seeds,
)?;
let mut conn = AppConnection::new(&validated, MyRole::Initiator, &identified)?;
```

`ValidatedAlgorithms::validate` runs `validate_handshake` once together with the applicable
CRC and encryption/key-container checks for every scheme variant. It returns a token only if
all checks pass. The token cannot be forged or moved to different parameters, seeds, key, or
implementation types; one token can build multiple connections. `WsConnection::new` does not
run these self-tests again, but can still fail per-connection structural checks. These checks
verify the documented contract and common tampering failures; they do not prove cryptographic
strength.

`validate_handshake` checks, across seed lengths `0`, `17`, and `80` and independent initiator/passive seeds (different seed bytes per role):

- the first step is `InitiatorFileSize(_)` on both sides;
- both sides expose matching size-step variants and terminate at `None` together;
- `next()` peeks size steps without advancing or changing their declared size;
- both sides declare matching non-zero file sizes;
- the wrong role's `send()` is rejected on each size step;
- `send()` output length equals the declared size;
- a truncated copy and a bit-flipped copy of each file are rejected by a cloned peer;
- the real peer accepts the valid file, and a replay of that file is rejected by a clone of the receiving state;
- both sides reach `EndOfHandMake` with byte-for-byte equal, non-empty keys that differ from `TEnd::new()`'s key representation;
- post-terminal `next()` calls return `None`;
- the run fails with `ValidationError` after 100,000 steps instead of hanging.

The legacy `validate_handshake_contract` (`hand_maker_tester`) is a weaker **contract smoke test, not a security test**. It uses the same seed bytes for both roles and checks the basic sequence, wrong-side send rejection, terminal alignment, equal final keys, and post-terminal `None`, but it does not check repeated `next()` purity, declared-length agreement, malformed/truncated/replayed files, independent role seeds, transcript binding, identity authentication, key freshness, or resistance to a malicious peer. It returns `Err(String)` on contract failures and has a 100,000-iteration panic guard.

Add your own protocol vectors on top of these helpers: role-specific seeds/key material, tampered files, wrong lengths, wrong step order, replay attempts, and a check that every invalid file causes `recv()` to return `Err` (and therefore a terminal connection). Also test both final cipher instances encrypt/decrypt each other's traffic and that the final key is distinct from `default_enc_key`. Passing these checks is necessary but not sufficient for cryptographic security.

## 9. Failure behavior

Handshake failures are intentionally fail-closed:

- If an outgoing handshake step's `send()` or file write fails after a previous transport packet was accepted, the connection is marked killed and aborted; it must be dropped.
- If a handshake file's `recv()` fails, or a subsequent `next()`/`send()`/key construction fails after an incoming file was committed, the receive path marks the connection killed and aborted. A malformed but validly decrypted handshake file is a terminal connection error, not a recoverable `PackageDamaged` warning.
- If the connection is still under construction, initiator handshake errors are returned as `WisErr::Critical`.
- A packet that fails packet-level authentication before contributing handshake bytes remains a recoverable `WTypeErr::PackageDamaged` drop; during an unfinished handshake it may first be retained for deferred retry if configured.

Return meaningful `Err(String)` messages from your implementation, but do not rely on the connection continuing after a handshake error.

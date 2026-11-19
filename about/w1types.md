# Summary of `src/w1types.rs`

## Purpose

Core types, traits, and enums shared across the Wis library.

## Traits

- **`Noncer`** — Generates nonces for encryption.
- **`EncWis<EndCpt>`** — Encryption interface for symmetric key operations.
- **`Crcser`** — Computes CRC checksums.
- **`Thrasher<FuserLogicBuf>`** — Generates trash/content fields from a user buffer.
- **`HandMaker<EndCpt>`** — Manages handshake state machine, producing handshake files and keys.
- **`Randomer`** — Generates random values (u32, usize) for packet length selection.
- **`TrickyBMaker<FuserLogicBuf>`** — Generates tricky bytes for packet scheme selection.
- **`EndCryptStuctor`** — Cryptographic end struct interface (key extraction).

## Enums

- **`WTypeErr`** — Connection-level error type: `PackageDamaged` (recoverable), `WorkTimeErr` (fatal), `LenSizeErr` (size mismatch), `CompileFieldsErr` (field configuration error).
- **`WisErr<E, W>`** — Generic error wrapper with `Critical` and `Warning` variants.
- **`PackType`** — Packet kind: `Data` or `Fback` (feedback).
- **`PackTypeGroup`** — Grouping of packet types for topology selection.
- **`HeadByteStruct`** — Parsed head byte with flags: is_fake, need_trim_is_pad, is_kill, last_packet_before_close.
- **`Identified`** — Packet identifiers: connection ID, sender/receiver IDs.
- **`MyRole`** — Connection role: `Initiator` or `Passive`.
- **`SymmetricKeys<Tenc>`** — Manages current and old encryption keys with counter-based key selection.
- **`IntermediatePackets<T>`** — Queue for deferred packets during key handshake transitions.
- **`Ttl`** — Time-to-live configuration.
- **`Rcc<T>`** — Reference-counted clone wrapper (essentially `Rc<T>`).
- **`WSQueueState`** — Queue operation result state.
- **`PackAddedStatus`** — Status of packet addition to queues.
- **`AtomHandFile<EndCpt>`** — Handshake step types: `InitiatorFileSize`, `PassiveFileSize`, `EndOfHandMake`.
- **`NoncerError`** — Nonce generation errors.

## Key Methods

- **`PackType::is_data()` / `is_fback()`** — Check packet kind.
- **`HeadByteStruct::new()` / `set_is_fake()` / `set_need_trim_is_pad()` / `set_is_kill()` / `set_last_packet_before_close()` / `is_fake()` / `need_trim()` / `is_kill()` / `is_last_packet_before_close()`** — Head byte construction and accessors.
- **`SymmetricKeys::new()` / `active_key()` / `incoming_data_key()` / `outgoing_data_key()` / `install_new()` / `is_new_key_installed()`** — Key management with old/new key boundaries.
- **`Identified::new()` — Create identifiers from connection and sender/receiver IDs.

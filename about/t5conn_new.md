# Summary of `src/t5conn_new.rs`

## Purpose

Core `WsConnection` struct definition, construction, and getter methods.

## Constants

- **`FBACK_START_CTR`** — Starting counter value for feedback packets (1).
- **`DATA_START_CTR`** — Starting counter value for data packets (0).

## Structs

- **`Countrs`** — Tracks four counters: `my_data`, `my_fback`, `frend_data` (friend's data counter), `frend_fback` (friend's feedback counter).
- **`UnconfirmedPacket`** — One data or fake-data packet awaiting acknowledgement: stores attempt count, payload bytes, and is_fake flag.
- **`DeferredPacket`** — An unauthenticated packet retained until the handshake installs the new key. Stores all public parsing results as untrusted candidates.
- **`NeedyParam`** — Derived parameters indicating which fields are needed by a packet scheme (ID, sender, counter, CRC, nonce, trash, tricky).
- **`Seeds`** — Initial seed values for connection construction: nonce, random, user field, CRC, handmaker, and tricky byte seeds.
- **`WsConnection<Tnoncer, Tthrasher, Tenc, Trander, Tcrcser, Thmaker, Ttricker, FuserLogicBuf, EndCpt>`** — The main connection struct. Generic over all cryptographic and utility types. Contains:
  - Connection parameters, tricky byte generator, file splitter
  - UDP reorder queue, wait (retransmission) queue, feedback queue
  - Intermediate deferred packet queue (for key handshake transitions)
  - Non-allocating send buffer, completed files deque
  - Counters, state flags (kill, close, handshake), network metrics
  - Encryption state, random generator, handshake state machine
  - Mutable field generator container (`MutCockSuck`)

## Key Functions

- **`get_needy_pack_param()`** — Derive `NeedyParam` from a `PackScheme`, checking which fields are required.
- **`add_two()`** — Safely add 2 to a counter, used when advancing data/feedback counters.

## Methods on `WsConnection`

- **`new()`** — Construct a new connection from parameters, default encryption key, role, seeds, and identifiers. Validates field requirements, initializes all queues, generators, encryption keys, and handshake state. Queues the initiator's first handshake file.
- **`handshake_is_end()`** — Check whether the handshake is complete and the new key is installed.
- **`my_role()`** — Return the connection role (initiator or passive).
- **`network_latency()` / `network_unstability()`** — Return network metrics.
- **`my_ctr_data()` / `my_ctr_fback()` / `frend_ctr_data()` / `frend_ctr_fback()`** — Return counter values.
- **`connect_param()`** — Return a clone of the connection parameters.
- **`identified()`** — Return the connection identifiers.
- **`close_request_counter()` / `peer_kill_received()` / `close_request_acknowledged()` / `final_close_received()`** — Return close-state flags.

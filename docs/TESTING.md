# Testing and verification

This document explains how to run the Wis test suites, how to verify results, and what the mesh256 suite actually covers. The large mesh256 tests are ignored by default so normal development stays fast; run them explicitly when changing protocol, connection, queue, close, or mesh-harness behavior.

## 1. Test layout

- `src/tests/` contains unit and integration tests for packet topology, field encoding, queues, file splitter, connection construction, send paths, receive/auth commit paths, TTL, close state, timing, key swap, randomness, handshake validation, `wis:` configuration parsing/serialization (`t0config_test`), and the high-level `parse_packet_with_scheme` wrapper (`t5pack_scheme_parse_test`). The validation helper self-tests live in `src/lib.rs` (`api_layer_tests`).
- `src/tests_finall/` contains the final black-box matrix:
  - `matrix_*_test.rs` and support modules for public connection contracts and invariants;
  - `mesh256_spec.rs` — full/smoke world specification, paths, handlers, topology variants, identities, seeds, and tricky-byte maker;
  - `mesh256_network.rs` — deterministic virtual network queues, impairments, corruption, traces, and stats;
  - `mesh256_node.rs` — node dispatch, public parsing, relay forwarding, TTL handling, and real `WsConnection` receive/send/close pumping;
  - `mesh256_test.rs` — contract/smoke tests and the full-size profile/matrix tests.
- The virtual network uses a deterministic RNG and virtual tick clock. It does not use sockets, wall-clock timing, OS scheduling, or OS randomness. The full matrix uses worker threads only to run independent profiles concurrently.

## 2. Commands

Run commands from the repository root (`/mntssd/langs/_all_rust/wis` in the development environment).

### Normal suite

```sh
cargo fmt --all -- --check
cargo check --all-targets
cargo clippy --all-targets
cargo test --lib
cargo test --doc
cargo doc --no-deps
```

The normal suite includes the mesh256 setup/contract, smoke, reverse-path, and topology-variant tests; the three large mesh256 tests are ignored. On the last verified full run in this repository, `cargo test --lib` reported **833 passed, 0 failed, 3 ignored**, and `cargo test --doc` reported **4 passed**. Treat any failure as a regression and inspect it before running the long matrix.

### Ownership feature checks (`Arc` vs `Rc`)

Run the suite in both compile-time ownership modes and audit the production source boundary:

```sh
# Default/--features arc selects WsArc; --features rc selects WsRc.
cargo check --all-targets --features rc
cargo clippy --all-targets --features rc
cargo test --lib --features rc
scripts/check_no_raw_arc_rc.sh
```

The last verified `--features rc` run also reported **833 passed, 0 failed, 3 ignored**. The two features are mutually exclusive; enabling both must fail with the `compile_error!` in `src/w1rcc.rs`. The source audit allows raw `Arc`/`Rc` tokens only in `src/w1rcc.rs` and test sources (`src/tests*`). Tests themselves retain their existing raw `Arc`/`Rc` fixtures where needed (for example the threaded mesh harness), so both modes exercise the unchanged test logic.

### Mesh256 smoke and contract tests

```sh
cargo test --lib tests_finall::mesh256_
```

Expected on the last verified run: **5 passed, 3 ignored** (the three ignored entries are the full-size tests). These cover:

- `mesh256_setup_contract` — world dimensions, topology variants, paths, and setup properties;
- `mesh256_smoke_runs_real_connections` — small structurally identical world using real `WsConnection` APIs;
- `mesh256_smoke_impaired_and_corrupted` — impaired/corrupted smoke delivery;
- `mesh256_reverse_path_is_distinct` — forward and reverse paths are distinct;
- `mesh256_topology_variants_are_usable` — all 255 topology variants are usable.

### Full-size mesh tests (ignored by default)

```sh
# Build-only sanity check: 800 nodes and 2240 real connections.
cargo test --lib tests_finall::mesh256_test::mesh256_full_world_builds -- --ignored --nocapture

# One complete full-size profile: profile 0 (CLEAN), same helper as the matrix.
cargo test --lib tests_finall::mesh256_test::mesh256_full_single_profile -- --ignored --nocapture

# Complete 256-profile matrix (long-running; 4 workers).
cargo test --lib tests_finall::mesh256_test::mesh256_full_256_profiles -- --ignored --nocapture
```

The full matrix is intentionally fixed at **4 worker threads** (`MESH256_FULL_WORKERS = 4`). Do not raise the worker count casually; it increases CPU/memory pressure and this count was selected deliberately for the suite.

To keep a log and watch progress live, run in one terminal and read the progress file in another:

```sh
cargo test --lib tests_finall::mesh256_test::mesh256_full_256_profiles -- --ignored --nocapture \
  > /tmp/mesh256_full_matrix.log 2>&1

cat target/mesh256_progress.json
```

The progress path can be overridden for parallel/isolated runs:

```sh
WIS_MESH256_PROGRESS=/tmp/mesh256_run.json \
  cargo test --lib tests_finall::mesh256_test::mesh256_full_256_profiles -- --ignored --nocapture
```

Do not run two full-matrix invocations with the same default progress path at once; they will overwrite each other's progress file.

## 3. What the mesh256 suite checks

### World and handler structure

The full world has:

- **800 nodes**, IDs `0..799`;
- **100 relay nodes**, IDs `0..99`;
- **800 pairs** and **1600 directed path vectors** (800 pairs × 2 directions);
- paths with **1–10 intermediate relay hops**, total path length **3–12** including endpoints;
- forward and reverse paths are distinct and reverse intermediate ordering differs;
- **2240 handlers total**:
  - 80 multi-handler nodes with **10 handlers each**;
  - 720 ordinary nodes with **2 handlers each**;
  - handlers of a pair share the pair's path;
- each handler sends **2–10 files** of **200–5000 bytes**; each pair runs connections in both directions so both endpoints send and receive; MTU is 500.

The spec asserts these counts, path ranges, distinct reverse paths, and topology properties before running traffic.

### Topology variation

- 255 topology variants are built in a `GroupPack` scheme.
- Every variant has `Counter`, fixed-position `TrickyByte`, `IdConnect`, `IdSender`, `IdReceiver`, and `TTL`.
- 32 randomly distributed variants also have `HeadCRC`.
- A random `TrickyBMaker` selects variants for generated packets, so connections exercise varied layouts during a run.
- The `PackScheme` uses `TrickyByte` first and each variant has a distinct field permutation.

### Impairment matrix

The 256 profiles are the Cartesian product of four impairment axes:

```text
shuffle × loss × duplicate × long_hold
```

Each axis takes one of `0, 1, 5, 20`, giving `4^4 = 256` profiles. The hardest profile is `20/20/20/20`.

Impairments are applied **only when a packet is created** (source-side network model):

- `shuffle`, `loss`, `duplicate`, and `long_hold` are selected for each created packet according to the profile;
- duplicated/long-held copies retain packet identity and metadata; long-hold delay spans `500..=5000` ticks;
- impaired packets are not re-rolled independently at every hop.

### Relay corruption

- On every relay forward, each relay node independently has a **0.5%** chance (per node and packet) to damage the packet.
- Damage is either truncation or bit corruption chosen 50/50 and only occurs at relay nodes, never at source or destination creation.
- The network records `damaged` / `damage_kind` in packet trace metadata.
- A damaged packet that reaches a node must be rejected without producing a file, counter update, or close transition; its rejection is expected and classified (`ParseRejected`/`AuthRejected`). Corrupted/truncated relays that fall outside the expected path are also accounted for.

### Production APIs exercised

The mesh256 harness is deliberately driven through real production APIs, not test replacements:

- `get_all_pub_info_of_package` (`wis::deep::t5pack_flds`) for public metadata/TTL/CRC parsing. Relays use this raw path because they need the mutable packet for forwarding; the high-level `parse_packet_with_scheme` convenience wrapper is covered separately by `src/tests/t5pack_scheme_parse_test.rs` (one-pack, group-pack selection, CRC/TTL forwarding, no-tricky groups, short packets, and unpopulated selector slots);
- `PackScheme` / `GroupTopology` selection and `tricky_position` / `get_from_u8`;
- `WsConnection::recv_data`, `send_data`, `send_resending`, `send_fback`, `next_wake_in`, `get_files`, `kill`, `poll_close`, `is_closed`, and status getters;
- production TTL and head-CRC field helpers (`Ttl`, `set_ttl`, `set_get_head_crc`);
- real `WsConnection` construction and generic trait plumbing using deterministic test implementations (not production crypto).

The suite asserts transport invariants such as: each packet is associated with the expected path/destination, packets are not processed twice by different handlers, duplicate copies do not produce duplicate files, long-held copies do not arrive before `ready_tick`, and damaged packets do not commit state.

### Pass criteria

A profile passes when:

- all expected handler pairs complete and all files are delivered with exact bytes (length + digest);
- every handler reaches closed state (`is_closed()`);
- all packets/path invariants and error classifications hold;
- for profiles with `long_hold_percent == 0`, the network reports `pending == 0`; long-hold profiles may retain delayed copies after handler completion;
- no panic or unexpected `recv_data`/parse/auth/handler error occurs.

The full profile report includes tick count, received file/byte counts, corruption/damage stats, and delivery statistics.

## 4. Progress file and verification

The full matrix writes a JSON progress file atomically (temporary file + rename) after every completed profile and from a one-second heartbeat thread. Default path:

```text
target/mesh256_progress.json
```

Override with `WIS_MESH256_PROGRESS=/path/to/progress.json`.

Example final progress shape:

```json
{
  "summary": "finished: 256/256 (100.0%), remaining 0, active 0, elapsed 14m14s, avg/profile 13s, ETA 0s",
  "state": "finished",
  "workers": 4,
  "total": 256,
  "completed": 256,
  "passed": 256,
  "failed": 0,
  "remaining": 0,
  "percent": 100.0,
  "active": [],
  "elapsed_seconds": 854.20,
  "average_profile_seconds": 13.17,
  "eta_seconds": 0.00,
  "eta_at_unix": 1797420062,
  "updated_unix": 1797420062,
  "last_completed": {
    "index": 255,
    "profile": "Mesh256Profile { shuffle_percent: 20, loss_percent: 20, duplicate_percent: 20, long_hold_percent: 20 }",
    "seconds": 17.71,
    "ticks": 7153,
    "files": 13505,
    "bytes": 35006796,
    "damage_events": 8793
  },
  "failures": []
}
```

Fields:

- `state`: `running`, `finished`, or `failed`;
- `workers`: fixed worker count (4);
- `total`, `completed`, `passed`, `failed`, `remaining`, `percent`;
- `active`: currently executing profile indices and profile descriptions;
- `elapsed_seconds`, `average_profile_seconds`, `eta_seconds`, `eta_at_unix`, `updated_unix`;
- `last_completed`: most recently finished passing profile with index/profile/seconds/ticks/files/bytes/damage_events;
- `failures`: accumulated failure messages.

**A successful full run must end with:**

- `state == "finished"`;
- `completed == 256`, `passed == 256`, `failed == 0`, `remaining == 0`;
- `active` empty;
- `failures` empty.

If a profile fails, the progress file ends with `state: "failed"` and the failing profile message in `failures`; the test process also panics with the collected failures and logs errors to stderr. Re-run `mesh256_full_single_profile` or inspect the logged profile message to reproduce quickly, then fix and rerun the smoke test before the full matrix.

## 5. Measured baseline

On the development machine used for the completed run (4 workers, debug `cargo test --lib` invocation):

- **Full matrix: 256/256 passed, 0 failed**;
- **Elapsed: 854.22 s (~14m14s)**;
- **Average per profile: 13.17 s**;
- Last profile `255` (`20/20/20/20`): **7153 ticks, 13505 files, 35,006,796 bytes, 8793 corruption events**;
- Clean single profile (`mesh256_full_single_profile`, profile 0): **2410 ticks, 13525 files, 35,080,643 bytes, 4474 corruption events**.

Timings are hardware- and toolchain-dependent; use them as a sanity check, not a strict performance contract. The clean profile still exercises the constant 0.5% relay corruption process.

## 6. Verification checklist

After changing protocol code, queues, topology handling, close behavior, or the mesh harness:

1. `cargo fmt --all -- --check` — formatting check.
2. `cargo check --all-targets` — compile all targets.
3. `cargo clippy --all-targets` — lint check.
4. `cargo test --lib` — no failed tests; only the 3 intentionally ignored full-size mesh tests should be skipped.
5. `cargo check --all-targets --features rc`, `cargo clippy --all-targets --features rc`, and `cargo test --lib --features rc` — verify the `Rc`-selected ownership mode.
6. `scripts/check_no_raw_arc_rc.sh` — verify raw `Arc`/`Rc` use stays confined to `src/w1rcc.rs` and tests.
7. `cargo test --doc` — all documentation tests pass.
8. `cargo doc --no-deps` — rustdoc builds without warnings.
9. `cargo test --lib tests_finall::mesh256_` — all smoke/contract tests pass.
10. Run `mesh256_full_single_profile -- --ignored --nocapture` — validates the full 800-node harness once.
11. If the change affects delivery, TTL, corruption, queues, close, topology variants, or network scheduling, run `mesh256_full_256_profiles -- --ignored --nocapture` (or in release mode only if you intentionally want a different performance profile) and verify the progress JSON ends with `state: "finished"`, 256/256 passed, `failed: 0`, and empty `failures`.

Use `cargo test --lib <test_name> -- --nocapture` for a focused failing test and inspect stderr/stdout; the full matrix prints one line per completed profile with worker, seconds, ticks, files, bytes, and stats.

## 7. Limitations of the test evidence

The mesh256 suite is strong protocol coverage, but it is not proof of universal production stability:

- The network is simulated: no real sockets, packet fragmentation at the IP layer, kernel scheduling, or wall-clock jitter.
- The clock is virtual and deterministic; real applications must choose monotonic time units and handle stalls/latency spikes.
- Test crypto/handshake/random implementations are deterministic fixtures, not production algorithms.
- `hand_maker_tester` / `validate_handshake_contract` checks only the legacy `HandMaker` smoke contract with identical seeds on both sides and has a 100,000-step panic guard. The stronger `wis::validation::validate_handshake` covers independent role seeds, declared lengths, malformed/truncated/modified/replayed files, wrong-side sends, and typed errors, but neither helper is a security proof. See [HANDSHAKE.md](HANDSHAKE.md#8-testing-your-handshake). Other `wis::validation` helpers cover `EndCryptStuctor`, `Noncer`, `Crcser`, `Randomer`, `Thrasher`, `TrickyBMaker`, and `EncWis`.
- Each profile uses a fixed seed; it is reproducible coverage, not an exhaustive sample over all random networks.
- Impairments cover `0/1/5/20` values on four axes; they do not cover all possible failure patterns (for example, arbitrary loss rates, adversarial packet crafting, long-running soak memory behavior, or power-cycle/restart scenarios).
- Full-size runs are intentionally separate (`#[ignore]`) and must be scheduled explicitly after relevant changes.

For production readiness, add real-transport integration tests, your production crypto backend tests, long-running soak tests, and tests for your deployment's routing/identity refresh and failure recovery policies.

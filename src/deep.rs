//! Deep API: low-level modules and structures for advanced users and custom algorithms.
//!
//! Most items in these modules are re-exported by the crate root or `prelude` when
//! they are part of the normal application API. Modules here are available for custom
//! packet layouts, relays, direct queue/file handling, and algorithm implementations.

/// Deterministic MurmurHash3 x64 128-bit hashing helper.
#[path = "murmur3.rs"]
pub mod murmur3;
/// `wis:` configuration parser, validator, and serializer.
#[path = "t0config.rs"]
pub mod t0config;
/// Packet topology grouping and selection.
#[path = "t0grouper.rs"]
pub mod t0grouper;
/// Generic `wis:name@type_value` scalar codec.
#[path = "t0parsel.rs"]
pub mod t0parsel;
/// Packet topology construction and field layout.
#[path = "t0pology.rs"]
pub mod t0pology;
/// Deterministic test doubles for algorithm traits.
#[path = "t1dumb_srct.rs"]
pub mod t1dumb_srct;
/// Packet field accessors, CRC/TTL handling, and crypto helpers.
#[path = "t1fields.rs"]
pub mod t1fields;
/// Reliable-delivery queues and stream packet splitter.
#[path = "t1queues.rs"]
pub mod t1queues;
/// File fragmentation and reassembly.
#[path = "t3files_m.rs"]
pub mod t3files_m;
/// Connection parameters and builder.
#[path = "t4param.rs"]
pub mod t4param;
/// Connection state and construction.
#[path = "t5conn_new.rs"]
pub mod t5conn_new;
/// Outbound packet paths, scheduling, file enqueue, and close control.
#[path = "t5connecta.rs"]
pub mod t5connecta;
/// Fake-packet randomization policy.
#[path = "t5coon_d3_rand.rs"]
pub mod t5coon_d3_rand;
/// Packet field layouts, public parsing, and packet construction.
#[path = "t5pack_flds.rs"]
pub mod t5pack_flds;
/// Inbound packet parsing record and authenticated receive commit path.
#[path = "t5recv.rs"]
pub mod t5recv;
/// Shared-ownership aliases and compile-time `WsArc`/`WsRc` selection.
#[path = "w1rcc.rs"]
pub mod w1rcc;
/// Core traits, errors, and wire types.
/// Core traits, errors, wire types, and algorithm contracts.
#[path = "w1types.rs"]
pub mod w1types;
/// Byte and integer helpers.
#[path = "w1utils.rs"]
pub mod w1utils;
/// Safe conversion macros.
/// Checked-cast, checked-arithmetic, and wrapping-arithmetic macros.
#[path = "wacross.rs"]
pub mod wacross;

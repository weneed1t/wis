# Summary of `src/t0pology.rs`

## Top-Level Constants and Types

- **`PACK_SCHEME_MAX`** — Maximum number of packet schemes supported.
- **`PACK_SCHEME_MIN`** — Minimum number of packet schemes supported.
- **`PACK_SCHEME_LEN`** — Length of the scheme identifier slice.
- **`PACK_ID_LEN`** — Length of the packet identifier slice.
- **`PACK_ID_OF_SENDER_LEN`** — Length of the sender identifier slice.
- **`PACK_TRICKY_BYTE_LEN`** — Length of the tricky byte slice.
- **`PACK_TRICKY_BYTE_LEN_SIZE`** — Size in bytes of the tricky byte length field.
- **`PACK_COUNTER_LEN`** — Length of the counter field in packets.
- **`PACK_COUNTER_LEN_SIZE`** — Size in bytes of the counter length field.
- **`PACK_HEAD_CRC_LEN`** — Length of the head CRC field.
- **`PACK_HEAD_CRC_LEN_SIZE`** — Size in bytes of the head CRC length field.
- **`PACK_NONCE_LEN`** — Length of the nonce field.
- **`PACK_NONCE_LEN_SIZE`** — Size in bytes of the nonce length field.
- **`PACK_IDCONN_LEN`** — Length of the connection ID field.
- **`PACK_IDCONN_LEN_SIZE`** — Size in bytes of the connection ID length field.
- **`PACK_TRASH_LEN`** — Length of the trash content field.
- **`PACK_TRASH_LEN_SIZE`** — Size in bytes of the trash content length field.
- **`PACK_ID_OF_SENDER_RECEIVER_LEN`** — Length of the sender/receiver ID pair.
- **`PACK_ID_OF_SENDER_RECEIVER_LEN_SIZE`** — Size in bytes of that length field.
- **`PACK_FBACK_COUNTER_LEN`** — Length of the feedback counter field.
- **`PACK_FBACK_COUNTER_LEN_SIZE`** — Size in bytes of the feedback counter length field.
- **`PACK_FBACK_TIME_LEN`** — Length of the feedback time field.
- **`PACK_FBACK_TIME_LEN_SIZE`** — Size in bytes of the feedback time length field.

## Structs

- **`PackField`** — Describes a single field within a packet layout (name, offset, length).
- **`PackScheme`** — Enum defining the two top-level packet scheme kinds: a single fixed layout (`OnePack`) or a group of layouts (`GroupPack`).
- **`PackSchemeOne`** — Defines a single packet layout with named field slices (connection ID, sender/receiver IDs, counter, head CRC, nonce, trash, tricky byte, feedback counter/time).
- **`PackSchemeGroup`** — Defines a group of packet layouts that share common field properties (all packs share ID, sender, receiver, counter, CRC, nonce; some share trash).
- **`PackTopology`** — Per-packet topology selection with computed offsets, overhead, and field accessors for a concrete packet instance.

## Enums

- **`PackFieldType`** — Discriminant for packet field kinds (connection ID, sender ID, receiver ID, counter, CRC, nonce, trash, tricky byte, feedback counter, feedback time).

## Trait Implementations

- `Default` / `Clone` / `Debug` / `PartialEq` / `Eq` on `PackField`, `PackSchemeOne`, `PackSchemeGroup`, `PackTopology`.
- `PackScheme` implements `Clone`, `Debug`, `PartialEq`, `Eq`.

## Key Methods

- **`PackSchemeOne::new()`** — Construct a one-pack scheme from all field configurations.
- **`PackSchemeOne::idconn_slice()` / `id_of_sender_slice()` / `counter_slice()` / `head_crc_slice()` / `nonce_slice()` / `trash_content_slice()` / `tricky_byte()` / `fback_counter_slice()` / `fback_time_slice()`** — Return optional field descriptors.
- **`PackSchemeOne::get_topol()`** — Select a topology for a given tricky byte and packet type group.
- **`PackSchemeGroup::all_have_idconn_field()` / `all_have_id_sender_receiver_fields()` / `all_have_counter_field()` / `all_have_crc_field()` / `all_have_nonce_field()` / `any_have_trash_field()`** — Return shared field info for group schemes.
- **`PackSchemeGroup::get_topol()`** — Select a topology for a given tricky byte and packet type group.
- **`PackTopology::overhead_len()`** — Return total overhead bytes (everything except payload).
- **`PackTopology::content_start_pos()`** — Return the byte offset where payload begins.
- **`PackTopology::idconn_slice()` / `id_of_sender_slice()` / `counter_slice()` / `head_crc_slice()` / `nonce_slice()` / `trash_content_slice()` / `tricky_byte()` / `fback_counter_slice()` / `fback_time_slice()`** — Return field descriptors for this topology.
- **`PackTopology::new()`** — Compute all field offsets from a scheme and tricky byte.

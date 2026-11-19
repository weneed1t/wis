# Summary of `src/t1queues.rs`

## Purpose

Queue data structures and traits for the Wis connection: UDP-like reordering queue, feedback queue, and wait (retransmission) queue.

## Structs

- **`WSUdpLike<T>`** — A UDP-like reordering queue that stores packets indexed by counter, supporting out-of-order insertion and in-order draining. Generic over the payload type `T`.
- **`WSFbackQueue<T>`** — A feedback queue for ACK packets that stores counter-time pairs and serializes them into packet payload format.
- **`WSWaitQueue<T, P>`** — A retransmission wait queue that tracks unacknowledged packets with their counter ID, priority (time), and payload. Supports scanning for due packets and removal by counter.

## Enums

- **`WSQueueState`** — State returned by queue operations: `ElemIdIsBig` (counter exceeds window), `Ok` (success), or error variants.

## Trait Implementations

- `WSUdpLike<T>`: `new()`, `insert()`, `get_queue()`, `capacity()`, `elems_in_me()`, `free_space()`, `gap_in_queue()`.
- `WSFbackQueue<T>`: `new()`, `push()`, `free_space()`, `is_empty()`, `payload_len_in_bytes()`, `copy_ctrs_pack_to_slice()`, `delete_ctrs_in_byte_pack_from_ws_wait_queue()`.
- `WSWaitQueue<T, P>`: `new()`, `push()`, `get_elements_to()`, `remove()`, `capacity()`, `elems_in_me()`.

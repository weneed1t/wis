# Summary of `src/t1fields.rs`

## Purpose

Mutable payload view functions and the core encryption/decryption codec for wire-format packets.

## Key Functions

- **`get_headbyte()`** — Extract and parse the head byte from an authenticated packet buffer.
- **`payload_sls()`** — Return a mutable slice pointing to the payload region of a packet.
- **`get_payload()`** — Read the payload bytes from a packet into a caller-provided `Vec`.
- **`crypt()`** — The central encrypt/decrypt function. Applies cryptographic transformation to the packet buffer using a provided key, topology, direction (`Encrypt`/`Decrypt`), counter, and optional tricky byte. Handles nonce generation, CRC computation, and field serialization/deserialization.

## Trait Implementations

- No new types defined; this file provides the mutable-view and crypto pipeline functions used by both send and receive paths.

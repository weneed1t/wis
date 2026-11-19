# Summary of `src/w1utils.rs`

## Purpose

Utility structs and helper functions for buffer management and padding.

## Structs

- **`SafeBuffer`** — A wrapper around a byte buffer that provides safe access without indexing or slicing, supporting bounds-checked reads and writes.

## Key Functions

- **`pad_maker()`** — Fill the remaining space in a payload buffer with padding bytes after the useful content. Returns `false` if there is no room for padding.
- **`pad_trim()`** — Trim trailing padding from a payload buffer and return the length of useful content.

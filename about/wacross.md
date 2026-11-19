# Summary of `src/wacross.rs`

## Purpose

Safe integer conversion macro for checked casts between numeric types.

## Macro

- **`checked_cast!`** — A declarative macro that performs checked conversions between integer types, returning a `Result` or panicking on overflow. Used throughout the crate to safely cast between `u8`, `u16`, `u32`, `u64`, `usize`, and their signed counterparts without `as` conversions.

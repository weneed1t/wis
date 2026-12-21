//! Shared-ownership aliases selected at compile time.
//!
//! `Rcc` is the public ownership handle used by file buffers and connection
//! parameters. Its concrete type is selected with Cargo features:
//!
//! - default, or `--features arc`: `Rcc<T>` is `WsArc<T>`, backed by
//!   `std::sync::Arc`;
//! - `--features rc`: `Rcc<T>` is `WsRc<T>`, backed by `std::rc::Rc`.
//!
//! `WsArc` and `WsRc` are explicit aliases for places whose ownership policy
//! must stay independent of `Rcc`. Production code outside this module should
//! use these aliases instead of naming raw `Arc` or `Rc` directly.
//!
//! This module is the single place allowed to import the standard pointer types.
//! `WsArc` is unavailable on targets without atomic pointer support; such targets
//! must enable the `rc` feature.
#![forbid(clippy::indexing_slicing)]
#![forbid(clippy::unwrap_used)]
#![forbid(clippy::as_conversions)]
#![forbid(clippy::arithmetic_side_effects)]
#![forbid(clippy::integer_division)]
#![forbid(clippy::expect_used)]
#![forbid(clippy::unreachable)]
#![forbid(clippy::todo)]
#![forbid(clippy::float_cmp)]
#![forbid(unsafe_code)]

use std::rc::Rc;
#[cfg(target_has_atomic = "ptr")]
use std::sync::Arc;

#[cfg(all(feature = "arc", feature = "rc"))]
compile_error!("features `arc` and `rc` are mutually exclusive; enable only one");
#[cfg(all(not(feature = "rc"), not(target_has_atomic = "ptr")))]
compile_error!(
    "Arc-backed `Rcc` requires target atomic pointer support; enable the `rc` feature on this target"
);

/// Shared ownership across threads, backed by `std::sync::Arc`.
#[cfg(target_has_atomic = "ptr")]
pub type WsArc<T> = Arc<T>;

/// Shared ownership on one thread, backed by `std::rc::Rc`.
pub type WsRc<T> = Rc<T>;

/// Shared ownership handle selected at compile time.
///
/// With the `rc` feature enabled this is `WsRc<T>`; otherwise it is
/// `WsArc<T>`.
#[cfg(feature = "rc")]
pub type Rcc<T> = WsRc<T>;

/// Shared ownership handle selected at compile time.
///
/// With the `rc` feature enabled this is `WsRc<T>`; otherwise it is
/// `WsArc<T>`.
#[cfg(all(not(feature = "rc"), target_has_atomic = "ptr"))]
pub type Rcc<T> = WsArc<T>;

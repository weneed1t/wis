//! Final black-box test matrix.
//!
//! These tests exercise the public connection contract and the documented
//! receive/send invariants. They deliberately keep their own deterministic
//! virtual network so that no wall clock, socket, thread, or OS randomness is
//! involved.

#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::as_conversions)]
#![allow(clippy::float_cmp)]
#![allow(clippy::indexing_slicing)]
#![allow(clippy::integer_division)]
#![allow(clippy::too_many_arguments)]
#![allow(clippy::unwrap_used)]

mod matrix_auth_test;
mod matrix_close_test;
mod matrix_deferred_test;
mod matrix_files_test;
mod matrix_internal_test;
mod matrix_network_test;
mod matrix_parse_test;
mod matrix_support;
mod matrix_transfer;
mod mesh_mega_test;
mod mesh_network;
mod mesh_node;
mod mesh_performance_test;
mod mesh_scenarios;
mod mesh_telemetry;
mod mesh_topology;

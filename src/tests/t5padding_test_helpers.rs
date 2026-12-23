//! Shared deterministic padding-length calculation for send-path tests.

#![allow(clippy::indexing_slicing)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::as_conversions)]
#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::integer_division)]
#![allow(clippy::float_cmp)]
#![allow(clippy::unreachable)]
#![allow(clippy::todo)]

use crate::tests::harness_test::TestConn;
use crate::w1types::Randomer;

/// Predict the padding/filler length selected by the next send's random sequence.
///
/// The send path always advances a `u32` fake-selection draw and then a `usize`
/// range draw when a random source exists.
pub(crate) fn expected_padding_len_with_range(
    conn: &TestConn,
    overhead: usize,
    range: usize,
    useful_len: usize,
    is_fake: bool,
) -> usize {
    let free = conn.connect_param().mtu().saturating_sub(overhead);
    let available = if is_fake {
        free
    } else {
        free.saturating_sub(useful_len)
    };
    let mut rnd = conn.random_gener.clone().unwrap();
    let _ = rnd.gen_rand_u32();
    let rand_n = rnd.gen_rand_usize();
    crate::t5payload_len::calculate_padding_len(available, rand_n, range).unwrap()
}

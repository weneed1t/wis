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

use crate::t4param::WsConnectParam;
use crate::t5packets::free_payload_zone;

use crate::w1utils::{check_probability, fuck_coeff_of_rand_pack_trim};

/// Public fake/real packet selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FakeMode {
    /// Use the configured fake-packet probability.
    Random,
    /// Force a real packet.
    Real,
    /// Force a fake packet.
    Fake,
}

impl FakeMode {
    /// Convert a stored packet flag into an explicit mode.
    pub fn from_is_fake(is_fake: bool) -> Self {
        if is_fake { Self::Fake } else { Self::Real }
    }

    /// Compatibility projection for the internal `Option<bool>` convention.
    pub fn forced_is_fake(self) -> Option<bool> {
        match self {
            Self::Real => Some(false),
            Self::Fake => Some(true),
            Self::Random => None,
        }
    }

    /// Only an explicitly fake fback may be sent with an empty queue.
    pub fn allows_empty_fback(self) -> bool {
        matches!(self, Self::Fake)
    }

    /// Decide whether this packet is fake.
    pub fn resolve(self, cp: &WsConnectParam, rand_for_fake: Option<u32>) -> Result<bool, String> {
        match self {
            Self::Real => Ok(false),
            Self::Fake => Ok(true),
            Self::Random => {
                let Some(coeff) = cp.percent_fake_any_packets() else {
                    return Ok(false);
                };
                let rand_n = rand_for_fake
                    .ok_or("rand_for_fake must be Some when percent_fake_any_packets() is Some")?;
                Ok(check_probability(coeff, rand_n))
            },
        }
    }
}

/// Determines the final payload length, the fake flag, and whether padding is needed.
///
/// A fake packet always has zero payload. A forced length bypasses random trimming
/// and is still validated against the free space left by the packet overhead.
#[allow(clippy::too_many_arguments)]
pub fn get_pack_len_and_is_fake(
    cp: &WsConnectParam,
    fake_mode: FakeMode,
    force_payload_len: Option<usize>,
    can_trim: bool,
    payload_len: &usize,
    overhead_len: &usize,
    rand_for_fake: Option<u32>,
    rand_for_range: Option<usize>,
) -> Result<(usize, bool, bool), String> {
    let was_set_fake = fake_mode.resolve(cp, rand_for_fake)?;
    if was_set_fake {
        return Ok((0, true, false));
    }

    let free_len_zone =
        free_payload_zone(cp.mtu(), *overhead_len).map_err(|error| error.err_to_str())?;

    if let Some(exact_len) = force_payload_len {
        if exact_len > free_len_zone {
            return Err(format!(
                "force_payload_len {exact_len} exceeds free payload zone {free_len_zone}"
            ));
        }
        return Ok((exact_len, false, false));
    }

    if !cp.need_init_random() {
        return Ok((*payload_len, false, false));
    }

    let final_len = adjust_payload_len(payload_len, &free_len_zone, can_trim, cp, rand_for_range)?;
    let needs_trim = final_len > *payload_len;

    Ok((final_len, false, needs_trim))
}

/// Randomly shortens or lengthens the payload within an allowed range.
/// If `cp.length_trimming_range()` is `None`, the length remains unchanged.
pub(crate) fn adjust_payload_len(
    payload_len: &usize,
    free_len_zone: &usize,
    can_trim: bool,
    cp: &WsConnectParam,
    rand_for_range: Option<usize>,
) -> Result<usize, String> {
    let Some(rangee) = cp.length_trimming_range() else {
        return Ok(*payload_len);
    };
    let rand_n =
        rand_for_range.ok_or("rand_for_range must be Some when length_trimming_range() is Some")?;
    fuck_coeff_of_rand_pack_trim(free_len_zone, payload_len, &rand_n, &rangee, can_trim)
}

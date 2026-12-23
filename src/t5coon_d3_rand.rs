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

pub use crate::t5payload_len::{PayloadLengthDecision, PayloadLengthPolicy};
use crate::t5payload_len::{
    calculate_padding_len, calculate_varying_useful_len, free_payload_zone,
};

use crate::w1utils::check_probability;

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

/// Resolve the payload length, fake flag, and padding requirement for one packet.
///
/// `payload_len` is the useful payload available from the source. Random variation is
/// enabled only when `cp.length_trimming_range()` is `Some`:
///
/// - `Exact`: fixed useful bytes, zero padding;
/// - `VaryUseful`: file Data picks a bounded useful length and never pads;
/// - `FixedUsefulWithPadding`: fixed useful bytes plus a random padding tail whose NEDT
///   flag is set only when that tail is non-empty;
/// - fake: zero useful bytes plus an unmarked random filler payload.
///
/// The free payload zone is derived from the topology overhead and is validated before
/// any length is selected.
#[allow(clippy::too_many_arguments)]
pub fn get_pack_len_and_is_fake(
    cp: &WsConnectParam,
    fake_mode: FakeMode,
    policy: PayloadLengthPolicy,
    payload_len: &usize,
    overhead_len: &usize,
    rand_for_fake: Option<u32>,
    rand_for_range: Option<usize>,
) -> Result<PayloadLengthDecision, String> {
    let was_set_fake = fake_mode.resolve(cp, rand_for_fake)?;
    let free_len_zone =
        free_payload_zone(cp.mtu(), *overhead_len).map_err(|error| error.err_to_str())?;

    if was_set_fake {
        return fake_length_decision(cp, free_len_zone, rand_for_range);
    }
    if *payload_len > free_len_zone {
        return Err(format!(
            "useful payload length {payload_len} exceeds free payload zone {free_len_zone}"
        ));
    }
    real_length_decision(cp, policy, *payload_len, free_len_zone, rand_for_range)
}

/// Fake packets carry zero useful bytes; with a trim range the whole payload area is
/// unmarked random filler. Without a trim range the payload area stays empty.
fn fake_length_decision(
    cp: &WsConnectParam,
    free_len_zone: usize,
    rand_for_range: Option<usize>,
) -> Result<PayloadLengthDecision, String> {
    let final_len = match cp.length_trimming_range() {
        Some(range) => {
            let rand_n = rand_for_range
                .ok_or("rand_for_range must be Some when length_trimming_range() is Some")?;
            calculate_padding_len(free_len_zone, rand_n, range)?
        },
        None => 0,
    };
    PayloadLengthDecision::try_new(0, final_len, true, false)
}

/// Choose the real packet length according to the explicit policy.
fn real_length_decision(
    cp: &WsConnectParam,
    policy: PayloadLengthPolicy,
    useful_len: usize,
    free_len_zone: usize,
    rand_for_range: Option<usize>,
) -> Result<PayloadLengthDecision, String> {
    match policy {
        PayloadLengthPolicy::Exact => {
            PayloadLengthDecision::try_new(useful_len, useful_len, false, false)
        },
        PayloadLengthPolicy::VaryUseful => {
            let chosen = adjust_payload_len(&useful_len, &free_len_zone, cp, rand_for_range)?;
            PayloadLengthDecision::try_new(chosen, chosen, false, false)
        },
        PayloadLengthPolicy::FixedUsefulWithPadding => {
            let padding_len = fixed_padding_len(cp, useful_len, free_len_zone, rand_for_range)?;
            let final_len = useful_len
                .checked_add(padding_len)
                .ok_or("padding length overflow")?;
            PayloadLengthDecision::try_new(useful_len, final_len, false, final_len > useful_len)
        },
    }
}

/// Choose the rare padding tail for a fixed-useful packet.
fn fixed_padding_len(
    cp: &WsConnectParam,
    useful_len: usize,
    free_len_zone: usize,
    rand_for_range: Option<usize>,
) -> Result<usize, String> {
    if useful_len == 0 {
        return Ok(0);
    }
    let Some(range) = cp.length_trimming_range() else {
        return Ok(0);
    };
    let rand_n =
        rand_for_range.ok_or("rand_for_range must be Some when length_trimming_range() is Some")?;
    let available_padding = free_len_zone.checked_sub(useful_len).ok_or_else(|| {
        format!("useful payload length {useful_len} exceeds free payload zone {free_len_zone}")
    })?;
    calculate_padding_len(available_padding, rand_n, range)
}

/// Randomly select a file Data useful length without exceeding the offered bytes.
///
/// If `cp.length_trimming_range()` is `None`, the offered length remains unchanged.
pub(crate) fn adjust_payload_len(
    payload_len: &usize,
    free_len_zone: &usize,
    cp: &WsConnectParam,
    rand_for_range: Option<usize>,
) -> Result<usize, String> {
    let Some(rangee) = cp.length_trimming_range() else {
        return Ok(*payload_len);
    };
    let rand_n =
        rand_for_range.ok_or("rand_for_range must be Some when length_trimming_range() is Some")?;
    calculate_varying_useful_len(*payload_len, *free_len_zone, rand_n, rangee)
}

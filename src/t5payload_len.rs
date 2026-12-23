//! Explicit payload-length policies and checked length/padding calculations.
//!
//! All randomization is driven by `length_trimming_range`. When that option is
//! `None`, real sources keep their exact useful length, fake packets carry no filler,
//! and padding is always zero.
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

use crate::w1types::WTypeErr;

/// Return the payload space left after packet overhead.
pub(crate) fn free_payload_zone(mtu: usize, overhead: usize) -> Result<usize, WTypeErr> {
    mtu.checked_sub(overhead).ok_or_else(|| {
        WTypeErr::WorkTimeErr(format!(
            "mtu {mtu} is smaller than packet overhead {overhead}"
        ))
    })
}

/// Cap file Data to one packet's payload zone before random selection.
///
/// Other policies carry an exact source length and are validated against the free zone
/// by the length resolver.
pub(crate) fn capped_real_payload_len(
    policy: PayloadLengthPolicy,
    real_payload_len: usize,
    free_payload_zone: usize,
) -> usize {
    if matches!(policy, PayloadLengthPolicy::VaryUseful) {
        real_payload_len.min(free_payload_zone)
    } else {
        real_payload_len
    }
}

/// Selects how a real outbound packet may vary its payload length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadLengthPolicy {
    /// Keep the useful payload exact and never add padding.
    Exact,
    /// Randomly vary the useful payload length; padding is never added.
    VaryUseful,
    /// Keep the useful payload exact and optionally append random padding.
    FixedUsefulWithPadding,
}

/// Validated payload-length decision for one outbound packet.
///
/// The invariants make ambiguous combinations unrepresentable: `useful_len` never
/// exceeds `final_len`, real padding exists exactly when `final_len > useful_len`, and
/// fake packets have no useful bytes and never set the NEDT/padding marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PayloadLengthDecision {
    useful_len: usize,
    final_len: usize,
    is_fake: bool,
    needs_padding: bool,
}

impl PayloadLengthDecision {
    /// Build a decision after validating all length/padding invariants.
    pub(crate) fn try_new(
        useful_len: usize,
        final_len: usize,
        is_fake: bool,
        needs_padding: bool,
    ) -> Result<Self, String> {
        if useful_len > final_len {
            return Err(format!(
                "useful payload length {useful_len} exceeds final payload length {final_len}"
            ));
        }
        if is_fake {
            if useful_len != 0 {
                return Err(format!(
                    "fake packet must have zero useful payload, got {useful_len}"
                ));
            }
            if needs_padding {
                return Err("fake packet filler must not set the padding marker".to_string());
            }
        } else if needs_padding != (final_len > useful_len) {
            return Err(format!(
                "inconsistent padding marker for useful {useful_len} and final {final_len}"
            ));
        }
        if needs_padding && useful_len == 0 {
            return Err("padding requires at least one useful payload byte".to_string());
        }
        Ok(Self {
            useful_len,
            final_len,
            is_fake,
            needs_padding,
        })
    }

    /// Number of useful bytes supplied by the selected source.
    pub fn useful_len(&self) -> usize {
        self.useful_len
    }

    /// Total payload-region length, including padding or fake filler.
    pub fn final_len(&self) -> usize {
        self.final_len
    }

    /// Whether this is a fake packet.
    pub fn is_fake(&self) -> bool {
        self.is_fake
    }

    /// Whether the final payload extends the useful bytes with NEDT padding.
    pub fn needs_padding(&self) -> bool {
        self.needs_padding
    }
}

/// Legacy asymmetric length adjustment used by `fuck_coeff_of_rand_pack_trim`.
///
/// Kept as the single implementation of the historical `range / 2` plus
/// `rand % range` formula. Results are clamped to `[1, max_len]`.
pub(crate) fn calculate_legacy_adjusted_len(
    max_len: usize,
    payload_len: usize,
    rand_num: usize,
    rand_range: usize,
    no_trim: bool,
) -> Result<usize, String> {
    if max_len == 0 {
        return Err("max_len must be greater than 0".to_string());
    }

    let range = if rand_range > max_len {
        max_len
    } else {
        rand_range
    };
    let half_range = range.checked_div(2).unwrap_or(0);
    let random_offset = rand_num.checked_rem(range).unwrap_or(0);

    // The historical helper saturates at usize boundaries before clamping to max_len;
    // keep that domain behavior exactly so legacy callers remain compatible.
    let adjusted = if no_trim {
        payload_len.saturating_add(random_offset)
    } else if payload_len >= half_range {
        payload_len
            .saturating_sub(half_range)
            .saturating_add(random_offset)
    } else {
        let deficit = half_range.saturating_sub(payload_len);
        if random_offset <= deficit {
            0
        } else {
            random_offset.saturating_sub(deficit)
        }
    };

    let at_least_one = if adjusted == 0 { 1 } else { adjusted };
    Ok(if at_least_one > max_len {
        max_len
    } else {
        at_least_one
    })
}

/// Vary a file source's useful payload length without creating padding.
///
/// The historical asymmetric formula is evaluated with the free payload zone as its
/// maximum, then capped to the actual available useful bytes. A chosen length is
/// therefore always satisfiable by taking exactly that many bytes from the file.
pub(crate) fn calculate_varying_useful_len(
    base_useful_len: usize,
    free_len_zone: usize,
    rand_num: usize,
    range: usize,
) -> Result<usize, String> {
    let adjusted =
        calculate_legacy_adjusted_len(free_len_zone, base_useful_len, rand_num, range, false)?;
    Ok(if adjusted > base_useful_len {
        base_useful_len
    } else {
        adjusted
    })
}

/// Choose a random padding length in `0..min(range, available_padding)`.
///
/// Zero is valid and means no padding and no NEDT marker. The effective range is
/// capped by the remaining free payload zone so the final packet never exceeds the MTU.
pub(crate) fn calculate_padding_len(
    available_padding: usize,
    rand_num: usize,
    range: usize,
) -> Result<usize, String> {
    if available_padding == 0 || range == 0 {
        return Ok(0);
    }
    let effective_range = if range > available_padding {
        available_padding
    } else {
        range
    };
    rand_num
        .checked_rem(effective_range)
        .ok_or_else(|| "padding modulus must be greater than zero".to_string())
}

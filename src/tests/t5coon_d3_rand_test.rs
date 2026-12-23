#![allow(clippy::indexing_slicing)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::as_conversions)]
#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::integer_division)]
//#![allow(clippy::expect_used)]
#![allow(clippy::unreachable)]
#![allow(clippy::todo)]
#![allow(clippy::float_cmp)]
#![forbid(unsafe_code)]

use crate::t5coon_d3_rand::*;
use crate::tests::t5connector_test::fast_wconn_maker;
use crate::w1utils::check_probability;
use crate::w1utils::fuck_coeff_of_rand_pack_trim;
mod tests {
    use super::*;

    #[test]
    fn fake_mode_from_is_fake_maps_both_values() {
        assert_eq!(FakeMode::from_is_fake(false), FakeMode::Real);
        assert_eq!(FakeMode::from_is_fake(true), FakeMode::Fake);
    }

    #[test]
    fn fake_mode_forced_projection_covers_all_variants() {
        assert_eq!(FakeMode::Real.forced_is_fake(), Some(false));
        assert_eq!(FakeMode::Fake.forced_is_fake(), Some(true));
        assert_eq!(FakeMode::Random.forced_is_fake(), None);
    }

    #[test]
    fn fake_mode_allows_empty_fback_only_for_fake() {
        assert!(!FakeMode::Real.allows_empty_fback());
        assert!(FakeMode::Fake.allows_empty_fback());
        assert!(!FakeMode::Random.allows_empty_fback());
    }

    #[test]
    fn fake_mode_forced_variants_ignore_configured_probability() {
        let mut temp = fast_wconn_maker().connect_param().as_ref().clone();
        temp.need_use_random.percent_fake_any_packets = Some((0.5f64 * u32::MAX as f64) as u32);
        let cp = temp;

        assert!(!FakeMode::Real.resolve(&cp, Some(0)).unwrap());
        assert!(FakeMode::Fake.resolve(&cp, Some(u32::MAX)).unwrap());
    }

    #[test]
    fn decide_fake_forced_true_returns_false() {
        // force_no_edit_pack_type = Some(true)  → no fake

        let mut temp = fast_wconn_maker().connect_param().as_ref().clone();

        temp.need_use_random.percent_fake_any_packets = Some((0.9f64 * u32::MAX as f64) as u32);

        let cp = temp;
        assert!(!FakeMode::Real.resolve(&cp, Some(0)).unwrap());
    }

    #[test]
    fn decide_fake_forced_false_returns_true() {
        // force_no_edit_pack_type = Some(false) → fake

        let mut temp = fast_wconn_maker().connect_param().as_ref().clone();

        temp.need_use_random.percent_fake_any_packets = Some((0.0f64 * u32::MAX as f64) as u32);

        let cp = temp;

        assert!(FakeMode::Fake.resolve(&cp, Some(0)).unwrap());
    }

    #[test]
    fn decide_fake_no_probability_returns_false() {
        let mut temp = fast_wconn_maker().connect_param().as_ref().clone();

        temp.need_use_random.percent_fake_any_packets = None;

        let cp = temp;

        assert!(!FakeMode::Random.resolve(&cp, Some(123)).unwrap());
    }

    #[test]
    fn decide_fake_missing_rand_is_error() {
        let mut temp = fast_wconn_maker().connect_param().as_ref().clone();

        temp.need_use_random.percent_fake_any_packets = Some((0.5f64 * u32::MAX as f64) as u32);

        let cp = temp;
        assert!(FakeMode::Random.resolve(&cp, None).is_err());
    }

    #[test]
    fn decide_fake_uses_probability1() {
        let mut temp = fast_wconn_maker().connect_param().as_ref().clone();

        // 50% fake → coeff ≈ u32::MAX / 2
        temp.need_use_random.percent_fake_any_packets = Some((0.5f64 * u32::MAX as f64) as u32);

        let cp = temp;

        let coeff = cp.percent_fake_any_packets().unwrap();

        // `decide_fake_status` must not reinterpret `rand`:
        // when `force=None` and `coeff=Some(...)`, it must delegate `check_probability` as is.
        for rand in [0u32, 1, u32::MAX / 2, u32::MAX - 1, u32::MAX] {
            let expected = check_probability(coeff, rand);
            let actual = FakeMode::Random.resolve(&cp, Some(rand)).unwrap();
            assert_eq!(
                actual, expected,
                "decide_fake_status diverged from check_probability at rand={rand}, coeff={coeff}"
            );
        }

        // Note: At a 50% threshold, the extreme values ​​of `rand` should yield
        // different results — otherwise, the coefficient is effectively "not working."
        let low = FakeMode::Random.resolve(&cp, Some(0)).unwrap();
        let high = FakeMode::Random.resolve(&cp, Some(u32::MAX)).unwrap();
        assert_ne!(
            low, high,
            "50% threshold should distinguish rand=0 from rand=u32::MAX"
        );
    }

    #[test]
    fn adjust_len_no_range_returns_same() {
        let mut temp = fast_wconn_maker().connect_param().as_ref().clone();

        temp.need_use_random.length_trimming_range = None;

        let cp = temp;
        let len = 100;
        let free_len_zone = 1000;

        assert_eq!(
            adjust_payload_len(&len, &free_len_zone, &cp, None).unwrap(),
            len
        );
    }

    #[test]
    fn adjust_len_missing_rand_is_error() {
        let mut temp = fast_wconn_maker().connect_param().as_ref().clone();

        // A valid value (1 <= x <= mtu), so that the "range is Some" branch is reachable.
        temp.need_use_random.length_trimming_range = Some(1);

        let cp = temp;
        let len = 100;
        let free_len_zone = 1000;

        assert!(adjust_payload_len(&len, &free_len_zone, &cp, None).is_err());
    }

    #[test]
    fn adjust_len_applies_range() {
        let mut temp = fast_wconn_maker().connect_param().as_ref().clone();

        temp.need_use_random.length_trimming_range = Some(1);

        let cp = temp;
        let len = 100;
        let free_len_zone = 1000;
        let rand_n = 7;

        let rangee = cp.length_trimming_range().unwrap();
        let expected = fuck_coeff_of_rand_pack_trim(&free_len_zone, &len, &rand_n, &rangee, false)
            .unwrap()
            .min(len);

        assert_eq!(
            adjust_payload_len(&len, &free_len_zone, &cp, Some(rand_n)).unwrap(),
            expected
        );
    }

    #[test]
    fn get_pack_len_no_random_returns_input_unchanged() {
        let mut temp = fast_wconn_maker().connect_param().as_ref().clone();

        // Disable all random options so that need_init_random() returns false.
        temp.need_use_random.percent_fake_any_packets = None;
        temp.need_use_random.length_trimming_range = None;

        let cp = temp;

        // Explicitly verify the test's premise: if fast_wconn_maker()
        // enables some additional random option by default, this assert
        // will indicate that it needs to be disabled right here.
        assert!(!cp.need_init_random());

        let decision = get_pack_len_and_is_fake(
            &cp,
            FakeMode::Random,
            PayloadLengthPolicy::VaryUseful,
            &77,
            &13,
            None,
            None,
        )
        .unwrap();
        assert_eq!(decision.useful_len(), 77);
        assert_eq!(decision.final_len(), 77);
        assert!(!decision.is_fake());
        assert!(!decision.needs_padding());
    }

    #[test]
    fn forced_fake_wins_over_disabled_random() {
        let mut temp = fast_wconn_maker().connect_param().as_ref().clone();
        temp.need_use_random.percent_fake_any_packets = None;
        temp.need_use_random.length_trimming_range = None;

        let decision = get_pack_len_and_is_fake(
            &temp,
            FakeMode::Fake,
            PayloadLengthPolicy::Exact,
            &77,
            &13,
            None,
            None,
        )
        .unwrap();
        assert_eq!(decision.useful_len(), 0);
        assert_eq!(decision.final_len(), 0);
        assert!(decision.is_fake());
        assert!(!decision.needs_padding());
    }

    #[test]
    fn exact_policy_bypasses_random_without_padding() {
        let mut temp = fast_wconn_maker().connect_param().as_ref().clone();
        temp.need_use_random.percent_fake_any_packets = None;
        temp.need_use_random.length_trimming_range = Some(500);

        let decision = get_pack_len_and_is_fake(
            &temp,
            FakeMode::Real,
            PayloadLengthPolicy::Exact,
            &120,
            &13,
            None,
            None,
        )
        .unwrap();
        assert_eq!(decision.useful_len(), 120);
        assert_eq!(decision.final_len(), 120);
        assert!(!decision.is_fake());
        assert!(!decision.needs_padding());
    }

    #[test]
    fn length_above_free_zone_is_error() {
        let temp = fast_wconn_maker().connect_param().as_ref().clone();
        let free_zone = temp.mtu().checked_sub(13).unwrap();

        assert!(
            get_pack_len_and_is_fake(
                &temp,
                FakeMode::Real,
                PayloadLengthPolicy::Exact,
                &(free_zone + 1),
                &13,
                None,
                None,
            )
            .is_err()
        );
    }
}

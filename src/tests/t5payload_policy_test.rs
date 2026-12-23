//! Explicit payload-length policy and padding decision tests.

#![allow(clippy::indexing_slicing)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::as_conversions)]
#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::integer_division)]
#![allow(clippy::float_cmp)]
#![allow(clippy::unreachable)]
#![allow(clippy::todo)]

use crate::t4param::WsConnectParam;
use crate::t5coon_d3_rand::{
    FakeMode, PayloadLengthDecision, PayloadLengthPolicy, get_pack_len_and_is_fake,
};
use crate::tests::harness_test::test_param_with_random;
use crate::w1types::PackScheme;

fn test_cp(trim: Option<usize>, fake: Option<f32>) -> WsConnectParam {
    test_param_with_random(fake, trim)
}

fn data_overhead(cp: &WsConnectParam) -> usize {
    match cp.sheme() {
        PackScheme::OnePack(topology) => topology.overhead_len(),
        PackScheme::GroupPack(_) => panic!("test parameters use one topology"),
    }
}

fn decide(
    cp: &WsConnectParam,
    mode: FakeMode,
    policy: PayloadLengthPolicy,
    useful_len: usize,
    overhead: usize,
    rand_range: Option<usize>,
) -> Result<PayloadLengthDecision, String> {
    get_pack_len_and_is_fake(
        cp,
        mode,
        policy,
        &useful_len,
        &overhead,
        Some(0),
        rand_range,
    )
}

#[test]
fn payload_length_decision_enforces_invariants() {
    for (useful, final_len, is_fake, needs_padding) in [
        (5usize, 4usize, false, false),
        (1, 1, true, false),
        (0, 2, true, true),
        (1, 1, false, true),
        (1, 2, false, false),
        (0, 1, false, true),
    ] {
        assert!(
            PayloadLengthDecision::try_new(useful, final_len, is_fake, needs_padding).is_err(),
            "invalid tuple must be rejected: {useful}/{final_len}/{is_fake}/{needs_padding}"
        );
    }

    let valid = PayloadLengthDecision::try_new(1, 3, false, true).unwrap();
    assert_eq!(valid.useful_len(), 1);
    assert_eq!(valid.final_len(), 3);
    assert!(!valid.is_fake());
    assert!(valid.needs_padding());

    let fake = PayloadLengthDecision::try_new(0, 4, true, false).unwrap();
    assert_eq!(fake.useful_len(), 0);
    assert_eq!(fake.final_len(), 4);
    assert!(fake.is_fake());
    assert!(!fake.needs_padding());
}

#[test]
fn trim_range_gates_randomization_even_when_rng_is_needed_for_fake_probability() {
    let cp = test_cp(None, Some(0.5));
    assert!(cp.need_init_random());
    let overhead = data_overhead(&cp);

    for policy in [
        PayloadLengthPolicy::Exact,
        PayloadLengthPolicy::VaryUseful,
        PayloadLengthPolicy::FixedUsefulWithPadding,
    ] {
        let decision = decide(&cp, FakeMode::Real, policy, 10, overhead, Some(99)).unwrap();
        assert_eq!(decision.useful_len(), 10, "policy={policy:?}");
        assert_eq!(decision.final_len(), 10, "policy={policy:?}");
        assert!(!decision.is_fake(), "policy={policy:?}");
        assert!(!decision.needs_padding(), "policy={policy:?}");
    }

    let fake = decide(
        &cp,
        FakeMode::Fake,
        PayloadLengthPolicy::Exact,
        10,
        overhead,
        Some(99),
    )
    .unwrap();
    assert_eq!(fake.useful_len(), 0);
    assert_eq!(fake.final_len(), 0);
    assert!(fake.is_fake());
    assert!(!fake.needs_padding());

    let random_fake = decide(
        &cp,
        FakeMode::Random,
        PayloadLengthPolicy::Exact,
        10,
        overhead,
        Some(99),
    )
    .unwrap();
    assert_eq!(random_fake.useful_len(), 0);
    assert_eq!(random_fake.final_len(), 0);
    assert!(random_fake.is_fake());
    assert!(!random_fake.needs_padding());
}

#[test]
fn vary_useful_data_uses_asymmetric_formula_and_caps_to_offered_bytes() {
    let cp = test_cp(Some(50), None);
    let overhead = data_overhead(&cp);
    let free = cp.mtu() - overhead;
    assert!(free > 50);

    for (offered, rand, expected) in [
        (100usize, 0usize, 75usize),
        (100, 25, 100),
        (100, 49, 100),
        (3, 22, 1),
        (3, 23, 1),
        (3, 30, 3),
    ] {
        let decision = decide(
            &cp,
            FakeMode::Real,
            PayloadLengthPolicy::VaryUseful,
            offered,
            overhead,
            Some(rand),
        )
        .unwrap();
        assert_eq!(
            decision.useful_len(),
            expected,
            "offered={offered} rand={rand}"
        );
        assert_eq!(
            decision.final_len(),
            expected,
            "offered={offered} rand={rand}"
        );
        assert!(!decision.is_fake());
        assert!(!decision.needs_padding());
    }

    for rand in [0usize, 1, 25, 49] {
        let decision = decide(
            &cp,
            FakeMode::Real,
            PayloadLengthPolicy::VaryUseful,
            free,
            overhead,
            Some(rand),
        )
        .unwrap();
        assert_eq!(decision.useful_len(), decision.final_len());
        assert!(decision.final_len() <= free);
        assert!(!decision.needs_padding());
    }
}

#[test]
fn fixed_useful_padding_is_zero_based_and_bounded_by_available_zone() {
    let cp = test_cp(Some(50), None);
    let overhead = data_overhead(&cp);

    let zero = decide(
        &cp,
        FakeMode::Real,
        PayloadLengthPolicy::FixedUsefulWithPadding,
        10,
        overhead,
        Some(0),
    )
    .unwrap();
    assert_eq!(zero.useful_len(), 10);
    assert_eq!(zero.final_len(), 10);
    assert!(!zero.needs_padding());

    let padded = decide(
        &cp,
        FakeMode::Real,
        PayloadLengthPolicy::FixedUsefulWithPadding,
        10,
        overhead,
        Some(25),
    )
    .unwrap();
    assert_eq!(padded.useful_len(), 10);
    assert_eq!(padded.final_len(), 35);
    assert!(padded.needs_padding());

    // Leave only two bytes of free payload zone so padding is capped by MTU room.
    let tight_overhead = cp.mtu() - 12;
    for (rand, expected_padding) in [(7usize, 1usize), (8, 0)] {
        let decision = decide(
            &cp,
            FakeMode::Real,
            PayloadLengthPolicy::FixedUsefulWithPadding,
            10,
            tight_overhead,
            Some(rand),
        )
        .unwrap();
        assert_eq!(decision.final_len(), 10 + expected_padding, "rand={rand}");
        assert_eq!(
            decision.needs_padding(),
            expected_padding > 0,
            "rand={rand}"
        );
    }

    let empty = decide(
        &cp,
        FakeMode::Real,
        PayloadLengthPolicy::FixedUsefulWithPadding,
        0,
        overhead,
        Some(25),
    )
    .unwrap();
    assert_eq!(empty.final_len(), 0);
    assert!(!empty.needs_padding());
}

#[test]
fn exact_policy_and_fake_filler_follow_range_contract() {
    let cp = test_cp(Some(50), None);
    let overhead = data_overhead(&cp);

    let exact = decide(
        &cp,
        FakeMode::Real,
        PayloadLengthPolicy::Exact,
        10,
        overhead,
        Some(49),
    )
    .unwrap();
    assert_eq!(exact.useful_len(), 10);
    assert_eq!(exact.final_len(), 10);
    assert!(!exact.needs_padding());

    let fake_zero = decide(
        &cp,
        FakeMode::Fake,
        PayloadLengthPolicy::Exact,
        10,
        overhead,
        Some(0),
    )
    .unwrap();
    assert_eq!(fake_zero.useful_len(), 0);
    assert_eq!(fake_zero.final_len(), 0);
    assert!(fake_zero.is_fake());
    assert!(!fake_zero.needs_padding());

    let fake_filler = decide(
        &cp,
        FakeMode::Fake,
        PayloadLengthPolicy::Exact,
        10,
        overhead,
        Some(25),
    )
    .unwrap();
    assert_eq!(fake_filler.useful_len(), 0);
    assert_eq!(fake_filler.final_len(), 25);
    assert!(fake_filler.is_fake());
    assert!(!fake_filler.needs_padding());
}

#[test]
fn random_range_requires_rand_input_and_rejects_oversized_useful_payload() {
    let cp = test_cp(Some(50), None);
    let overhead = data_overhead(&cp);

    for policy in [
        PayloadLengthPolicy::VaryUseful,
        PayloadLengthPolicy::FixedUsefulWithPadding,
    ] {
        assert!(
            decide(&cp, FakeMode::Real, policy, 10, overhead, None).is_err(),
            "policy={policy:?} must require rand_for_range"
        );
    }
    assert!(
        decide(
            &cp,
            FakeMode::Fake,
            PayloadLengthPolicy::Exact,
            0,
            overhead,
            None
        )
        .is_err()
    );
    assert!(
        decide(
            &cp,
            FakeMode::Real,
            PayloadLengthPolicy::Exact,
            10,
            overhead,
            None
        )
        .is_ok()
    );

    let free = cp.mtu() - overhead;
    for policy in [
        PayloadLengthPolicy::Exact,
        PayloadLengthPolicy::VaryUseful,
        PayloadLengthPolicy::FixedUsefulWithPadding,
    ] {
        assert!(
            decide(&cp, FakeMode::Real, policy, free + 1, overhead, Some(0)).is_err(),
            "policy={policy:?} must reject useful_len above free zone"
        );
    }
}

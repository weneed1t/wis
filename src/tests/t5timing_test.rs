//! Timing-model tests for step 11_1: EMA instability, RTT/jitter, and RTO.
//!
//! These tests use only the deterministic harness and a virtual clock.

#![allow(clippy::unwrap_used)]
#![allow(clippy::float_cmp)]
#![allow(clippy::as_conversions)]
#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::integer_division)]
#![allow(clippy::indexing_slicing)]

use std::rc::Rc;

use crate::t5conn_new::UnconfirmedPacket;
use crate::t5connecta::WakeDeadline;
use crate::t5coon_d3_rand::FakeMode;
use crate::tests::harness_test::{
    TestConn, test_connection_with_fresh_handshake, test_connection_with_fresh_handshake_and_sleep,
    test_connection_with_fresh_handshake_and_timing,
};
use crate::tests::t5recv_helpers::{
    NEW_KEY, build_packet, fback_payload, install_new_key, one_topology, parse_info, parsed_from,
};
use crate::w1types::{MyRole, PackType, Rcc};

const NOW: f32 = 10.0;

fn new_conn() -> TestConn {
    test_connection_with_fresh_handshake(MyRole::Initiator, 1101)
}

fn new_conn_with_sleep(sleep_time_fback: f32) -> TestConn {
    test_connection_with_fresh_handshake_and_sleep(MyRole::Initiator, 1101, sleep_time_fback)
}

fn new_conn_with_timing(sleep_time_fback: f32, rto_noise_filtering: f32) -> TestConn {
    test_connection_with_fresh_handshake_and_timing(
        MyRole::Initiator,
        1101,
        sleep_time_fback,
        rto_noise_filtering,
    )
}

fn write_body(conn: &mut TestConn, body: &[u8]) {
    conn.file_splitter
        .write_new_rc_file(Rcc::new(body.to_vec().into_boxed_slice()))
        .unwrap();
}

fn expected_instability(share: f32) -> f32 {
    share.clamp(0.0, 1.0)
}

#[test]
fn send_data_reported_next_resend_at_includes_sleep_time_fback() {
    const SLEEP: f32 = 20.0;
    let mut conn = new_conn_with_sleep(SLEEP);
    write_body(&mut conn, b"timing");
    let latency = conn.network_latency();

    let outcome = conn
        .send_data(FakeMode::Fake, |_gate| Ok(()), NOW)
        .unwrap()
        .into_outcome()
        .unwrap();

    assert_eq!(
        outcome.reported_next_resend_at,
        Some(f64::from(NOW + latency + SLEEP))
    );
    assert_eq!(
        conn.next_wake_in(NOW).resend,
        WakeDeadline::Some(latency + SLEEP)
    );
    assert_eq!(
        conn.next_wake_in(NOW + latency + SLEEP).resend,
        WakeDeadline::Some(0.0),
        "a deadline exactly at now is immediately actionable"
    );
    assert_eq!(
        conn.next_wake_in(NOW + latency + SLEEP + 0.1).resend,
        WakeDeadline::Overdue,
        "a past deadline is reported as overdue"
    );
    let (_, p_order) = conn.wait_queue.min_elem_id_and_p().unwrap();
    assert_eq!(p_order, NOW + latency);
}

#[test]
fn send_data_reported_next_resend_at_includes_rto_noise_filtering() {
    const SLEEP: f32 = 20.0;
    const NOISE: f32 = 5.0;
    let mut conn = new_conn_with_timing(SLEEP, NOISE);
    write_body(&mut conn, b"timing");
    let latency = conn.network_latency();

    let outcome = conn
        .send_data(FakeMode::Fake, |_gate| Ok(()), NOW)
        .unwrap()
        .into_outcome()
        .unwrap();

    assert_eq!(
        outcome.reported_next_resend_at,
        Some(f64::from(NOW + latency + SLEEP + NOISE))
    );
    assert_eq!(
        conn.next_wake_in(NOW).resend,
        WakeDeadline::Some(latency + SLEEP + NOISE)
    );
    let (_, p_order) = conn.wait_queue.min_elem_id_and_p().unwrap();
    assert_eq!(
        p_order,
        NOW + latency,
        "the raw RTO must not include the noise guard"
    );
}

#[test]
fn send_data_next_wake_in_uses_the_promoted_oldest_deadline() {
    let mut conn = new_conn();
    write_body(&mut conn, &[0x5A; 4096]);
    let latency = conn.network_latency();
    let first = conn
        .send_data(FakeMode::Fake, |_gate| Ok(()), NOW)
        .unwrap()
        .into_outcome()
        .unwrap();
    let oldest_p_order = NOW + latency;
    assert_eq!(
        first.reported_next_resend_at,
        Some(f64::from(oldest_p_order))
    );
    assert_eq!(conn.next_wake_in(NOW).resend, WakeDeadline::Some(latency));

    // The second request is earlier, but WSWaitQueue promotes it to the current
    // maximum. Both the returned report and next_wake_in must use the applied
    // deadline.
    conn.network_latency = 10.0;
    let second = conn
        .send_data(FakeMode::Fake, |_gate| Ok(()), NOW + 1.0)
        .unwrap()
        .into_outcome()
        .unwrap();
    assert_eq!(
        second.reported_next_resend_at,
        Some(f64::from(oldest_p_order))
    );
    assert_eq!(
        conn.next_wake_in(NOW + 1.0).resend,
        WakeDeadline::Some(oldest_p_order - (NOW + 1.0))
    );
}

#[test]
fn next_wake_in_resend_uses_the_earliest_wait_packet() {
    const SLEEP: f32 = 20.0;
    const NOISE: f32 = 5.0;
    let mut conn = new_conn_with_timing(SLEEP, NOISE);
    for (ctr, p_order) in [(0u64, NOW + 1.0), (2, NOW + 100.0)] {
        conn.wait_queue
            .push(
                ctr,
                p_order,
                UnconfirmedPacket {
                    attempts: 0,
                    payload: Rc::from(vec![0u8].into_boxed_slice()),
                    is_fake: false,
                },
            )
            .unwrap();
    }

    assert_eq!(
        conn.next_wake_in(NOW).resend,
        WakeDeadline::Some(1.0 + SLEEP + NOISE),
        "the earliest packet, not the latest insertion, must win"
    );
}

#[test]
fn next_wake_in_reports_no_work_only_when_all_paths_are_empty() {
    let conn = new_conn();
    let wake = conn.next_wake_in(NOW);
    assert_eq!(wake.fback, WakeDeadline::None);
    assert_eq!(wake.resend, WakeDeadline::None);
    assert!(!wake.send);
    assert!(!wake.has_work());
}

#[test]
fn next_wake_in_fback_uses_first_arrival_and_ignores_noise() {
    const SLEEP: f32 = 20.0;
    const NOISE: f32 = 5.0;
    let conn = new_conn_with_timing(SLEEP, NOISE);
    conn.fback_queue
        .try_borrow_mut()
        .unwrap()
        .push(0, NOW)
        .unwrap();
    conn.fback_queue
        .try_borrow_mut()
        .unwrap()
        .push(2, NOW + 10.0)
        .unwrap();

    assert_eq!(conn.next_wake_in(NOW).fback, WakeDeadline::Some(SLEEP));
    assert_eq!(
        conn.next_wake_in(NOW + 5.0).fback,
        WakeDeadline::Some(SLEEP - 5.0)
    );
    assert_eq!(
        conn.next_wake_in(NOW + SLEEP).fback,
        WakeDeadline::Some(0.0)
    );
    assert_eq!(
        conn.next_wake_in(NOW).resend,
        WakeDeadline::None,
        "the wait queue is still empty"
    );
}

#[test]
fn next_wake_in_reports_both_deadlines() {
    const SLEEP: f32 = 20.0;
    const NOISE: f32 = 5.0;
    let mut conn = new_conn_with_timing(SLEEP, NOISE);
    conn.fback_queue
        .try_borrow_mut()
        .unwrap()
        .push(0, NOW + 5.0)
        .unwrap();
    conn.wait_queue
        .push(
            0,
            NOW + 10.0,
            UnconfirmedPacket {
                attempts: 0,
                payload: Rc::from(vec![0u8].into_boxed_slice()),
                is_fake: false,
            },
        )
        .unwrap();

    let wake = conn.next_wake_in(NOW);
    assert_eq!(wake.fback, WakeDeadline::Some(25.0));
    assert_eq!(wake.resend, WakeDeadline::Some(35.0));
    assert!(wake.has_work());

    conn.fback_queue
        .try_borrow_mut()
        .unwrap()
        .push(2, NOW + 30.0)
        .unwrap();
    assert_eq!(
        conn.next_wake_in(NOW).fback,
        WakeDeadline::Some(25.0),
        "later arrivals must not move the first deadline"
    );

    let mut second = new_conn_with_timing(SLEEP, NOISE);
    second
        .fback_queue
        .try_borrow_mut()
        .unwrap()
        .push(0, NOW + 30.0)
        .unwrap();
    second
        .wait_queue
        .push(
            0,
            NOW - 50.0,
            UnconfirmedPacket {
                attempts: 0,
                payload: Rc::from(vec![0u8].into_boxed_slice()),
                is_fake: false,
            },
        )
        .unwrap();
    assert_eq!(
        second.next_wake_in(NOW).resend,
        WakeDeadline::Overdue,
        "a deadline before now is overdue"
    );
    assert_eq!(second.next_wake_in(NOW).fback, WakeDeadline::Some(50.0));
}

#[test]
fn next_wake_in_reports_file_splitter_send_ready() {
    let mut conn = new_conn();
    write_body(&mut conn, b"queued");
    let wake = conn.next_wake_in(NOW);
    assert!(wake.send);
    assert!(wake.has_work());
}

#[test]
fn ema_span_matches_fback_queue_capacity() {
    let conn = new_conn();
    let capacity = conn.fback_queue.try_borrow().unwrap().capacity() as f32;
    assert_eq!(conn.f_resend_share_alpha(), 2.0 / (capacity + 1.0));
}

#[test]
fn no_events_keep_instability_at_zero() {
    let conn = new_conn();
    assert_eq!(conn.f_resend_share_share(), 0.0);
    assert_eq!(conn.network_unstability(), 0.0);
}

#[test]
fn all_send_events_keep_instability_at_zero() {
    let mut conn = new_conn();
    for _ in 0..100 {
        conn.f_record_send_event();
    }
    assert_eq!(conn.f_resend_share_share(), 0.0);
    assert_eq!(conn.network_unstability(), 0.0);
}

#[test]
fn all_resend_events_reach_one() {
    let mut conn = new_conn();
    for _ in 0..100 {
        conn.f_record_resend_event();
    }
    assert_eq!(conn.f_resend_share_share(), 1.0);
    assert_eq!(conn.network_unstability(), 1.0);
    assert!(conn.network_unstability().is_finite());
}

#[test]
fn mixed_events_follow_the_loss_fraction() {
    let mut conn = new_conn();
    // A 10-event cycle with 7 sends and 3 resends. Sampling at the end of a
    // full cycle keeps the periodic EMA near the intended 30% share.
    let cycle = [0u8, 1, 0, 1, 0, 0, 0, 0, 0, 1];
    for _ in 0..1000 {
        for event in cycle {
            if event == 0 {
                conn.f_record_send_event();
            } else {
                conn.f_record_resend_event();
            }
        }
    }

    let share = conn.f_resend_share_share();
    assert!(
        (share - 0.3).abs() < 0.01,
        "EMA share should converge near 0.3, got {share}"
    );
    let expected = expected_instability(share);
    assert!(
        (conn.network_unstability() - expected).abs() < 1.0e-6,
        "share={share} expected={expected} actual={}",
        conn.network_unstability()
    );
    assert!(
        (conn.network_unstability() - 0.3).abs() < 0.01,
        "30% resend share must map to about 0.30, got {}",
        conn.network_unstability()
    );
}

#[test]
fn hundred_sends_then_thirty_resends_match_the_ema_recurrence() {
    let mut conn = new_conn();
    let alpha = conn.f_resend_share_alpha();
    let mut expected = 0.0;
    let mut initialized = false;

    for index in 0..130 {
        let value = if index < 100 { 0.0 } else { 1.0 };
        if !initialized {
            expected = value;
            initialized = true;
        } else {
            expected = (1.0 - alpha) * expected + alpha * value;
        }
        if index < 100 {
            conn.f_record_send_event();
        } else {
            conn.f_record_resend_event();
        }
    }

    let share = conn.f_resend_share_share();
    assert_eq!(share, expected);
    assert_eq!(conn.network_unstability(), expected_instability(share));
    assert!(conn.network_unstability().is_finite());
    assert!((0.0..=1.0).contains(&conn.network_unstability()));
    // EMA is order-sensitive: 100 sends followed by 30 resends is not a 30% stream.
    assert!(
        share > 0.9,
        "burst sequence should keep recent resends: {share}"
    );
}

#[test]
fn failed_send_data_does_not_feed_the_ema() {
    let mut conn = new_conn();
    conn.f_record_resend_event();
    let before = conn.f_resend_share_share();

    let capacity = conn.wait_queue.capacity();
    for counter in 0..capacity {
        conn.wait_queue
            .push(
                counter as u64,
                0.0,
                UnconfirmedPacket {
                    attempts: 0,
                    payload: Rc::from(Vec::<u8>::new().into_boxed_slice()),
                    is_fake: false,
                },
            )
            .unwrap();
    }
    assert_eq!(conn.wait_queue.elems_in_me(), capacity);

    write_body(&mut conn, &[9u8; 64]);
    let result = conn.send_data(FakeMode::Real, |_gate| Ok(()), NOW);
    assert!(result.is_err(), "full wait_queue must reject send_data");
    assert_eq!(conn.f_resend_share_share(), before);
}

#[test]
fn successful_send_data_feeds_zero_for_real_and_fake_packets() {
    for is_fake in [false, true] {
        let mut conn = new_conn();
        conn.f_record_resend_event();
        let before = conn.f_resend_share_share();
        assert_eq!(before, 1.0);

        write_body(&mut conn, &[7u8; 64]);
        let outcome = conn
            .send_data(FakeMode::from_is_fake(is_fake), |_gate| Ok(()), NOW)
            .unwrap()
            .into_outcome()
            .unwrap();
        assert_eq!(outcome.is_fake, is_fake);

        let after = conn.f_resend_share_share();
        assert!(
            after < before && after > 0.0,
            "is_fake={is_fake} before={before} after={after}"
        );
    }
}

#[test]
fn send_fback_does_not_feed_the_ema() {
    let mut conn = new_conn();
    conn.f_record_resend_event();
    conn.fback_queue
        .try_borrow_mut()
        .unwrap()
        .push(0, 0.0)
        .unwrap();
    let before = conn.f_resend_share_share();

    conn.send_fback(FakeMode::Real, |_gate| Ok(()), NOW)
        .unwrap()
        .into_outcome()
        .unwrap();

    assert_eq!(conn.f_resend_share_share(), before);
}

#[test]
fn confirmation_timing_does_not_change_instability() {
    let mut conn = new_conn();
    conn.f_record_resend_event();
    assert_eq!(conn.network_unstability(), 1.0);

    conn.f_update_timing(100.0, 1, Some(50.0), 50.0);

    assert_eq!(
        conn.network_unstability(),
        1.0,
        "the old *= 0.5 placeholder must be gone"
    );
}

#[test]
fn stable_rtt_keeps_jitter_at_zero() {
    let mut conn = new_conn();
    let latency_before = conn.network_latency();
    let srtt_before = conn.f_srtt();

    conn.f_update_timing(100.0, 1, Some(50.0), 50.0);

    assert_eq!(conn.f_srtt(), srtt_before);
    assert_eq!(conn.network_jitter(), 0.0);
    assert_eq!(conn.network_latency(), latency_before);
}

#[test]
fn alternating_rtt_samples_raise_jitter_and_keep_rto_in_range() {
    let mut conn = new_conn();
    for sample in [10.0_f32, 100.0, 10.0, 100.0, 10.0, 100.0] {
        let now = 100.0;
        let p_my = 50.0;
        let min_deadline = now - p_my - sample + conn.network_latency();
        conn.f_update_timing(now, 1, Some(min_deadline), p_my);
    }

    assert!(conn.network_jitter() > 0.0);
    assert!(conn.network_jitter().is_finite());
    let min = conn.connect_param().min_ms_latency();
    let max = conn.connect_param().max_ms_latency();
    assert!(conn.network_latency() >= min);
    assert!(conn.network_latency() <= max);
}

#[test]
fn invalid_or_empty_rtt_samples_leave_timing_unchanged() {
    let mut conn = new_conn();
    let before = (
        conn.f_srtt(),
        conn.network_jitter(),
        conn.network_latency(),
        conn.network_unstability(),
    );

    let cases = [
        (NOW, 0, Some(10.0), 5.0),
        (f32::NAN, 1, Some(10.0), 5.0),
        (NOW, 1, Some(10.0), f32::NAN),
        (NOW, 1, Some(f32::INFINITY), 5.0),
        (NOW, 1, None, 5.0),
        (0.0, 1, Some(1000.0), 1000.0),
    ];
    for (now, removed, deadline, p_my) in cases {
        conn.f_update_timing(now, removed, deadline, p_my);
        assert_eq!(
            (
                conn.f_srtt(),
                conn.network_jitter(),
                conn.network_latency(),
                conn.network_unstability(),
            ),
            before,
            "now={now} removed={removed} deadline={deadline:?} p_my={p_my}"
        );
    }
}

#[test]
fn rtt_samples_and_rto_are_clamped() {
    let mut high = new_conn();
    let high_before = high.network_latency();
    high.f_update_timing(1000.0, 1, Some(0.0), 0.0);
    let min = high.connect_param().min_ms_latency();
    let max = high.connect_param().max_ms_latency();
    assert!(high.f_srtt() >= min);
    assert!(high.f_srtt() <= max);
    assert!(high.network_latency() >= high_before);
    assert!(high.network_latency() <= max);

    let mut low = new_conn();
    let low_before = low.network_latency();
    let low_srtt_before = low.f_srtt();
    low.f_update_timing(0.0, 1, Some(0.0), 40.0);
    assert!(low.f_srtt() >= min);
    assert!(low.f_srtt() <= max);
    assert!(low.f_srtt() < low_srtt_before);
    assert!(low.network_latency() >= min);
    assert!(low.network_latency() <= max);

    for _ in 0..100 {
        low.f_update_timing(0.0, 1, Some(0.0), 40.0);
    }
    assert!(low.f_srtt() >= min);
    assert!(low.network_latency() <= low_before);
}

#[test]
fn loss_margin_raises_the_rto_target() {
    let mut low = new_conn();
    let mut high = new_conn();
    high.f_record_resend_event();

    low.f_update_timing(100.0, 1, Some(50.0), 50.0);
    high.f_update_timing(100.0, 1, Some(50.0), 50.0);

    assert!(
        high.network_latency() > low.network_latency(),
        "high instability should raise the target: high={} low={}",
        high.network_latency(),
        low.network_latency()
    );
}

#[test]
fn resend_scan_backoff_is_applied_once() {
    let mut conn = new_conn();
    let before = conn.network_latency();
    let coefficient = conn.connect_param().latency_increase_coefficient();

    conn.f_record_resend_scan();
    let expected = (before * (1.0 + coefficient)).clamp(
        conn.connect_param().min_ms_latency(),
        conn.connect_param().max_ms_latency(),
    );
    assert_eq!(conn.network_latency(), expected);
}

#[test]
fn authenticated_fback_updates_rtt_and_jitter() {
    let mut conn = new_conn();
    conn.f_record_resend_event();
    let share_before = conn.f_resend_share_share();
    install_new_key(&mut conn, &NEW_KEY, None);
    conn.wait_queue
        .push(
            0,
            0.0,
            UnconfirmedPacket {
                attempts: 0,
                payload: Rc::from(vec![1u8].into_boxed_slice()),
                is_fake: false,
            },
        )
        .unwrap();

    let srtt_before = conn.f_srtt();
    let jitter_before = conn.network_jitter();
    let payload = fback_payload(&[0]);
    let mut bytes = build_packet(
        1,
        PackType::Fback,
        false,
        false,
        false,
        false,
        &NEW_KEY,
        &payload,
    );
    let topology = one_topology();
    let info = parse_info(&mut bytes, &topology, 0, 1);
    let parsed = parsed_from(&mut bytes, &topology, info);

    let outcome = conn.recv_data(parsed).unwrap();
    assert!(outcome.fback_processed);
    assert!(conn.wait_queue.elems_in_me() == 0);
    assert!(conn.f_srtt() > srtt_before);
    assert!(conn.network_jitter() > jitter_before);
    assert_eq!(conn.f_resend_share_share(), share_before);
}

#[test]
fn authenticated_fback_uses_the_earliest_removed_deadline() {
    let mut expected = new_conn();
    expected.f_update_timing(NOW, 2, Some(0.0), 1.0);

    let mut conn = new_conn();
    install_new_key(&mut conn, &NEW_KEY, None);
    for (counter, p_order) in [(0u64, 0.0_f32), (2, 20.0)] {
        conn.wait_queue
            .push(
                counter,
                p_order,
                UnconfirmedPacket {
                    attempts: 0,
                    payload: Rc::from(vec![counter as u8].into_boxed_slice()),
                    is_fake: false,
                },
            )
            .unwrap();
    }

    // The payload was built at t=1.0 from a batch whose first packet arrived at
    // t=0.0, so its serialized hold time is 1.0. With the earliest removed
    // deadline (0.0) the sample is NOW - 1.0 - 0.0 + network_latency.
    let payload = fback_payload(&[0, 2]);
    let mut bytes = build_packet(
        1,
        PackType::Fback,
        false,
        false,
        false,
        false,
        &NEW_KEY,
        &payload,
    );
    let topology = one_topology();
    let info = parse_info(&mut bytes, &topology, 0, 1);
    let parsed = parsed_from(&mut bytes, &topology, info);

    let outcome = conn.recv_data(parsed).unwrap();
    assert!(outcome.fback_processed);
    assert_eq!(conn.wait_queue.elems_in_me(), 0);
    assert_eq!(conn.f_srtt(), expected.f_srtt());
    assert_eq!(conn.network_jitter(), expected.network_jitter());
    assert_eq!(conn.network_latency(), expected.network_latency());
}

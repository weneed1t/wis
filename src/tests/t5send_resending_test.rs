//! Tests for `send_resending`: due-packet scan, fake/real identity, attempt
//! limits, exact payload preservation, key boundaries, and queue bookkeeping.

#![allow(clippy::indexing_slicing)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::as_conversions)]
#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::integer_division)]
#![allow(clippy::float_cmp)]
#![allow(clippy::unreachable)]
#![allow(clippy::todo)]

use std::rc::Rc;

use crate::t1dumb_srct::{DumpEnc, DumpEndCrypt, DumpNonser};
use crate::t1fields::{crypt, get_counter};
use crate::t5conn_new::UnconfirmedPacket;
use crate::t5connecta::{SendKind, SendOutcome};
use crate::tests::harness_test::{
    TestConn, test_connection, test_connection_with_random, test_connection_with_sleep_time_fback,
    test_connection_with_timing, test_param,
};
use crate::w1types::{Cryptlag, EncWis, MyRole, PackType, PackTypeGroup, WTypeErr};

const NOW: f32 = 30.0;

#[derive(Clone, Copy, Debug)]
enum DueState {
    Empty,
    NoneDue,
    OneDue,
    ManyDue,
}

#[derive(Clone, Copy, Debug)]
enum FakeMode {
    Real,
    Fake,
}

fn new_conn() -> TestConn {
    test_connection(MyRole::Initiator, 3001)
}

fn new_conn_with_sleep(sleep_time_fback: f32) -> TestConn {
    test_connection_with_sleep_time_fback(MyRole::Initiator, 3001, sleep_time_fback)
}

fn new_conn_with_timing(sleep_time_fback: f32, rto_noise_filtering: f32) -> TestConn {
    test_connection_with_timing(
        MyRole::Initiator,
        3001,
        sleep_time_fback,
        rto_noise_filtering,
    )
}

fn data_overhead(conn: &TestConn) -> usize {
    conn.connect_param()
        .sheme()
        .get_topol(0, PackTypeGroup::Data)
        .unwrap()
        .overhead_len()
}

fn max_payload_len(conn: &TestConn) -> usize {
    conn.connect_param().mtu() - data_overhead(conn)
}

fn push_packet(
    conn: &mut TestConn,
    ctr: u64,
    p_order: f32,
    attempts: usize,
    payload_len: usize,
    is_fake: bool,
) {
    push_payload(
        conn,
        ctr,
        p_order,
        attempts,
        vec![0x5A; payload_len],
        is_fake,
    );
}

fn push_payload(
    conn: &mut TestConn,
    ctr: u64,
    p_order: f32,
    attempts: usize,
    payload: Vec<u8>,
    is_fake: bool,
) {
    conn.wait_queue
        .push(
            ctr,
            p_order,
            UnconfirmedPacket {
                attempts,
                payload: Rc::from(payload.into_boxed_slice()),
                is_fake,
            },
        )
        .unwrap();
}

fn scan_wait(conn: &mut TestConn) -> Vec<(u64, f32, UnconfirmedPacket)> {
    let mut buf = Vec::with_capacity(conn.wait_queue.capacity());
    conn.wait_queue
        .get_elements_to(f32::MAX, Some(&mut buf))
        .unwrap();
    buf
}

fn queue_entry(conn: &mut TestConn, ctr: u64) -> Option<(f32, UnconfirmedPacket)> {
    scan_wait(conn)
        .into_iter()
        .find(|(id, _, _)| *id == ctr)
        .map(|(_, p_order, packet)| (p_order, packet))
}

fn expected_outcome(sent_len: usize, is_fake: bool, p_order: f32) -> Option<SendOutcome> {
    Some(SendOutcome {
        sent_len,
        is_fake,
        sent_kind: SendKind::Resending,
        next_resend_at: Some(f64::from(p_order)),
    })
}

fn limit_error(ctr: u64, attempts: usize, limit: usize) -> WTypeErr {
    WTypeErr::WorkTimeErr(format!(
        "packet ctr {ctr} has {attempts} attempts, max_num_attempts_resend_package is {limit}"
    ))
}

fn oversize_error(payload_len: usize, free: usize) -> WTypeErr {
    WTypeErr::WorkTimeErr(format!(
        "force_payload_len {payload_len} exceeds free payload zone {free}"
    ))
}

fn data_topology(conn: &TestConn) -> crate::t0pology::PackTopology {
    conn.connect_param()
        .sheme()
        .get_topol(0, PackTypeGroup::Data)
        .unwrap()
        .clone()
}

fn try_decrypt(
    conn: &TestConn,
    ctr: u64,
    sent_len: usize,
    key: &DumpEnc,
) -> Result<Vec<u8>, WTypeErr> {
    let topology = data_topology(conn);
    let mut packet = conn.non_alloc_buf[..sent_len].to_vec();
    crypt::<DumpEnc, DumpNonser, DumpEndCrypt>(
        &mut packet,
        &topology,
        Cryptlag::Decrypt,
        key,
        Some(&ctr),
        None,
    )?;
    Ok(packet)
}

fn payload_slice<'a>(conn: &TestConn, sent_len: usize, plain: &'a [u8]) -> &'a [u8] {
    let topology = data_topology(conn);
    &plain[topology.content_start_pos()..sent_len - topology.tag_len()]
}

fn decrypt_with_queue_key(conn: &TestConn, ctr: u64, sent_len: usize) -> Vec<u8> {
    let key = conn.encrypt.outgoing_data_key(ctr).unwrap().clone();
    try_decrypt(conn, ctr, sent_len, &key).unwrap()
}

fn old_key() -> DumpEnc {
    DumpEnc::new(&[1, 1, 1, 1], None::<&DumpEndCrypt>).unwrap()
}

fn new_key() -> DumpEnc {
    DumpEnc::new(&[9, 9, 9, 9], None::<&DumpEndCrypt>).unwrap()
}

fn install_new_key(conn: &mut TestConn, boundary: u64) {
    conn.encrypt
        .install_new(new_key(), Some(boundary), None)
        .unwrap();
}

#[test]
fn one_due_real_packet_is_resent_with_same_counter() {
    let mut conn = new_conn();
    let payload = vec![1u8, 2, 3, 4, 5];
    push_payload(&mut conn, 0, NOW - 1.0, 0, payload.clone(), false);
    let buffer_capacity = conn.prealoc_buf_wait_queue.capacity();
    let data_before = conn.my_ctr_data();

    let outcome = conn
        .send_resending(Some(false), |_gate| Ok(()), NOW)
        .unwrap()
        .unwrap();

    assert!(!outcome.is_fake);
    assert_eq!(outcome.sent_kind, SendKind::Resending);
    assert_eq!(outcome.sent_len, data_overhead(&conn) + payload.len());
    assert_eq!(
        outcome.next_resend_at,
        Some(f64::from(NOW + conn.network_latency()))
    );
    assert_eq!(conn.my_ctr_data(), data_before);
    assert_eq!(conn.prealoc_buf_wait_queue.capacity(), buffer_capacity);
    assert!(conn.prealoc_buf_wait_queue.is_empty());

    let (p_order, stored) = queue_entry(&mut conn, 0).unwrap();
    assert_eq!(p_order, NOW + conn.network_latency());
    assert_eq!(stored.attempts, 1);
    assert!(!stored.is_fake);
    assert_eq!(stored.payload.as_ref(), payload.as_slice());

    let plain = decrypt_with_queue_key(&conn, 0, outcome.sent_len);
    assert_eq!(payload_slice(&conn, outcome.sent_len, &plain), payload);
    let topology = data_topology(&conn);
    let (ctr, pack_type) = get_counter(&plain, &topology, 0, 0).unwrap();
    assert_eq!(ctr, 0);
    assert_eq!(pack_type, PackType::Data);
}

#[test]
fn resend_due_uses_p_order_plus_sleep_time_fback() {
    const SLEEP: f32 = 20.0;
    let mut conn = new_conn_with_sleep(SLEEP);
    let latency = conn.network_latency();
    push_packet(&mut conn, 0, 50.0, 0, 4, false);

    for now in [50.0, 69.0] {
        let outcome = conn.send_resending(None, |_gate| Ok(()), now).unwrap();
        assert!(
            outcome.is_none(),
            "raw RTO is expired at {now}, but p_order + sleep_time_fback is not"
        );
    }

    let outcome = conn
        .send_resending(None, |_gate| Ok(()), 70.0)
        .unwrap()
        .unwrap();
    assert_eq!(
        outcome.next_resend_at,
        Some(f64::from(70.0 + latency + SLEEP))
    );

    let (p_order, stored) = queue_entry(&mut conn, 0).unwrap();
    assert_eq!(p_order, 70.0 + latency);
    assert_eq!(stored.attempts, 1);
}

#[test]
fn resend_due_uses_p_order_plus_sleep_and_noise_filtering() {
    const SLEEP: f32 = 20.0;
    const NOISE: f32 = 5.0;
    let mut conn = new_conn_with_timing(SLEEP, NOISE);
    let latency = conn.network_latency();
    push_packet(&mut conn, 0, 50.0, 0, 4, false);

    for now in [50.0, 69.0, 74.0] {
        let outcome = conn.send_resending(None, |_gate| Ok(()), now).unwrap();
        assert!(
            outcome.is_none(),
            "raw RTO plus guards is not expired at {now}"
        );
    }

    let outcome = conn
        .send_resending(None, |_gate| Ok(()), 75.0)
        .unwrap()
        .unwrap();
    assert_eq!(
        outcome.next_resend_at,
        Some(f64::from(75.0 + latency + SLEEP + NOISE))
    );

    let (p_order, stored) = queue_entry(&mut conn, 0).unwrap();
    assert_eq!(p_order, 75.0 + latency);
    assert_eq!(stored.attempts, 1);
}

#[test]
fn fake_packet_stays_fake_and_skips_payload_callback() {
    let mut conn = new_conn();
    push_packet(&mut conn, 0, NOW - 1.0, 0, 0, true);
    let mut callback_called = false;

    let outcome = conn
        .send_resending(
            Some(true),
            |_gate| {
                callback_called = true;
                Ok(())
            },
            NOW,
        )
        .unwrap()
        .unwrap();

    assert!(!callback_called);
    assert!(outcome.is_fake);
    assert_eq!(outcome.sent_len, data_overhead(&conn));
    let (p_order, stored) = queue_entry(&mut conn, 0).unwrap();
    assert_eq!(p_order, NOW + conn.network_latency());
    assert_eq!(stored.attempts, 1);
    assert!(stored.is_fake);
    assert!(stored.payload.is_empty());
}

#[test]
fn multiple_due_packets_keep_order_and_return_last_hint() {
    let mut conn = new_conn();
    push_packet(&mut conn, 0, NOW - 3.0, 0, 0, true);
    push_packet(&mut conn, 2, NOW - 2.0, 0, 3, false);
    push_packet(&mut conn, 4, NOW - 1.0, 0, 0, true);
    let expected_hint = NOW + conn.network_latency();

    let outcome = conn
        .send_resending(None, |_gate| Ok(()), NOW)
        .unwrap()
        .unwrap();

    assert_eq!(outcome.next_resend_at, Some(f64::from(expected_hint)));
    assert!(outcome.is_fake);
    assert_eq!(outcome.sent_len, data_overhead(&conn));

    for ctr in [0u64, 2, 4] {
        let (p_order, stored) = queue_entry(&mut conn, ctr).unwrap();
        assert_eq!(p_order, expected_hint, "ctr={ctr}");
        assert_eq!(stored.attempts, 1, "ctr={ctr}");
        assert_eq!(ctr & 1, 0, "ctr={ctr}");
    }
    assert_eq!(queue_entry(&mut conn, 2).unwrap().1.payload.len(), 3);
}

#[test]
fn empty_and_not_due_queues_return_none_without_changes() {
    let mut conn = new_conn();
    assert!(
        conn.send_resending(None, |_gate| Ok(()), NOW)
            .unwrap()
            .is_none()
    );

    push_packet(&mut conn, 0, NOW + 1.0, 0, 2, false);
    let before = scan_wait(&mut conn);
    assert!(
        conn.send_resending(None, |_gate| Ok(()), NOW)
            .unwrap()
            .is_none()
    );
    assert_eq!(scan_wait(&mut conn), before);
}

#[test]
fn attempt_limit_is_reached_before_the_next_build() {
    let mut conn = new_conn();
    let limit = conn.connect_param().max_num_attempts_resend_package();
    push_packet(&mut conn, 0, NOW - 1.0, limit - 1, 1, false);

    conn.send_resending(None, |_gate| Ok(()), NOW)
        .unwrap()
        .unwrap();
    assert_eq!(queue_entry(&mut conn, 0).unwrap().1.attempts, limit);

    let due = NOW + conn.network_latency();
    let error = conn.send_resending(None, |_gate| Ok(()), due).unwrap_err();

    assert_eq!(error, limit_error(0, limit, limit));
    assert!(conn.was_killed);
    assert_eq!(queue_entry(&mut conn, 0).unwrap().1.attempts, limit);
}

#[test]
fn oversized_real_payload_fails_without_queue_change() {
    let mut conn = new_conn();
    let free = max_payload_len(&conn);
    push_packet(&mut conn, 0, NOW - 1.0, 0, free + 1, false);
    let before = scan_wait(&mut conn);

    let error = conn.send_resending(None, |_gate| Ok(()), NOW).unwrap_err();

    assert_eq!(error, oversize_error(free + 1, free));
    assert!(!conn.was_killed);
    assert_eq!(scan_wait(&mut conn), before);
}

#[test]
fn build_failure_after_payload_fill_keeps_the_packet() {
    let mut conn = new_conn();
    push_packet(&mut conn, 0, NOW - 1.0, 0, 3, false);
    let before = scan_wait(&mut conn);
    conn.fuck_mut_struct.get_mut().crc_gener = None;

    let error = conn.send_resending(None, |_gate| Ok(()), NOW).unwrap_err();

    assert_eq!(
        error,
        WTypeErr::CompileFieldsErr(
            "topology.head_crc_slice().is_some()  but crc is none".to_string()
        )
    );
    assert_eq!(scan_wait(&mut conn), before);
}

#[test]
fn random_fake_and_trim_settings_do_not_change_resend_identity() {
    let mtu = test_param().mtu();
    for is_fake in [false, true] {
        let mut conn = test_connection_with_random(MyRole::Initiator, 3002, Some(1.0), Some(mtu));
        let payload_len = if is_fake { 0 } else { 5 };
        push_packet(&mut conn, 0, NOW - 1.0, 0, payload_len, is_fake);

        let outcome = conn
            .send_resending(None, |_gate| Ok(()), NOW)
            .unwrap()
            .unwrap();

        assert_eq!(outcome.is_fake, is_fake, "is_fake={is_fake}");
        let expected_len = if is_fake {
            data_overhead(&conn)
        } else {
            data_overhead(&conn) + payload_len
        };
        assert_eq!(outcome.sent_len, expected_len, "is_fake={is_fake}");
        let stored = queue_entry(&mut conn, 0).unwrap().1;
        assert_eq!(stored.attempts, 1, "is_fake={is_fake}");
        assert_eq!(stored.is_fake, is_fake, "is_fake={is_fake}");
        assert_eq!(stored.payload.len(), payload_len, "is_fake={is_fake}");
    }
}

#[test]
fn resend_key_selection_uses_the_queue_counter_boundary() {
    let boundary = 4u64;
    for (ctr, use_old) in [(2u64, true), (4u64, true), (6u64, false)] {
        let mut conn = new_conn();
        install_new_key(&mut conn, boundary);
        push_packet(&mut conn, ctr, NOW - 1.0, 0, 3, false);

        let outcome = conn
            .send_resending(None, |_gate| Ok(()), NOW)
            .unwrap()
            .unwrap();

        let expected_key = if use_old { old_key() } else { new_key() };
        let wrong_key = if use_old { new_key() } else { old_key() };
        let plain = try_decrypt(&conn, ctr, outcome.sent_len, &expected_key).unwrap();
        assert_eq!(
            payload_slice(&conn, outcome.sent_len, &plain),
            &[0x5A, 0x5A, 0x5A],
            "ctr={ctr} use_old={use_old}"
        );
        let wrong_plain = try_decrypt(&conn, ctr, outcome.sent_len, &wrong_key).unwrap();
        assert_ne!(
            payload_slice(&conn, outcome.sent_len, &wrong_plain),
            &[0x5A, 0x5A, 0x5A],
            "ctr={ctr} use_old={use_old}"
        );
        assert_eq!(queue_entry(&mut conn, ctr).unwrap().1.attempts, 1);
    }
}

#[test]
fn fback_is_never_present_in_the_resend_queue() {
    let mut conn = new_conn();
    conn.fback_queue.push(0, NOW - 1.0).unwrap();
    conn.send_fback(Some(true), |_gate| Ok(()), NOW)
        .unwrap()
        .unwrap();

    assert!(conn.wait_queue.is_empty());
    assert!(
        conn.send_resending(None, |_gate| Ok(()), NOW)
            .unwrap()
            .is_none()
    );
}

#[test]
fn resend_matrix_checks_outcomes_errors_and_side_effects() {
    let max_free = max_payload_len(&new_conn());
    for due_state in [
        DueState::Empty,
        DueState::NoneDue,
        DueState::OneDue,
        DueState::ManyDue,
    ] {
        for attempts in [0usize, 2, 3, 4] {
            for fake_mode in [FakeMode::Real, FakeMode::Fake] {
                for payload_len in [0usize, 1, max_free, max_free + 1] {
                    check_matrix_case(due_state, attempts, fake_mode, payload_len);
                }
            }
        }
    }
}

fn prepare_queue(
    conn: &mut TestConn,
    due_state: DueState,
    attempts: usize,
    payload_len: usize,
    is_fake: bool,
) -> Vec<(u64, f32, UnconfirmedPacket)> {
    match due_state {
        DueState::Empty => {},
        DueState::NoneDue => {
            for index in 0..2u64 {
                push_packet(
                    conn,
                    index * 2,
                    NOW + 10.0 + index as f32,
                    attempts,
                    payload_len,
                    is_fake,
                );
            }
        },
        DueState::OneDue => {
            push_packet(conn, 0, NOW - 1.0, attempts, payload_len, is_fake);
        },
        DueState::ManyDue => {
            for index in 0..3u64 {
                push_packet(
                    conn,
                    index * 2,
                    NOW - 3.0 + index as f32,
                    attempts,
                    payload_len,
                    is_fake,
                );
            }
        },
    }
    scan_wait(conn)
}

fn check_matrix_case(
    due_state: DueState,
    attempts: usize,
    fake_mode: FakeMode,
    payload_len: usize,
) {
    let mut conn = new_conn();
    let free = max_payload_len(&conn);
    let overhead = data_overhead(&conn);
    let limit = conn.connect_param().max_num_attempts_resend_package();
    let latency = conn.network_latency();
    let is_fake = matches!(fake_mode, FakeMode::Fake);
    let before = prepare_queue(&mut conn, due_state, attempts, payload_len, is_fake);
    let data_before = conn.my_ctr_data();
    let expected = expected_matrix(
        due_state,
        attempts,
        is_fake,
        payload_len,
        limit,
        free,
        overhead,
        latency,
    );
    let actual = conn.send_resending(None, |_gate| Ok(()), NOW);

    let context = format!(
        "due_state={due_state:?} attempts={attempts} fake_mode={fake_mode:?} \
         payload_len={payload_len} free={free} limit={limit}"
    );
    assert_eq!(actual, expected, "{context}");
    assert_eq!(conn.my_ctr_data(), data_before, "{context}");
    assert!(conn.prealoc_buf_wait_queue.is_empty(), "{context}");
    assert!(
        conn.prealoc_buf_wait_queue.capacity() >= conn.wait_queue.capacity(),
        "{context}"
    );

    let success = matches!(actual, Ok(Some(_)));
    let expected_killed =
        matches!(due_state, DueState::OneDue | DueState::ManyDue) && attempts >= limit;
    assert_eq!(conn.was_killed, expected_killed, "{context}");
    if success {
        check_successful_matrix_queue(&mut conn, &before, attempts, latency, &context);
    } else {
        assert_eq!(scan_wait(&mut conn), before, "{context}");
    }
}

fn expected_matrix(
    due_state: DueState,
    attempts: usize,
    is_fake: bool,
    payload_len: usize,
    limit: usize,
    free: usize,
    overhead: usize,
    latency: f32,
) -> Result<Option<SendOutcome>, WTypeErr> {
    if matches!(due_state, DueState::Empty | DueState::NoneDue) {
        return Ok(None);
    }
    if attempts >= limit {
        return Err(limit_error(0, attempts, limit));
    }
    if !is_fake && payload_len > free {
        return Err(oversize_error(payload_len, free));
    }

    let sent_len = if is_fake {
        overhead
    } else {
        overhead + payload_len
    };
    Ok(expected_outcome(sent_len, is_fake, NOW + latency))
}

fn check_successful_matrix_queue(
    conn: &mut TestConn,
    before: &[(u64, f32, UnconfirmedPacket)],
    attempts: usize,
    latency: f32,
    context: &str,
) {
    let after = scan_wait(conn);
    assert_eq!(after.len(), before.len(), "{context}");
    for (ctr, _old_p, old_packet) in before {
        let (p_order, new_packet) = after
            .iter()
            .find(|(id, _, _)| id == ctr)
            .map(|(_, p, packet)| (*p, packet))
            .unwrap_or_else(|| panic!("missing ctr={ctr} {context}"));
        assert_eq!(ctr & 1, 0, "ctr={ctr} {context}");
        assert_eq!(p_order, NOW + latency, "ctr={ctr} {context}");
        assert_eq!(new_packet.attempts, attempts + 1, "ctr={ctr} {context}");
        assert_eq!(
            new_packet.is_fake, old_packet.is_fake,
            "ctr={ctr} {context}"
        );
        assert_eq!(
            new_packet.payload, old_packet.payload,
            "ctr={ctr} {context}"
        );
    }
}

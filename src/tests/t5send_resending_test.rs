//! Tests for `send_resending`: due-packet scan, transport callback delivery,
//! fake/real identity, attempt limits, exact payload preservation, key boundaries,
//! callback failure recovery, EMA/backoff wiring, and queue bookkeeping.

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
use crate::t1fields::{crypt, get_counter, get_headbyte};
use crate::t5conn_new::UnconfirmedPacket;
use crate::t5connecta::{SendKind, SendOutcome, SendResult, WakeDeadline};
use crate::t5coon_d3_rand::FakeMode;
use crate::tests::harness_test::{
    TestConn, test_connection, test_connection_with_fresh_handshake, test_connection_with_random,
    test_connection_with_sleep_time_fback, test_connection_with_timing, test_param,
};
use crate::w1types::{Cryptlag, EncWis, MyRole, PackType, PackTypeGroup, WTypeErr};
use crate::w1utils::Ema;

const NOW: f32 = 30.0;

#[derive(Clone, Copy, Debug)]
enum DueState {
    Empty,
    NoneDue,
    OneDue,
    ManyDue,
}

#[derive(Clone, Copy, Debug)]
enum CallbackMode {
    Ok,
    FailFirst,
    FailMiddle,
    FailLast,
}

#[derive(Clone, Copy, Debug)]
enum PostTransportQueueFailure {
    RemoveError,
    MissingEntry,
    AttemptOverflow,
    PushRejected,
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

fn expected_outcome(sent_len: usize, is_fake: bool, p_order: f32) -> SendResult {
    SendResult::from_outcome(SendOutcome {
        sent_len,
        is_fake,
        sent_kind: SendKind::Resending,
        reported_next_resend_at: Some(f64::from(p_order)),
    })
}

/// Expected RTO after the first successful callback in a resend scan.
fn backed_off_latency(conn: &TestConn, before: f32) -> f32 {
    let param = conn.connect_param();
    (before * (1.0 + param.latency_increase_coefficient()))
        .clamp(param.min_ms_latency(), param.max_ms_latency())
}

fn limit_error(ctr: u64, attempts: usize, limit: usize) -> WTypeErr {
    WTypeErr::WorkTimeErr(format!(
        "packet ctr {ctr} has {attempts} attempts, max_num_attempts_resend_package is {limit}"
    ))
}

fn oversize_error(payload_len: usize, free: usize) -> WTypeErr {
    WTypeErr::WorkTimeErr(format!(
        "useful payload length {payload_len} exceeds free payload zone {free}"
    ))
}

fn expected_fixed_padding(conn: &TestConn, useful_len: usize, is_fake: bool) -> usize {
    let Some(range) = conn.connect_param().length_trimming_range() else {
        return 0;
    };
    crate::tests::t5padding_test_helpers::expected_padding_len_with_range(
        conn,
        data_overhead(conn),
        range,
        useful_len,
        is_fake,
    )
}

fn data_topology(conn: &TestConn) -> crate::t0pology::PackTopology {
    conn.connect_param()
        .sheme()
        .get_topol(0, PackTypeGroup::Data)
        .unwrap()
        .clone()
}

fn try_decrypt_bytes(
    conn: &TestConn,
    ctr: u64,
    bytes: &[u8],
    key: &DumpEnc,
) -> Result<Vec<u8>, WTypeErr> {
    let topology = data_topology(conn);
    let mut packet = bytes.to_vec();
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

fn assert_callback_packet(
    conn: &TestConn,
    ctr: u64,
    bytes: &[u8],
    is_fake: bool,
    expected_payload: &[u8],
) {
    let key = conn.encrypt.outgoing_data_key(ctr).unwrap().clone();
    let mut plain = try_decrypt_bytes(conn, ctr, bytes, &key).unwrap();
    let topology = data_topology(conn);
    let (got_ctr, pack_type) = get_counter(&plain, &topology, 0, 0).unwrap();
    assert_eq!(got_ctr, ctr);
    assert_eq!(pack_type, PackType::Data);
    assert_eq!(
        get_headbyte(&mut plain, &topology).unwrap().is_fake(),
        is_fake
    );
    assert_eq!(payload_slice(conn, bytes.len(), &plain), expected_payload);
}

fn assert_callback_packet_with_padding(
    conn: &TestConn,
    ctr: u64,
    bytes: &[u8],
    is_fake: bool,
    expected_payload: &[u8],
    padding: usize,
    context: &str,
) {
    let key = conn.encrypt.outgoing_data_key(ctr).unwrap().clone();
    let mut plain = try_decrypt_bytes(conn, ctr, bytes, &key).unwrap();
    let topology = data_topology(conn);
    let (got_ctr, pack_type) = get_counter(&plain, &topology, 0, 0).unwrap();
    assert_eq!(got_ctr, ctr, "{context}");
    assert_eq!(pack_type, PackType::Data, "{context}");
    let head = get_headbyte(&mut plain, &topology).unwrap();
    assert_eq!(head.is_fake(), is_fake, "{context}");
    let payload = payload_slice(conn, bytes.len(), &plain);
    assert_eq!(payload.len(), expected_payload.len() + padding, "{context}");
    if is_fake {
        assert_eq!(expected_payload.len(), 0, "{context}");
        assert!(payload.iter().all(|&byte| byte == 0), "{context}");
        assert!(!head.need_trim(), "{context}");
    } else {
        assert_eq!(
            &payload[..expected_payload.len()],
            expected_payload,
            "{context}"
        );
        assert_eq!(head.need_trim(), padding > 0, "{context}");
        if padding > 0 {
            let expected_pad_byte = !expected_payload.last().unwrap();
            assert!(
                payload[expected_payload.len()..]
                    .iter()
                    .all(|&byte| byte == expected_pad_byte),
                "{context}"
            );
        }
    }
}

fn payload_slice<'a>(conn: &TestConn, sent_len: usize, plain: &'a [u8]) -> &'a [u8] {
    let topology = data_topology(conn);
    &plain[topology.content_start_pos()..sent_len - topology.tag_len()]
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
    let latency_before = conn.network_latency();
    let latency_after = backed_off_latency(&conn, latency_before);
    let mut sent = Vec::new();

    let outcome = conn
        .send_resending(
            |bytes| {
                sent.push(bytes.to_vec());
                Ok(())
            },
            NOW,
        )
        .unwrap()
        .into_outcome()
        .unwrap();

    assert!(!outcome.is_fake);
    assert_eq!(outcome.sent_kind, SendKind::Resending);
    assert_eq!(outcome.sent_len, data_overhead(&conn) + payload.len());
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].len(), outcome.sent_len);
    assert_callback_packet(&conn, 0, &sent[0], false, &payload);
    assert_eq!(
        outcome.reported_next_resend_at,
        Some(f64::from(NOW + latency_after))
    );
    assert_eq!(conn.network_latency(), latency_after);
    assert_eq!(conn.my_ctr_data(), data_before);
    assert_eq!(conn.prealoc_buf_wait_queue.capacity(), buffer_capacity);
    assert!(conn.prealoc_buf_wait_queue.is_empty());

    let (p_order, stored) = queue_entry(&mut conn, 0).unwrap();
    assert_eq!(p_order, NOW + latency_after);
    assert_eq!(stored.attempts, 1);
    assert!(!stored.is_fake);
    assert_eq!(stored.payload.as_ref(), payload.as_slice());
}

#[test]
fn resend_due_uses_p_order_plus_sleep_time_fback() {
    const SLEEP: f32 = 20.0;
    let mut conn = new_conn_with_sleep(SLEEP);
    let latency = conn.network_latency();
    let latency_after = backed_off_latency(&conn, latency);
    push_packet(&mut conn, 0, 50.0, 0, 4, false);
    let mut callbacks = 0usize;

    for now in [50.0, 69.0] {
        let outcome = conn
            .send_resending(
                |_bytes| {
                    callbacks += 1;
                    Ok(())
                },
                now,
            )
            .unwrap();
        assert!(
            outcome.is_nothing(),
            "raw RTO is expired at {now}, but p_order + sleep_time_fback is not"
        );
    }

    let outcome = conn
        .send_resending(
            |_bytes| {
                callbacks += 1;
                Ok(())
            },
            70.0,
        )
        .unwrap()
        .into_outcome()
        .unwrap();
    assert_eq!(callbacks, 1);
    assert_eq!(
        outcome.reported_next_resend_at,
        Some(f64::from(70.0 + latency_after + SLEEP))
    );
    assert_eq!(conn.network_latency(), latency_after);

    let (p_order, stored) = queue_entry(&mut conn, 0).unwrap();
    assert_eq!(p_order, 70.0 + latency_after);
    assert_eq!(stored.attempts, 1);
}

#[test]
fn resend_due_uses_p_order_plus_sleep_and_noise_filtering() {
    const SLEEP: f32 = 20.0;
    const NOISE: f32 = 5.0;
    let mut conn = new_conn_with_timing(SLEEP, NOISE);
    let latency = conn.network_latency();
    let latency_after = backed_off_latency(&conn, latency);
    push_packet(&mut conn, 0, 50.0, 0, 4, false);
    let mut callbacks = 0usize;

    for now in [50.0, 69.0, 74.0] {
        let outcome = conn
            .send_resending(
                |_bytes| {
                    callbacks += 1;
                    Ok(())
                },
                now,
            )
            .unwrap();
        assert!(
            outcome.is_nothing(),
            "raw RTO plus guards is not expired at {now}"
        );
    }

    let outcome = conn
        .send_resending(
            |_bytes| {
                callbacks += 1;
                Ok(())
            },
            75.0,
        )
        .unwrap()
        .into_outcome()
        .unwrap();
    assert_eq!(callbacks, 1);
    assert_eq!(
        outcome.reported_next_resend_at,
        Some(f64::from(75.0 + latency_after + SLEEP + NOISE))
    );
    assert_eq!(conn.network_latency(), latency_after);

    let (p_order, stored) = queue_entry(&mut conn, 0).unwrap();
    assert_eq!(p_order, 75.0 + latency_after);
    assert_eq!(stored.attempts, 1);
}

#[test]
fn resend_next_wake_uses_the_earliest_remaining_packet() {
    let mut conn = new_conn();
    let latency_after = backed_off_latency(&conn, conn.network_latency());
    push_packet(&mut conn, 0, NOW - 1.0, 0, 0, true);
    push_packet(&mut conn, 2, NOW + 1.0, 0, 0, true);

    let mut callbacks = 0usize;
    let outcome = conn
        .send_resending(
            |_bytes| {
                callbacks += 1;
                Ok(())
            },
            NOW,
        )
        .unwrap()
        .into_outcome()
        .unwrap();

    assert_eq!(callbacks, 1);
    assert_eq!(
        outcome.reported_next_resend_at,
        Some(f64::from(NOW + latency_after))
    );
    assert_eq!(
        conn.next_wake_in(NOW).resend,
        WakeDeadline::Some(1.0),
        "the non-due packet at +1 is earlier than the reinserted packet"
    );
}

#[test]
fn fake_packet_stays_fake_and_invokes_transport_callback() {
    let mut conn = new_conn();
    push_packet(&mut conn, 0, NOW - 1.0, 0, 0, true);
    let latency_after = backed_off_latency(&conn, conn.network_latency());
    let mut sent = Vec::new();

    let outcome = conn
        .send_resending(
            |bytes| {
                sent.push(bytes.to_vec());
                Ok(())
            },
            NOW,
        )
        .unwrap()
        .into_outcome()
        .unwrap();

    assert_eq!(sent.len(), 1, "fake data must still reach the transport");
    assert!(outcome.is_fake);
    assert_eq!(outcome.sent_len, data_overhead(&conn));
    assert_eq!(sent[0].len(), outcome.sent_len);
    assert_callback_packet(&conn, 0, &sent[0], true, &[]);
    let (p_order, stored) = queue_entry(&mut conn, 0).unwrap();
    assert_eq!(p_order, NOW + latency_after);
    assert_eq!(stored.attempts, 1);
    assert!(stored.is_fake);
    assert!(stored.payload.is_empty());
}

#[test]
fn multiple_due_packets_keep_order_and_return_last_hint() {
    let mut conn = new_conn();
    let latency_after = backed_off_latency(&conn, conn.network_latency());
    push_packet(&mut conn, 0, NOW - 3.0, 0, 0, true);
    push_packet(&mut conn, 2, NOW - 2.0, 0, 3, false);
    push_packet(&mut conn, 4, NOW - 1.0, 0, 0, true);
    let expected_hint = NOW + latency_after;
    let mut sent = Vec::new();

    let outcome = conn
        .send_resending(
            |bytes| {
                sent.push(bytes.to_vec());
                Ok(())
            },
            NOW,
        )
        .unwrap()
        .into_outcome()
        .unwrap();

    assert_eq!(sent.len(), 3, "every due packet must reach the transport");
    assert_callback_packet(&conn, 0, &sent[0], true, &[]);
    assert_callback_packet(&conn, 2, &sent[1], false, &[0x5A, 0x5A, 0x5A]);
    assert_callback_packet(&conn, 4, &sent[2], true, &[]);
    assert_eq!(
        outcome.reported_next_resend_at,
        Some(f64::from(expected_hint))
    );
    assert_eq!(
        conn.next_wake_in(NOW).resend,
        WakeDeadline::Some(latency_after),
        "the unified wake API uses the earliest remaining deadline"
    );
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
fn send_resending_backs_off_once_for_the_whole_scan() {
    let mut conn = new_conn();
    let latency_before = conn.network_latency();
    let one_backoff = backed_off_latency(&conn, latency_before);
    let two_backoffs = backed_off_latency(&conn, one_backoff);
    for ctr in [0u64, 2, 4] {
        push_packet(&mut conn, ctr, NOW - 1.0, 0, 1, false);
    }

    let mut callbacks = 0usize;
    conn.send_resending(
        |_bytes| {
            callbacks += 1;
            Ok(())
        },
        NOW,
    )
    .unwrap()
    .into_outcome()
    .unwrap();

    assert_eq!(callbacks, 3);
    assert_eq!(conn.network_latency(), one_backoff);
    assert_ne!(one_backoff, two_backoffs, "the fixture must not clamp");
    assert_eq!(conn.network_unstability(), expected_unstability(&conn, 3));
}

#[test]
fn callback_failure_keeps_the_current_packet_and_retry_finishes() {
    let mut conn = new_conn();
    let latency_before = conn.network_latency();
    let latency_first = backed_off_latency(&conn, latency_before);
    let latency_second = backed_off_latency(&conn, latency_first);
    for (ctr, payload_len) in [(0u64, 1usize), (2, 2), (4, 3)] {
        push_packet(
            &mut conn,
            ctr,
            NOW - 3.0 + (ctr / 2) as f32,
            0,
            payload_len,
            false,
        );
    }

    let mut first_scan = Vec::new();
    let error = conn
        .send_resending(
            |bytes| {
                first_scan.push(bytes.to_vec());
                if first_scan.len() == 2 {
                    Err("middle failure".to_string())
                } else {
                    Ok(())
                }
            },
            NOW,
        )
        .unwrap_err();

    assert_eq!(
        error,
        WTypeErr::WorkTimeErr("send_api: middle failure".to_string())
    );
    assert_eq!(first_scan.len(), 2);
    assert_eq!(queue_entry(&mut conn, 0).unwrap().0, NOW + latency_first);
    assert_eq!(queue_entry(&mut conn, 0).unwrap().1.attempts, 1);
    assert_eq!(queue_entry(&mut conn, 2).unwrap().0, NOW - 2.0);
    assert_eq!(queue_entry(&mut conn, 2).unwrap().1.attempts, 0);
    assert_eq!(queue_entry(&mut conn, 4).unwrap().0, NOW - 1.0);
    assert_eq!(queue_entry(&mut conn, 4).unwrap().1.attempts, 0);
    assert_eq!(conn.network_latency(), latency_first);
    assert_eq!(conn.network_unstability(), expected_unstability(&conn, 1));
    assert!(matches!(
        conn.next_wake_in(NOW).resend,
        WakeDeadline::Overdue | WakeDeadline::Some(0.0)
    ));

    let mut retry = Vec::new();
    let outcome = conn
        .send_resending(
            |bytes| {
                retry.push(bytes.to_vec());
                Ok(())
            },
            NOW,
        )
        .unwrap()
        .into_outcome()
        .unwrap();

    assert_eq!(retry.len(), 2, "only the remaining due packets are retried");
    assert_callback_packet(&conn, 2, &retry[0], false, &[0x5A, 0x5A]);
    assert_callback_packet(&conn, 4, &retry[1], false, &[0x5A, 0x5A, 0x5A]);
    assert_eq!(conn.network_latency(), latency_second);
    assert_eq!(queue_entry(&mut conn, 0).unwrap().0, NOW + latency_first);
    assert_eq!(queue_entry(&mut conn, 2).unwrap().0, NOW + latency_second);
    assert_eq!(queue_entry(&mut conn, 4).unwrap().0, NOW + latency_second);
    assert_eq!(queue_entry(&mut conn, 2).unwrap().1.attempts, 1);
    assert_eq!(queue_entry(&mut conn, 4).unwrap().1.attempts, 1);
    assert_eq!(
        outcome.reported_next_resend_at,
        Some(f64::from(NOW + latency_second))
    );
}

#[test]
fn callback_failure_at_first_leaves_the_queue_untouched() {
    let mut conn = new_conn();
    let latency_before = conn.network_latency();
    push_packet(&mut conn, 0, NOW - 1.0, 0, 1, false);
    push_packet(&mut conn, 2, NOW - 2.0, 0, 2, false);
    let before = scan_wait(&mut conn);

    let error = conn
        .send_resending(|_bytes| Err("first failure".to_string()), NOW)
        .unwrap_err();

    assert_eq!(
        error,
        WTypeErr::WorkTimeErr("send_api: first failure".to_string())
    );
    assert_eq!(scan_wait(&mut conn), before);
    assert_eq!(conn.network_latency(), latency_before);
    assert_eq!(conn.network_unstability(), 0.0);
    assert!(matches!(
        conn.next_wake_in(NOW).resend,
        WakeDeadline::Overdue | WakeDeadline::Some(0.0)
    ));
}

#[test]
fn empty_and_not_due_queues_return_none_without_changes() {
    let mut conn = test_connection_with_fresh_handshake(MyRole::Initiator, 3001);
    let mut callbacks = 0usize;
    assert!(
        conn.send_resending(
            |_bytes| {
                callbacks += 1;
                Ok(())
            },
            NOW,
        )
        .unwrap()
        .is_nothing()
    );
    let wake = conn.next_wake_in(NOW);
    assert_eq!(wake.fback, WakeDeadline::None);
    assert_eq!(wake.resend, WakeDeadline::None);
    assert!(!wake.send);
    assert!(!wake.has_work());

    push_packet(&mut conn, 0, NOW + 1.0, 0, 2, false);
    let before = scan_wait(&mut conn);
    assert!(
        conn.send_resending(
            |_bytes| {
                callbacks += 1;
                Ok(())
            },
            NOW,
        )
        .unwrap()
        .is_nothing()
    );
    assert_eq!(callbacks, 0);
    assert_eq!(scan_wait(&mut conn), before);
    assert_eq!(
        conn.next_wake_in(NOW).resend,
        WakeDeadline::Some(1.0),
        "a not-due queue must still re-arm the external timer"
    );
}

#[test]
fn attempt_limit_is_reached_before_the_next_build() {
    let mut conn = new_conn();
    let limit = conn.connect_param().max_num_attempts_resend_package();
    let latency_after = backed_off_latency(&conn, conn.network_latency());
    push_packet(&mut conn, 0, NOW - 1.0, limit - 1, 1, false);
    let mut callbacks = 0usize;

    conn.send_resending(
        |_bytes| {
            callbacks += 1;
            Ok(())
        },
        NOW,
    )
    .unwrap()
    .into_outcome()
    .unwrap();
    assert_eq!(callbacks, 1);
    assert_eq!(queue_entry(&mut conn, 0).unwrap().1.attempts, limit);

    let due = NOW + latency_after;
    let error = conn
        .send_resending(
            |_bytes| {
                callbacks += 1;
                Ok(())
            },
            due,
        )
        .unwrap_err();

    assert_eq!(error, limit_error(0, limit, limit));
    assert_eq!(
        callbacks, 1,
        "the rejected packet must not be built or sent"
    );
    assert_eq!(conn.network_latency(), latency_after);
    assert!(conn.was_killed);
    assert_eq!(queue_entry(&mut conn, 0).unwrap().1.attempts, limit);
}

#[test]
fn post_transport_queue_failure_matrix_is_terminal() {
    for failure in [
        PostTransportQueueFailure::RemoveError,
        PostTransportQueueFailure::MissingEntry,
        PostTransportQueueFailure::AttemptOverflow,
        PostTransportQueueFailure::PushRejected,
    ] {
        let mut conn = new_conn();
        let mut backed_off = false;
        let mut callbacks = 0usize;
        let outcome = expected_outcome(0, true, NOW)
            .into_outcome()
            .expect("resending result has an outcome");
        let error = match failure {
            PostTransportQueueFailure::RemoveError => {
                push_packet(&mut conn, 0, NOW - 1.0, 0, 0, true);
                let (max_id, p_order) = conn.wait_queue.of_max_p.unwrap();
                conn.wait_queue.of_max_p = Some((max_id + 2, p_order));
                conn.send_resending(
                    |_bytes| {
                        callbacks += 1;
                        Ok(())
                    },
                    NOW,
                )
                .unwrap_err()
            },
            PostTransportQueueFailure::PushRejected => {
                push_packet(&mut conn, 0, NOW - 1.0, 0, 0, true);
                conn.wait_queue.max_capacity_elems = 0;
                conn.send_resending(
                    |_bytes| {
                        callbacks += 1;
                        Ok(())
                    },
                    NOW,
                )
                .unwrap_err()
            },
            PostTransportQueueFailure::MissingEntry => conn
                .f_finish_resend_after_transport(0, outcome, NOW, &mut backed_off)
                .unwrap_err(),
            PostTransportQueueFailure::AttemptOverflow => {
                push_packet(&mut conn, 0, NOW - 1.0, usize::MAX, 0, true);
                conn.f_finish_resend_after_transport(0, outcome, NOW, &mut backed_off)
                    .unwrap_err()
            },
        };
        let context = format!("failure={failure:?}");

        assert!(
            error.err_to_str().contains(
                "connection aborted because the packet was already accepted by transport"
            ),
            "{context}: {error:?}"
        );
        assert!(conn.was_killed, "{context}");
        assert!(conn.is_closed(), "{context}");
        match failure {
            PostTransportQueueFailure::RemoveError => {
                assert_eq!(callbacks, 1, "{context}");
                assert_eq!(conn.wait_queue.elems_in_me(), 1, "{context}");
                assert!(
                    conn.wait_queue.data_map.contains_key(&0),
                    "{context}: a failed remove must leave the entry in place"
                );
            },
            PostTransportQueueFailure::PushRejected => {
                assert_eq!(callbacks, 1, "{context}");
                assert!(conn.wait_queue.is_empty(), "{context}");
            },
            PostTransportQueueFailure::MissingEntry
            | PostTransportQueueFailure::AttemptOverflow => {
                assert_eq!(callbacks, 0, "{context}");
                assert!(conn.wait_queue.is_empty(), "{context}");
            },
        }
    }
}

#[test]
fn oversized_real_payload_fails_without_queue_change() {
    let mut conn = new_conn();
    let free = max_payload_len(&conn);
    let latency_before = conn.network_latency();
    push_packet(&mut conn, 0, NOW - 1.0, 0, free + 1, false);
    let before = scan_wait(&mut conn);
    let mut callbacks = 0usize;

    let error = conn
        .send_resending(
            |_bytes| {
                callbacks += 1;
                Ok(())
            },
            NOW,
        )
        .unwrap_err();

    assert_eq!(error, oversize_error(free + 1, free));
    assert_eq!(callbacks, 0);
    assert_eq!(conn.network_latency(), latency_before);
    assert!(!conn.was_killed);
    assert_eq!(scan_wait(&mut conn), before);
}

#[test]
fn build_failure_after_payload_fill_keeps_the_packet() {
    let mut conn = new_conn();
    let latency_before = conn.network_latency();
    push_packet(&mut conn, 0, NOW - 1.0, 0, 3, false);
    let before = scan_wait(&mut conn);
    conn.fuck_mut_struct.get_mut().crc_gener = None;
    let mut callbacks = 0usize;

    let error = conn
        .send_resending(
            |_bytes| {
                callbacks += 1;
                Ok(())
            },
            NOW,
        )
        .unwrap_err();

    assert_eq!(
        error,
        WTypeErr::CompileFieldsErr(
            "topology.head_crc_slice().is_some()  but crc is none".to_string()
        )
    );
    assert_eq!(callbacks, 0);
    assert_eq!(conn.network_latency(), latency_before);
    assert_eq!(scan_wait(&mut conn), before);
}

#[test]
fn random_fake_and_trim_settings_do_not_change_resend_identity() {
    let mtu = test_param().mtu();
    for is_fake in [false, true] {
        let mut conn = test_connection_with_random(MyRole::Initiator, 3002, Some(1.0), Some(mtu));
        let payload_len = if is_fake { 0 } else { 5 };
        let payload = vec![0x5A; payload_len];
        let latency_after = backed_off_latency(&conn, conn.network_latency());
        push_packet(&mut conn, 0, NOW - 1.0, 0, payload_len, is_fake);
        let mut sent = Vec::new();

        let padding = expected_fixed_padding(&conn, payload_len, is_fake);
        let outcome = conn
            .send_resending(
                |bytes| {
                    sent.push(bytes.to_vec());
                    Ok(())
                },
                NOW,
            )
            .unwrap()
            .into_outcome()
            .unwrap();

        assert_eq!(sent.len(), 1, "is_fake={is_fake}");
        assert_eq!(outcome.is_fake, is_fake, "is_fake={is_fake}");
        let expected_len = data_overhead(&conn) + payload_len + padding;
        assert_eq!(outcome.sent_len, expected_len, "is_fake={is_fake}");
        assert_callback_packet_with_padding(
            &conn,
            0,
            &sent[0],
            is_fake,
            &payload,
            padding,
            &format!("is_fake={is_fake} padding={padding}"),
        );
        let (p_order, stored) = queue_entry(&mut conn, 0).unwrap();
        assert_eq!(p_order, NOW + latency_after, "is_fake={is_fake}");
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
        let mut sent = Vec::new();

        let outcome = conn
            .send_resending(
                |bytes| {
                    sent.push(bytes.to_vec());
                    Ok(())
                },
                NOW,
            )
            .unwrap()
            .into_outcome()
            .unwrap();

        assert_eq!(sent.len(), 1, "ctr={ctr} use_old={use_old}");
        assert_eq!(sent[0].len(), outcome.sent_len);
        let expected_key = if use_old { old_key() } else { new_key() };
        let wrong_key = if use_old { new_key() } else { old_key() };
        let plain = try_decrypt_bytes(&conn, ctr, &sent[0], &expected_key).unwrap();
        assert_eq!(
            payload_slice(&conn, outcome.sent_len, &plain),
            &[0x5A, 0x5A, 0x5A],
            "ctr={ctr} use_old={use_old}"
        );
        let wrong_plain = try_decrypt_bytes(&conn, ctr, &sent[0], &wrong_key).unwrap();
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
    conn.fback_queue
        .try_borrow_mut()
        .unwrap()
        .push(0, NOW - 1.0)
        .unwrap();
    conn.send_fback(FakeMode::Real, |_gate| Ok(()), NOW)
        .unwrap()
        .into_outcome()
        .unwrap();

    assert!(conn.wait_queue.is_empty());
    let latency_before = conn.network_latency();
    let mut callbacks = 0usize;
    assert!(
        conn.send_resending(
            |_bytes| {
                callbacks += 1;
                Ok(())
            },
            NOW,
        )
        .unwrap()
        .is_nothing()
    );
    assert_eq!(callbacks, 0);
    assert_eq!(conn.network_latency(), latency_before);
}

#[test]
fn resend_matrix_checks_outcomes_errors_and_side_effects() {
    let max_free = max_payload_len(&new_conn());
    let limit = new_conn().connect_param().max_num_attempts_resend_package();
    for due_state in [
        DueState::Empty,
        DueState::NoneDue,
        DueState::OneDue,
        DueState::ManyDue,
    ] {
        for attempts in [0usize, limit - 1, limit, limit + 1] {
            for fake_mode in [FakeMode::Real, FakeMode::Fake] {
                for payload_len in [0usize, 1, max_free, max_free + 1] {
                    for callback_mode in [
                        CallbackMode::Ok,
                        CallbackMode::FailFirst,
                        CallbackMode::FailMiddle,
                        CallbackMode::FailLast,
                    ] {
                        check_matrix_case(
                            due_state,
                            attempts,
                            fake_mode,
                            payload_len,
                            callback_mode,
                            limit,
                        );
                    }
                }
            }
        }
    }
}

fn due_count(due_state: DueState) -> usize {
    match due_state {
        DueState::Empty | DueState::NoneDue => 0,
        DueState::OneDue => 1,
        DueState::ManyDue => 3,
    }
}

fn due_counters(due_state: DueState) -> &'static [u64] {
    match due_state {
        DueState::Empty | DueState::NoneDue => &[],
        DueState::OneDue => &[0],
        DueState::ManyDue => &[0, 2, 4],
    }
}

fn callback_failure(mode: CallbackMode, count: usize) -> Option<usize> {
    match mode {
        CallbackMode::Ok => None,
        CallbackMode::FailFirst => Some(0),
        CallbackMode::FailMiddle => Some(count / 2),
        CallbackMode::FailLast => count.checked_sub(1),
    }
}

fn callback_error(index: usize) -> WTypeErr {
    WTypeErr::WorkTimeErr(format!("send_api: injected failure {index}"))
}

fn expected_unstability(conn: &TestConn, events: usize) -> f32 {
    let mut ema = Ema::new(conn.fback_queue.try_borrow().unwrap().capacity());
    let mut value = 0.0;
    for _ in 0..events {
        value = ema.next(1.0);
    }
    value.clamp(0.0, 1.0)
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
    callback_mode: CallbackMode,
    limit: usize,
) {
    let mut conn = new_conn();
    let free = max_payload_len(&conn);
    let overhead = data_overhead(&conn);
    let latency_before = conn.network_latency();
    let is_fake = matches!(fake_mode, FakeMode::Fake);
    let before = prepare_queue(&mut conn, due_state, attempts, payload_len, is_fake);
    let data_before = conn.my_ctr_data();
    let count = due_count(due_state);
    let build_error = if count == 0 {
        None
    } else if attempts >= limit {
        Some(limit_error(0, attempts, limit))
    } else if !is_fake && payload_len > free {
        Some(oversize_error(payload_len, free))
    } else {
        None
    };
    let failure_at = if build_error.is_none() && count > 0 {
        callback_failure(callback_mode, count)
    } else {
        None
    };
    let prefix = if build_error.is_some() {
        0
    } else {
        failure_at.unwrap_or(count)
    };
    let latency_after = if prefix > 0 {
        backed_off_latency(&conn, latency_before)
    } else {
        latency_before
    };
    let expected = expected_matrix(MatrixParams {
        due_state,
        attempts,
        is_fake,
        payload_len,
        limit,
        free,
        overhead,
        latency_after,
        failure_at,
    });
    let mut callbacks = Vec::new();
    let mut callback_index = 0usize;
    let actual = conn.send_resending(
        |bytes| {
            let index = callback_index;
            callback_index += 1;
            callbacks.push(bytes.to_vec());
            if Some(index) == failure_at {
                Err(format!("injected failure {index}"))
            } else {
                Ok(())
            }
        },
        NOW,
    );

    let context = format!(
        "due_state={due_state:?} attempts={attempts} fake_mode={fake_mode:?} \
         payload_len={payload_len} callback_mode={callback_mode:?} free={free} limit={limit}"
    );
    assert_eq!(actual, expected, "{context}");
    assert_eq!(conn.my_ctr_data(), data_before, "{context}");
    assert!(conn.prealoc_buf_wait_queue.is_empty(), "{context}");
    assert!(
        conn.prealoc_buf_wait_queue.capacity() >= conn.wait_queue.capacity(),
        "{context}"
    );
    assert_eq!(conn.network_latency(), latency_after, "{context}");
    assert_eq!(
        conn.network_unstability(),
        expected_unstability(&conn, prefix),
        "{context}"
    );

    let expected_callbacks = if build_error.is_some() {
        0
    } else {
        failure_at.map_or(count, |index| index + 1)
    };
    assert_eq!(callbacks.len(), expected_callbacks, "{context}");
    if build_error.is_none() {
        check_matrix_callbacks(&conn, &callbacks, due_state, is_fake, payload_len, &context);
    }

    let expected_killed = count > 0 && attempts >= limit;
    assert_eq!(conn.was_killed, expected_killed, "{context}");
    check_matrix_queue(
        &mut conn,
        &before,
        attempts,
        prefix,
        latency_after,
        &context,
    );
    let has_wake = !conn.wait_queue.is_empty()
        || !conn.fback_queue.try_borrow().unwrap().is_empty()
        || conn.file_splitter.i_have_some_send();
    assert_eq!(conn.next_wake_in(NOW).has_work(), has_wake, "{context}");
}

struct MatrixParams {
    due_state: DueState,
    attempts: usize,
    is_fake: bool,
    payload_len: usize,
    limit: usize,
    free: usize,
    overhead: usize,
    latency_after: f32,
    failure_at: Option<usize>,
}

fn expected_matrix(params: MatrixParams) -> Result<SendResult, WTypeErr> {
    if due_count(params.due_state) == 0 {
        return Ok(SendResult::Nothing);
    }
    if params.attempts >= params.limit {
        return Err(limit_error(0, params.attempts, params.limit));
    }
    if !params.is_fake && params.payload_len > params.free {
        return Err(oversize_error(params.payload_len, params.free));
    }
    if let Some(index) = params.failure_at {
        return Err(callback_error(index));
    }

    let sent_len = if params.is_fake {
        params.overhead
    } else {
        params.overhead + params.payload_len
    };
    Ok(expected_outcome(
        sent_len,
        params.is_fake,
        NOW + params.latency_after,
    ))
}

fn check_matrix_callbacks(
    conn: &TestConn,
    callbacks: &[Vec<u8>],
    due_state: DueState,
    is_fake: bool,
    payload_len: usize,
    context: &str,
) {
    let expected_payload = if is_fake {
        Vec::new()
    } else {
        vec![0x5A; payload_len]
    };
    for (index, bytes) in callbacks.iter().enumerate() {
        let ctr = due_counters(due_state)[index];
        assert_callback_packet(conn, ctr, bytes, is_fake, &expected_payload);
        let expected_len = if is_fake {
            data_overhead(conn)
        } else {
            data_overhead(conn) + payload_len
        };
        assert_eq!(
            bytes.len(),
            expected_len,
            "callback={index} ctr={ctr} {context}"
        );
    }
}

fn check_matrix_queue(
    conn: &mut TestConn,
    before: &[(u64, f32, UnconfirmedPacket)],
    attempts: usize,
    prefix: usize,
    latency_after: f32,
    context: &str,
) {
    let after = scan_wait(conn);
    assert_eq!(after.len(), before.len(), "{context}");
    for (index, (ctr, old_p, old_packet)) in before.iter().enumerate() {
        let (p_order, new_packet) = after
            .iter()
            .find(|(id, _, _)| id == ctr)
            .map(|(_, p, packet)| (*p, packet))
            .unwrap_or_else(|| panic!("missing ctr={ctr} {context}"));
        assert_eq!(ctr & 1, 0, "ctr={ctr} {context}");
        if index < prefix {
            assert_eq!(p_order, NOW + latency_after, "ctr={ctr} {context}");
            assert_eq!(new_packet.attempts, attempts + 1, "ctr={ctr} {context}");
            assert_eq!(
                new_packet.is_fake, old_packet.is_fake,
                "ctr={ctr} {context}"
            );
            assert_eq!(
                new_packet.payload, old_packet.payload,
                "ctr={ctr} {context}"
            );
        } else {
            assert_eq!(p_order, *old_p, "ctr={ctr} {context}");
            assert_eq!(new_packet, old_packet, "ctr={ctr} {context}");
        }
    }
}

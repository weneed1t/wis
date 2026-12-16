//! Hard watchdog, transport, and matrix tests for step 11_4.
//!
//! Every scenario uses a virtual clock and a recording transport. The suite never
//! sleeps, reads the wall clock, or uses OS randomness.

#![allow(clippy::indexing_slicing)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::as_conversions)]
#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::integer_division)]
#![allow(clippy::float_cmp)]
#![allow(clippy::unreachable)]
#![allow(clippy::todo)]

use std::rc::Rc;

use crate::t0pology::PackTopology;
use crate::t1dumb_srct::{DumpEnc, DumpEndCrypt, DumpNonser};
use crate::t1fields::{crypt, get_counter};
use crate::t5conn_new::UnconfirmedPacket;
use crate::t5connecta::WakeDeadline;
use crate::t5coon_d3_rand::FakeMode;
use crate::tests::harness_test::{
    TestConn, test_connection_with_fresh_handshake,
    test_connection_with_fresh_handshake_and_instant_feedback,
    test_connection_with_fresh_handshake_and_sleep,
};
use crate::tests::t5recv_helpers::{
    NEW_KEY, build_packet, install_new_key, one_topology, parse_info, parsed_from,
};
use crate::w1types::{Cryptlag, MyRole, PackType, PackTypeGroup, Rcc, WTypeErr};

const NOW: f32 = 10.0;
const SHIFT: f32 = 1_000.0;

fn new_conn() -> TestConn {
    test_connection_with_fresh_handshake(MyRole::Initiator, 5101)
}

fn new_conn_with_sleep(sleep_time_fback: f32) -> TestConn {
    test_connection_with_fresh_handshake_and_sleep(MyRole::Initiator, 5101, sleep_time_fback)
}

fn write_body(conn: &mut TestConn, body: &[u8]) {
    conn.file_splitter
        .write_new_rc_file(Rcc::new(body.to_vec().into_boxed_slice()))
        .unwrap();
}

fn push_wait(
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

fn push_due_real(conn: &mut TestConn, ctr: u64, p_order: f32, payload: Vec<u8>) {
    push_wait(conn, ctr, p_order, 0, payload, false);
}

fn push_fback(conn: &mut TestConn, ctr: u64, arrival: f32) {
    conn.fback_queue
        .try_borrow_mut()
        .unwrap()
        .push(ctr, arrival)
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

fn fback_state(conn: &TestConn) -> Box<[u64]> {
    conn.fback_queue.try_borrow().unwrap().test_get_state()
}

fn fback_first(conn: &TestConn) -> Option<f32> {
    conn.fback_queue.try_borrow().unwrap().first_p_in_queue()
}

fn data_topology(conn: &TestConn) -> PackTopology {
    conn.connect_param()
        .sheme()
        .get_topol(0, PackTypeGroup::Data)
        .unwrap()
        .clone()
}

fn decrypt_data(conn: &TestConn, ctr: u64, bytes: &[u8]) -> (u64, Vec<u8>) {
    let topology = data_topology(conn);
    let key = conn.encrypt.outgoing_data_key(ctr).unwrap().clone();
    let mut packet = bytes.to_vec();
    crypt::<DumpEnc, DumpNonser, DumpEndCrypt>(
        &mut packet,
        &topology,
        Cryptlag::Decrypt,
        &key,
        Some(&ctr),
        None,
    )
    .unwrap();
    let (got_ctr, _) = get_counter(&packet, &topology, 0, 0).unwrap();
    let start = topology.content_start_pos();
    let end = bytes.len() - topology.tag_len();
    (got_ctr, packet[start..end].to_vec())
}

fn backed_off_latency(conn: &TestConn, before: f32) -> f32 {
    let param = conn.connect_param();
    (before * (1.0 + param.latency_increase_coefficient()))
        .clamp(param.min_ms_latency(), param.max_ms_latency())
}

fn relative_deadline(expected: f32, now: f32) -> WakeDeadline {
    if expected < now {
        WakeDeadline::Overdue
    } else {
        WakeDeadline::Some(expected - now)
    }
}

#[test]
fn watchdog_fback_first_arrival() {
    let mut conn = new_conn_with_sleep(5.0);
    push_fback(&mut conn, 0, NOW);
    push_fback(&mut conn, 2, NOW + 10.0);

    assert_eq!(conn.next_fback_in(NOW), WakeDeadline::Some(5.0));
    assert_eq!(conn.next_fback_in(NOW + 5.0), WakeDeadline::Some(0.0));
    assert_eq!(conn.next_fback_in(NOW + 6.0), WakeDeadline::Overdue);
    assert_eq!(
        conn.next_fback_in(NOW + 10.0),
        WakeDeadline::Overdue,
        "the later arrival must not move the first deadline"
    );
    assert_eq!(conn.next_wake_in(NOW).fback, WakeDeadline::Some(5.0));
}

#[test]
fn watchdog_fback_full_forces_immediate_deadline_matrix() {
    const SLEEP: f32 = 5.0;
    let capacity = {
        let conn = new_conn_with_sleep(SLEEP);
        conn.fback_queue.try_borrow().unwrap().capacity()
    };
    assert!(capacity > 0, "fback queue capacity must be positive");

    let fills = [0, 1, capacity / 2, capacity.saturating_sub(1), capacity];
    for fill in fills {
        for offset in [0.0, 1.0, SLEEP, SLEEP + 1.0, 100.0] {
            let context = format!("fill={fill} capacity={capacity} offset={offset}");
            let mut conn = new_conn_with_sleep(SLEEP);
            for index in 0..fill {
                push_fback(&mut conn, (index as u64) * 2, NOW);
            }

            let now = NOW + offset;
            let expected = if fill >= capacity {
                WakeDeadline::Some(0.0)
            } else if fill == 0 {
                WakeDeadline::None
            } else {
                relative_deadline(NOW + SLEEP, now)
            };

            assert_eq!(conn.next_fback_in(now), expected, "{context}");
            assert_eq!(conn.next_wake_in(now).fback, expected, "{context}");
        }
    }
}

#[test]
fn watchdog_resend_earliest() {
    let mut conn = new_conn_with_sleep(20.0);
    push_due_real(&mut conn, 0, NOW + 1.0, vec![1]);
    push_due_real(&mut conn, 2, NOW + 100.0, vec![2]);

    assert_eq!(
        conn.next_resend_in(NOW),
        WakeDeadline::Some(21.0),
        "the earliest packet, not the latest insertion, must win"
    );
    let wake = conn.next_wake_in(NOW);
    assert_eq!(wake.resend, WakeDeadline::Some(21.0));
    assert_eq!(wake.fback, WakeDeadline::None);
    assert!(wake.has_work());
}

#[test]
fn watchdog_both_queues_one_timer() {
    let mut wait_only = new_conn_with_sleep(20.0);
    push_due_real(&mut wait_only, 0, NOW + 1.0, vec![1]);
    assert_eq!(wait_only.next_wake_in(NOW).resend, WakeDeadline::Some(21.0));
    assert_eq!(wait_only.next_wake_in(NOW).fback, WakeDeadline::None);

    let mut fback_only = new_conn_with_sleep(20.0);
    push_fback(&mut fback_only, 0, NOW + 1.0);
    assert_eq!(fback_only.next_wake_in(NOW).fback, WakeDeadline::Some(21.0));
    assert_eq!(fback_only.next_wake_in(NOW).resend, WakeDeadline::None);

    let mut both = new_conn_with_sleep(20.0);
    push_due_real(&mut both, 0, NOW + 1.0, vec![1]);
    push_fback(&mut both, 0, NOW + 5.0);
    let wake = both.next_wake_in(NOW);
    assert_eq!(wake.resend, WakeDeadline::Some(21.0));
    assert_eq!(wake.fback, WakeDeadline::Some(25.0));
    assert!(wake.has_work());

    let empty = new_conn_with_sleep(20.0);
    let wake = empty.next_wake_in(NOW);
    assert_eq!(wake.resend, WakeDeadline::None);
    assert_eq!(wake.fback, WakeDeadline::None);
    assert!(!wake.has_work());
}

#[test]
fn watchdog_zero_yields_without_recursion() {
    let mut conn =
        test_connection_with_fresh_handshake_and_instant_feedback(MyRole::Initiator, 5101, true);
    install_new_key(&mut conn, &NEW_KEY, None);
    let mut bytes = build_packet(2, PackType::Data, true, false, false, false, &NEW_KEY, &[]);
    let topology = one_topology();
    let info = parse_info(&mut bytes, &topology);
    let parsed = parsed_from(&mut bytes, &topology, info);

    let outcome = conn.recv_data(parsed).unwrap();
    assert!(outcome.missing_packet_detected);
    assert_eq!(conn.next_fback_in(NOW), WakeDeadline::Some(0.0));
    assert_eq!(conn.next_wake_in(NOW).fback, WakeDeadline::Some(0.0));

    let mut calls = 0;
    conn.send_fback(
        FakeMode::Real,
        |_bytes| {
            calls += 1;
            Ok(())
        },
        NOW,
    )
    .unwrap();
    assert_eq!(calls, 1, "the library must not recurse internally");
    assert_eq!(conn.next_wake_in(NOW).fback, WakeDeadline::None);
}

#[test]
fn watchdog_no_lost_resends() {
    let mut conn = new_conn();
    let payloads = [vec![1], vec![2, 2], vec![3, 3, 3], vec![4; 4], vec![5; 5]];
    for (index, payload) in payloads.iter().enumerate() {
        push_due_real(
            &mut conn,
            (index as u64) * 2,
            NOW - 5.0 + index as f32,
            payload.clone(),
        );
    }
    let latency_after = backed_off_latency(&conn, conn.network_latency());
    let mut sent = Vec::new();

    conn.send_resending(
        |bytes| {
            sent.push(bytes.to_vec());
            Ok(())
        },
        NOW,
    )
    .unwrap();

    assert_eq!(sent.len(), 5, "every due packet must reach the callback");
    for (index, bytes) in sent.iter().enumerate() {
        let ctr = (index as u64) * 2;
        let (got_ctr, payload) = decrypt_data(&conn, ctr, bytes);
        assert_eq!(got_ctr, ctr);
        assert_eq!(payload, payloads[index]);
        let (p_order, stored) = queue_entry(&mut conn, ctr).unwrap();
        assert_eq!(p_order, NOW + latency_after);
        assert_eq!(stored.attempts, 1);
        assert_eq!(stored.payload.as_ref(), payloads[index].as_slice());
    }
}

fn check_error_recovery(fail_index: usize, due_count: usize) {
    let mut conn = new_conn();
    let payloads: Vec<Vec<u8>> = (0..due_count).map(|index| vec![index as u8 + 1]).collect();
    for (index, payload) in payloads.iter().enumerate() {
        push_due_real(
            &mut conn,
            (index as u64) * 2,
            NOW - 5.0 + index as f32,
            payload.clone(),
        );
    }
    let before_len = conn.wait_queue.elems_in_me();
    let mut calls = 0;

    let error = conn
        .send_resending(
            |_bytes| {
                let current = calls;
                calls += 1;
                if current == fail_index {
                    Err("matrix failure".to_string())
                } else {
                    Ok(())
                }
            },
            NOW,
        )
        .unwrap_err();

    assert_eq!(
        error,
        WTypeErr::WorkTimeErr("send_api: matrix failure".to_string())
    );
    assert_eq!(calls, fail_index + 1);
    assert_eq!(conn.wait_queue.elems_in_me(), before_len);
    assert!(conn.next_wake_in(NOW).has_work());

    for (index, payload) in payloads.iter().enumerate() {
        let ctr = (index as u64) * 2;
        let (_, stored) = queue_entry(&mut conn, ctr).unwrap();
        let expected = usize::from(index < fail_index);
        assert_eq!(
            stored.attempts, expected,
            "fail_index={fail_index} ctr={ctr}"
        );
        assert_eq!(
            stored.payload.as_ref(),
            payload.as_slice(),
            "fail_index={fail_index} ctr={ctr}"
        );
    }

    let mut retry = 0;
    conn.send_resending(
        |_bytes| {
            retry += 1;
            Ok(())
        },
        NOW,
    )
    .unwrap();
    assert_eq!(retry, due_count - fail_index);
}

#[test]
fn watchdog_callback_error_recovery() {
    for (fail_index, due_count) in [(0, 5), (2, 5), (4, 5)] {
        check_error_recovery(fail_index, due_count);
    }
}

#[test]
fn watchdog_fback_clear_rearms() {
    let mut conn = new_conn_with_sleep(20.0);
    push_fback(&mut conn, 0, NOW);
    let before = fback_state(&conn);
    assert_eq!(conn.next_fback_in(NOW), WakeDeadline::Some(20.0));

    conn.send_fback(FakeMode::Real, |_bytes| Ok(()), NOW)
        .unwrap();
    assert_eq!(conn.next_fback_in(NOW), WakeDeadline::None);

    push_fback(&mut conn, 0, NOW);
    let error = conn
        .send_fback(
            FakeMode::Real,
            |_bytes| Err("fback failure".to_string()),
            NOW,
        )
        .unwrap_err();
    assert_eq!(
        error,
        WTypeErr::WorkTimeErr("send_api: fback failure".to_string())
    );
    assert_eq!(fback_state(&conn), before);
    assert_eq!(conn.next_fback_in(NOW), WakeDeadline::Some(20.0));
}

#[test]
fn watchdog_relative_time_shift() {
    let mut base = new_conn_with_sleep(20.0);
    push_due_real(&mut base, 0, NOW + 1.0, vec![1]);
    push_fback(&mut base, 0, NOW + 5.0);

    let mut shifted = new_conn_with_sleep(20.0);
    push_due_real(&mut shifted, 0, NOW + SHIFT + 1.0, vec![1]);
    push_fback(&mut shifted, 0, NOW + SHIFT + 5.0);

    assert_eq!(
        shifted.next_resend_in(NOW + SHIFT),
        base.next_resend_in(NOW)
    );
    assert_eq!(shifted.next_fback_in(NOW + SHIFT), base.next_fback_in(NOW));
    assert_eq!(shifted.next_wake_in(NOW + SHIFT), base.next_wake_in(NOW));
}

#[test]
fn watchdog_no_busy_loop() {
    let mut conn = new_conn();
    assert_eq!(
        conn.next_wake_in(NOW),
        crate::t5connecta::WakeState {
            fback: WakeDeadline::None,
            resend: WakeDeadline::None,
            close: WakeDeadline::None,
            send: false,
        }
    );

    push_due_real(&mut conn, 0, NOW - 5.0, vec![1]);
    assert_eq!(conn.next_resend_in(NOW), WakeDeadline::Overdue);
    conn.send_resending(|_bytes| Ok(()), NOW).unwrap();
    let after = conn.next_resend_in(NOW);
    assert!(
        matches!(after, WakeDeadline::Some(seconds) if seconds > 0.0),
        "after one scan the queue must re-arm with a positive deadline, got {after:?}"
    );
    assert_eq!(conn.next_resend_in(NOW), after);

    push_fback(&mut conn, 0, NOW - 5.0);
    assert_eq!(conn.next_fback_in(NOW), WakeDeadline::Overdue);
    conn.send_fback(FakeMode::Real, |_bytes| Ok(()), NOW)
        .unwrap();
    assert_eq!(conn.next_fback_in(NOW), WakeDeadline::None);
}

#[test]
fn watchdog_single_threaded_boundary() {
    crate::tests::t5thread_boundary_test::audit_library_sources();
    let caller = std::thread::current().id();
    let mut conn = new_conn();
    write_body(&mut conn, b"thread");
    let mut callback_thread = None;
    conn.send_data(
        FakeMode::Real,
        |_bytes| {
            callback_thread = Some(std::thread::current().id());
            Ok(())
        },
        NOW,
    )
    .unwrap();
    assert_eq!(callback_thread, Some(caller));
}

#[test]
fn send_data_transport_receives_exact_packet() {
    let mut conn = new_conn();
    write_body(&mut conn, b"exact");
    let mut sent = Vec::new();
    let outcome = conn
        .send_data(
            FakeMode::Real,
            |bytes| {
                sent.push(bytes.to_vec());
                Ok(())
            },
            NOW,
        )
        .unwrap()
        .into_outcome()
        .unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].len(), outcome.sent_len);
    assert_eq!(sent[0].as_slice(), &conn.non_alloc_buf[..outcome.sent_len]);

    let mut empty = new_conn();
    let mut empty_calls = 0;
    assert!(
        empty
            .send_data(
                FakeMode::Real,
                |_bytes| {
                    empty_calls += 1;
                    Ok(())
                },
                NOW,
            )
            .unwrap()
            .is_nothing()
    );
    assert_eq!(empty_calls, 0);

    let mut fake = new_conn();
    write_body(&mut fake, b"fake");
    let mut fake_calls = 0;
    assert!(
        fake.send_data(
            FakeMode::Fake,
            |_bytes| {
                fake_calls += 1;
                Ok(())
            },
            NOW,
        )
        .unwrap()
        .is_sent()
    );
    assert_eq!(fake_calls, 1);
}

#[test]
fn send_data_transport_error_restores_file_and_state() {
    let mut conn = new_conn();
    write_body(&mut conn, b"restore");
    let remaining = conn.file_splitter.remaining_len_of_send_file().unwrap();
    let ctr = conn.my_ctr_data();
    let handshake = conn.handshake_is_end();
    let ema = conn.f_resend_share_share();
    let wait_len = conn.wait_queue.elems_in_me();

    let error = conn
        .send_data(FakeMode::Real, |_bytes| Err("down".to_string()), NOW)
        .unwrap_err();
    assert_eq!(error, WTypeErr::WorkTimeErr("send_api: down".to_string()));
    assert_eq!(
        conn.file_splitter.remaining_len_of_send_file().unwrap(),
        remaining
    );
    assert_eq!(conn.my_ctr_data(), ctr);
    assert_eq!(conn.handshake_is_end(), handshake);
    assert_eq!(conn.f_resend_share_share(), ema);
    assert_eq!(conn.wait_queue.elems_in_me(), wait_len);

    let mut sent = 0;
    conn.send_data(
        FakeMode::Real,
        |_bytes| {
            sent += 1;
            Ok(())
        },
        NOW,
    )
    .unwrap();
    assert_eq!(sent, 1);
}

#[test]
fn send_fback_transport_receives_exact_packet() {
    let mut conn = new_conn();
    push_fback(&mut conn, 0, NOW);
    let mut sent = Vec::new();
    let outcome = conn
        .send_fback(
            FakeMode::Real,
            |bytes| {
                sent.push(bytes.to_vec());
                Ok(())
            },
            NOW,
        )
        .unwrap()
        .into_outcome()
        .unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].len(), outcome.sent_len);
    assert_eq!(sent[0].as_slice(), &conn.non_alloc_buf[..outcome.sent_len]);

    let mut empty = new_conn();
    let mut empty_calls = 0;
    assert!(
        empty
            .send_fback(
                FakeMode::Real,
                |_bytes| {
                    empty_calls += 1;
                    Ok(())
                },
                NOW,
            )
            .unwrap()
            .is_nothing()
    );
    assert_eq!(empty_calls, 0);

    let mut fake = new_conn();
    let mut fake_calls = 0;
    assert!(
        fake.send_fback(
            FakeMode::Fake,
            |_bytes| {
                fake_calls += 1;
                Ok(())
            },
            NOW,
        )
        .unwrap()
        .is_sent()
    );
    assert_eq!(fake_calls, 1);
}

#[test]
fn send_fback_transport_error_restores_queue() {
    for is_fake in [false, true] {
        let mut conn = new_conn();
        push_fback(&mut conn, 0, NOW);
        let before = fback_state(&conn);
        let first = fback_first(&conn);
        let ctr = conn.my_ctr_fback();
        let mode = FakeMode::from_is_fake(is_fake);

        let error = conn
            .send_fback(mode, |_bytes| Err("down".to_string()), NOW)
            .unwrap_err();
        assert_eq!(error, WTypeErr::WorkTimeErr("send_api: down".to_string()));
        assert_eq!(fback_state(&conn), before, "is_fake={is_fake}");
        assert_eq!(fback_first(&conn), first, "is_fake={is_fake}");
        assert_eq!(conn.my_ctr_fback(), ctr, "is_fake={is_fake}");

        let mut sent = 0;
        conn.send_fback(
            mode,
            |_bytes| {
                sent += 1;
                Ok(())
            },
            NOW,
        )
        .unwrap();
        assert_eq!(sent, 1, "is_fake={is_fake}");
        if is_fake {
            assert_eq!(fback_state(&conn), before, "is_fake={is_fake}");
        } else {
            assert!(
                conn.fback_queue.try_borrow().unwrap().is_empty(),
                "is_fake={is_fake}"
            );
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum WaitState {
    Empty,
    One,
    OlderPlusNew,
    ManyDue,
}

#[derive(Clone, Copy, Debug)]
enum FbackState {
    Empty,
    One,
    TwoLater,
    Cleared,
    FailedClear,
}

#[derive(Clone, Copy, Debug)]
enum NowPosition {
    BeforeAll,
    AtFirst,
    Between,
    AtSecond,
    AfterAll,
}

#[derive(Clone, Copy, Debug)]
enum CallbackMode {
    Ok,
    FailFirst,
    FailMiddle,
    FailLast,
}

fn setup_wait(conn: &mut TestConn, state: WaitState) {
    match state {
        WaitState::Empty => {},
        WaitState::One => push_due_real(conn, 0, NOW - 5.0, vec![1]),
        WaitState::OlderPlusNew => {
            push_due_real(conn, 0, NOW - 5.0, vec![1]);
            push_due_real(conn, 2, NOW + 10.0, vec![2]);
        },
        WaitState::ManyDue => {
            for index in 0..5u64 {
                push_due_real(
                    conn,
                    index * 2,
                    NOW - 9.0 + index as f32,
                    vec![index as u8 + 1],
                );
            }
        },
    }
}

fn setup_fback(conn: &mut TestConn, state: FbackState) {
    match state {
        FbackState::Empty => {},
        FbackState::One => push_fback(conn, 0, NOW - 5.0),
        FbackState::TwoLater => {
            push_fback(conn, 0, NOW - 5.0);
            push_fback(conn, 2, NOW + 10.0);
        },
        FbackState::Cleared => {
            push_fback(conn, 0, NOW - 5.0);
            conn.fback_queue.try_borrow_mut().unwrap().clear();
        },
        FbackState::FailedClear => {
            push_fback(conn, 0, NOW - 5.0);
            conn.send_fback(FakeMode::Real, |_bytes| Err("setup".to_string()), NOW)
                .unwrap_err();
        },
    }
}

fn wait_deadline(conn: &TestConn, sleep: f32) -> Option<f32> {
    conn.wait_queue
        .min_elem_id_and_p()
        .map(|(_, p_order)| p_order + sleep)
}

fn fback_deadline(conn: &TestConn, sleep: f32) -> Option<f32> {
    fback_first(conn).map(|arrival| arrival + sleep)
}

fn matrix_now(conn: &TestConn, sleep: f32, position: NowPosition) -> f32 {
    let mut deadlines = Vec::new();
    if let Some(deadline) = wait_deadline(conn, sleep) {
        deadlines.push(deadline);
    }
    if let Some(deadline) = fback_deadline(conn, sleep) {
        deadlines.push(deadline);
    }
    if deadlines.is_empty() {
        return NOW;
    }
    let min = deadlines.iter().copied().fold(f32::INFINITY, f32::min);
    let max = deadlines.iter().copied().fold(f32::NEG_INFINITY, f32::max);
    match position {
        NowPosition::BeforeAll => min - 5.0,
        NowPosition::AtFirst => min,
        NowPosition::Between => min + (max - min) / 2.0,
        NowPosition::AtSecond => max,
        NowPosition::AfterAll => max + 5.0,
    }
}

fn expected_resend(conn: &TestConn, sleep: f32, now: f32) -> WakeDeadline {
    wait_deadline(conn, sleep).map_or(WakeDeadline::None, |deadline| {
        relative_deadline(deadline, now)
    })
}

fn expected_fback(conn: &TestConn, sleep: f32, now: f32) -> WakeDeadline {
    fback_deadline(conn, sleep).map_or(WakeDeadline::None, |deadline| {
        relative_deadline(deadline, now)
    })
}

fn assert_matrix_deadlines(
    conn: &TestConn,
    _sleep: f32,
    now: f32,
    expected_resend: WakeDeadline,
    expected_fback: WakeDeadline,
    context: &str,
) {
    assert_eq!(conn.next_resend_in(now), expected_resend, "{context}");
    assert_eq!(conn.next_fback_in(now), expected_fback, "{context}");
    let wake = conn.next_wake_in(now);
    assert_eq!(wake.resend, expected_resend, "{context}");
    assert_eq!(wake.fback, expected_fback, "{context}");
    assert!(!wake.send, "{context}");
}

fn due_count(conn: &mut TestConn, sleep: f32, now: f32) -> usize {
    let mut due = Vec::new();
    conn.wait_queue
        .get_elements_to(now - sleep, Some(&mut due))
        .unwrap();
    due.len()
}

fn fail_index(mode: CallbackMode, count: usize) -> Option<usize> {
    match mode {
        CallbackMode::Ok => None,
        CallbackMode::FailFirst => Some(0),
        CallbackMode::FailMiddle => Some(count / 2),
        CallbackMode::FailLast => Some(count - 1),
    }
}

fn drive_matrix_resend(
    conn: &mut TestConn,
    sleep: f32,
    now: f32,
    mode: CallbackMode,
    context: &str,
) {
    let due = due_count(conn, sleep, now);
    if due == 0 {
        let mut calls = 0;
        assert!(
            conn.send_resending(
                |_bytes| {
                    calls += 1;
                    Ok(())
                },
                now,
            )
            .unwrap()
            .is_nothing(),
            "{context}"
        );
        assert_eq!(calls, 0, "{context}");
        return;
    }

    let fail = fail_index(mode, due);
    let mut calls = 0;
    let result = conn.send_resending(
        |_bytes| {
            let current = calls;
            calls += 1;
            if Some(current) == fail {
                Err("matrix".to_string())
            } else {
                Ok(())
            }
        },
        now,
    );
    if let Some(index) = fail {
        assert_eq!(
            result.unwrap_err(),
            WTypeErr::WorkTimeErr("send_api: matrix".to_string()),
            "{context}"
        );
        assert_eq!(calls, index + 1, "{context}");
    } else {
        result.unwrap();
        assert_eq!(calls, due, "{context}");
    }
}

fn drive_matrix_fback(conn: &mut TestConn, now: f32, context: &str) {
    if fback_first(conn).is_none() {
        assert!(
            conn.send_fback(FakeMode::Real, |_bytes| Ok(()), now)
                .unwrap()
                .is_nothing(),
            "{context}"
        );
        let mut fake_calls = 0;
        assert!(
            conn.send_fback(
                FakeMode::Fake,
                |_bytes| {
                    fake_calls += 1;
                    Ok(())
                },
                now,
            )
            .unwrap()
            .is_sent(),
            "{context}"
        );
        assert_eq!(fake_calls, 1, "{context}");
        assert!(
            conn.fback_queue.try_borrow().unwrap().is_empty(),
            "{context}"
        );
        return;
    }

    let before = fback_state(conn);
    assert!(
        conn.send_fback(FakeMode::Fake, |_bytes| Ok(()), now)
            .unwrap()
            .is_sent(),
        "{context}"
    );
    assert_eq!(fback_state(conn), before, "{context}");
    assert!(
        conn.send_fback(FakeMode::Real, |_bytes| Ok(()), now)
            .unwrap()
            .is_sent(),
        "{context}"
    );
    assert!(
        conn.fback_queue.try_borrow().unwrap().is_empty(),
        "{context}"
    );
}

fn check_matrix_case(
    wait_state: WaitState,
    fback_state: FbackState,
    sleep: f32,
    position: NowPosition,
    mode: CallbackMode,
) {
    let mut conn = new_conn_with_sleep(sleep);
    setup_wait(&mut conn, wait_state);
    setup_fback(&mut conn, fback_state);
    let now = matrix_now(&conn, sleep, position);
    let resend = expected_resend(&conn, sleep, now);
    let fback = expected_fback(&conn, sleep, now);
    let context = format!(
        "wait={wait_state:?} fback={fback_state:?} sleep={sleep} now={position:?} \
         mode={mode:?}"
    );

    assert_matrix_deadlines(&conn, sleep, now, resend, fback, &context);

    if matches!(resend, WakeDeadline::Overdue | WakeDeadline::Some(0.0)) {
        drive_matrix_resend(&mut conn, sleep, now, mode, &context);
    }
    if matches!(fback, WakeDeadline::Overdue | WakeDeadline::Some(0.0)) {
        drive_matrix_fback(&mut conn, now, &context);
    }

    let any_queue =
        !conn.wait_queue.is_empty() || !conn.fback_queue.try_borrow().unwrap().is_empty();
    let wake = conn.next_wake_in(now);
    assert_eq!(wake.has_work(), any_queue, "{context}");
    if !any_queue {
        assert_eq!(wake.fback, WakeDeadline::None, "{context}");
        assert_eq!(wake.resend, WakeDeadline::None, "{context}");
    }
}

#[test]
fn watchdog_required_matrix() {
    for wait_state in [
        WaitState::Empty,
        WaitState::One,
        WaitState::OlderPlusNew,
        WaitState::ManyDue,
    ] {
        for fback_state in [
            FbackState::Empty,
            FbackState::One,
            FbackState::TwoLater,
            FbackState::Cleared,
            FbackState::FailedClear,
        ] {
            for sleep in [0.0, 20.0, 100.0] {
                for position in [
                    NowPosition::BeforeAll,
                    NowPosition::AtFirst,
                    NowPosition::Between,
                    NowPosition::AtSecond,
                    NowPosition::AfterAll,
                ] {
                    for mode in [
                        CallbackMode::Ok,
                        CallbackMode::FailFirst,
                        CallbackMode::FailMiddle,
                        CallbackMode::FailLast,
                    ] {
                        check_matrix_case(wait_state, fback_state, sleep, position, mode);
                    }
                }
            }
        }
    }
}

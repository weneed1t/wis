//! Tests for `send_fback`: exact serialization, counters, fake packets, and queue
//! preservation on failure.

#![allow(clippy::indexing_slicing)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::as_conversions)]
#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::integer_division)]
#![allow(clippy::float_cmp)]
#![allow(clippy::unreachable)]
#![allow(clippy::todo)]

use crate::t1dumb_srct::{DumpEnc, DumpEndCrypt, DumpNonser};
use crate::t1fields::{crypt, get_headbyte};
use crate::t1queues::WSFbackQueue;
use crate::t5conn_new::{FBACK_START_CTR, add_two};
use crate::t5connecta::{
    PayloadErr, PayloadSource, SendKind, SendOutcome, SendResult, get_any_payload,
};
use crate::t5coon_d3_rand::FakeMode;
use crate::tests::harness_test::{TestConn, test_connection_with_trim, test_param};
use crate::w1types::{Cryptlag, EncWis, MyRole, PackType, PackTypeGroup, WTypeErr};
use crate::w1utils::bytes_to_u64;

const NOW: f32 = 20.0;

#[derive(Clone, Copy, Debug)]
enum QueueState {
    Empty,
    One,
    Many,
    Capacity,
}

fn new_conn(trim: Option<usize>) -> TestConn {
    test_connection_with_trim(MyRole::Initiator, 2001, trim)
}

fn fback_overhead(conn: &TestConn) -> usize {
    conn.connect_param()
        .sheme()
        .get_topol(0, PackTypeGroup::Fback)
        .unwrap()
        .overhead_len()
}

fn expected_padding_len(
    conn: &TestConn,
    trim: Option<usize>,
    useful_len: usize,
    is_fake: bool,
) -> usize {
    let Some(range) = trim else {
        return 0;
    };
    crate::tests::t5padding_test_helpers::expected_padding_len_with_range(
        conn,
        fback_overhead(conn),
        range,
        useful_len,
        is_fake,
    )
}

fn fill_fback(conn: &mut TestConn, state: QueueState) -> usize {
    let count = match state {
        QueueState::Empty => 0,
        QueueState::One => 1,
        QueueState::Many => 3,
        QueueState::Capacity => conn.fback_queue.try_borrow().unwrap().capacity(),
    };
    for index in 0..count {
        let ctr = (index as u64) * 2;
        conn.fback_queue
            .try_borrow_mut()
            .unwrap()
            .push(ctr, NOW - 5.0 - index as f32)
            .unwrap();
    }
    count
}

fn serialized_expected(conn: &TestConn) -> Vec<u8> {
    let queue = conn.fback_queue.try_borrow().unwrap().clone();
    let len = queue.payload_len_in_bytes().unwrap();
    let mut out = vec![0u8; len];
    queue.copy_ctrs_pack_to_slice(NOW, &mut out, false).unwrap();
    out
}

fn fback_topology(conn: &TestConn) -> crate::t0pology::PackTopology {
    conn.connect_param()
        .sheme()
        .get_topol(0, PackTypeGroup::Fback)
        .unwrap()
        .clone()
}

fn decrypt_fback_with_head(
    conn: &TestConn,
    outcome: &SendOutcome,
    ctr: u64,
    len: usize,
) -> (Vec<u8>, bool) {
    let topology = fback_topology(conn);
    let mut packet = conn.non_alloc_buf[..outcome.sent_len].to_vec();
    let key = conn.encrypt.active_key().unwrap().clone();
    crypt::<DumpEnc, DumpNonser, DumpEndCrypt>(
        &mut packet,
        &topology,
        Cryptlag::Decrypt,
        &key,
        Some(&ctr),
        None,
    )
    .unwrap();
    let needs_padding = get_headbyte(&mut packet, &topology).unwrap().need_trim();
    let start = topology.content_start_pos();
    let end = start + len;
    (packet[start..end].to_vec(), needs_padding)
}

fn decrypt_fback_payload(conn: &TestConn, outcome: &SendOutcome, ctr: u64, len: usize) -> Vec<u8> {
    decrypt_fback_with_head(conn, outcome, ctr, len).0
}

fn fback_counter_type_bit(conn: &TestConn) -> u8 {
    let topology = fback_topology(conn);
    let (start, end, _) = topology.counter_slice().unwrap();
    let encoded = bytes_to_u64(&conn.non_alloc_buf[start..end]).unwrap();
    (encoded & 1) as u8
}

fn install_test_key(conn: &mut TestConn) {
    let key = DumpEnc::new(&[9, 9, 9, 9], None::<&DumpEndCrypt>).unwrap();
    conn.encrypt.install_new(key, None, None).unwrap();
}

fn expected_outcome(sent_len: usize, is_fake: bool) -> SendResult {
    SendResult::from_outcome(SendOutcome {
        sent_len,
        is_fake,
        sent_kind: SendKind::Fback,
        reported_next_resend_at: None,
    })
}

fn counter_overflow_error() -> WTypeErr {
    let mut tmp = u64::MAX;
    WTypeErr::WorkTimeErr(add_two(&mut tmp).unwrap_err())
}

#[test]
fn real_fback_serializes_exact_bytes_and_clears_queue() {
    for state in [QueueState::One, QueueState::Many, QueueState::Capacity] {
        let mut conn = new_conn(None);
        fill_fback(&mut conn, state);
        let expected = serialized_expected(&conn);
        let expected_len = expected.len();
        let overhead = fback_overhead(&conn);
        let data_before = conn.my_ctr_data();

        let outcome = conn
            .send_fback(FakeMode::Real, |_gate| Ok(()), NOW)
            .unwrap()
            .into_outcome()
            .unwrap();

        assert_eq!(outcome.sent_len, overhead + expected_len, "state={state:?}");
        assert!(!outcome.is_fake, "state={state:?}");
        assert_eq!(outcome.sent_kind, SendKind::Fback, "state={state:?}");
        assert_eq!(outcome.reported_next_resend_at, None, "state={state:?}");
        assert_eq!(
            fback_counter_type_bit(&conn),
            PackType::Fback.sate_to_bit(),
            "state={state:?}"
        );
        assert_eq!(conn.my_ctr_fback(), FBACK_START_CTR + 2, "state={state:?}");
        assert_eq!(conn.my_ctr_data(), data_before, "state={state:?}");
        assert!(
            conn.fback_queue.try_borrow().unwrap().is_empty(),
            "state={state:?}"
        );
        assert!(conn.wait_queue.is_empty(), "state={state:?}");
        assert_eq!(
            decrypt_fback_payload(&conn, &outcome, FBACK_START_CTR, expected_len),
            expected,
            "state={state:?}"
        );
    }
}

#[test]
fn fake_fback_preserves_queue_and_has_no_payload() {
    let mut conn = new_conn(None);
    fill_fback(&mut conn, QueueState::Many);
    let before = conn.fback_queue.try_borrow().unwrap().test_get_state();
    let first_before = conn.fback_queue.try_borrow().unwrap().first_p_in_queue();

    let outcome = conn
        .send_fback(FakeMode::Fake, |_gate| Ok(()), NOW)
        .unwrap()
        .into_outcome()
        .unwrap();

    assert!(outcome.is_fake);
    assert_eq!(outcome.sent_len, fback_overhead(&conn));
    assert_eq!(conn.my_ctr_fback(), FBACK_START_CTR + 2);
    assert_eq!(
        conn.fback_queue.try_borrow().unwrap().test_get_state(),
        before
    );
    assert_eq!(
        conn.fback_queue.try_borrow().unwrap().first_p_in_queue(),
        first_before
    );
    assert_eq!(conn.fback_queue.try_borrow().unwrap().elems_in_me(), 3);
    assert!(conn.wait_queue.is_empty());
}

#[test]
fn empty_queue_returns_none_and_allows_explicit_fake() {
    let mut conn = new_conn(None);

    assert!(
        conn.send_fback(FakeMode::Real, |_gate| Ok(()), NOW)
            .unwrap()
            .is_nothing()
    );
    assert_eq!(conn.my_ctr_fback(), FBACK_START_CTR);

    let outcome = conn
        .send_fback(FakeMode::Fake, |_gate| Ok(()), NOW)
        .unwrap()
        .into_outcome()
        .unwrap();
    assert!(outcome.is_fake);
    assert_eq!(outcome.sent_len, fback_overhead(&conn));
    assert_eq!(conn.my_ctr_fback(), FBACK_START_CTR + 2);
    assert!(conn.fback_queue.try_borrow().unwrap().is_empty());
    assert!(conn.wait_queue.is_empty());
}

#[test]
fn fback_payload_gate_must_match_serialized_length() {
    for state in [QueueState::One, QueueState::Many] {
        let mut conn = new_conn(None);
        fill_fback(&mut conn, state);
        let expected_len = conn
            .fback_queue
            .try_borrow()
            .unwrap()
            .payload_len_in_bytes()
            .unwrap();
        let before = conn.fback_queue.try_borrow().unwrap().test_get_state();

        for requested in [expected_len - 1, expected_len + 1] {
            let mut gate = vec![0u8; requested];
            let error = {
                let queue = conn.fback_queue.try_borrow().unwrap();
                let mut source = PayloadSource::Fback {
                    queue: &queue,
                    current_time: NOW,
                };
                get_any_payload(&mut source, &mut gate).unwrap_err()
            };
            let expected = if requested < expected_len {
                PayloadErr::GateTooShort {
                    requested,
                    available: expected_len,
                }
            } else {
                PayloadErr::GateTooLong {
                    requested,
                    available: expected_len,
                }
            };
            assert_eq!(
                error, expected,
                "state={state:?} requested={requested} expected_len={expected_len}"
            );
            assert_eq!(
                conn.fback_queue.try_borrow().unwrap().test_get_state(),
                before,
                "state={state:?} requested={requested} expected_len={expected_len}"
            );
        }
    }
}

#[test]
fn trim_configuration_only_adds_real_fback_padding_tail() {
    let mtu = test_param().mtu();
    for trim in [None, Some(1), Some(mtu)] {
        let mut conn = new_conn(trim);
        fill_fback(&mut conn, QueueState::One);
        let expected = serialized_expected(&conn);
        let expected_len = expected.len();
        let overhead = fback_overhead(&conn);
        let padding = expected_padding_len(&conn, trim, expected_len, false);

        let outcome = conn
            .send_fback(FakeMode::Real, |_gate| Ok(()), NOW)
            .unwrap()
            .into_outcome()
            .unwrap();

        assert_eq!(
            outcome.sent_len,
            overhead + expected_len + padding,
            "trim={trim:?} mtu={mtu} padding={padding}"
        );
        assert!(!outcome.is_fake, "trim={trim:?} mtu={mtu}");
        assert!(
            conn.fback_queue.try_borrow().unwrap().is_empty(),
            "trim={trim:?} mtu={mtu}"
        );
        let (payload, needs_padding) =
            decrypt_fback_with_head(&conn, &outcome, FBACK_START_CTR, expected_len + padding);
        assert_eq!(&payload[..expected_len], expected.as_slice());
        assert_eq!(
            needs_padding,
            padding > 0,
            "trim={trim:?} mtu={mtu} padding={padding}"
        );
        if padding > 0 {
            let expected_pad_byte = !expected.last().unwrap();
            assert!(
                payload[expected_len..]
                    .iter()
                    .all(|&byte| byte == expected_pad_byte),
                "trim={trim:?} mtu={mtu} padding={padding}"
            );
        } else {
            assert_eq!(payload, expected);
        }
    }
}

#[test]
fn failed_build_restores_fback_queue_and_counter() {
    let mut conn = new_conn(None);
    fill_fback(&mut conn, QueueState::Many);
    let before = conn.fback_queue.try_borrow().unwrap().test_get_state();
    let first_before = conn.fback_queue.try_borrow().unwrap().first_p_in_queue();
    conn.fuck_mut_struct.get_mut().crc_gener = None;

    let error = conn
        .send_fback(FakeMode::Real, |_gate| Ok(()), NOW)
        .unwrap_err();

    assert_eq!(
        error,
        WTypeErr::CompileFieldsErr(
            "topology.head_crc_slice().is_some()  but crc is none".to_string()
        )
    );
    assert_eq!(
        conn.fback_queue.try_borrow().unwrap().test_get_state(),
        before
    );
    assert_eq!(
        conn.fback_queue.try_borrow().unwrap().first_p_in_queue(),
        first_before
    );
    assert_eq!(conn.fback_queue.try_borrow().unwrap().elems_in_me(), 3);
    assert_eq!(conn.my_ctr_fback(), FBACK_START_CTR);
    assert!(conn.wait_queue.is_empty());
}

#[test]
fn fback_uses_active_key_after_install() {
    let mut conn = new_conn(None);
    install_test_key(&mut conn);
    fill_fback(&mut conn, QueueState::One);
    let expected = serialized_expected(&conn);
    let expected_len = expected.len();

    let outcome = conn
        .send_fback(FakeMode::Real, |_gate| Ok(()), NOW)
        .unwrap()
        .into_outcome()
        .unwrap();

    assert_eq!(
        decrypt_fback_payload(&conn, &outcome, FBACK_START_CTR, expected_len),
        expected
    );
}

#[test]
fn fback_counter_progression_is_odd_and_increases_by_two() {
    let mut conn = new_conn(None);
    for index in 0..3u64 {
        conn.fback_queue
            .try_borrow_mut()
            .unwrap()
            .push(index * 2, NOW - 5.0)
            .unwrap();
        let outcome = conn
            .send_fback(FakeMode::Real, |_gate| Ok(()), NOW)
            .unwrap()
            .into_outcome()
            .unwrap();
        assert!(!outcome.is_fake);
        assert_eq!(conn.my_ctr_fback(), FBACK_START_CTR + (index + 1) * 2);
        assert_eq!(conn.my_ctr_fback() & 1, 1);
        assert!(conn.wait_queue.is_empty());
    }
}

#[test]
fn fback_serializes_hold_time_from_first_arrival() {
    let mut conn = new_conn(None);
    install_test_key(&mut conn);
    conn.fback_queue
        .try_borrow_mut()
        .unwrap()
        .push(0, NOW - 10.0)
        .unwrap();
    conn.fback_queue
        .try_borrow_mut()
        .unwrap()
        .push(2, NOW - 1.0)
        .unwrap();
    assert_eq!(
        conn.fback_queue.try_borrow().unwrap().first_p_in_queue(),
        Some(NOW - 10.0)
    );

    let serialized_len = conn
        .fback_queue
        .try_borrow()
        .unwrap()
        .payload_len_in_bytes()
        .unwrap();
    let outcome = conn
        .send_fback(FakeMode::Real, |_gate| Ok(()), NOW)
        .unwrap()
        .into_outcome()
        .unwrap();
    let payload = decrypt_fback_payload(&conn, &outcome, FBACK_START_CTR, serialized_len);
    let counter_len = fback_topology(&conn).counter_slice().unwrap().2;
    let (hold_time, _) =
        WSFbackQueue::<f32>::split_byte_ctrs_pack_to_slice(&payload, counter_len, None).unwrap();

    assert_eq!(hold_time, 10.0);
    assert!(conn.fback_queue.try_borrow().unwrap().is_empty());
}

#[test]
fn fback_send_matrix_checks_outcomes_errors_and_side_effects() {
    let mtu = test_param().mtu();
    for queue_state in [
        QueueState::Empty,
        QueueState::One,
        QueueState::Many,
        QueueState::Capacity,
    ] {
        for fake_mode in [FakeMode::Real, FakeMode::Fake, FakeMode::Random] {
            for trim in [None, Some(1), Some(mtu)] {
                for fback_ctr in [FBACK_START_CTR, u64::MAX - 2, u64::MAX] {
                    check_matrix_case(queue_state, fake_mode, trim, fback_ctr, mtu);
                }
            }
        }
    }
}

fn check_matrix_case(
    queue_state: QueueState,
    fake_mode: FakeMode,
    trim: Option<usize>,
    fback_ctr: u64,
    mtu: usize,
) {
    let mut conn = new_conn(trim);
    let count = fill_fback(&mut conn, queue_state);
    let serialized_len = if count == 0 {
        0
    } else {
        conn.fback_queue
            .try_borrow()
            .unwrap()
            .payload_len_in_bytes()
            .unwrap()
    };
    let before = conn.fback_queue.try_borrow().unwrap().test_get_state();
    let data_before = conn.my_ctr_data();
    conn.ctrs.my_fback = fback_ctr;
    let is_fake = matches!(fake_mode, FakeMode::Fake);
    let padding = expected_padding_len(
        &conn,
        trim,
        if is_fake { 0 } else { serialized_len },
        is_fake,
    );
    let expected = expected_matrix(
        count,
        serialized_len,
        fake_mode,
        fback_ctr,
        fback_overhead(&conn),
        padding,
    );
    let actual = conn.send_fback(fake_mode, |_gate| Ok(()), NOW);

    let context = format!(
        "queue_state={queue_state:?} fake_mode={fake_mode:?} trim={trim:?} mtu={mtu} \
         fback_ctr={fback_ctr}"
    );
    assert_eq!(actual, expected, "{context}");

    let sent = matches!(
        actual,
        Ok(SendResult::FakeSent(_) | SendResult::RealSent(_))
    );
    let is_fake = matches!(&actual, Ok(SendResult::FakeSent(outcome)) if outcome.is_fake);
    let expected_ctr = if sent { fback_ctr + 2 } else { fback_ctr };
    assert_eq!(conn.my_ctr_fback(), expected_ctr, "{context}");
    assert_eq!(conn.my_ctr_data(), data_before, "{context}");
    if sent {
        assert_eq!(conn.my_ctr_fback() & 1, 1, "{context}");
    }
    assert!(conn.wait_queue.is_empty(), "{context}");
    if sent && !is_fake {
        assert!(
            conn.fback_queue.try_borrow().unwrap().is_empty(),
            "{context}"
        );
    } else {
        assert_eq!(
            conn.fback_queue.try_borrow().unwrap().test_get_state(),
            before,
            "{context}"
        );
    }
}

fn expected_matrix(
    count: usize,
    serialized_len: usize,
    fake_mode: FakeMode,
    fback_ctr: u64,
    overhead: usize,
    padding: usize,
) -> Result<SendResult, WTypeErr> {
    let explicit_fake = matches!(fake_mode, FakeMode::Fake);
    if count == 0 && !explicit_fake {
        return Ok(SendResult::Nothing);
    }
    if fback_ctr == u64::MAX {
        return Err(counter_overflow_error());
    }

    let is_fake = explicit_fake;
    let useful_len = if is_fake { 0 } else { serialized_len };
    let sent_len = overhead + useful_len + padding;
    Ok(expected_outcome(sent_len, is_fake))
}

#[test]
fn fback_transport_receives_exact_packet() {
    let mut conn = new_conn(None);
    fill_fback(&mut conn, QueueState::Many);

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
    assert!(conn.fback_queue.try_borrow().unwrap().is_empty());
}

#[test]
fn fback_empty_queue_does_not_call_transport() {
    let mut conn = new_conn(None);
    let mut calls = 0;

    let result = conn
        .send_fback(
            FakeMode::Real,
            |_bytes| {
                calls += 1;
                Ok(())
            },
            NOW,
        )
        .unwrap();

    assert!(result.is_nothing());
    assert_eq!(calls, 0);
}

#[test]
fn fback_transport_error_restores_queue_and_counter() {
    let mut conn = new_conn(None);
    fill_fback(&mut conn, QueueState::Many);
    let before = conn.fback_queue.try_borrow().unwrap().test_get_state();
    let first_before = conn.fback_queue.try_borrow().unwrap().first_p_in_queue();
    let ctr_before = conn.my_ctr_fback();

    let error = conn
        .send_fback(FakeMode::Real, |_bytes| Err("link down".to_string()), NOW)
        .unwrap_err();

    assert_eq!(
        error,
        WTypeErr::WorkTimeErr("send_api: link down".to_string())
    );
    assert_eq!(
        conn.fback_queue.try_borrow().unwrap().test_get_state(),
        before
    );
    assert_eq!(
        conn.fback_queue.try_borrow().unwrap().first_p_in_queue(),
        first_before
    );
    assert_eq!(conn.my_ctr_fback(), ctr_before);

    let outcome = conn
        .send_fback(FakeMode::Real, |_bytes| Ok(()), NOW)
        .unwrap()
        .into_outcome()
        .unwrap();
    assert!(!outcome.is_fake);
    assert!(conn.fback_queue.try_borrow().unwrap().is_empty());
    assert_eq!(conn.my_ctr_fback(), ctr_before + 2);
}

#[test]
fn fake_fback_transport_error_keeps_queue_and_counter() {
    let mut conn = new_conn(None);
    fill_fback(&mut conn, QueueState::One);
    let before = conn.fback_queue.try_borrow().unwrap().test_get_state();
    let before_len = conn.fback_queue.try_borrow().unwrap().elems_in_me();
    let first_before = conn.fback_queue.try_borrow().unwrap().first_p_in_queue();
    let ctr_before = conn.my_ctr_fback();

    let error = conn
        .send_fback(FakeMode::Fake, |_bytes| Err("link down".to_string()), NOW)
        .unwrap_err();

    assert_eq!(
        error,
        WTypeErr::WorkTimeErr("send_api: link down".to_string())
    );
    assert_eq!(
        conn.fback_queue.try_borrow().unwrap().test_get_state(),
        before
    );
    assert_eq!(
        conn.fback_queue.try_borrow().unwrap().elems_in_me(),
        before_len,
        "a callback error must not clear the fback queue"
    );
    assert_eq!(
        conn.fback_queue.try_borrow().unwrap().first_p_in_queue(),
        first_before,
        "a callback error must not move the first arrival"
    );
    assert_eq!(conn.my_ctr_fback(), ctr_before);
}

#[test]
fn empty_fake_fback_reaches_transport() {
    let mut conn = new_conn(None);
    let mut sent_len = 0;

    let outcome = conn
        .send_fback(
            FakeMode::Fake,
            |bytes| {
                sent_len = bytes.len();
                Ok(())
            },
            NOW,
        )
        .unwrap()
        .into_outcome()
        .unwrap();

    assert!(outcome.is_fake);
    assert_eq!(sent_len, outcome.sent_len);
    assert!(conn.fback_queue.try_borrow().unwrap().is_empty());
}

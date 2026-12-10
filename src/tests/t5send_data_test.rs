//! Tests for `send_data` counter bookkeeping, wait-queue entries, and the
//! handshake tail.

#![allow(clippy::indexing_slicing)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::as_conversions)]
#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::integer_division)]
#![allow(clippy::float_cmp)]
#![allow(clippy::unreachable)]
#![allow(clippy::todo)]

use std::rc::Rc;

use crate::t0grouper::GroupTopology;
use crate::t0pology::{PackFields, PackTopology};
use crate::t1dumb_srct::{DumpEnc, DumpEndCrypt};
use crate::t3files_m::WSFileSplitter;
use crate::t5conn_new::{UnconfirmedPacket, add_two};
use crate::t5connecta::{SendKind, SendResult};
use crate::t5coon_d3_rand::FakeMode;
use crate::tests::harness_test::{
    TestConn, dummy_deferred_packet, test_connection, test_connection_with_fresh_handshake,
    test_connection_with_scheme,
};
use crate::w1types::{
    AtomHandFile, EncWis, HandMaker, IntermediatePackets, MyRole, PackScheme, PackTypeGroup, Rcc,
    WTypeErr,
};

const NOW: f32 = 10.0;

#[derive(Clone, Copy, Debug)]
enum FileState {
    None,
    OneByte,
    ExactlyFree,
    FreePlusOne,
}

#[derive(Clone, Copy, Debug)]
enum WaitFree {
    Capacity,
    One,
    Zero,
}

#[derive(Clone, Copy, Debug)]
enum HandshakeState {
    Finished,
    SizeStep,
    EndStep,
    Exhausted,
}

fn new_conn() -> TestConn {
    test_connection_with_fresh_handshake(MyRole::Initiator, 1001)
}

fn data_overhead(conn: &TestConn) -> usize {
    conn.connect_param()
        .sheme()
        .get_topol(0, PackTypeGroup::Data)
        .unwrap()
        .overhead_len()
}

fn free_payload_zone(conn: &TestConn) -> usize {
    conn.connect_param().mtu() - data_overhead(conn)
}

fn encoded_len(body_len: usize) -> usize {
    body_len
        .checked_add(crate::w1utils::len_u64_as_bytes(body_len as u64))
        .unwrap()
        .checked_add(1)
        .unwrap()
}

fn body_for_encoded_len(target: usize) -> usize {
    let mut body = target.saturating_sub(3);
    while encoded_len(body) < target {
        body += 1;
    }
    while encoded_len(body) > target && body > 0 {
        body -= 1;
    }
    assert_eq!(encoded_len(body), target);
    body
}

fn write_file(conn: &mut TestConn, body: &[u8]) {
    conn.file_splitter
        .write_new_rc_file(Rcc::new(body.to_vec().into_boxed_slice()))
        .unwrap();
}

fn write_body(conn: &mut TestConn, body_len: usize) {
    let body = vec![0x5A; body_len];
    write_file(conn, &body);
}

/// Leave a partially received file in the splitter so send-side tests can prove
/// that sending never clones or mutates the receive buffer.
fn write_partial_recv(conn: &mut TestConn, body_len: usize, arrived: usize) {
    assert!(body_len > 0);
    assert!(body_len <= usize::from(u8::MAX));
    assert!(arrived < body_len);

    let mut stream = vec![1u8, body_len as u8];
    stream.resize(2 + arrived, 0xA5);
    conn.file_splitter
        .slices_to_files_as_iter(&stream, |_file| Ok(()))
        .unwrap();
    conn.file_splitter.commit_recv().unwrap();
}

fn write_state(conn: &mut TestConn, state: FileState) {
    let free = free_payload_zone(conn);
    match state {
        FileState::None => {},
        FileState::OneByte => write_body(conn, 1),
        FileState::ExactlyFree => write_body(conn, body_for_encoded_len(free)),
        FileState::FreePlusOne => write_body(conn, body_for_encoded_len(free + 1)),
    }
}

fn install_test_key(conn: &mut TestConn) {
    let key = DumpEnc::new(&[9, 9, 9, 9], None::<&DumpEndCrypt>).unwrap();
    conn.encrypt.install_new(key, None, None).unwrap();
}

fn process_handshake_step(conn: &mut TestConn) {
    let step = conn.handshake.next().expect("handshake step");
    let (file_len, local_must_send) = match &step {
        AtomHandFile::InitiatorFileSize(len) => (*len, conn.my_role.is_initiator()),
        AtomHandFile::PassiveFileSize(len) => (*len, !conn.my_role.is_initiator()),
        AtomHandFile::EndOfHandMake(_) => panic!("unexpected terminal handshake step"),
    };

    if local_must_send {
        conn.handshake.send().unwrap();
    } else {
        conn.handshake
            .recv(&vec![1u8; file_len].into_boxed_slice())
            .unwrap();
    }
}

/// Drive the deterministic five-file handshake up to, but not including, the
/// `EndOfHandMake` step. `next()` on that step would consume it.
fn advance_to_before_end(conn: &mut TestConn) {
    for _ in 0..5 {
        process_handshake_step(conn);
    }
}

fn exhaust_handshake(conn: &mut TestConn) {
    advance_to_before_end(conn);
    let end = conn.handshake.next().unwrap();
    assert!(end.is_end());
    assert!(conn.handshake.next().is_none());
}

fn prepare_handshake(conn: &mut TestConn, state: HandshakeState) {
    match state {
        HandshakeState::Finished => install_test_key(conn),
        HandshakeState::SizeStep => {},
        HandshakeState::EndStep => advance_to_before_end(conn),
        HandshakeState::Exhausted => exhaust_handshake(conn),
    }
}

fn scan_wait(conn: &mut TestConn) -> Vec<(u64, f32, UnconfirmedPacket)> {
    let mut buf = Vec::with_capacity(conn.wait_queue.capacity());
    conn.wait_queue
        .get_elements_to(f32::MAX, Some(&mut buf))
        .unwrap();
    buf
}

fn empty_packet() -> UnconfirmedPacket {
    UnconfirmedPacket {
        attempts: 0,
        payload: Rc::from(Vec::<u8>::new().into_boxed_slice()),
        is_fake: false,
    }
}

fn fill_wait(conn: &mut TestConn, count: usize) {
    for index in 0..count {
        conn.wait_queue
            .push(1000 + index as u64, 0.0, empty_packet())
            .unwrap();
    }
}

fn read_file_bytes(body: &[u8], len: usize) -> Vec<u8> {
    let mut splitter = WSFileSplitter::new(None).unwrap();
    splitter
        .write_new_rc_file(Rcc::new(body.to_vec().into_boxed_slice()))
        .unwrap();
    let mut out = vec![0u8; len];
    splitter.file_to_slices(&mut out).unwrap();
    out
}

fn expected_outcome(sent_len: usize, is_fake: bool, reported_next_resend_at: f32) -> SendResult {
    SendResult::from_outcome(crate::t5connecta::SendOutcome {
        sent_len,
        is_fake,
        sent_kind: SendKind::Data,
        reported_next_resend_at: Some(f64::from(reported_next_resend_at)),
    })
}

#[test]
fn send_data_transport_receives_exact_packet() {
    let mut conn = new_conn();
    install_test_key(&mut conn);
    let body = [1u8, 2, 3, 4, 5, 6, 7];
    write_file(&mut conn, &body);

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
}

#[test]
fn send_data_empty_file_does_not_call_transport() {
    let mut conn = new_conn();
    let mut calls = 0;

    let result = conn
        .send_data(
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
fn send_data_transport_error_restores_file_and_state() {
    let mut conn = new_conn();
    install_test_key(&mut conn);
    let body = [1u8, 2, 3, 4, 5, 6, 7];
    write_file(&mut conn, &body);
    write_partial_recv(&mut conn, 200, 100);
    let remaining_before = conn.file_splitter.remaining_len_of_send_file().unwrap();
    let send_file_before = conn.file_splitter.send_file.clone();
    let recv_data_before = conn.file_splitter.recv_data.clone();
    let ctr_before = conn.my_ctr_data();
    let ema_before = conn.f_resend_share_share();
    let handshake_before = conn.handshake_is_end();

    let error = conn
        .send_data(FakeMode::Real, |_bytes| Err("link down".to_string()), NOW)
        .unwrap_err();

    assert_eq!(
        error,
        WTypeErr::WorkTimeErr("send_api: link down".to_string())
    );
    assert_eq!(
        conn.file_splitter.remaining_len_of_send_file().unwrap(),
        remaining_before
    );
    assert_eq!(conn.file_splitter.send_file, send_file_before);
    assert_eq!(conn.file_splitter.recv_data, recv_data_before);

    assert_eq!(conn.my_ctr_data(), ctr_before);
    assert!(conn.wait_queue.is_empty());
    assert_eq!(conn.f_resend_share_share(), ema_before);
    assert_eq!(conn.handshake_is_end(), handshake_before);
    assert!(!conn.was_killed);
    assert!(!conn.is_closed());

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
}

#[test]
fn send_data_transport_error_keeps_existing_wait_queue_entries() {
    let mut conn = new_conn();
    install_test_key(&mut conn);
    write_body(&mut conn, 4);
    conn.wait_queue.push(999, 1000.0, empty_packet()).unwrap();
    let len_before = conn.wait_queue.elems_in_me();
    let min_before = conn.wait_queue.min_elem_id_and_p();
    let max_before = conn.wait_queue.max_elem_id_and_p();
    let ctr_before = conn.my_ctr_data();

    let error = conn
        .send_data(FakeMode::Real, |_bytes| Err("link down".to_string()), NOW)
        .unwrap_err();

    assert_eq!(
        error,
        WTypeErr::WorkTimeErr("send_api: link down".to_string())
    );
    assert_eq!(conn.wait_queue.elems_in_me(), len_before);
    assert_eq!(conn.wait_queue.min_elem_id_and_p(), min_before);
    assert_eq!(conn.wait_queue.max_elem_id_and_p(), max_before);
    assert_eq!(conn.my_ctr_data(), ctr_before);
}

#[test]
fn send_data_fake_packet_reaches_transport_without_consuming_file() {
    let mut conn = new_conn();
    write_body(&mut conn, 4);
    write_partial_recv(&mut conn, 200, 100);
    let remaining_before = conn.file_splitter.remaining_len_of_send_file().unwrap();
    let send_file_before = conn.file_splitter.send_file.clone();
    let recv_data_before = conn.file_splitter.recv_data.clone();

    let mut sent_len = 0;

    let outcome = conn
        .send_data(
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
    assert_eq!(
        conn.file_splitter.remaining_len_of_send_file().unwrap(),
        remaining_before
    );
    assert_eq!(conn.file_splitter.send_file, send_file_before);
    assert_eq!(conn.file_splitter.recv_data, recv_data_before);
}

#[test]
fn real_packet_consumes_file_and_stores_exact_payload() {
    let mut conn = new_conn();
    install_test_key(&mut conn);
    let body = [1u8, 2, 3, 4, 5, 6, 7];
    write_file(&mut conn, &body);

    let outcome = conn
        .send_data(FakeMode::Real, |_gate| Ok(()), NOW)
        .unwrap()
        .into_outcome()
        .unwrap();
    let entries = scan_wait(&mut conn);

    assert_eq!(entries.len(), 1);
    let (ctr, p_order, packet) = &entries[0];
    assert_eq!(*ctr, 0);
    assert_eq!(*p_order, NOW + conn.network_latency());
    assert_eq!(packet.attempts, 0);
    assert!(!packet.is_fake);
    assert_eq!(
        packet.payload.len(),
        outcome.sent_len - data_overhead(&conn)
    );
    assert_eq!(
        packet.payload.as_ref(),
        read_file_bytes(&body, packet.payload.len()).as_slice()
    );
    assert_eq!(conn.my_ctr_data(), 2);
    assert!(
        conn.file_splitter
            .remaining_len_of_send_file()
            .unwrap()
            .is_none()
    );
    assert_eq!(
        outcome,
        expected_outcome(outcome.sent_len, false, NOW + conn.network_latency())
            .into_outcome()
            .unwrap()
    );
}

#[test]
fn real_send_commits_weak_cursor_and_matches_reference_send_side() {
    let mut conn = new_conn();
    install_test_key(&mut conn);
    let body_len = free_payload_zone(&conn) + 17;
    write_body(&mut conn, body_len);
    write_partial_recv(&mut conn, 200, 100);

    let recv_data_before = conn.file_splitter.recv_data.clone();
    let mut reference = WSFileSplitter::new(Some(body_len)).unwrap();
    reference
        .write_new_rc_file(Rcc::new(vec![0x5A; body_len].into_boxed_slice()))
        .unwrap();
    let remaining_before = conn
        .file_splitter
        .remaining_len_of_send_file()
        .unwrap()
        .unwrap();

    let outcome = conn
        .send_data(FakeMode::Real, |_gate| Ok(()), NOW)
        .unwrap()
        .into_outcome()
        .unwrap();

    let remaining_after = conn
        .file_splitter
        .remaining_len_of_send_file()
        .unwrap()
        .unwrap();
    let consumed = remaining_before.checked_sub(remaining_after).unwrap();
    let mut reference_sink = vec![0u8; consumed];
    reference.file_to_slices(&mut reference_sink).unwrap();
    reference.commit_send().unwrap();

    assert!(!outcome.is_fake);
    assert_eq!(remaining_after, remaining_before - consumed);
    assert_eq!(conn.file_splitter.send_file, reference.send_file);
    assert_eq!(conn.file_splitter.recv_data, recv_data_before);
}

#[test]
fn fake_packet_does_not_consume_file_but_is_queued() {
    let mut conn = new_conn();
    write_body(&mut conn, 4);
    let remaining_before = conn.file_splitter.remaining_len_of_send_file().unwrap();

    let outcome = conn
        .send_data(FakeMode::Fake, |_gate| Ok(()), NOW)
        .unwrap()
        .into_outcome()
        .unwrap();
    let entries = scan_wait(&mut conn);

    assert!(outcome.is_fake);
    assert_eq!(conn.my_ctr_data(), 2);
    assert_eq!(
        conn.file_splitter.remaining_len_of_send_file().unwrap(),
        remaining_before
    );
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].0, 0);
    assert!(entries[0].2.is_fake);
    assert!(entries[0].2.payload.is_empty());
}

#[test]
fn wait_queue_removal_by_counter_finds_the_packet() {
    let mut conn = new_conn();
    install_test_key(&mut conn);
    write_body(&mut conn, 4);
    conn.send_data(FakeMode::Real, |_gate| Ok(()), NOW)
        .unwrap()
        .into_outcome()
        .unwrap();

    assert_eq!(conn.wait_queue.max_elem_id_and_p().unwrap().0, 0);
    let removed = conn.wait_queue.remove(0).unwrap().unwrap();
    assert_eq!(removed.0.attempts, 0);
    assert!(!removed.0.is_fake);
    assert!(!removed.0.payload.is_empty());
    assert!(conn.wait_queue.is_empty());
}

#[test]
fn wait_queue_id_is_packet_counter_and_grows_by_two() {
    let mut conn = new_conn();
    let free = free_payload_zone(&conn);
    write_body(&mut conn, free * 2 + 10);

    conn.send_data(FakeMode::Real, |_gate| Ok(()), NOW)
        .unwrap()
        .into_outcome()
        .unwrap();
    conn.send_data(FakeMode::Real, |_gate| Ok(()), NOW)
        .unwrap()
        .into_outcome()
        .unwrap();

    let entries = scan_wait(&mut conn);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].0, 0);
    assert_eq!(entries[1].0, 2);
    assert_eq!(conn.wait_queue.max_elem_id_and_p().unwrap().0, 2);
    assert_eq!(conn.my_ctr_data(), 4);
}

#[test]
fn empty_file_returns_none_without_touching_state() {
    let mut conn = new_conn();
    let before = conn.my_ctr_data();

    let result = conn.send_data(FakeMode::Fake, |_gate| Ok(()), NOW).unwrap();

    assert!(result.is_nothing());
    assert_eq!(conn.my_ctr_data(), before);
    assert!(conn.wait_queue.is_empty());
    assert!(
        conn.file_splitter
            .remaining_len_of_send_file()
            .unwrap()
            .is_none()
    );
}

#[test]
fn full_wait_queue_rejects_without_consuming_file() {
    let mut conn = new_conn();
    let capacity = conn.wait_queue.capacity();
    fill_wait(&mut conn, capacity);
    write_body(&mut conn, 3);
    let remaining_before = conn.file_splitter.remaining_len_of_send_file().unwrap();
    let ctr_before = conn.my_ctr_data();

    let error = conn
        .send_data(FakeMode::Real, |_gate| Ok(()), NOW)
        .unwrap_err();

    assert_eq!(
        error,
        WTypeErr::WorkTimeErr("wait_queue is full".to_string())
    );
    assert_eq!(conn.my_ctr_data(), ctr_before);
    assert_eq!(
        conn.file_splitter.remaining_len_of_send_file().unwrap(),
        remaining_before
    );
    assert_eq!(conn.wait_queue.elems_in_me(), capacity);
}

#[test]
fn handshake_end_installs_key_boundaries_and_clears_queue() {
    let mut conn = new_conn();
    advance_to_before_end(&mut conn);
    conn.ctrs.frend_data = 7;
    conn.incoming_data_seen = true;
    conn.intermediate_questionable_packages_queue = Some(IntermediatePackets::new(4).unwrap());
    let deferred = dummy_deferred_packet(&conn, &[1, 2, 3]);
    conn.intermediate_questionable_packages_queue
        .as_mut()
        .unwrap()
        .push(deferred)
        .unwrap();
    write_body(&mut conn, 1);

    conn.send_data(FakeMode::Real, |_gate| Ok(()), NOW)
        .unwrap()
        .into_outcome()
        .unwrap();

    assert!(conn.handshake_is_end());
    assert_eq!(conn.encrypt.outgoing_boundary(), Some(1));
    assert_eq!(conn.encrypt.incoming_boundary(), Some(7));
    assert!(conn.intermediate_questionable_packages_queue.is_none());
}

#[test]
fn handshake_boundary_matrix_without_incoming_data() {
    for my_data in [0u64, 1, 2, 3] {
        for incoming_seen in [false, true] {
            for frend_data in [0u64, 5] {
                let mut conn = new_conn();
                advance_to_before_end(&mut conn);
                conn.ctrs.my_data = my_data;
                conn.ctrs.frend_data = frend_data;
                conn.incoming_data_seen = incoming_seen;

                assert!(
                    conn.advance_handshake_after_empty_file().unwrap(),
                    "my_data={my_data} incoming_seen={incoming_seen} frend_data={frend_data}"
                );
                assert_eq!(conn.encrypt.outgoing_boundary(), my_data.checked_sub(1));
                assert_eq!(
                    conn.encrypt.incoming_boundary(),
                    incoming_seen.then_some(frend_data),
                    "my_data={my_data} incoming_seen={incoming_seen} frend_data={frend_data}"
                );
            }
        }
    }
}

#[test]
fn local_and_peer_handshake_size_steps() {
    let mut initiator = new_conn();
    assert!(initiator.advance_handshake_after_empty_file().unwrap());
    assert!(initiator.file_splitter.i_have_some_send());

    let mut passive = test_connection(MyRole::Passive, 1002);
    assert!(!passive.advance_handshake_after_empty_file().unwrap());
    assert!(!passive.file_splitter.i_have_some_send());
    passive.handshake.recv(&[1u8; 2]).unwrap();
    assert!(passive.advance_handshake_after_empty_file().unwrap());
    assert!(passive.file_splitter.i_have_some_send());
}

#[test]
fn exhausted_handshake_returns_no_new_file() {
    let mut conn = new_conn();
    exhaust_handshake(&mut conn);

    assert!(!conn.advance_handshake_after_empty_file().unwrap());
    assert!(!conn.handshake_is_end());
    assert!(!conn.file_splitter.i_have_some_send());
}

#[test]
fn counter_overflow_does_not_insert_packet() {
    let mut conn = new_conn();
    write_body(&mut conn, 1);
    conn.ctrs.my_data = u64::MAX - 1;
    let remaining_before = conn.file_splitter.remaining_len_of_send_file().unwrap();

    let mut tmp = conn.ctrs.my_data;
    let expected = WTypeErr::WorkTimeErr(add_two(&mut tmp).unwrap_err());
    let error = conn
        .send_data(FakeMode::Real, |_gate| Ok(()), NOW)
        .unwrap_err();

    assert_eq!(error, expected);
    assert_eq!(conn.my_ctr_data(), u64::MAX - 1);
    assert!(conn.wait_queue.is_empty());
    assert_eq!(
        conn.file_splitter.remaining_len_of_send_file().unwrap(),
        remaining_before
    );
}

#[test]
fn counter_boundary_loop_keeps_even_parity() {
    for ctr in [0u64, u64::MAX - 3, u64::MAX - 1] {
        let mut conn = new_conn();
        install_test_key(&mut conn);
        write_body(&mut conn, 1);
        conn.ctrs.my_data = ctr;
        assert_eq!(ctr & 1, 0, "ctr={ctr}");

        if ctr == u64::MAX - 1 {
            let mut tmp = ctr;
            let expected = WTypeErr::WorkTimeErr(add_two(&mut tmp).unwrap_err());
            let error = conn
                .send_data(FakeMode::Real, |_gate| Ok(()), NOW)
                .unwrap_err();
            assert_eq!(error, expected, "ctr={ctr}");
            assert!(conn.wait_queue.is_empty(), "ctr={ctr}");
            continue;
        }

        conn.send_data(FakeMode::Real, |_gate| Ok(()), NOW)
            .unwrap()
            .into_outcome()
            .unwrap();
        assert_eq!(conn.my_ctr_data(), ctr + 2, "ctr={ctr}");
        assert_eq!(conn.my_ctr_data() & 1, 0, "ctr={ctr}");
        assert_eq!(
            conn.wait_queue.max_elem_id_and_p().unwrap().0,
            ctr,
            "ctr={ctr}"
        );
    }
}

#[test]
fn data_send_matrix_checks_results_errors_and_side_effects() {
    for file_state in [
        FileState::None,
        FileState::OneByte,
        FileState::ExactlyFree,
        FileState::FreePlusOne,
    ] {
        for wait_free in [WaitFree::Capacity, WaitFree::One, WaitFree::Zero] {
            for fake_mode in [FakeMode::Real, FakeMode::Fake, FakeMode::Random] {
                for handshake_state in [
                    HandshakeState::Finished,
                    HandshakeState::SizeStep,
                    HandshakeState::EndStep,
                    HandshakeState::Exhausted,
                ] {
                    check_matrix_case(file_state, wait_free, fake_mode, handshake_state);
                }
            }
        }
    }
}

struct MatrixCaseState {
    overhead: usize,
    free: usize,
    remaining: Option<usize>,
    before_ctr: u64,
    before_handshake: bool,
    before_queue: usize,
}

fn prepare_matrix_case(
    file_state: FileState,
    wait_free: WaitFree,
    handshake_state: HandshakeState,
) -> (TestConn, MatrixCaseState) {
    let mut conn = new_conn();
    prepare_handshake(&mut conn, handshake_state);
    let capacity = conn.wait_queue.capacity();
    let before_queue = match wait_free {
        WaitFree::Capacity => 0,
        WaitFree::One => capacity - 1,
        WaitFree::Zero => capacity,
    };
    fill_wait(&mut conn, before_queue);
    write_state(&mut conn, file_state);

    let state = MatrixCaseState {
        overhead: data_overhead(&conn),
        free: free_payload_zone(&conn),
        remaining: conn.file_splitter.remaining_len_of_send_file().unwrap(),
        before_ctr: conn.my_ctr_data(),
        before_handshake: conn.handshake_is_end(),
        before_queue,
    };
    (conn, state)
}

fn expected_side_effects(
    actual: &Result<SendResult, WTypeErr>,
    state: &MatrixCaseState,
    handshake_state: HandshakeState,
) -> (u64, usize, bool, bool) {
    let is_fake = matches!(actual, Ok(SendResult::FakeSent(outcome)) if outcome.is_fake);
    let success = matches!(
        actual,
        Ok(SendResult::FakeSent(_) | SendResult::RealSent(_))
    );
    let consumed = if success && !is_fake {
        state.remaining.unwrap_or(0).min(state.free)
    } else {
        0
    };
    let exhausted = success && !is_fake && consumed == state.remaining.unwrap_or(0);
    let expected_ctr = if success {
        state.before_ctr + 2
    } else {
        state.before_ctr
    };
    let expected_queue = if success {
        state.before_queue + 1
    } else {
        state.before_queue
    };
    let expected_handshake = if exhausted && matches!(handshake_state, HandshakeState::EndStep) {
        true
    } else {
        state.before_handshake
    };
    let expected_file = match (state.remaining, success) {
        (None, _) => false,
        (Some(_), false) => true,
        (Some(_), true) if exhausted => matches!(handshake_state, HandshakeState::SizeStep),
        (Some(_), true) => true,
    };
    (
        expected_ctr,
        expected_queue,
        expected_handshake,
        expected_file,
    )
}

fn check_matrix_case(
    file_state: FileState,
    wait_free: WaitFree,
    fake_mode: FakeMode,
    handshake_state: HandshakeState,
) {
    let (mut conn, state) = prepare_matrix_case(file_state, wait_free, handshake_state);
    let expected = expected_matrix(
        state.remaining,
        wait_free,
        fake_mode,
        handshake_state,
        state.overhead,
        state.free,
        NOW + conn.network_latency(),
    );
    let actual = conn.send_data(fake_mode, |_gate| Ok(()), NOW);

    let context = format!(
        "file_state={file_state:?} wait_free={wait_free:?} fake_mode={fake_mode:?} \
         handshake_state={handshake_state:?}"
    );
    assert_eq!(actual, expected, "{context}");

    let (ctr, queue, handshake, file) = expected_side_effects(&actual, &state, handshake_state);
    assert_eq!(conn.my_ctr_data(), ctr, "{context}");
    assert_eq!(conn.wait_queue.elems_in_me(), queue, "{context}");
    assert_eq!(conn.handshake_is_end(), handshake, "{context}");
    assert_eq!(conn.file_splitter.i_have_some_send(), file, "{context}");
    assert!(!conn.was_killed, "{context}");
    assert!(!conn.is_closed(), "{context}");
}

#[test]
fn send_data_post_transport_handshake_failure_is_terminal_matrix() {
    for role in [MyRole::Initiator, MyRole::Passive] {
        let mut conn = test_connection_with_fresh_handshake(role, 1003);
        if role.is_passive() {
            // Consume the initiator-owned first step so the next step is local.
            process_handshake_step(&mut conn);
        }
        write_body(&mut conn, 1);
        // The data file already fits. The handshake file declared by the next step
        // does not, so `advance_handshake_after_empty_file` fails after the data
        // packet has been accepted by the transport.
        conn.file_splitter.max_len_of_file = Some(1);

        let mut transport_calls = 0;
        let error = conn
            .send_data(
                FakeMode::Real,
                |_bytes| {
                    transport_calls += 1;
                    Ok(())
                },
                NOW,
            )
            .unwrap_err();
        let context = format!("role={role:?}");

        assert_eq!(transport_calls, 1, "{context}");
        assert!(conn.was_killed, "{context}");
        assert!(conn.is_closed(), "{context}");
        assert!(
            error.err_to_str().contains(
                "connection aborted because the packet was already accepted by transport"
            ),
            "{context}: {error:?}"
        );
        assert_eq!(conn.my_ctr_data(), 2, "{context}");
        assert_eq!(conn.wait_queue.elems_in_me(), 1, "{context}");
        assert!(!conn.file_splitter.i_have_some_send(), "{context}");
        assert!(!conn.handshake_is_end(), "{context}");
    }
}

fn free_zone_fields(user_len: usize) -> Box<[PackFields]> {
    vec![
        PackFields::TrickyByte,
        PackFields::Counter(1),
        PackFields::IdConnect(1),
        PackFields::UserField(user_len),
    ]
    .into_boxed_slice()
}

fn group_free_zone_scheme(
    data_user_len: usize,
    fback_user_len: usize,
) -> (PackScheme, usize, usize) {
    let mut input: Vec<(Box<[PackFields]>, PackTypeGroup, u8)> = Vec::new();
    for (index, user_len) in [data_user_len, data_user_len + 4].into_iter().enumerate() {
        input.push((
            free_zone_fields(user_len),
            PackTypeGroup::Data,
            index as u8 + 1,
        ));
    }
    input.push((free_zone_fields(fback_user_len), PackTypeGroup::Fback, 3));

    let group = GroupTopology::new(&input, 4, true, false).unwrap();
    let data_overhead = group.data_max_minimal_len();
    let fback_overhead = group.fback_max_minimal_len();
    (PackScheme::GroupPack(group), data_overhead, fback_overhead)
}

#[test]
fn data_free_payload_zone_uses_the_selected_scheme_overhead_matrix() {
    for user_len in [1usize, 9, 21] {
        let topology = PackTopology::new(4, &free_zone_fields(user_len), true, false).unwrap();
        let overhead = topology.overhead_len();
        let scheme = PackScheme::OnePack(topology);

        for slack in [64usize, 128, 512] {
            let mtu = overhead + slack;
            let conn = test_connection_with_scheme(scheme.clone(), mtu, MyRole::Initiator, 1);
            assert_eq!(
                conn.data_free_payload_zone().unwrap(),
                mtu - overhead,
                "one-pack: mtu={mtu}, overhead={overhead}"
            );
        }
    }

    for data_user_len in [1usize, 9, 21] {
        for fback_user_len in [2usize, 7, 17] {
            let (scheme, data_overhead, fback_overhead) =
                group_free_zone_scheme(data_user_len, fback_user_len);
            let max_overhead = data_overhead.max(fback_overhead);
            assert!(
                scheme.get_topol(0, PackTypeGroup::Data).is_none(),
                "regression case: slot zero must not be a data topology"
            );

            for slack in [64usize, 128, 512] {
                let mtu = max_overhead + slack;
                let conn = test_connection_with_scheme(scheme.clone(), mtu, MyRole::Initiator, 1);
                assert_eq!(
                    conn.data_free_payload_zone().unwrap(),
                    mtu - data_overhead,
                    "group: data_len={data_user_len}, fback_len={fback_user_len}, mtu={mtu}, \
                     data_overhead={data_overhead}, fback_overhead={fback_overhead}"
                );
            }
        }
    }
}

fn expected_matrix(
    remaining: Option<usize>,
    wait_free: WaitFree,
    fake_mode: FakeMode,
    _handshake_state: HandshakeState,
    overhead: usize,
    free: usize,
    p_order: f32,
) -> Result<SendResult, WTypeErr> {
    let Some(remaining) = remaining else {
        return Ok(SendResult::Nothing);
    };
    if matches!(wait_free, WaitFree::Zero) {
        return Err(WTypeErr::WorkTimeErr("wait_queue is full".to_string()));
    }

    let is_fake = matches!(fake_mode, FakeMode::Fake);
    let sent_len = if is_fake {
        overhead
    } else {
        overhead + remaining.min(free)
    };
    Ok(expected_outcome(sent_len, is_fake, p_order))
}

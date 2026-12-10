//! Close-request, KILL acknowledgment, final LAST, and bounded-wait tests.
//!
//! These tests use the deterministic packet builder and the real connection APIs. No
//! wall clock, socket, or OS randomness is involved.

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
use crate::t1dumb_srct::{DumpEnc, DumpEndCrypt, DumpHandMaker, DumpNonser};
use crate::t1fields::{crypt, get_headbyte};
use crate::t5conn_new::UnconfirmedPacket;
use crate::t5connecta::{SendKind, WakeDeadline};
use crate::t5coon_d3_rand::FakeMode;
use crate::tests::harness_test::{
    TestConn, clear_send_file, test_connection_with_fresh_handshake, test_connection_with_trim,
    test_seeds,
};
use crate::tests::t5recv_helpers::*;
use crate::w1types::{
    Cryptlag, HandMaker, HeadByteStruct, MyRole, PackType, PackTypeGroup, Rcc, WTypeErr,
};

const NOW: f32 = 10.0;

fn new_conn() -> TestConn {
    let mut conn = test_connection_with_fresh_handshake(MyRole::Initiator, 3001);
    install_new_key(&mut conn, &NEW_KEY, None);
    conn
}

fn data_topology(conn: &TestConn) -> PackTopology {
    conn.connect_param()
        .sheme()
        .get_topol(0, PackTypeGroup::Data)
        .unwrap()
        .clone()
}

fn fback_topology(conn: &TestConn) -> PackTopology {
    conn.connect_param()
        .sheme()
        .get_topol(0, PackTypeGroup::Fback)
        .unwrap()
        .clone()
}

fn decrypt_data(conn: &TestConn, bytes: &[u8], ctr: u64) -> (HeadByteStruct, Vec<u8>) {
    let topology = data_topology(conn);
    let mut packet = bytes.to_vec();
    let key = conn.encrypt.outgoing_data_key(ctr).unwrap();
    crypt::<DumpEnc, DumpNonser, DumpEndCrypt>(
        &mut packet,
        &topology,
        Cryptlag::Decrypt,
        key,
        Some(&ctr),
        None,
    )
    .unwrap();
    let head = get_headbyte(&mut packet, &topology).unwrap();
    let payload = crate::t1fields::payload_sls(&packet, &topology)
        .unwrap()
        .to_vec();
    (head, payload)
}

fn decrypt_fback(conn: &TestConn, bytes: &[u8], ctr: u64) -> (HeadByteStruct, Vec<u8>) {
    let topology = fback_topology(conn);
    let mut packet = bytes.to_vec();
    let key = conn.encrypt.active_key().unwrap();
    crypt::<DumpEnc, DumpNonser, DumpEndCrypt>(
        &mut packet,
        &topology,
        Cryptlag::Decrypt,
        key,
        Some(&ctr),
        None,
    )
    .unwrap();
    let head = get_headbyte(&mut packet, &topology).unwrap();
    let payload = crate::t1fields::payload_sls(&packet, &topology)
        .unwrap()
        .to_vec();
    (head, payload)
}

fn receive(conn: &mut TestConn, mut bytes: Vec<u8>) {
    let topology = one_topology();
    let info = parse_info(&mut bytes, &topology);
    conn.recv_data(parsed_from(&mut bytes, &topology, info))
        .unwrap();
}

fn receive_fback(conn: &mut TestConn, bytes: Vec<u8>) {
    let topology = one_topology();
    let mut bytes = bytes;
    let info = parse_info(&mut bytes, &topology);
    conn.recv_data(parsed_from(&mut bytes, &topology, info))
        .unwrap();
}

fn empty_wait_packet() -> UnconfirmedPacket {
    UnconfirmedPacket {
        attempts: 0,
        payload: Rc::from(Vec::new().into_boxed_slice()),
        is_fake: true,
    }
}

fn paste(conn: &mut TestConn, body: &[u8]) {
    conn.paste_file(Rcc::new(body.to_vec().into_boxed_slice()))
        .unwrap();
}

#[test]
fn local_kill_schedules_one_fake_close_request_when_no_file_exists() {
    let mut conn = new_conn();
    conn.kill().unwrap();

    assert!(conn.local_close_requested());
    assert!(conn.was_killed);
    assert_eq!(conn.close_request_sent_counter(), None);
    let wake = conn.next_wake_in(NOW);
    assert!(wake.send);
    assert_eq!(wake.close, WakeDeadline::None);

    let mut sent = Vec::new();
    let result = conn
        .send_data(
            FakeMode::Real,
            |bytes| {
                sent.push(bytes.to_vec());
                Ok(())
            },
            NOW,
        )
        .unwrap();

    assert!(result.is_fake());
    assert_eq!(result.outcome().unwrap().sent_kind, SendKind::Data);
    assert_eq!(sent.len(), 1);
    assert_eq!(conn.close_request_sent_counter(), Some(0));
    assert_eq!(conn.my_ctr_data(), 2);
    assert_eq!(conn.wait_queue.elems_in_me(), 1);
    let (head, payload) = decrypt_data(&conn, &sent[0], 0);
    assert!(head.is_fake());
    assert!(head.is_kill());
    assert!(!head.is_last_packet_before_close());
    assert!(payload.is_empty());
    assert!(!conn.next_wake_in(NOW).send);
}

#[test]
fn close_request_kill_is_only_on_the_last_real_data_packet() {
    let mut conn = new_conn();
    paste(&mut conn, &vec![7u8; 4096]);
    conn.kill().unwrap();

    let mut sent = Vec::new();
    while conn.file_splitter.i_have_some_send() {
        let ctr = conn.my_ctr_data();
        let result = conn
            .send_data(
                FakeMode::Real,
                |bytes| {
                    sent.push((ctr, bytes.to_vec()));
                    Ok(())
                },
                NOW,
            )
            .unwrap();
        assert!(result.is_sent());
        assert!(
            sent.len() < 16,
            "test file must fit the MTU in a few packets"
        );
    }

    assert!(sent.len() >= 2, "the test needs an earlier data packet");
    let (close_ctr, close_bytes) = sent.last().unwrap();
    assert_eq!(conn.close_request_sent_counter(), Some(*close_ctr));
    for (ctr, bytes) in sent.iter().take(sent.len() - 1) {
        let (head, _) = decrypt_data(&conn, bytes, *ctr);
        assert!(!head.is_kill(), "KILL must not appear on earlier ctr {ctr}");
    }
    let (close_head, _) = decrypt_data(&conn, close_bytes, *close_ctr);
    assert!(close_head.is_kill());
    assert!(!conn.next_wake_in(NOW).send);

    let (close_packet, _) = conn
        .wait_queue
        .remove(*close_ctr)
        .unwrap()
        .expect("close packet must be queued");
    while let Some((_, _)) = conn.wait_queue.min_elem_id_and_p() {
        let Some((other, _)) = conn.wait_queue.min_elem_id_and_p() else {
            break;
        };
        let _ = conn.wait_queue.remove(other).unwrap();
    }
    conn.wait_queue.push(*close_ctr, NOW, close_packet).unwrap();
    let mut resent = Vec::new();
    conn.send_resending(
        |bytes| {
            resent.push(bytes.to_vec());
            Ok(())
        },
        NOW + 1000.0,
    )
    .unwrap();
    assert_eq!(resent.len(), 1);
    let (resend_head, _) = decrypt_data(&conn, &resent[0], *close_ctr);
    assert!(resend_head.is_kill());
}

#[test]
fn last_close_packet_is_forced_full_length_even_with_trimming_enabled() {
    let mut conn = test_connection_with_trim(MyRole::Initiator, 3002, Some(64));
    clear_send_file(&mut conn);
    conn.handshake = DumpHandMaker::new(MyRole::Initiator, &test_seeds().handmaker).unwrap();
    install_new_key(&mut conn, &NEW_KEY, None);
    paste(&mut conn, b"close-tail");
    let expected_len = conn
        .file_splitter
        .remaining_len_of_send_file()
        .unwrap()
        .unwrap();
    conn.kill().unwrap();

    let mut sent = Vec::new();
    let result = conn
        .send_data(
            FakeMode::Real,
            |bytes| {
                sent.push(bytes.to_vec());
                Ok(())
            },
            NOW,
        )
        .unwrap();
    assert!(result.is_sent());
    assert!(!conn.file_splitter.i_have_some_send());
    assert_eq!(conn.close_request_sent_counter(), Some(0));
    let (head, payload) = decrypt_data(&conn, &sent[0], 0);
    assert!(head.is_kill());
    assert_eq!(payload.len(), expected_len);
}

#[test]
fn receiver_acknowledges_kill_then_sends_final_last_without_queueing_fback() {
    let mut conn = new_conn();
    receive(
        &mut conn,
        build_packet(0, PackType::Data, true, false, true, false, &NEW_KEY, &[]),
    );

    assert!(conn.peer_kill_received());
    assert_eq!(conn.close_request_counter(), Some(0));
    assert!(conn.close_ack_pending());
    assert!(!conn.final_close_pending());
    assert_eq!(conn.next_wake_in(NOW).fback, WakeDeadline::Some(0.0));

    let mut sent = Vec::new();
    let ack_ctr = conn.my_ctr_fback();
    assert_eq!(ack_ctr & 1, 1);
    let ack = conn
        .send_fback(
            FakeMode::Real,
            |bytes| {
                sent.push(bytes.to_vec());
                Ok(())
            },
            NOW,
        )
        .unwrap();
    assert!(ack.is_sent());
    assert!(!conn.close_ack_pending());
    assert!(conn.final_close_pending());
    assert_eq!(conn.wait_queue.elems_in_me(), 0);
    let (ack_head, _) = decrypt_fback(&conn, &sent[0], ack_ctr);
    assert!(ack_head.is_kill());
    assert!(!ack_head.is_last_packet_before_close());

    let final_ctr = conn.my_ctr_fback();
    assert_eq!(final_ctr & 1, 1);
    let last = conn
        .send_fback(
            FakeMode::Real,
            |bytes| {
                sent.push(bytes.to_vec());
                Ok(())
            },
            NOW,
        )
        .unwrap();
    assert!(last.is_fake());
    assert!(conn.final_close_sent());
    assert!(conn.is_closed());
    assert_eq!(conn.next_wake_in(NOW).fback, WakeDeadline::None);
    let (last_head, _) = decrypt_fback(&conn, &sent[1], final_ctr);
    assert!(last_head.is_fake());
    assert!(last_head.is_last_packet_before_close());
    assert_eq!(conn.wait_queue.elems_in_me(), 0);
}

#[test]
fn final_last_waits_for_data_through_close_counter_and_empty_fback_queue() {
    let mut conn = new_conn();
    receive(
        &mut conn,
        build_packet(4, PackType::Data, true, false, true, false, &NEW_KEY, &[]),
    );
    assert_eq!(conn.close_request_counter(), Some(4));
    assert!(!conn.final_close_pending());

    let _ack = conn
        .send_fback(FakeMode::Real, |_bytes| Ok(()), NOW)
        .unwrap();
    assert!(!conn.final_close_pending(), "gap before the close counter");

    receive(
        &mut conn,
        build_packet(0, PackType::Data, true, false, false, false, &NEW_KEY, &[]),
    );
    receive(
        &mut conn,
        build_packet(2, PackType::Data, true, false, false, false, &NEW_KEY, &[]),
    );
    assert!(
        !conn.final_close_pending(),
        "fback queue is not drained yet"
    );
    let _ack = conn
        .send_fback(FakeMode::Real, |_bytes| Ok(()), NOW)
        .unwrap();
    assert!(conn.final_close_pending());
    assert_eq!(conn.next_wake_in(NOW).fback, WakeDeadline::Some(0.0));
}

#[test]
fn final_last_waits_for_own_data_and_wait_queue() {
    let mut conn = new_conn();
    paste(&mut conn, b"reply");
    receive(
        &mut conn,
        build_packet(0, PackType::Data, true, false, true, false, &NEW_KEY, &[]),
    );
    let _ack = conn
        .send_fback(FakeMode::Real, |_bytes| Ok(()), NOW)
        .unwrap();
    assert!(!conn.final_close_pending(), "own file is not sent yet");

    let mut sent = Vec::new();
    conn.send_data(
        FakeMode::Real,
        |bytes| {
            sent.push(bytes.to_vec());
            Ok(())
        },
        NOW,
    )
    .unwrap();
    assert!(
        !conn.final_close_pending(),
        "own packet is not acknowledged"
    );

    let payload = fback_payload(&[0]);
    receive_fback(
        &mut conn,
        build_packet(
            1,
            PackType::Fback,
            false,
            false,
            false,
            false,
            &NEW_KEY,
            &payload,
        ),
    );
    assert!(conn.final_close_pending());
}

#[test]
fn local_close_arms_bounded_wait_after_queues_drain() {
    let mut conn = new_conn();
    conn.kill().unwrap();
    conn.send_data(FakeMode::Real, |_bytes| Ok(()), NOW)
        .unwrap();
    let max_latency = conn.connect_param().max_ms_latency();

    let payload = fback_payload(&[0]);
    receive_fback(
        &mut conn,
        build_packet(
            1,
            PackType::Fback,
            false,
            false,
            false,
            false,
            &NEW_KEY,
            &payload,
        ),
    );

    assert_eq!(conn.next_close_in(NOW), WakeDeadline::Some(max_latency));
    assert!(!conn.poll_close(NOW));
    assert!(!conn.poll_close(NOW + max_latency - 0.001));
    assert!(conn.poll_close(NOW + max_latency));
    assert!(conn.is_closed());
}

#[test]
fn bounded_wait_expiry_clears_final_and_ack_pending() {
    let mut conn = new_conn();
    conn.kill().unwrap();
    conn.send_data(FakeMode::Real, |_bytes| Ok(()), NOW)
        .unwrap();
    let max_latency = conn.connect_param().max_ms_latency();

    let payload = fback_payload(&[0]);
    receive_fback(
        &mut conn,
        build_packet(
            1,
            PackType::Fback,
            false,
            false,
            false,
            false,
            &NEW_KEY,
            &payload,
        ),
    );
    receive(
        &mut conn,
        build_packet(0, PackType::Data, true, false, true, false, &NEW_KEY, &[]),
    );
    conn.send_fback(FakeMode::Real, |_bytes| Ok(()), NOW)
        .unwrap();

    assert!(conn.final_close_pending(), "final LAST must be pending");
    assert!(conn.close.linger_until().is_some());
    assert!(conn.poll_close(NOW + max_latency));
    assert!(conn.is_closed());
    assert!(!conn.final_close_pending());
    assert!(!conn.close_ack_pending());
    assert_eq!(conn.close.linger_until(), None);
    assert!(
        conn.close.validate().is_ok(),
        "invalid close state after timeout: {:?}",
        conn.close
    );
}

#[test]
fn final_last_closes_sender_immediately() {
    let mut conn = new_conn();
    conn.kill().unwrap();
    conn.send_data(FakeMode::Real, |_bytes| Ok(()), NOW)
        .unwrap();

    receive_fback(
        &mut conn,
        build_packet(3, PackType::Fback, true, false, true, true, &NEW_KEY, &[]),
    );
    assert!(conn.final_close_received());
    assert!(conn.is_closed());
    assert!(conn.was_killed);
    assert_eq!(conn.next_wake_in(NOW).fback, WakeDeadline::None);
    assert_eq!(conn.next_wake_in(NOW).resend, WakeDeadline::None);
    assert_eq!(conn.next_wake_in(NOW).close, WakeDeadline::None);
    assert!(!conn.next_wake_in(NOW).send);
    assert!(
        conn.send_data(FakeMode::Real, |_bytes| Ok(()), NOW)
            .unwrap()
            .is_nothing()
    );
    assert!(
        conn.send_fback(FakeMode::Fake, |_bytes| Ok(()), NOW)
            .unwrap()
            .is_nothing()
    );
    assert!(
        conn.send_resending(|_bytes| Ok(()), NOW)
            .unwrap()
            .is_nothing()
    );
}

#[test]
fn fake_close_request_callback_error_leaves_close_request_pending() {
    let mut conn = new_conn();
    conn.kill().unwrap();
    let result = conn.send_data(
        FakeMode::Real,
        |_bytes| Err("transport down".to_string()),
        NOW,
    );
    assert!(matches!(result, Err(WTypeErr::WorkTimeErr(_))));
    assert_eq!(conn.close_request_sent_counter(), None);
    assert_eq!(conn.my_ctr_data(), 0);
    assert_eq!(conn.wait_queue.elems_in_me(), 0);
    assert!(conn.next_wake_in(NOW).send);
}

#[test]
fn local_close_never_puts_kill_on_an_fback_close_request() {
    let mut conn = new_conn();
    conn.kill().unwrap();
    let ctr = conn.my_ctr_fback();
    let mut sent = Vec::new();
    let result = conn
        .send_fback(
            FakeMode::Fake,
            |bytes| {
                sent.push(bytes.to_vec());
                Ok(())
            },
            NOW,
        )
        .unwrap();
    assert!(result.is_fake());
    let (head, _) = decrypt_fback(&conn, &sent[0], ctr);
    assert!(!head.is_kill());
    assert!(!head.is_last_packet_before_close());
    assert_eq!(conn.close_request_sent_counter(), None);
}

#[test]
fn simultaneous_close_acks_and_finishes_after_both_queues_drain() {
    let mut conn = new_conn();
    conn.kill().unwrap();
    conn.send_data(FakeMode::Real, |_bytes| Ok(()), NOW)
        .unwrap();
    receive(
        &mut conn,
        build_packet(0, PackType::Data, true, false, true, false, &NEW_KEY, &[]),
    );
    assert!(conn.local_close_requested());
    assert!(conn.peer_kill_received());

    let _ack = conn
        .send_fback(FakeMode::Real, |_bytes| Ok(()), NOW)
        .unwrap();
    assert!(!conn.close_ack_pending());
    assert!(
        !conn.final_close_pending(),
        "our close request is still queued"
    );

    let payload = fback_payload(&[0]);
    receive_fback(
        &mut conn,
        build_packet(
            3,
            PackType::Fback,
            false,
            false,
            true,
            false,
            &NEW_KEY,
            &payload,
        ),
    );
    assert!(conn.close_request_acknowledged());
    assert!(conn.final_close_pending());
    let last = conn
        .send_fback(FakeMode::Real, |_bytes| Ok(()), NOW)
        .unwrap();
    assert!(last.is_fake());
    assert!(conn.final_close_sent());
    assert!(conn.is_closed());
}

#[derive(Clone, Copy, Debug)]
enum CloseSource {
    None,
    Local,
    Remote,
    Simultaneous,
}

#[derive(Clone, Copy, Debug)]
enum DataState {
    NoFile,
    PartialFile,
    AllDataSent,
}

#[derive(Clone, Copy, Debug)]
enum GapState {
    NoGap,
    GapBeforeCloseCtr,
    GapAfterCloseCtr,
}

#[derive(Clone, Copy, Debug)]
enum QueueState {
    Empty,
    WaitPending,
    FbackPending,
    BothPending,
}

fn close_matrix_data(conn: &mut TestConn, data_state: DataState) {
    match data_state {
        DataState::NoFile => {},
        DataState::PartialFile => paste(conn, &vec![3u8; 4096]),
        DataState::AllDataSent => {
            paste(conn, b"x");
            conn.send_data(FakeMode::Real, |_bytes| Ok(()), NOW)
                .unwrap();
            conn.wait_queue
                .remove(0)
                .unwrap()
                .expect("sent packet must be queued");
        },
    }
}

fn close_matrix_flags(conn: &mut TestConn, close_source: CloseSource) -> (bool, bool) {
    let local = matches!(close_source, CloseSource::Local | CloseSource::Simultaneous);
    let remote = matches!(
        close_source,
        CloseSource::Remote | CloseSource::Simultaneous
    );
    if local {
        conn.close.request_local();
        conn.was_killed = true;
        conn.close.mark_local_request_sent(0, conn.ctrs.frend_fback);
    }
    if remote {
        conn.close.note_peer_kill(2);
        conn.was_killed = true;
    }
    (local, remote)
}

fn close_matrix_gap(conn: &mut TestConn, gap_state: GapState) {
    match gap_state {
        GapState::NoGap => {
            conn.ctrs.frend_data = 2;
        },
        GapState::GapBeforeCloseCtr => {
            conn.ctrs.frend_data = 0;
        },
        GapState::GapAfterCloseCtr => {
            conn.ctrs.frend_data = 4;
            conn.udp_queue
                .insert(2, &Rc::from(vec![1u8].into_boxed_slice()));
        },
    }
}

fn close_matrix_queue(conn: &mut TestConn, queue_state: QueueState) {
    match queue_state {
        QueueState::Empty => {},
        QueueState::WaitPending => {
            conn.wait_queue.push(4, NOW, empty_wait_packet()).unwrap();
        },
        QueueState::FbackPending => {
            conn.fback_queue
                .try_borrow_mut()
                .unwrap()
                .push(0, NOW)
                .unwrap();
        },
        QueueState::BothPending => {
            conn.wait_queue.push(4, NOW, empty_wait_packet()).unwrap();
            conn.fback_queue
                .try_borrow_mut()
                .unwrap()
                .push(0, NOW)
                .unwrap();
        },
    }
}

fn assert_close_matrix_case(conn: &mut TestConn, local: bool, remote: bool, context: &str) {
    conn.refresh_close_state(NOW);
    assert!(
        conn.close.validate().is_ok(),
        "invalid close state: {:?}; error: {:?}; {context}",
        conn.close,
        conn.close.validate()
    );
    let wake = conn.next_wake_in(NOW);
    let own_drained = !conn.file_splitter.i_have_some_send() && conn.wait_queue.is_empty();
    let fback_drained = conn.fback_queue.try_borrow().unwrap().is_empty();
    let data_through = conn.data_through_close_received();
    let expected_final = remote && data_through && own_drained && fback_drained;

    assert_eq!(
        conn.final_close_pending(),
        expected_final,
        "final pending: {context}"
    );
    if conn.close_ack_pending() || conn.final_close_pending() {
        assert_eq!(
            wake.fback,
            WakeDeadline::Some(0.0),
            "close fback due: {context}"
        );
    }
    let bounded_wait_applies = local
        && conn.close_request_sent_counter().is_some()
        && own_drained
        && fback_drained
        && !conn.final_close_sent()
        && !conn.final_close_received();
    if bounded_wait_applies {
        assert!(
            !wake.close.is_none() || conn.is_closed(),
            "bounded close wait armed: {context}"
        );
    } else {
        assert_eq!(wake.close, WakeDeadline::None, "no close wait: {context}");
    }
}

#[test]
fn close_state_matrix() {
    for close_source in [
        CloseSource::None,
        CloseSource::Local,
        CloseSource::Remote,
        CloseSource::Simultaneous,
    ] {
        for data_state in [
            DataState::NoFile,
            DataState::PartialFile,
            DataState::AllDataSent,
        ] {
            for gap_state in [
                GapState::NoGap,
                GapState::GapBeforeCloseCtr,
                GapState::GapAfterCloseCtr,
            ] {
                for queue_state in [
                    QueueState::Empty,
                    QueueState::WaitPending,
                    QueueState::FbackPending,
                    QueueState::BothPending,
                ] {
                    let context = format!(
                        "close={close_source:?} data={data_state:?} gap={gap_state:?} queue={queue_state:?}"
                    );
                    let mut conn = new_conn();
                    close_matrix_data(&mut conn, data_state);
                    let (local, remote) = close_matrix_flags(&mut conn, close_source);
                    close_matrix_gap(&mut conn, gap_state);
                    close_matrix_queue(&mut conn, queue_state);
                    assert_close_matrix_case(&mut conn, local, remote, &context);
                }
            }
        }
    }
}

fn try_receive_fback(conn: &mut TestConn, mut bytes: Vec<u8>) -> Result<(), WTypeErr> {
    let topology = one_topology();
    let info = parse_info(&mut bytes, &topology);
    conn.recv_data(parsed_from(&mut bytes, &topology, info))
        .map(|_outcome| ())
}

fn assert_illegal_close_error(error: WTypeErr, context: &str) {
    match error {
        WTypeErr::CompileFieldsErr(message) => assert!(
            message.starts_with("illegal close fback: "),
            "unexpected close error: {message}; {context}"
        ),
        other => panic!("unexpected error: {other:?}; {context}"),
    }
}

#[test]
fn unsolicited_close_fbacks_abort_and_stop_all_sending() {
    let payload = fback_payload(&[0]);
    for kill in [false, true] {
        for last in [false, true] {
            if !kill && !last {
                continue;
            }
            let context = format!("kill={kill} last={last}");
            let mut conn = new_conn();
            paste(&mut conn, b"pending");
            conn.wait_queue.push(0, 0.0, empty_wait_packet()).unwrap();
            let error = try_receive_fback(
                &mut conn,
                build_packet(
                    3,
                    PackType::Fback,
                    false,
                    false,
                    kill,
                    last,
                    &NEW_KEY,
                    &payload,
                ),
            )
            .expect_err("an unsolicited close fback must fail");
            assert_illegal_close_error(error, &context);

            assert!(conn.is_closed(), "closed: {context}");
            assert!(conn.was_killed, "killed: {context}");
            assert!(!conn.final_close_received(), "final received: {context}");
            assert!(
                !conn.close_request_acknowledged(),
                "acknowledged: {context}"
            );
            assert_eq!(
                conn.wait_queue.elems_in_me(),
                1,
                "illegal fback must not confirm queued data: {context}"
            );
            assert!(
                conn.close.validate().is_ok(),
                "invalid close state: {:?}; {context}",
                conn.close
            );
            assert!(
                conn.send_data(FakeMode::Real, |_bytes| Ok(()), NOW)
                    .unwrap()
                    .is_nothing(),
                "send_data after abort: {context}"
            );
            assert!(
                conn.send_fback(FakeMode::Fake, |_bytes| Ok(()), NOW)
                    .unwrap()
                    .is_nothing(),
                "send_fback after abort: {context}"
            );
            assert!(
                conn.send_resending(|_bytes| Ok(()), NOW)
                    .unwrap()
                    .is_nothing(),
                "send_resending after abort: {context}"
            );
        }
    }
}

#[test]
fn close_fback_counter_matrix_aborts_or_accepts() {
    const INIT: u64 = 1;
    const ACK: u64 = 3;
    let payload = fback_payload(&[0]);

    for kind in 0u8..3 {
        for prior_ack in [false, true] {
            for offset in [0u64, 1] {
                for counter in [INIT, INIT + 1, ACK, ACK + 1] {
                    let context = format!(
                        "kind={kind} prior_ack={prior_ack} offset={offset} counter={counter}"
                    );
                    let mut conn = new_conn();
                    conn.close.request_local();
                    conn.close.mark_local_request_sent(0, INIT);

                    let current = if prior_ack {
                        ACK + offset
                    } else {
                        INIT + offset
                    };
                    if prior_ack {
                        assert!(conn.close.note_fback_kill(ACK, INIT).is_ok());
                    }
                    conn.ctrs.frend_fback = current;

                    let kill = matches!(kind, 0 | 2);
                    let last = matches!(kind, 1 | 2);
                    let result = try_receive_fback(
                        &mut conn,
                        build_packet(
                            counter,
                            PackType::Fback,
                            false,
                            false,
                            kill,
                            last,
                            &NEW_KEY,
                            &payload,
                        ),
                    );

                    let mut expected = counter > INIT && counter > current;
                    if prior_ack {
                        expected &= counter > ACK;
                    }
                    if kind == 1 && !prior_ack {
                        expected = false;
                    }

                    if expected {
                        assert!(result.is_ok(), "expected success: {context}; {result:?}");
                        if kind == 1 || kind == 2 {
                            assert!(conn.final_close_received(), "final received: {context}");
                            assert!(conn.was_killed, "killed: {context}");
                            assert_eq!(
                                conn.close.last_frend_fback(),
                                Some(counter),
                                "last snapshot: {context}"
                            );
                        } else {
                            assert!(!conn.is_closed(), "kill ack must not close: {context}");
                        }
                        let expected_ack = match kind {
                            0 => Some(counter),
                            1 => Some(ACK),
                            2 if prior_ack => Some(ACK),
                            2 => Some(counter),
                            _ => unreachable!(),
                        };
                        assert_eq!(
                            conn.close.kill_ack_frend_fback(),
                            expected_ack,
                            "ack snapshot: {context}"
                        );
                        assert!(
                            conn.close.validate().is_ok(),
                            "invalid close state: {:?}; {context}",
                            conn.close
                        );
                    } else {
                        let error = result.expect_err("expected close protocol error");
                        assert_illegal_close_error(error, &context);
                        assert!(conn.is_closed(), "closed: {context}");
                        assert!(conn.was_killed, "killed: {context}");
                        assert!(!conn.final_close_received(), "final received: {context}");
                        assert!(
                            conn.close.validate().is_ok(),
                            "invalid close state: {:?}; {context}",
                            conn.close
                        );
                    }
                }
            }
        }
    }
}

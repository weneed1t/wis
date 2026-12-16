//! KILL/LAST close-protocol tests.
//!
//! KILL and LAST are ordinary reliable fake-data packets. Fback only acknowledges data
//! counters and never carries close flags. The tests use deterministic packets and the
//! real connection APIs; no wall clock, socket, or OS randomness is involved.

#![allow(clippy::indexing_slicing)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::as_conversions)]
#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::integer_division)]
#![allow(clippy::float_cmp)]
#![allow(clippy::unreachable)]
#![allow(clippy::todo)]

use crate::t0pology::PackTopology;
use crate::t1dumb_srct::{DumpEnc, DumpEndCrypt, DumpNonser};
use crate::t1fields::{crypt, get_headbyte};
use crate::t5connecta::WakeDeadline;
use crate::t5coon_d3_rand::FakeMode;
use crate::tests::harness_test::{TestConn, test_connection_with_fresh_handshake};
use crate::tests::t5recv_helpers::*;
use crate::w1types::{Cryptlag, HeadByteStruct, MyRole, PackType, PackTypeGroup, Rcc};

const NOW: f32 = 10.0;

fn new_conn(role: MyRole) -> TestConn {
    let mut conn = test_connection_with_fresh_handshake(role, 3001);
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

fn paste(conn: &mut TestConn, body: &[u8]) {
    conn.paste_file(Rcc::new(body.to_vec().into_boxed_slice()))
        .unwrap();
}

fn send_data(conn: &mut TestConn) -> (Vec<u8>, u64) {
    let ctr = conn.my_ctr_data();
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
    assert!(result.is_sent(), "expected one data packet");
    assert_eq!(sent.len(), 1);
    (sent.pop().unwrap(), ctr)
}

fn receive_fback_counter(conn: &mut TestConn, ctr: u64, payload: &[u8]) {
    receive(
        conn,
        build_packet(
            ctr,
            PackType::Fback,
            false,
            false,
            false,
            false,
            &NEW_KEY,
            payload,
        ),
    );
}

#[test]
fn kill_sends_a_separate_fake_kill_packet() {
    let mut conn = new_conn(MyRole::Initiator);
    conn.kill().unwrap();

    let wake = conn.next_wake_in(NOW);
    assert!(wake.send);
    assert_eq!(wake.close, WakeDeadline::None);

    let (bytes, ctr) = send_data(&mut conn);
    assert_eq!(conn.close_request_sent_counter(), Some(ctr));
    let (head, payload) = decrypt_data(&conn, &bytes, ctr);
    assert!(head.is_fake());
    assert!(head.is_kill());
    assert!(!head.is_last_packet_before_close());
    assert!(payload.is_empty());
    assert_eq!(conn.wait_queue.elems_in_me(), 1);
    assert!(!conn.next_wake_in(NOW).send);
}

#[test]
fn kill_is_never_attached_to_real_data_even_on_the_last_file_packet() {
    let mut conn = new_conn(MyRole::Initiator);
    paste(&mut conn, &[7u8; 32]);
    conn.kill().unwrap();

    let mut packets = Vec::new();
    let mut counters = Vec::new();
    while conn.file_splitter.i_have_some_send() {
        let (bytes, ctr) = send_data(&mut conn);
        let (head, _) = decrypt_data(&conn, &bytes, ctr);
        assert!(
            !head.is_kill(),
            "KILL must never ride on real data ctr {ctr}"
        );
        assert!(!head.is_last_packet_before_close());
        packets.push(bytes);
        counters.push(ctr);
    }
    assert!(!packets.is_empty());
    receive_fback_counter(&mut conn, 1, &fback_payload(&counters));
    assert!(conn.wait_queue.is_empty());

    let (bytes, ctr) = send_data(&mut conn);
    let (head, _) = decrypt_data(&conn, &bytes, ctr);
    assert!(head.is_fake());
    assert!(head.is_kill());
    assert_eq!(conn.close_request_sent_counter(), Some(ctr));
}

#[test]
fn kill_ack_is_ordinary_feedback_and_does_not_close_the_controller() {
    let mut conn = new_conn(MyRole::Initiator);
    conn.kill().unwrap();
    let (_bytes, ctr) = send_data(&mut conn);
    assert_eq!(conn.close_request_sent_counter(), Some(ctr));

    receive_fback_counter(&mut conn, 1, &fback_payload(&[ctr]));
    assert!(conn.close_request_acknowledged());
    assert!(!conn.close_ack_pending());
    assert!(!conn.is_closed(), "KILL ack alone must not complete close");
}

#[test]
fn responder_sends_last_then_waits_for_its_fback_ack() {
    let mut conn = new_conn(MyRole::Passive);
    receive(
        &mut conn,
        build_packet(0, PackType::Data, true, false, true, false, &NEW_KEY, &[]),
    );
    assert!(conn.peer_kill_received());
    assert!(conn.peer_kill_accepted());
    assert!(conn.close_ack_pending());
    assert!(
        conn.send_fback(FakeMode::Real, |_bytes| Ok(()), NOW)
            .unwrap()
            .is_sent()
    );

    let (bytes, ctr) = send_data(&mut conn);
    let (head, payload) = decrypt_data(&conn, &bytes, ctr);
    assert!(head.is_fake());
    assert!(head.is_last_packet_before_close());
    assert!(!head.is_kill());
    assert!(payload.is_empty());
    assert_eq!(conn.local_last_counter(), Some(ctr));
    assert!(!conn.is_closed(), "LAST waits for the peer fback");

    receive_fback_counter(&mut conn, 1, &fback_payload(&[ctr]));
    assert!(conn.is_closed());
    assert!(conn.wait_queue.is_empty());
}

#[test]
fn responder_last_waits_for_incoming_data_and_fback_drain() {
    let mut conn = new_conn(MyRole::Passive);
    receive(
        &mut conn,
        build_packet(2, PackType::Data, true, false, true, false, &NEW_KEY, &[]),
    );
    assert!(conn.peer_kill_accepted());
    assert!(conn.close_ack_pending());
    assert!(!conn.data_through_close_received());

    let result = conn
        .send_data(FakeMode::Real, |_bytes| Ok(()), NOW)
        .unwrap();
    assert!(!result.is_sent(), "LAST must wait for the missing data");
    assert!(
        conn.send_fback(FakeMode::Real, |_bytes| Ok(()), NOW)
            .unwrap()
            .is_sent()
    );

    receive(
        &mut conn,
        build_packet(0, PackType::Data, true, false, false, false, &NEW_KEY, &[]),
    );
    assert!(conn.data_through_close_received());
    assert!(
        conn.send_fback(FakeMode::Real, |_bytes| Ok(()), NOW)
            .unwrap()
            .is_sent()
    );
    let (bytes, ctr) = send_data(&mut conn);
    let (head, _) = decrypt_data(&conn, &bytes, ctr);
    assert!(head.is_last_packet_before_close());
}

#[test]
fn controller_accepts_peer_last_without_waiting_for_kill_ack() {
    let mut conn = new_conn(MyRole::Initiator);
    conn.kill().unwrap();
    let (_kill, kill_ctr) = send_data(&mut conn);
    assert_eq!(conn.wait_queue.elems_in_me(), 1);

    receive(
        &mut conn,
        build_packet(0, PackType::Data, true, false, false, true, &NEW_KEY, &[]),
    );

    assert_eq!(conn.peer_last_counter(), Some(0));
    assert!(conn.is_closed());
    assert!(
        conn.wait_queue.is_empty(),
        "peer LAST removes the local KILL"
    );
    assert!(
        conn.local_last_counter().is_none(),
        "controller never sends LAST"
    );
    assert_eq!(conn.close_request_sent_counter(), Some(kill_ctr));
}

#[test]
fn fback_never_carries_kill_or_last_flags() {
    let mut conn = new_conn(MyRole::Passive);
    receive(
        &mut conn,
        build_packet(0, PackType::Data, true, false, true, false, &NEW_KEY, &[]),
    );

    let fback_ctr = conn.my_ctr_fback();
    let mut sent = Vec::new();
    let result = conn
        .send_fback(
            FakeMode::Real,
            |bytes| {
                sent.push(bytes.to_vec());
                Ok(())
            },
            NOW,
        )
        .unwrap();
    assert!(result.is_sent());
    assert_eq!(sent.len(), 1);
    let (head, _) = decrypt_fback(&conn, &sent[0], fback_ctr);
    assert!(!head.is_kill());
    assert!(!head.is_last_packet_before_close());
}

#[test]
fn simultaneous_close_passive_follows_and_demotes_its_kill() {
    let mut conn = new_conn(MyRole::Passive);
    conn.kill().unwrap();
    let (_kill, kill_ctr) = send_data(&mut conn);
    assert_eq!(conn.close_request_sent_counter(), Some(kill_ctr));

    receive(
        &mut conn,
        build_packet(0, PackType::Data, true, false, true, false, &NEW_KEY, &[]),
    );
    assert!(conn.peer_kill_accepted());
    assert!(conn.close_ack_pending());
    assert!(
        conn.send_fback(FakeMode::Real, |_bytes| Ok(()), NOW)
            .unwrap()
            .is_sent()
    );

    receive_fback_counter(&mut conn, 1, &fback_payload(&[kill_ctr]));
    assert!(conn.close_request_acknowledged());
    assert!(!conn.is_closed(), "demoted KILL ack must not close");

    let (last, last_ctr) = send_data(&mut conn);
    let (head, _) = decrypt_data(&conn, &last, last_ctr);
    assert!(head.is_last_packet_before_close());
    assert!(!head.is_kill());

    receive_fback_counter(&mut conn, 3, &fback_payload(&[last_ctr]));
    assert!(conn.is_closed());
}

#[test]
fn simultaneous_close_initiator_rejects_peer_kill_and_controls() {
    let mut conn = new_conn(MyRole::Initiator);
    conn.kill().unwrap();
    let (_kill, kill_ctr) = send_data(&mut conn);
    assert_eq!(conn.close_request_sent_counter(), Some(kill_ctr));

    receive(
        &mut conn,
        build_packet(0, PackType::Data, true, false, true, false, &NEW_KEY, &[]),
    );
    assert!(conn.peer_kill_received());
    assert!(!conn.peer_kill_accepted());
    assert!(!conn.close_ack_pending(), "initiator must not send LAST");

    receive(
        &mut conn,
        build_packet(2, PackType::Data, true, false, false, true, &NEW_KEY, &[]),
    );
    assert!(conn.is_closed());
}

#[test]
fn terminal_duplicate_last_is_acked_with_a_fresh_fback() {
    let mut conn = new_conn(MyRole::Initiator);
    conn.kill().unwrap();
    let (_kill, _) = send_data(&mut conn);

    let last = build_packet(0, PackType::Data, true, false, false, true, &NEW_KEY, &[]);
    receive(&mut conn, last.clone());
    assert!(conn.is_closed());

    let _ = conn
        .send_fback(FakeMode::Real, |_bytes| Ok(()), NOW + 1.0)
        .unwrap();
    assert!(conn.fback_queue.try_borrow().unwrap().is_empty());

    receive(&mut conn, last);
    let mut sent = Vec::new();
    let result = conn
        .send_fback(
            FakeMode::Real,
            |bytes| {
                sent.push(bytes.to_vec());
                Ok(())
            },
            NOW + 2.0,
        )
        .unwrap();
    assert!(result.is_sent(), "duplicate LAST must be re-acked");
    assert_eq!(sent.len(), 1);
}

#[test]
fn illegal_close_flags_are_rejected() {
    let topology = one_topology();

    let mut fback = new_conn(MyRole::Initiator);
    let illegal = build_packet(1, PackType::Fback, false, false, true, false, &NEW_KEY, &[]);
    let mut bytes = illegal.clone();
    let info = parse_info(&mut bytes, &topology);
    assert!(
        fback
            .recv_data(parsed_from(&mut bytes, &topology, info))
            .is_err()
    );

    let mut real = new_conn(MyRole::Initiator);
    let illegal = build_packet(0, PackType::Data, false, false, false, true, &NEW_KEY, b"x");
    let mut bytes = illegal.clone();
    let info = parse_info(&mut bytes, &topology);
    assert!(
        real.recv_data(parsed_from(&mut bytes, &topology, info))
            .is_err()
    );

    let mut both = new_conn(MyRole::Initiator);
    let illegal = build_packet(0, PackType::Data, true, false, true, true, &NEW_KEY, &[]);
    let mut bytes = illegal.clone();
    let info = parse_info(&mut bytes, &topology);
    assert!(
        both.recv_data(parsed_from(&mut bytes, &topology, info))
            .is_err()
    );
}

#[test]
fn kill_before_handshake_is_rejected() {
    let mut conn = test_connection_with_fresh_handshake(MyRole::Initiator, 3002);
    assert!(conn.kill().is_err());
    assert!(!conn.local_close_requested());
}

#[test]
fn peer_close_flags_before_handshake_are_rejected() {
    let topology = one_topology();
    for last in [false, true] {
        let mut conn = test_connection_with_fresh_handshake(MyRole::Passive, 3003);
        let mut bytes = build_packet(0, PackType::Data, true, false, !last, last, &OLD_KEY, &[]);
        let info = parse_info(&mut bytes, &topology);
        assert!(
            conn.recv_data(parsed_from(&mut bytes, &topology, info))
                .is_err(),
            "peer KILL/LAST before handshake must be rejected: last={last}"
        );
        assert!(!conn.peer_kill_received());
        assert_eq!(conn.peer_last_counter(), None);
    }
}

#[test]
fn responder_resends_last_after_becoming_hard_closed() {
    let mut conn = new_conn(MyRole::Passive);
    receive(
        &mut conn,
        build_packet(0, PackType::Data, true, false, true, false, &NEW_KEY, &[]),
    );
    assert!(
        conn.send_fback(FakeMode::Real, |_bytes| Ok(()), NOW)
            .unwrap()
            .is_sent()
    );
    let (bytes, ctr) = send_data(&mut conn);
    let (head, _) = decrypt_data(&conn, &bytes, ctr);
    assert!(head.is_last_packet_before_close());
    assert!(!conn.is_closed());

    let mut resent = Vec::new();
    conn.send_resending(
        |bytes| {
            resent.push(bytes.to_vec());
            Ok(())
        },
        NOW + 1_000.0,
    )
    .unwrap();
    assert_eq!(resent.len(), 1);
    let (head, _) = decrypt_data(&conn, &resent[0], ctr);
    assert!(head.is_last_packet_before_close());
}

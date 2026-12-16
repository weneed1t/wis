//! Terminal close matrix.
//!
//! These tests pin the contract that replaced the cached final packet:
//! - KILL and LAST are ordinary reliable fake-data packets;
//! - fback carries no close flags;
//! - a terminal receiver stays inert except for a duplicate LAST inside the
//!   terminal fback window, which is acknowledged with a fresh ordinary fback.

#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::as_conversions)]
#![allow(clippy::float_cmp)]
#![allow(clippy::indexing_slicing)]
#![allow(clippy::integer_division)]
#![allow(clippy::too_many_arguments)]
#![allow(clippy::unwrap_used)]

use crate::t5connecta::{RecvOutcome, WakeDeadline};
use crate::t5coon_d3_rand::FakeMode;
use crate::w1types::{MyRole, PackType};

use crate::tests::t5recv_helpers::{
    KeyedConn, NEW_KEY, build_keyed_packet, fback_payload, keyed_connection, keyed_install_new_key,
    one_topology, parse_info, parsed_from, recv_state_keyed,
};

const NOW: f32 = 10.0;

fn receive(conn: &mut KeyedConn, mut bytes: Vec<u8>) -> RecvOutcome {
    let topology = one_topology();
    let info = parse_info(&mut bytes, &topology);
    conn.recv_data(parsed_from(&mut bytes, &topology, info))
        .expect("matrix close packet must be accepted")
}

fn try_receive(
    conn: &mut KeyedConn,
    mut bytes: Vec<u8>,
) -> Result<RecvOutcome, crate::w1types::WTypeErr> {
    let topology = one_topology();
    let info = parse_info(&mut bytes, &topology);
    conn.recv_data(parsed_from(&mut bytes, &topology, info))
}

fn fake_data(counter: u64, kill: bool, last: bool) -> Vec<u8> {
    build_keyed_packet(
        counter,
        PackType::Data,
        true,
        false,
        kill,
        last,
        &NEW_KEY,
        &[],
    )
}

fn send_data(conn: &mut KeyedConn) -> Vec<u8> {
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
        .expect("close control send must succeed");
    assert!(result.is_sent(), "expected one close control packet");
    assert_eq!(sent.len(), 1);
    sent.remove(0)
}

fn send_fback(conn: &mut KeyedConn, now: f32) -> bool {
    conn.send_fback(FakeMode::Real, |_bytes| Ok(()), now)
        .expect("fback send must succeed")
        .is_sent()
}

fn closed_controller() -> KeyedConn {
    let mut conn = keyed_connection(MyRole::Passive, 1000);
    keyed_install_new_key(&mut conn, &NEW_KEY, None);
    conn.kill().unwrap();
    let kill = send_data(&mut conn);
    assert!(!kill.is_empty());
    receive(&mut conn, fake_data(0, false, true));
    assert!(conn.is_closed());
    assert!(conn.wait_queue.is_empty());
    conn
}

#[test]
fn terminal_duplicate_last_is_reacked_and_rearms_the_window() {
    let mut conn = closed_controller();
    assert!(send_fback(&mut conn, NOW));
    let my_data = conn.my_ctr_data();
    let peer_data = conn.frend_ctr_data();
    let peer_fback = conn.frend_ctr_fback();
    let wait_len = conn.wait_queue.elems_in_me();

    receive(&mut conn, fake_data(0, false, true));
    assert_eq!(conn.my_ctr_data(), my_data);
    assert_eq!(conn.frend_ctr_data(), peer_data);
    assert_eq!(conn.frend_ctr_fback(), peer_fback);
    assert_eq!(conn.wait_queue.elems_in_me(), wait_len);
    assert!(conn.is_closed());
    assert!(!conn.fback_queue.try_borrow().unwrap().is_empty());

    assert!(send_fback(&mut conn, NOW + 1.0));
    assert!(conn.fback_queue.try_borrow().unwrap().is_empty());
}

#[test]
fn terminal_ignores_unknown_last_counter_and_expired_window() {
    let mut conn = closed_controller();
    assert!(send_fback(&mut conn, NOW));

    receive(&mut conn, fake_data(2, false, true));
    assert!(conn.fback_queue.try_borrow().unwrap().is_empty());
    assert!(!send_fback(&mut conn, NOW + 1.0));

    conn.close.rearm_terminal_ack(NOW - 1.0);
    receive(&mut conn, fake_data(0, false, true));
    assert!(conn.fback_queue.try_borrow().unwrap().is_empty());
    assert!(!send_fback(&mut conn, NOW + 1.0));
    assert_eq!(conn.next_fback_in(NOW + 1.0), WakeDeadline::None);
}

#[test]
fn terminal_ignores_ordinary_data_and_fback_packets() {
    let mut conn = closed_controller();
    assert!(send_fback(&mut conn, NOW));
    let before = recv_state_keyed(&mut conn);

    for (kind, kill, last, fake) in [
        (PackType::Data, false, false, true),
        (PackType::Data, true, false, true),
        (PackType::Fback, false, false, false),
    ] {
        let packet = build_keyed_packet(
            2,
            kind,
            fake,
            false,
            kill,
            last,
            &NEW_KEY,
            &fback_payload(&[2]),
        );
        let _ = receive(&mut conn, packet);
        assert_eq!(
            recv_state_keyed(&mut conn),
            before,
            "terminal packet kind={kind:?} kill={kill} last={last}"
        );
    }
    assert!(!send_fback(&mut conn, NOW + 1.0));
}

#[test]
fn fback_close_flags_are_always_rejected() {
    for kill in [false, true] {
        for last in [false, true] {
            if !kill && !last {
                continue;
            }
            let mut conn = keyed_connection(MyRole::Initiator, 1000);
            keyed_install_new_key(&mut conn, &NEW_KEY, None);
            let packet =
                build_keyed_packet(1, PackType::Fback, false, false, kill, last, &NEW_KEY, &[]);
            assert!(
                try_receive(&mut conn, packet).is_err(),
                "fback kill={kill} last={last} must be rejected"
            );
        }
    }
}

#[test]
fn close_control_flags_are_valid_only_on_fake_data() {
    for fake in [false, true] {
        for kill in [false, true] {
            for last in [false, true] {
                if !kill && !last {
                    continue;
                }
                let mut conn = keyed_connection(MyRole::Initiator, 1000);
                keyed_install_new_key(&mut conn, &NEW_KEY, None);
                let payload = if fake { &[][..] } else { b"x" };
                let packet = build_keyed_packet(
                    0,
                    PackType::Data,
                    fake,
                    false,
                    kill,
                    last,
                    &NEW_KEY,
                    payload,
                );
                let result = try_receive(&mut conn, packet);
                if fake && !(kill && last) {
                    assert!(result.is_ok(), "fake={fake} kill={kill} last={last}");
                } else {
                    assert!(result.is_err(), "fake={fake} kill={kill} last={last}");
                }
            }
        }
    }
}

#[test]
fn responder_close_matrix_keeps_kill_and_last_separate() {
    for peer_kill_first in [false, true] {
        let mut conn = keyed_connection(MyRole::Passive, 1000);
        keyed_install_new_key(&mut conn, &NEW_KEY, None);

        if peer_kill_first {
            receive(&mut conn, fake_data(0, true, false));
        }
        conn.kill().unwrap();

        if !peer_kill_first {
            let local_kill = send_data(&mut conn);
            assert!(!local_kill.is_empty());
            let kill_ctr = conn.close_request_sent_counter().unwrap();
            receive(&mut conn, fake_data(0, true, false));
            assert!(conn.peer_kill_accepted());
            assert!(conn.close_ack_pending());
            assert!(conn.close.local_kill_demoted());
            receive(
                &mut conn,
                build_keyed_packet(
                    1,
                    PackType::Fback,
                    false,
                    false,
                    false,
                    false,
                    &NEW_KEY,
                    &fback_payload(&[kill_ctr]),
                ),
            );
            assert!(!conn.is_closed());
        } else {
            assert!(conn.peer_kill_accepted());
            assert!(conn.close_ack_pending());
            assert!(conn.close_request_sent_counter().is_none());
        }

        if !conn.fback_queue.try_borrow().unwrap().is_empty() {
            assert!(send_fback(&mut conn, NOW));
        }
        let last = send_data(&mut conn);
        assert!(!last.is_empty());
        let last_ctr = conn.local_last_counter().unwrap();

        receive(
            &mut conn,
            build_keyed_packet(
                if peer_kill_first { 1 } else { 3 },
                PackType::Fback,
                false,
                false,
                false,
                false,
                &NEW_KEY,
                &fback_payload(&[last_ctr]),
            ),
        );
        assert!(conn.is_closed());
        assert!(conn.wait_queue.is_empty());
    }
}

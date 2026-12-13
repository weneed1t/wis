//! Close-path reliability matrix.
//!
//! These tests pin the terminal-close contract that the ordinary network matrix
//! exercises under heavy loss:
//! - authenticated duplicate/old fbacks are idempotent;
//! - a terminal receiver changes no protocol state for ordinary data or fbacks;
//! - a repeated authenticated close request asks for the cached final LAST;
//! - the cached LAST is replayed byte-for-byte under its own retry budget.

#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::as_conversions)]
#![allow(clippy::float_cmp)]
#![allow(clippy::indexing_slicing)]
#![allow(clippy::integer_division)]
#![allow(clippy::too_many_arguments)]
#![allow(clippy::unwrap_used)]

use crate::t5connecta::{RecvOutcome, SendKind, WakeDeadline};
use crate::t5coon_d3_rand::FakeMode;
use crate::w1types::{MyRole, PackType, WTypeErr};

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

fn kill_data(counter: u64) -> Vec<u8> {
    build_keyed_packet(
        counter,
        PackType::Data,
        false,
        false,
        true,
        false,
        &NEW_KEY,
        &[],
    )
}

fn send_and_capture(conn: &mut KeyedConn) -> (Vec<u8>, bool) {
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
        .expect("fback send must succeed");
    assert!(result.is_sent(), "expected one physical fback send");
    assert_eq!(sent.len(), 1, "one call must produce one packet");
    (sent.remove(0), result.is_fake())
}

/// Drive a passive receiver to the terminal `Sent` state and return the exact
/// final LAST bytes. The first fback acknowledges the close request; the second
/// is the final LAST (a fake fback because the queue is now empty).
fn terminal_receiver() -> (KeyedConn, Vec<u8>) {
    let mut conn = keyed_connection(MyRole::Passive, 1000);
    keyed_install_new_key(&mut conn, &NEW_KEY, None);

    receive(&mut conn, kill_data(0));
    assert!(conn.close_ack_pending());
    let (ack, ack_fake) = send_and_capture(&mut conn);
    assert!(
        !ack_fake,
        "the KILL acknowledgment carries the fback payload"
    );
    assert!(!ack.is_empty());

    assert!(conn.final_close_pending());
    let (final_last, final_fake) = send_and_capture(&mut conn);
    assert!(final_fake, "an empty final fback is a fake packet");
    assert!(conn.is_closed());
    assert!(conn.final_close_sent());
    assert!(conn.final_fback_cache.is_some());
    assert_eq!(conn.final_fback_resend_attempts, 0);
    assert!(!conn.final_fback_retry_pending);
    (conn, final_last)
}

#[test]
fn cached_last_helper_rejects_inconsistent_state() {
    let (mut conn, _final_last) = terminal_receiver();
    assert!(!conn.final_fback_retry_pending);
    assert!(conn.final_fback_cache.is_some());

    let mut sent = false;
    let error = conn
        .send_cached_final_fback(&mut |_bytes| {
            sent = true;
            Ok(())
        })
        .expect_err("the helper must not be called without a pending retry");
    assert_eq!(
        error,
        WTypeErr::WorkTimeErr("send_cached_final_fback called without a pending retry".to_string())
    );
    assert!(!sent, "an inconsistent state must not emit a packet");

    // The public send path is still a no-op after close when no replay is pending.
    let result = conn
        .send_fback(
            FakeMode::Real,
            |_bytes| panic!("send_fback must not emit without a pending retry"),
            NOW,
        )
        .unwrap();
    assert!(!result.is_sent());

    // A pending retry without cached bytes is also a state-machine violation.
    conn.final_fback_retry_pending = true;
    conn.final_fback_cache = None;
    let error = conn
        .send_cached_final_fback(&mut |_bytes| {
            sent = true;
            Ok(())
        })
        .expect_err("pending replay without cached bytes must fail loudly");
    assert_eq!(
        error,
        WTypeErr::WorkTimeErr("send_cached_final_fback has no cached final packet".to_string())
    );
    assert!(!sent);
    assert!(
        conn.final_fback_retry_pending,
        "the error must not silently clear the inconsistent flag"
    );
}

#[test]
fn duplicate_authenticated_fback_is_idempotent() {
    let mut conn = keyed_connection(MyRole::Passive, 1000);
    keyed_install_new_key(&mut conn, &NEW_KEY, None);

    let bytes = build_keyed_packet(
        1,
        PackType::Fback,
        false,
        false,
        false,
        false,
        &NEW_KEY,
        &fback_payload(&[0, 2]),
    );

    let before_first = conn.frend_ctr_fback();
    receive(&mut conn, bytes.clone());
    assert!(conn.incoming_fback_seen);
    assert_eq!(conn.frend_ctr_fback(), 1);
    assert!(conn.frend_ctr_fback() >= before_first);

    let before_duplicate = recv_state_keyed(&mut conn);
    receive(&mut conn, bytes);
    assert_eq!(
        recv_state_keyed(&mut conn),
        before_duplicate,
        "a duplicate authenticated fback must not mutate any protocol state"
    );
}

#[test]
fn terminal_receiver_ignores_ordinary_data_and_fbacks() {
    let (mut conn, final_last) = terminal_receiver();
    let before = recv_state_keyed(&mut conn);

    for (counter, byte) in [
        // Ordinary data after the close request.
        (
            2u64,
            build_keyed_packet(
                2,
                PackType::Data,
                false,
                false,
                false,
                false,
                &NEW_KEY,
                b"late",
            ),
        ),
        // A KILL with a different counter is still not the close request.
        (4u64, kill_data(4)),
        // A delayed duplicate of the final LAST fback.
        (6u64, final_last),
    ] {
        let _ = counter;
        receive(&mut conn, byte);
        assert_eq!(
            recv_state_keyed(&mut conn),
            before,
            "terminal receive must not change data/fback/close state"
        );
        assert!(
            !conn.final_fback_retry_pending,
            "ordinary packets must not trigger a cached LAST replay"
        );
    }
}

#[test]
fn repeated_close_request_replays_exact_cached_last() {
    let (mut conn, final_last) = terminal_receiver();
    let fback_ctr = conn.my_ctr_fback();
    let before = recv_state_keyed(&mut conn);

    receive(&mut conn, kill_data(0));
    assert!(conn.final_fback_retry_pending);
    assert_eq!(
        recv_state_keyed(&mut conn),
        before,
        "the trigger may only set the internal replay flag"
    );
    assert_eq!(conn.next_wake_in(NOW).fback, WakeDeadline::Some(0.0));

    let mut replay = Vec::new();
    let result = conn
        .send_fback(
            FakeMode::Real,
            |bytes| {
                replay.push(bytes.to_vec());
                Ok(())
            },
            NOW,
        )
        .expect("cached LAST replay must succeed");
    assert!(result.is_sent());
    assert_eq!(result.outcome().unwrap().sent_kind, SendKind::Fback);
    assert_eq!(replay.len(), 1);
    assert_eq!(replay[0], final_last, "replay must reuse the exact bytes");
    assert_eq!(
        conn.my_ctr_fback(),
        fback_ctr,
        "replay must not advance the fback counter"
    );
    assert_eq!(conn.final_fback_resend_attempts, 1);
    assert!(!conn.final_fback_retry_pending);
    assert_eq!(conn.next_wake_in(NOW).fback, WakeDeadline::None);
}

#[test]
fn cached_last_replay_stops_after_the_retry_budget() {
    let (mut conn, final_last) = terminal_receiver();
    let limit = conn.connect_param().max_num_attempts_resend_package();
    assert!(limit > 0);

    // First replay, then trigger/replay until the shared packet budget is spent.
    for attempt in 0..limit {
        receive(&mut conn, kill_data(0));
        assert!(conn.final_fback_retry_pending, "attempt {attempt}");
        if attempt + 1 < limit {
            assert_eq!(
                conn.next_wake_in(NOW).fback,
                WakeDeadline::Some(0.0),
                "attempt {attempt}"
            );
        }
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
        assert!(result.is_sent(), "attempt {attempt}");
        assert_eq!(sent[0], final_last, "attempt {attempt}");
        assert_eq!(conn.final_fback_resend_attempts, attempt + 1);
    }

    assert_eq!(conn.final_fback_resend_attempts, limit);
    assert_eq!(conn.next_wake_in(NOW).fback, WakeDeadline::None);

    receive(&mut conn, kill_data(0));
    assert!(conn.final_fback_retry_pending);
    let result = conn
        .send_fback(FakeMode::Real, |_bytes| Ok(()), NOW)
        .unwrap();
    assert!(
        !result.is_sent(),
        "exhausted cached LAST must stop responding silently"
    );
    assert!(!conn.final_fback_retry_pending);
    assert_eq!(conn.final_fback_resend_attempts, limit);
}

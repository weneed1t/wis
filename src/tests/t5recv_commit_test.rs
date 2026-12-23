//! Receive-path commit tests: authenticated packets may update state.

#![allow(clippy::indexing_slicing)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::as_conversions)]
#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::integer_division)]
#![allow(clippy::float_cmp)]
#![allow(clippy::unreachable)]
#![allow(clippy::todo)]

use super::t5recv_helpers::*;
use crate::t5connecta::{RecvOutcome, WakeDeadline};
use crate::t5coon_d3_rand::FakeMode;
use crate::tests::harness_test::{
    test_connection_with_fresh_handshake_and_timing,
    test_connection_with_fresh_handshake_and_timing_instant_feedback,
};

#[derive(Clone, Copy, Debug)]
enum DrainFailure {
    InvalidHeader,
    DeclaredTooLarge,
    HandshakeRecv,
}

#[test]
fn data_key_boundary_success_matrix() {
    for side in [KeySide::Below, KeySide::At, KeySide::Above] {
        let context = format!("side={side:?}");
        let mut conn = test_connection_with_fresh_handshake(MyRole::Initiator, 1000);
        install_new_key(&mut conn, &NEW_KEY, Some(4));

        let body = format!("file-{side:?}").into_bytes();
        let payload = file_stream(&body);
        let counter = match side {
            KeySide::Below => 2,
            KeySide::At => 4,
            KeySide::Above => 6,
        };
        let key: &[u8] = if counter <= 4 { &OLD_KEY } else { &NEW_KEY };
        let reorder_counter: u64 = counter / 2;
        let previous = reorder_counter.checked_sub(1).unwrap();
        conn.udp_queue.last_give_ctr = Some(previous);
        conn.udp_queue.largest_ctr = Some(previous);
        let mut bytes = build_packet(
            counter,
            PackType::Data,
            false,
            false,
            false,
            false,
            key,
            &payload,
        );
        let topology = one_topology();
        let info = parse_info(&mut bytes, &topology);
        let ttl_after_parse = info.ttl;
        let parsed = parsed_from(&mut bytes, &topology, info);

        conn.recv_data(parsed).unwrap();
        let files = conn.get_files();
        assert_eq!(
            files.first().map(|file| file.as_slice()),
            Some(body.as_slice()),
            "{context}"
        );
        assert_eq!(conn.ctrs.frend_data, counter, "{context}");
        assert!(conn.incoming_data_seen, "{context}");
        assert_eq!(
            conn.fback_queue.try_borrow().unwrap().elems_in_me(),
            1,
            "{context}"
        );
        assert_eq!(conn.udp_queue.how_items_in_me(), 0, "{context}");
        assert_eq!(
            t1fields::get_ttl(
                &bytes,
                &topology,
                &test_param().ttl_max_start_cost().unwrap()
            )
            .unwrap(),
            ttl_after_parse.unwrap(),
            "{context}: recv_data must not parse/decrement TTL again"
        );
    }
}

#[test]
fn fake_data_is_authenticated_and_acknowledged_without_file_bytes() {
    let mut conn = test_connection_with_fresh_handshake(MyRole::Initiator, 1000);
    install_new_key(&mut conn, &NEW_KEY, None);
    let mut bytes = build_packet(0, PackType::Data, true, false, false, false, &NEW_KEY, &[]);
    let topology = one_topology();
    let info = parse_info(&mut bytes, &topology);
    let parsed = parsed_from(&mut bytes, &topology, info);

    let _outcome = conn.recv_data(parsed).unwrap();
    assert!(conn.get_files().is_empty());
    assert_eq!(conn.ctrs.frend_data, 0);
    assert!(conn.incoming_data_seen);
    assert_eq!(conn.fback_queue.try_borrow().unwrap().elems_in_me(), 1);
    // The fback hold time must be measured from the raw local arrival time, not
    // from arrival + network_latency.
    assert_eq!(
        conn.fback_queue.try_borrow().unwrap().first_p_in_queue(),
        Some(NOW)
    );
    assert_eq!(conn.udp_queue.how_items_in_me(), 0);
}

#[test]
fn recv_data_reports_relative_fback_deadline_without_noise() {
    const SLEEP: f32 = 20.0;
    const NOISE: f32 = 5.0;
    let mut conn =
        test_connection_with_fresh_handshake_and_timing(MyRole::Initiator, 1000, SLEEP, NOISE);
    install_new_key(&mut conn, &NEW_KEY, None);
    let mut bytes = build_packet(0, PackType::Data, true, false, false, false, &NEW_KEY, &[]);
    let topology = one_topology();
    let info = parse_info(&mut bytes, &topology);
    let parsed = parsed_from(&mut bytes, &topology, info);

    let _outcome = conn.recv_data(parsed).unwrap();
    assert_eq!(
        conn.fback_queue.try_borrow().unwrap().first_p_in_queue(),
        Some(NOW)
    );
    assert_eq!(conn.next_wake_in(NOW).fback, WakeDeadline::Some(SLEEP));
    assert_eq!(
        conn.next_wake_in(NOW + 5.0).fback,
        WakeDeadline::Some(SLEEP - 5.0)
    );
    assert_eq!(
        conn.next_wake_in(NOW + SLEEP).fback,
        WakeDeadline::Some(0.0),
        "the noise guard must not delay fback"
    );
}

#[test]
fn gap_with_instant_feedback_reports_missing_packet_without_changing_fback_deadline() {
    const SLEEP: f32 = 20.0;
    let mut conn = test_connection_with_fresh_handshake_and_timing_instant_feedback(
        MyRole::Initiator,
        1000,
        SLEEP,
        5.0,
        true,
    );
    install_new_key(&mut conn, &NEW_KEY, None);
    let mut bytes = build_packet(2, PackType::Data, true, false, false, false, &NEW_KEY, &[]);
    let topology = one_topology();
    let info = parse_info(&mut bytes, &topology);
    let parsed = parsed_from(&mut bytes, &topology, info);

    let outcome = conn.recv_data(parsed).unwrap();
    assert!(outcome.missing_packet_detected);
    assert_eq!(
        conn.next_wake_in(NOW).fback,
        WakeDeadline::Some(0.0),
        "instant feedback makes the fback batch immediately due"
    );

    let fake = conn
        .send_fback(FakeMode::Fake, |_gate| Ok(()), NOW)
        .unwrap();
    assert!(fake.is_fake());
    assert_eq!(
        conn.next_wake_in(NOW).fback,
        WakeDeadline::Some(0.0),
        "a fake fback must not clear the immediate request or the queue"
    );

    let real = conn
        .send_fback(FakeMode::Real, |_gate| Ok(()), NOW)
        .unwrap();
    assert!(real.is_sent());
    assert_eq!(
        conn.next_wake_in(NOW).fback,
        WakeDeadline::None,
        "a successful real fback clears both the queue and the immediate request"
    );
}

#[test]
fn filling_gap_clears_immediate_feedback_request() {
    const SLEEP: f32 = 20.0;
    let mut conn = test_connection_with_fresh_handshake_and_timing_instant_feedback(
        MyRole::Initiator,
        1000,
        SLEEP,
        5.0,
        true,
    );
    install_new_key(&mut conn, &NEW_KEY, None);
    let topology = one_topology();

    let mut later = build_packet(2, PackType::Data, true, false, false, false, &NEW_KEY, &[]);
    let info = parse_info(&mut later, &topology);
    conn.recv_data(parsed_from(&mut later, &topology, info))
        .unwrap();
    assert_eq!(conn.next_wake_in(NOW).fback, WakeDeadline::Some(0.0));

    let mut first = build_packet(0, PackType::Data, true, false, false, false, &NEW_KEY, &[]);
    let info = parse_info(&mut first, &topology);
    conn.recv_data(parsed_from(&mut first, &topology, info))
        .unwrap();

    assert!(!conn.udp_queue.gap_in_queue());
    assert_eq!(
        conn.next_wake_in(NOW).fback,
        WakeDeadline::Some(SLEEP),
        "a filled gap removes the immediate override and restores the normal hold time"
    );
}

#[test]
fn real_fback_removes_confirmed_wait_entries_after_authentication() {
    let mut conn = test_connection_with_fresh_handshake(MyRole::Initiator, 1000);
    install_new_key(&mut conn, &NEW_KEY, None);
    for counter in [0u64, 2] {
        conn.wait_queue
            .push(
                counter,
                0.0,
                UnconfirmedPacket {
                    attempts: 0,
                    payload: Rc::from(vec![counter as u8].into_boxed_slice()),
                    is_fake: false,
                },
            )
            .unwrap();
    }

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
    let info = parse_info(&mut bytes, &topology);
    let parsed = parsed_from(&mut bytes, &topology, info);

    let outcome = conn.recv_data(parsed).unwrap();
    assert!(outcome.fback_processed);
    assert_eq!(conn.ctrs.frend_fback, 1);
    assert_eq!(conn.wait_queue.elems_in_me(), 0);
}

#[test]
fn older_fback_payload_is_processed_without_moving_frend_fback() {
    let mut conn = test_connection_with_fresh_handshake(MyRole::Initiator, 1000);
    install_new_key(&mut conn, &NEW_KEY, None);
    for counter in [0u64, 2] {
        conn.wait_queue
            .push(
                counter,
                0.0,
                UnconfirmedPacket {
                    attempts: 0,
                    payload: Rc::from(vec![counter as u8].into_boxed_slice()),
                    is_fake: false,
                },
            )
            .unwrap();
    }
    let topology = one_topology();

    let newer_payload = fback_payload(&[0]);
    let mut newer = build_packet(
        3,
        PackType::Fback,
        false,
        false,
        false,
        false,
        &NEW_KEY,
        &newer_payload,
    );
    let info = parse_info(&mut newer, &topology);
    conn.recv_data(parsed_from(&mut newer, &topology, info))
        .unwrap();
    assert_eq!(conn.ctrs.frend_fback, 3);
    assert_eq!(conn.wait_queue.elems_in_me(), 1);

    let older_payload = fback_payload(&[2]);
    let mut older = build_packet(
        1,
        PackType::Fback,
        false,
        false,
        false,
        false,
        &NEW_KEY,
        &older_payload,
    );
    let info = parse_info(&mut older, &topology);
    conn.recv_data(parsed_from(&mut older, &topology, info))
        .unwrap();

    assert_eq!(
        conn.ctrs.frend_fback, 3,
        "an older fback must not lower the high-water mark"
    );
    assert_eq!(
        conn.wait_queue.elems_in_me(),
        0,
        "the older fback payload must still remove its data counter"
    );
}

#[test]
fn fake_fback_is_authenticated_but_does_not_delete_wait_entries() {
    let mut conn = test_connection_with_fresh_handshake(MyRole::Initiator, 1000);
    install_new_key(&mut conn, &NEW_KEY, None);
    for counter in [0u64, 2] {
        conn.wait_queue
            .push(
                counter,
                0.0,
                UnconfirmedPacket {
                    attempts: 0,
                    payload: Rc::from(vec![counter as u8].into_boxed_slice()),
                    is_fake: false,
                },
            )
            .unwrap();
    }

    let mut bytes = build_packet(1, PackType::Fback, true, false, false, false, &NEW_KEY, &[]);
    let topology = one_topology();
    let info = parse_info(&mut bytes, &topology);
    let parsed = parsed_from(&mut bytes, &topology, info);

    let outcome = conn.recv_data(parsed).unwrap();
    assert!(outcome.fback_processed);
    assert_eq!(conn.ctrs.frend_fback, 1);
    assert_eq!(conn.wait_queue.elems_in_me(), 2);
}

#[test]
fn close_flags_are_applied_only_after_authentication() {
    let mut data_conn = test_connection_with_fresh_handshake(MyRole::Initiator, 1000);
    install_new_key(&mut data_conn, &NEW_KEY, None);
    let mut data = build_packet(0, PackType::Data, true, false, true, false, &NEW_KEY, &[]);
    let topology = one_topology();
    let info = parse_info(&mut data, &topology);
    data_conn
        .recv_data(parsed_from(&mut data, &topology, info))
        .unwrap();
    assert!(data_conn.peer_kill_received());
    assert!(data_conn.was_killed);
    assert_eq!(data_conn.close_request_counter(), Some(0));

    // Fback never carries close flags.
    let mut fback_conn = test_connection_with_fresh_handshake(MyRole::Initiator, 1000);
    install_new_key(&mut fback_conn, &NEW_KEY, None);
    let mut fback = build_packet(3, PackType::Fback, true, false, true, false, &NEW_KEY, &[]);
    let info = parse_info(&mut fback, &topology);
    assert!(
        fback_conn
            .recv_data(parsed_from(&mut fback, &topology, info))
            .is_err()
    );
}

#[test]
fn invalid_flag_combinations_are_rejected_and_fback_nedt_is_accepted() {
    let topology = one_topology();

    let mut last_data_conn = test_connection_with_fresh_handshake(MyRole::Initiator, 1000);
    install_new_key(&mut last_data_conn, &NEW_KEY, None);
    let payload = file_stream(b"bad-last");
    let mut last_data = build_packet(
        0,
        PackType::Data,
        false,
        false,
        false,
        true,
        &NEW_KEY,
        &payload,
    );
    let info = parse_info(&mut last_data, &topology);
    let before = recv_state(&mut last_data_conn);
    let error = last_data_conn
        .recv_data(parsed_from(&mut last_data, &topology, info))
        .unwrap_err();
    assert_eq!(
        error,
        WTypeErr::CompileFieldsErr(
            "KILL and LAST_PACKET_BEFORE_CLOSE are allowed only on fake data".to_string()
        )
    );
    assert_eq!(recv_state(&mut last_data_conn), before);

    let mut trim_fback_conn = test_connection_with_fresh_handshake(MyRole::Initiator, 1000);
    install_new_key(&mut trim_fback_conn, &NEW_KEY, None);
    let mut payload = fback_payload(&[0]);
    let pad_byte = !*payload.last().unwrap();
    payload.resize(payload.len() + 5, pad_byte);
    let mut trim_fback = build_packet(
        1,
        PackType::Fback,
        false,
        true,
        false,
        false,
        &NEW_KEY,
        &payload,
    );
    let info = parse_info(&mut trim_fback, &topology);
    let before = recv_state(&mut trim_fback_conn);
    let outcome = trim_fback_conn
        .recv_data(parsed_from(&mut trim_fback, &topology, info))
        .unwrap();
    assert!(outcome.fback_processed);
    assert_eq!(recv_state(&mut trim_fback_conn), before);
}

#[test]
fn nedt_trims_fback_padding_before_wait_queue_removal() {
    let mut conn = test_connection_with_fresh_handshake(MyRole::Initiator, 1000);
    install_new_key(&mut conn, &NEW_KEY, None);
    conn.wait_queue
        .push(
            0,
            0.0,
            UnconfirmedPacket {
                attempts: 0,
                payload: Rc::from(vec![0x11].into_boxed_slice()),
                is_fake: false,
            },
        )
        .unwrap();
    let mut payload = fback_payload(&[0]);
    let pad_byte = !*payload.last().unwrap();
    payload.resize(payload.len() + 5, pad_byte);
    let topology = one_topology();
    let mut bytes = build_packet(
        1,
        PackType::Fback,
        false,
        true,
        false,
        false,
        &NEW_KEY,
        &payload,
    );
    let info = parse_info(&mut bytes, &topology);
    let outcome = conn
        .recv_data(parsed_from(&mut bytes, &topology, info))
        .unwrap();
    assert!(outcome.fback_processed);
    assert!(conn.wait_queue.is_empty());
}

#[test]
fn nedt_trims_padding_before_file_reassembly() {
    let mut conn = test_connection_with_fresh_handshake(MyRole::Initiator, 1000);
    install_new_key(&mut conn, &NEW_KEY, None);

    let body = b"trimmed-file";
    let mut payload = file_stream(body);
    let pad_byte = !*payload.last().unwrap();
    payload.resize(payload.len() + 7, pad_byte);
    let mut bytes = build_packet(
        0,
        PackType::Data,
        false,
        true,
        false,
        false,
        &NEW_KEY,
        &payload,
    );
    let topology = one_topology();
    let info = parse_info(&mut bytes, &topology);
    let _outcome = conn
        .recv_data(parsed_from(&mut bytes, &topology, info))
        .unwrap();
    let files = conn.get_files();
    assert_eq!(
        files.first().map(|file| file.as_slice()),
        Some(body.as_slice())
    );
}

#[test]
fn reordered_data_waits_for_gap_and_then_drains() {
    let mut conn = test_connection_with_fresh_handshake(MyRole::Initiator, 1000);
    install_new_key(&mut conn, &NEW_KEY, None);
    let topology = one_topology();

    let mut later = build_packet(2, PackType::Data, true, false, false, false, &NEW_KEY, &[]);
    let info = parse_info(&mut later, &topology);
    let outcome = conn
        .recv_data(parsed_from(&mut later, &topology, info))
        .unwrap();
    assert!(conn.get_files().is_empty());
    assert_eq!(conn.ctrs.frend_data, 2);
    assert_eq!(conn.udp_queue.how_items_in_me(), 1);
    assert_eq!(
        outcome.missing_packet_detected,
        test_param().instant_feedback_on_packet_loss()
    );

    let mut first = build_packet(0, PackType::Data, true, false, false, false, &NEW_KEY, &[]);
    let info = parse_info(&mut first, &topology);
    conn.recv_data(parsed_from(&mut first, &topology, info))
        .unwrap();
    assert_eq!(conn.udp_queue.how_items_in_me(), 0);
}

#[test]
fn drain_failure_after_get_queue_is_terminal_matrix() {
    for failure in [
        DrainFailure::InvalidHeader,
        DrainFailure::DeclaredTooLarge,
        DrainFailure::HandshakeRecv,
    ] {
        let (role, key, install_key, payload, max_len) = match failure {
            DrainFailure::InvalidHeader => {
                (MyRole::Initiator, NEW_KEY.as_slice(), true, vec![9u8], None)
            },
            DrainFailure::DeclaredTooLarge => (
                MyRole::Initiator,
                NEW_KEY.as_slice(),
                true,
                file_stream(b"xx"),
                Some(1usize),
            ),
            DrainFailure::HandshakeRecv => (
                MyRole::Passive,
                OLD_KEY.as_slice(),
                false,
                file_stream(b"x"),
                None,
            ),
        };
        let mut conn = test_connection_with_fresh_handshake(role, 1000);
        if install_key {
            install_new_key(&mut conn, key, None);
        }
        if let Some(max_len) = max_len {
            conn.file_splitter.max_len_of_file = Some(max_len);
        }

        let topology = one_topology();
        let mut bytes = build_packet(0, PackType::Data, false, false, false, false, key, &payload);
        let info = parse_info(&mut bytes, &topology);
        let error = conn
            .recv_data(parsed_from(&mut bytes, &topology, info))
            .unwrap_err();
        let context = format!("failure={failure:?}");

        assert!(
            error.err_to_str().contains(
                "connection aborted because the received packet batch was already removed from \
                 udp_queue"
            ),
            "{context}: {error:?}"
        );
        assert!(conn.was_killed, "{context}");
        assert!(conn.is_closed(), "{context}");
        assert_eq!(conn.udp_queue.how_items_in_me(), 0, "{context}");
        assert!(conn.incoming_data_seen, "{context}");
        assert_eq!(
            conn.fback_queue.try_borrow().unwrap().elems_in_me(),
            1,
            "{context}"
        );
        assert!(conn.completed_files.is_empty(), "{context}");
    }
}

#[test]
fn handshake_file_is_consumed_only_after_authentication() {
    let mut initiator = test_connection(MyRole::Initiator, 1001);
    let mut passive = test_connection(MyRole::Passive, 2002);
    let len = initiator
        .file_splitter
        .remaining_len_of_send_file()
        .unwrap()
        .unwrap();
    let mut stream = vec![0u8; len];
    initiator.file_splitter.file_to_slices(&mut stream).unwrap();
    initiator.file_splitter.commit_send().unwrap();

    let topology = one_topology();
    let mut bytes = build_packet(
        0,
        PackType::Data,
        false,
        false,
        false,
        false,
        &OLD_KEY,
        &stream,
    );
    let info = parse_info(&mut bytes, &topology);
    let outcome = passive
        .recv_data(parsed_from(&mut bytes, &topology, info))
        .unwrap();

    assert!(outcome.handshake_progressed);
    assert!(passive.next_wake_in(NOW).send);
    assert!(!passive.handshake_is_end());
    assert_eq!(passive.ctrs.frend_data, 0);
    assert!(passive.file_splitter.i_have_some_send());
}

#[test]
fn deferred_packet_is_replayed_only_after_key_install_and_reauth() {
    let mut conn = keyed_connection(MyRole::Initiator, 1000);
    conn.intermediate_questionable_packages_queue = Some(IntermediatePackets::new(4).unwrap());
    let topology = one_topology();

    let body = b"deferred-file";
    let payload = file_stream(body);
    let mut bytes = build_keyed_packet(
        0,
        PackType::Data,
        false,
        false,
        false,
        false,
        &NEW_KEY,
        &payload,
    );
    let info = parse_info(&mut bytes, &topology);
    let error = conn
        .recv_data(parsed_from(&mut bytes, &topology, info))
        .unwrap_err();
    assert_eq!(error, auth_error());
    assert_eq!(conn.ctrs.frend_data, 0);
    assert_eq!(
        conn.intermediate_questionable_packages_queue
            .as_ref()
            .map(IntermediatePackets::len),
        Some(1)
    );

    keyed_install_new_key(&mut conn, &NEW_KEY, None);
    conn.replay_intermediate_packets();

    assert_eq!(conn.ctrs.frend_data, 0);
    assert!(conn.intermediate_questionable_packages_queue.is_none());
    assert_eq!(conn.completed_files.len(), 1);
    assert_eq!(
        conn.completed_files.front().map(|file| &**file),
        Some(body.as_slice())
    );
}

#[test]
fn out_of_order_real_data_reassembles_one_file() {
    let mut conn = test_connection_with_fresh_handshake(MyRole::Initiator, 1000);
    install_new_key(&mut conn, &NEW_KEY, None);
    let topology = one_topology();

    let body = b"reassembled-across-two-packets";
    let stream = file_stream(body);
    let cut = stream.len() / 2;
    let (first_part, second_part) = stream.split_at(cut);

    let mut second = build_packet(
        2,
        PackType::Data,
        false,
        false,
        false,
        false,
        &NEW_KEY,
        second_part,
    );
    let info = parse_info(&mut second, &topology);
    let _outcome = conn
        .recv_data(parsed_from(&mut second, &topology, info))
        .unwrap();
    assert!(conn.get_files().is_empty());
    assert_eq!(conn.udp_queue.how_items_in_me(), 1);

    let mut first = build_packet(
        0,
        PackType::Data,
        false,
        false,
        false,
        false,
        &NEW_KEY,
        first_part,
    );
    let info = parse_info(&mut first, &topology);
    let _outcome = conn
        .recv_data(parsed_from(&mut first, &topology, info))
        .unwrap();
    let files = conn.get_files();
    assert_eq!(
        files.first().map(|file| file.as_slice()),
        Some(body.as_slice())
    );
    assert_eq!(conn.udp_queue.how_items_in_me(), 0);
}

#[test]
fn late_old_key_fback_is_dropped_without_wait_queue_changes() {
    let mut conn = keyed_connection(MyRole::Initiator, 1000);
    keyed_install_new_key(&mut conn, &NEW_KEY, None);
    conn.wait_queue
        .push(
            0,
            0.0,
            UnconfirmedPacket {
                attempts: 0,
                payload: Rc::from(vec![7].into_boxed_slice()),
                is_fake: false,
            },
        )
        .unwrap();

    let payload = fback_payload(&[0]);
    let mut bytes = build_keyed_packet(
        1,
        PackType::Fback,
        false,
        false,
        false,
        false,
        &OLD_KEY,
        &payload,
    );
    let topology = one_topology();
    let info = parse_info(&mut bytes, &topology);
    let before = recv_state_keyed(&mut conn);
    let error = conn
        .recv_data(parsed_from(&mut bytes, &topology, info))
        .unwrap_err();
    assert_eq!(error, auth_error());
    assert_eq!(recv_state_keyed(&mut conn), before);
    assert_eq!(conn.wait_queue.elems_in_me(), 1);
    assert_eq!(conn.ctrs.frend_fback, 1);
}

#[test]
fn peer_last_waits_for_all_data_through_the_last_counter() {
    let mut conn = test_connection_with_fresh_handshake(MyRole::Initiator, 1000);
    install_new_key(&mut conn, &NEW_KEY, None);
    let topology = one_topology();

    let mut last = build_packet(2, PackType::Data, true, false, false, true, &NEW_KEY, &[]);
    let info = parse_info(&mut last, &topology);
    conn.recv_data(parsed_from(&mut last, &topology, info))
        .unwrap();
    assert_eq!(conn.peer_last_counter(), Some(2));
    assert!(!conn.is_closed(), "LAST must wait for the missing data gap");

    let mut first = build_packet(0, PackType::Data, true, false, false, false, &NEW_KEY, &[]);
    let info = parse_info(&mut first, &topology);
    conn.recv_data(parsed_from(&mut first, &topology, info))
        .unwrap();
    assert!(conn.is_closed());
}

#[test]
fn deferred_packet_that_still_fails_authentication_is_dropped() {
    let mut conn = keyed_connection(MyRole::Initiator, 1000);
    conn.intermediate_questionable_packages_queue = Some(IntermediatePackets::new(4).unwrap());
    let topology = one_topology();

    let payload = file_stream(b"bad-deferred");
    let mut bytes = build_keyed_packet(
        0,
        PackType::Data,
        false,
        false,
        false,
        false,
        &NEW_KEY,
        &payload,
    );
    let info = parse_info(&mut bytes, &topology);
    let last = bytes.len().checked_sub(1).unwrap();
    bytes[last] ^= 1;
    let error = conn
        .recv_data(parsed_from(&mut bytes, &topology, info))
        .unwrap_err();
    assert_eq!(error, auth_error());
    assert_eq!(
        conn.intermediate_questionable_packages_queue
            .as_ref()
            .map(IntermediatePackets::len),
        Some(1)
    );

    keyed_install_new_key(&mut conn, &NEW_KEY, None);
    conn.replay_intermediate_packets();

    assert!(conn.intermediate_questionable_packages_queue.is_none());
    assert_eq!(conn.ctrs.frend_data, 0);
    assert!(conn.completed_files.is_empty());
    assert_eq!(conn.udp_queue.how_items_in_me(), 0);
}

#[test]
fn one_packet_can_return_multiple_small_files_in_stream_order() {
    let bodies: [&[u8]; 4] = [b"a", b"bb", b"ccc", b"dddd"];

    for count in 1..=bodies.len() {
        let context = format!("file_count={count}");
        let mut conn = test_connection_with_fresh_handshake(MyRole::Initiator, 1000);
        install_new_key(&mut conn, &NEW_KEY, None);

        let expected: Vec<Vec<u8>> = bodies
            .get(..count)
            .unwrap()
            .iter()
            .map(|body| body.to_vec())
            .collect();
        let mut payload = Vec::new();
        for body in &expected {
            payload.extend_from_slice(&file_stream(body));
        }

        let topology = one_topology();
        let mut bytes = build_packet(
            0,
            PackType::Data,
            false,
            false,
            false,
            false,
            &NEW_KEY,
            &payload,
        );
        let info = parse_info(&mut bytes, &topology);
        let _outcome = conn
            .recv_data(parsed_from(&mut bytes, &topology, info))
            .unwrap();

        assert_eq!(conn.get_files(), expected, "{context}");
        assert!(conn.get_files().is_empty(), "{context}");
        assert_eq!(conn.ctrs.frend_data, 0, "{context}");
    }
}

#[test]
fn deferred_packet_with_several_files_replays_them_in_order() {
    let mut conn = keyed_connection(MyRole::Initiator, 1000);
    conn.intermediate_questionable_packages_queue = Some(IntermediatePackets::new(4).unwrap());
    let topology = one_topology();

    let bodies: [&[u8]; 3] = [b"first", b"second", b"third"];
    let expected: Vec<Vec<u8>> = bodies.iter().map(|body| body.to_vec()).collect();
    let mut payload = Vec::new();
    for body in &expected {
        payload.extend_from_slice(&file_stream(body));
    }

    let mut deferred_bytes = build_keyed_packet(
        0,
        PackType::Data,
        false,
        false,
        false,
        false,
        &NEW_KEY,
        &payload,
    );
    let info = parse_info(&mut deferred_bytes, &topology);
    let error = conn
        .recv_data(parsed_from(&mut deferred_bytes, &topology, info))
        .unwrap_err();
    assert_eq!(error, auth_error());
    assert_eq!(
        conn.intermediate_questionable_packages_queue
            .as_ref()
            .map(IntermediatePackets::len),
        Some(1)
    );

    keyed_install_new_key(&mut conn, &NEW_KEY, None);
    conn.replay_intermediate_packets();

    assert!(conn.intermediate_questionable_packages_queue.is_none());
    assert_eq!(
        conn.completed_files.iter().cloned().collect::<Vec<_>>(),
        expected
    );

    let mut marker =
        build_keyed_packet(1, PackType::Fback, true, false, false, false, &NEW_KEY, &[]);
    let info = parse_info(&mut marker, &topology);
    let _outcome = conn
        .recv_data(parsed_from(&mut marker, &topology, info))
        .unwrap();

    assert_eq!(conn.get_files(), expected);
    assert!(conn.get_files().is_empty());
}

#[test]
fn elem_id_is_big_leaves_state_unchanged_like_authentication_failure() {
    let mut conn = test_connection_with_fresh_handshake(MyRole::Initiator, 1000);
    install_new_key(&mut conn, &NEW_KEY, None);
    conn.udp_queue.last_give_ctr = Some(0);
    conn.udp_queue.largest_ctr = Some(0);
    let topology = one_topology();

    // Reorder slot 101 is outside the 100-packet window, so the queue reports
    // ElemIdIsBig. The packet is authentic, but it must be ignored exactly like a
    // packet that failed authentication: no counter, fback, queue, or close state.
    let mut bytes = build_packet(
        202,
        PackType::Data,
        true,
        false,
        false,
        false,
        &NEW_KEY,
        &[],
    );
    let info = parse_info(&mut bytes, &topology);
    let before = recv_state(&mut conn);
    let outcome = conn
        .recv_data(parsed_from(&mut bytes, &topology, info))
        .unwrap();

    assert_eq!(outcome, RecvOutcome::default());
    assert_eq!(recv_state(&mut conn), before);
}

#[test]
fn failed_fback_payload_does_not_advance_frend_fback() {
    let mut conn = test_connection_with_fresh_handshake(MyRole::Initiator, 1000);
    install_new_key(&mut conn, &NEW_KEY, None);
    let topology = one_topology();

    // Authentication succeeds, but the fback payload is too short to contain the
    // reference counter and timing field. Payload processing must fail without
    // advancing frend_fback or changing any other state.
    let mut bytes = build_packet(
        3,
        PackType::Fback,
        false,
        false,
        false,
        false,
        &NEW_KEY,
        &[0],
    );
    let info = parse_info(&mut bytes, &topology);
    let before = recv_state(&mut conn);
    let error = conn
        .recv_data(parsed_from(&mut bytes, &topology, info))
        .unwrap_err();

    assert!(matches!(error, WTypeErr::PackageDamaged(_)));
    assert_eq!(recv_state(&mut conn), before);
}

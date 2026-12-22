//! Receive-path rejection tests: authenticate before committing any state.

#![allow(clippy::indexing_slicing)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::as_conversions)]
#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::integer_division)]
#![allow(clippy::float_cmp)]
#![allow(clippy::unreachable)]
#![allow(clippy::todo)]

use super::t5recv_helpers::*;
use crate::t5connecta::RecvOutcome;
use crate::t5coon_d3_rand::FakeMode;

#[test]
fn authentication_failure_and_deferred_storage_matrix() {
    for kind in [
        PacketKind::DataReal,
        PacketKind::DataFake,
        PacketKind::FbackReal,
        PacketKind::FbackFake,
    ] {
        for sequence in [
            Sequence::InOrder,
            Sequence::Gap,
            Sequence::Duplicate,
            Sequence::Old,
        ] {
            for scenario in [
                QueueScenario::UnfinishedEmpty,
                QueueScenario::UnfinishedFull,
                QueueScenario::FinishedEmpty,
                QueueScenario::None,
            ] {
                for corruption in [Corruption::Payload, Corruption::Tag, Corruption::Header] {
                    let context = format!(
                        "kind={kind:?} sequence={sequence:?} queue={scenario:?} \
                         corruption={corruption:?}"
                    );
                    let mut conn = test_connection_with_fresh_handshake(MyRole::Initiator, 1000);
                    setup_queue(&mut conn, scenario);
                    apply_sequence(&mut conn, kind, sequence);

                    let counter = counter_for(kind, sequence);
                    let key = correct_key_for(scenario, kind, counter);
                    let payload = payload_for(kind);
                    let mut bytes = build_packet(
                        counter,
                        kind.pack_type(),
                        kind.is_fake(),
                        false,
                        false,
                        false,
                        key,
                        &payload,
                    );
                    let topology = one_topology();
                    let info = parse_info(&mut bytes, &topology);
                    apply_corruption(&mut bytes, &topology, counter, key, corruption);

                    let before = recv_state(&mut conn);
                    let parsed = parsed_from(&mut bytes, &topology, info);
                    let error = conn.recv_data(parsed).unwrap_err();
                    assert_eq!(error, auth_error(), "{context}");
                    assert_eq!(recv_state(&mut conn), before, "{context}");
                    assert_eq!(
                        intermediate_len(&conn),
                        expected_intermediate_len(scenario),
                        "{context}"
                    );
                }
            }
        }
    }
}

#[test]
fn deferred_packet_keeps_exact_pre_decryption_bytes() {
    let mut conn = keyed_connection(MyRole::Initiator, 1000);
    conn.intermediate_questionable_packages_queue = Some(IntermediatePackets::new(4).unwrap());
    let topology = one_topology();

    let payload = file_stream(b"deferred-byte-check");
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
    let pre_decryption = bytes.clone();

    let error = conn
        .recv_data(parsed_from(&mut bytes, &topology, info))
        .unwrap_err();
    assert_eq!(error, auth_error());

    let queue = conn
        .intermediate_questionable_packages_queue
        .take()
        .expect("deferred queue must be present");
    let deferred = queue.take_all();
    assert_eq!(deferred.len(), 1);
    assert_eq!(
        deferred.first().map(|packet| packet.pack.as_slice()),
        Some(pre_decryption.as_slice())
    );
}

#[test]
fn key_side_authentication_failure_matrix() {
    for kind in [
        PacketKind::DataReal,
        PacketKind::DataFake,
        PacketKind::FbackReal,
        PacketKind::FbackFake,
    ] {
        for side in [KeySide::Below, KeySide::At, KeySide::Above] {
            for corruption in [
                Corruption::Payload,
                Corruption::Tag,
                Corruption::Header,
                Corruption::WrongKey,
            ] {
                let context = format!("kind={kind:?} side={side:?} corruption={corruption:?}");
                let mut conn = keyed_connection(MyRole::Initiator, 1000);
                conn.intermediate_questionable_packages_queue =
                    Some(IntermediatePackets::new(4).unwrap());
                keyed_install_new_key(&mut conn, &NEW_KEY, Some(4));

                let (key, counter) = key_for_side(kind, side);
                let payload = payload_for(kind);
                let mut bytes = build_keyed_packet(
                    counter,
                    kind.pack_type(),
                    kind.is_fake(),
                    false,
                    false,
                    false,
                    key,
                    &payload,
                );
                let topology = one_topology();
                let info = parse_info(&mut bytes, &topology);
                apply_corruption_keyed(&mut bytes, &topology, counter, key, corruption);

                let before = recv_state_keyed(&mut conn);
                let parsed = parsed_from(&mut bytes, &topology, info);
                let error = conn.recv_data(parsed).unwrap_err();
                assert_eq!(error, auth_error(), "{context}");
                assert_eq!(recv_state_keyed(&mut conn), before, "{context}");
                assert_eq!(
                    conn.intermediate_questionable_packages_queue
                        .as_ref()
                        .map(IntermediatePackets::len),
                    Some(0),
                    "{context}"
                );
            }
        }
    }
}

#[test]
fn new_key_packet_with_old_receiver_keeps_counter_candidate_and_state() {
    for kind in [PacketKind::DataReal, PacketKind::FbackReal] {
        let context = format!("kind={kind:?}");
        let mut conn = keyed_connection(MyRole::Initiator, 1000);
        conn.intermediate_questionable_packages_queue = None;
        let topology = one_topology();
        let counter = if kind.is_fback() { 1 } else { 2 };

        // The packet is encrypted with the new key, but this endpoint still has only
        // the old key. Authentication must fail. The public counter field and its
        // reconstruction do not depend on which key is installed.
        let mut bytes = build_keyed_packet(
            counter,
            kind.pack_type(),
            false,
            false,
            false,
            false,
            &NEW_KEY,
            &[],
        );
        let info = parse_info(&mut bytes, &topology);
        let before_counter = t1fields::get_counter(
            &bytes,
            &topology,
            conn.ctrs.frend_fback,
            conn.ctrs.frend_data,
        )
        .unwrap();
        assert_eq!(
            before_counter,
            (counter, kind.pack_type()),
            "{context}: public counter reconstruction"
        );

        let before = recv_state_keyed(&mut conn);
        let error = conn
            .recv_data(parsed_from(&mut bytes, &topology, info))
            .unwrap_err();
        assert_eq!(error, auth_error(), "{context}");

        let after_counter = t1fields::get_counter(
            &bytes,
            &topology,
            conn.ctrs.frend_fback,
            conn.ctrs.frend_data,
        )
        .unwrap();
        assert_eq!(
            after_counter, before_counter,
            "{context}: failed authentication must not change counter reconstruction"
        );
        assert_eq!(recv_state_keyed(&mut conn), before, "{context}");
    }
}

#[derive(Debug, PartialEq)]
struct UdpSnapshot {
    data: Box<[Option<(u64, Rc<[u8]>)>]>,
    in_queue: usize,
    last_give_ctr: Option<u64>,
    largest_ctr: Option<u64>,
}

#[derive(Debug, PartialEq)]
struct FbackSnapshot {
    data: Box<[u64]>,
    elems: usize,
    first: Option<f32>,
    serialized: Vec<u8>,
}

fn data_connection() -> TestConn {
    let mut conn = test_connection_with_fresh_handshake(MyRole::Initiator, 1000);
    install_new_key(&mut conn, &NEW_KEY, None);
    conn
}

fn udp_snapshot(conn: &TestConn) -> UdpSnapshot {
    UdpSnapshot {
        data: conn.udp_queue.test_get_state(),
        in_queue: conn.udp_queue.in_queue,
        last_give_ctr: conn.udp_queue.last_give_ctr,
        largest_ctr: conn.udp_queue.largest_ctr,
    }
}

fn fback_snapshot(conn: &TestConn) -> FbackSnapshot {
    let queue = conn.fback_queue.try_borrow().unwrap();
    let len = queue.payload_len_in_bytes().unwrap();
    let mut serialized = vec![0u8; len];
    queue
        .copy_ctrs_pack_to_slice(NOW, &mut serialized, false)
        .unwrap();
    FbackSnapshot {
        data: queue.test_get_state(),
        elems: queue.elems_in_me(),
        first: queue.first_p_in_queue(),
        serialized,
    }
}

fn fill_fback_to_capacity(conn: &mut TestConn) {
    let mut queue = conn.fback_queue.try_borrow_mut().unwrap();
    let capacity = queue.capacity();
    for index in 0..capacity {
        queue.push(1000 + (index as u64) * 2, NOW).unwrap();
    }
    assert_eq!(queue.elems_in_me(), capacity);
}

fn send_data_packet(
    conn: &mut TestConn,
    counter: u64,
    payload: &[u8],
) -> Result<RecvOutcome, WTypeErr> {
    let mut bytes = build_packet(
        counter,
        PackType::Data,
        false,
        false,
        false,
        false,
        &NEW_KEY,
        payload,
    );
    let topology = one_topology();
    let info = parse_info(&mut bytes, &topology);
    conn.recv_data(parsed_from(&mut bytes, &topology, info))
}

#[derive(Clone, Copy, Debug)]
enum PacketPosition {
    New,
    AlreadyQueued,
    Old,
}

fn setup_packet_position(conn: &mut TestConn, position: PacketPosition) {
    match position {
        PacketPosition::New => {},
        PacketPosition::AlreadyQueued => {
            let item = Rc::from(Vec::<u8>::new().into_boxed_slice());
            let _ = conn.udp_queue.insert(1, &item);
        },
        PacketPosition::Old => {
            conn.ctrs.frend_data = 4;
            conn.incoming_data_seen = true;
            conn.udp_queue.last_give_ctr = Some(2);
            conn.udp_queue.largest_ctr = Some(2);
        },
    }
}

#[test]
fn full_fback_rejects_data_packet_atomically_then_accepts_after_free() {
    for position in [
        PacketPosition::New,
        PacketPosition::AlreadyQueued,
        PacketPosition::Old,
    ] {
        let context = format!("position={position:?}");
        let mut conn = data_connection();
        setup_packet_position(&mut conn, position);
        fill_fback_to_capacity(&mut conn);

        let recv_before = recv_state(&mut conn);
        let udp_before = udp_snapshot(&conn);
        let fback_before = fback_snapshot(&conn);

        let payload = file_stream(b"fback-full");
        let error = send_data_packet(&mut conn, 2, &payload).unwrap_err();
        assert_eq!(
            error,
            WTypeErr::WorkTimeErr("fback_queue is full".to_string()),
            "{context}"
        );
        assert_eq!(recv_state(&mut conn), recv_before, "{context}");
        assert_eq!(udp_snapshot(&conn), udp_before, "{context}");
        assert_eq!(fback_snapshot(&conn), fback_before, "{context}");
        assert!(
            fback_before.data.iter().all(|counter| *counter != 2),
            "{context}: rejected counter must not enter fback"
        );

        let sent = conn
            .send_fback(FakeMode::Real, |_bytes| Ok(()), NOW)
            .unwrap();
        assert!(!sent.is_nothing(), "{context}");
        assert_eq!(
            conn.fback_queue.try_borrow().unwrap().elems_in_me(),
            0,
            "{context}"
        );

        let outcome = send_data_packet(&mut conn, 2, &payload).unwrap();
        assert_eq!(outcome, RecvOutcome::default(), "{context}");
        let queue = conn.fback_queue.try_borrow().unwrap();
        assert_eq!(queue.elems_in_me(), 1, "{context}");
        assert_eq!(queue.test_get_state().first(), Some(&2), "{context}");
        assert_eq!(queue.first_p_in_queue(), Some(NOW), "{context}");
    }
}

#[test]
fn elem_id_is_big_is_ignored_with_full_fback() {
    let mut conn = data_connection();
    conn.udp_queue.last_give_ctr = Some(0);
    conn.udp_queue.largest_ctr = Some(0);
    fill_fback_to_capacity(&mut conn);

    let recv_before = recv_state(&mut conn);
    let udp_before = udp_snapshot(&conn);
    let fback_before = fback_snapshot(&conn);

    let payload = file_stream(b"outside-window");
    let outcome = send_data_packet(&mut conn, 202, &payload).unwrap();
    assert_eq!(outcome, RecvOutcome::default());
    assert_eq!(recv_state(&mut conn), recv_before);
    assert_eq!(udp_snapshot(&conn), udp_before);
    assert_eq!(fback_snapshot(&conn), fback_before);
}

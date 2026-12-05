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

//! Internal-consistency matrix.
//!
//! These checks are deliberately about connection-owned state rather than file
//! bytes: key boundaries, deferred replay cleanup, immediate-feedback scheduling,
//! length trimming, and fake-packet selection.

#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::as_conversions)]
#![allow(clippy::float_cmp)]
#![allow(clippy::indexing_slicing)]
#![allow(clippy::integer_division)]
#![allow(clippy::too_many_arguments)]
#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;

use crate::t1dumb_srct::{DumpEndCrypt, DumpHandMaker};
use crate::t5connecta::WakeDeadline;
use crate::t5coon_d3_rand::FakeMode;
use crate::w1types::{HandMaker, IntermediatePackets, MyRole, PackType, Rcc};

use crate::tests::harness_test::{
    TestConn, clear_send_file, test_connection_with_fresh_handshake_and_instant_feedback,
    test_connection_with_random, test_seeds,
};
use crate::tests::t5recv_helpers::{
    KeyedConn, NEW_KEY, OLD_KEY, auth_error, build_keyed_packet, build_packet, install_new_key,
    keyed_connection, keyed_install_new_key, one_topology, parse_info, parsed_from,
};

const NOW: f32 = 10.0;

fn receive_keyed(conn: &mut KeyedConn, mut bytes: Vec<u8>) -> Result<(), crate::w1types::WTypeErr> {
    let topology = one_topology();
    let info = parse_info(&mut bytes, &topology);
    conn.recv_data(parsed_from(&mut bytes, &topology, info))
        .map(|_outcome| ())
}

fn fresh_random(
    role: MyRole,
    metal_id: u64,
    fake_percent: Option<f32>,
    trim_range: Option<usize>,
) -> TestConn {
    let mut conn = test_connection_with_random(role, metal_id, fake_percent, trim_range);
    clear_send_file(&mut conn);
    conn.handshake = DumpHandMaker::<DumpEndCrypt>::new(role, &test_seeds().handmaker).unwrap();
    conn
}

fn receive_test(conn: &mut TestConn, mut bytes: Vec<u8>) -> crate::t5connecta::RecvOutcome {
    let topology = one_topology();
    let info = parse_info(&mut bytes, &topology);
    conn.recv_data(parsed_from(&mut bytes, &topology, info))
        .expect("test packet must be accepted")
}

#[test]
fn key_boundaries_are_independent_and_replay_clears_the_queue() {
    // Deferred packet: new-key data is stored only while the handshake is unfinished,
    // then replayed and cleared after the new key is installed.
    let mut deferred = keyed_connection(MyRole::Passive, 1000);
    deferred.intermediate_questionable_packages_queue = Some(IntermediatePackets::new(4).unwrap());
    let future = build_keyed_packet(0, PackType::Data, true, false, false, false, &NEW_KEY, &[]);
    let error = receive_keyed(&mut deferred, future).expect_err("future-key packet must defer");
    assert_eq!(error, auth_error());
    assert_eq!(
        deferred
            .intermediate_questionable_packages_queue
            .as_ref()
            .map(IntermediatePackets::len),
        Some(1)
    );
    keyed_install_new_key(&mut deferred, &NEW_KEY, None);
    deferred.replay_intermediate_packets();
    assert!(deferred.intermediate_questionable_packages_queue.is_none());
    assert_eq!(deferred.frend_ctr_data(), 0);

    // Boundary connection: old data is accepted at and below the incoming boundary;
    // new data is required above it. Fbacks always use the active (new) key.
    let mut conn = keyed_connection(MyRole::Passive, 1000);
    keyed_install_new_key(&mut conn, &NEW_KEY, Some(4));
    assert!(conn.encrypt.active_is_new_key());
    assert_eq!(conn.encrypt.incoming_boundary(), Some(4));
    assert_eq!(
        conn.encrypt.outgoing_boundary(),
        None,
        "a passive endpoint has not sent data under the new key yet"
    );

    for counter in [0, 2, 4] {
        let bytes = build_keyed_packet(
            counter,
            PackType::Data,
            true,
            false,
            false,
            false,
            &OLD_KEY,
            &[],
        );
        receive_keyed(&mut conn, bytes).unwrap_or_else(|error| {
            panic!("old-key data at boundary {counter} must pass: {error:?}")
        });
    }
    let new_side = build_keyed_packet(6, PackType::Data, true, false, false, false, &NEW_KEY, &[]);
    receive_keyed(&mut conn, new_side).expect("new-key data above the boundary must pass");

    let old_fback =
        build_keyed_packet(1, PackType::Fback, true, false, false, false, &OLD_KEY, &[]);
    let error = receive_keyed(&mut conn, old_fback).expect_err("old-key fback must be rejected");
    assert_eq!(error, auth_error());

    let new_fback =
        build_keyed_packet(1, PackType::Fback, true, false, false, false, &NEW_KEY, &[]);
    receive_keyed(&mut conn, new_fback).expect("new-key fback must pass");
}

#[test]
fn trimming_fake_selection_and_immediate_feedback_are_observable() {
    let mut trimmed = fresh_random(MyRole::Passive, 1000, None, Some(64));
    install_new_key(&mut trimmed, &NEW_KEY, None);
    let mut lengths = BTreeSet::new();
    for index in 0u64..12 {
        trimmed
            .paste_file(Rcc::new(vec![index as u8; 400].into_boxed_slice()))
            .unwrap();
        let mut drains = 0u32;
        while trimmed.file_splitter.i_have_some_send() {
            let mut sent = Vec::new();
            let result = trimmed
                .send_data(
                    FakeMode::Random,
                    |bytes| {
                        sent.push(bytes.len());
                        Ok(())
                    },
                    NOW + index as f32 + drains as f32 * 0.01,
                )
                .unwrap();
            assert!(result.is_sent(), "trim send {index}/{drains}");
            assert!(
                !result.is_fake(),
                "trim send {index}/{drains} must stay real"
            );
            assert_eq!(sent.len(), 1);
            lengths.insert(sent[0]);
            drains += 1;
            assert!(drains < 400, "trim send {index} must drain the file");
        }
    }
    assert!(
        lengths.len() > 1,
        "length_trimming_range must produce varied packet lengths: {lengths:?}"
    );

    let mut fake = fresh_random(MyRole::Passive, 1001, Some(1.0), None);
    install_new_key(&mut fake, &NEW_KEY, None);
    fake.paste_file(Rcc::new(vec![0x7A; 4].into_boxed_slice()))
        .unwrap();
    let result = fake
        .send_data(FakeMode::Random, |_bytes| Ok(()), NOW)
        .unwrap();
    assert!(result.is_sent());
    assert!(
        result.is_fake(),
        "percent_fake_any_packets=1.0 must select a fake packet"
    );
    assert!(
        fake.file_splitter.i_have_some_send(),
        "a fake data packet must not consume the queued file"
    );

    let mut instant =
        test_connection_with_fresh_handshake_and_instant_feedback(MyRole::Passive, 1002, true);
    install_new_key(&mut instant, &NEW_KEY, None);
    let first = build_packet(0, PackType::Data, true, false, false, false, &NEW_KEY, &[]);
    let outcome = receive_test(&mut instant, first);
    assert!(!outcome.missing_packet_detected);
    let gap = build_packet(4, PackType::Data, true, false, false, false, &NEW_KEY, &[]);
    let outcome = receive_test(&mut instant, gap);
    assert!(
        outcome.missing_packet_detected,
        "a missing middle counter must request immediate feedback"
    );
    assert!(instant.fback_immediate);
    assert_eq!(instant.next_wake_in(NOW).fback, WakeDeadline::Some(0.0));
}

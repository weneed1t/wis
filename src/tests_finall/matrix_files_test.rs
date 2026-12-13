//! Multi-file and deferred-replay matrix.
//!
//! A single data packet may contain 1-5 complete files. `recv_data` only
//! assembles them; `get_files()` is the single drain point. The same payload
//! that arrives before the key install must be stored once and replayed in
//! stream order after the key install.

#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::as_conversions)]
#![allow(clippy::float_cmp)]
#![allow(clippy::indexing_slicing)]
#![allow(clippy::integer_division)]
#![allow(clippy::too_many_arguments)]
#![allow(clippy::unwrap_used)]

use crate::w1types::{IntermediatePackets, MyRole, PackType};

use super::matrix_support::matrix_file_stream;
use crate::tests::t5recv_helpers::{
    KeyedConn, NEW_KEY, auth_error, build_keyed_packet, keyed_connection, keyed_install_new_key,
    one_topology, parse_info, parsed_from,
};

fn receive(conn: &mut KeyedConn, mut bytes: Vec<u8>) -> Result<(), crate::w1types::WTypeErr> {
    let topology = one_topology();
    let info = parse_info(&mut bytes, &topology);
    conn.recv_data(parsed_from(&mut bytes, &topology, info))
        .map(|_outcome| ())
}

fn expected_files() -> Vec<Vec<u8>> {
    vec![
        b"a".to_vec(),
        b"bb".to_vec(),
        b"ccc".to_vec(),
        b"dddd".to_vec(),
        vec![0x55; 257],
    ]
}

#[test]
fn one_packet_returns_every_file_in_stream_order_and_drains_once() {
    let all = expected_files();
    for count in 1..=all.len() {
        let expected = all.get(..count).unwrap().to_vec();
        let payload = matrix_file_stream(&expected);
        let context = format!("file_count={count}");

        let mut conn = keyed_connection(MyRole::Passive, 1000);
        keyed_install_new_key(&mut conn, &NEW_KEY, None);
        let bytes = build_keyed_packet(
            0,
            PackType::Data,
            false,
            false,
            false,
            false,
            &NEW_KEY,
            &payload,
        );
        receive(&mut conn, bytes.clone()).unwrap();

        assert_eq!(
            conn.completed_files.iter().cloned().collect::<Vec<_>>(),
            expected,
            "{context}: completed_files must keep stream order"
        );
        assert_eq!(conn.get_files(), expected, "{context}");
        assert!(
            conn.get_files().is_empty(),
            "{context}: the second drain must return nothing"
        );
        assert!(conn.completed_files.is_empty(), "{context}");
        assert_eq!(conn.frend_ctr_data(), 0, "{context}");

        // The packet is idempotent for file delivery: accepting it again must not
        // duplicate files. The data counter/sequence policy may reject it as old,
        // but the observable file queue stays empty either way.
        let _ = receive(&mut conn, bytes);
        assert!(conn.get_files().is_empty(), "{context}");
    }
}

#[test]
fn deferred_multi_file_packet_replays_in_order_and_drains_once() {
    let expected = expected_files();
    let payload = matrix_file_stream(&expected);

    let mut conn = keyed_connection(MyRole::Passive, 1000);
    conn.intermediate_questionable_packages_queue = Some(IntermediatePackets::new(4).unwrap());

    let bytes = build_keyed_packet(
        0,
        PackType::Data,
        false,
        false,
        false,
        false,
        &NEW_KEY,
        &payload,
    );
    let error = receive(&mut conn, bytes).expect_err("pre-key packet must be deferred");
    assert_eq!(error, auth_error());
    assert_eq!(
        conn.intermediate_questionable_packages_queue
            .as_ref()
            .map(IntermediatePackets::len),
        Some(1)
    );
    assert!(conn.get_files().is_empty());

    keyed_install_new_key(&mut conn, &NEW_KEY, None);
    conn.replay_intermediate_packets();

    assert!(
        conn.intermediate_questionable_packages_queue.is_none(),
        "replay must clear the intermediate queue"
    );
    assert_eq!(
        conn.completed_files.iter().cloned().collect::<Vec<_>>(),
        expected,
        "replay must neither reverse nor duplicate files"
    );
    assert_eq!(conn.get_files(), expected);
    assert!(conn.get_files().is_empty());
    assert!(conn.completed_files.is_empty());
}

#[test]
fn rejected_deferred_multi_file_packet_never_reaches_get_files() {
    let expected = expected_files();
    let payload = matrix_file_stream(&expected);

    let mut conn = keyed_connection(MyRole::Passive, 1000);
    conn.intermediate_questionable_packages_queue = Some(IntermediatePackets::new(4).unwrap());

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
    // Corrupt the authentication tag before deferral. Replay must re-authenticate
    // and drop the packet instead of trusting the stored bytes.
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    let error = receive(&mut conn, bytes).expect_err("bad tag must be rejected");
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
    assert!(conn.completed_files.is_empty());
    assert!(conn.get_files().is_empty());
}

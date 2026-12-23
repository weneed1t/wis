//! End-to-end padding and fake-filler semantics across data, fback, resend, and close.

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
use crate::t1dumb_srct::{DumpEnc, DumpEndCrypt, DumpNonser};
use crate::t1fields::{crypt, get_headbyte};
use crate::t5conn_new::UnconfirmedPacket;
use crate::t5connecta::SendResult;
use crate::t5coon_d3_rand::FakeMode;
use crate::tests::harness_test::{
    TestConn, clear_send_file, test_connection_with_fresh_handshake, test_connection_with_random,
};
use crate::tests::t5recv_helpers::{
    NEW_KEY, NOW, file_stream, install_new_key, one_topology, parse_info, parsed_from,
};
use crate::w1types::{Cryptlag, HeadByteStruct, MyRole, PackType, PackTypeGroup, Rcc};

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

fn trim_conn(role: MyRole, id: u64, range: usize) -> TestConn {
    let mut conn = test_connection_with_random(role, id, None, Some(range));
    install_new_key(&mut conn, &NEW_KEY, None);
    clear_send_file(&mut conn);
    conn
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

fn send_one_data(conn: &mut TestConn, mode: FakeMode) -> (Vec<u8>, u64, SendResult) {
    let ctr = conn.my_ctr_data();
    let mut sent = None;
    let result = conn
        .send_data(
            mode,
            |bytes| {
                sent = Some(bytes.to_vec());
                Ok(())
            },
            NOW,
        )
        .unwrap();
    (sent.expect("send_data must invoke transport"), ctr, result)
}

fn receive_bytes(conn: &mut TestConn, bytes: &[u8]) -> crate::t5connecta::RecvOutcome {
    let topology = one_topology();
    let mut packet = bytes.to_vec();
    let info = parse_info(&mut packet, &topology);
    conn.recv_data(parsed_from(&mut packet, &topology, info))
        .unwrap()
}

#[test]
fn random_data_chunks_reassemble_exactly_without_nedt() {
    let body: Vec<u8> = (0..1500u32).map(|index| (index % 251) as u8).collect();
    let mut sender = trim_conn(MyRole::Initiator, 1000, 128);
    sender
        .file_splitter
        .write_new_rc_file(Rcc::new(body.clone().into_boxed_slice()))
        .unwrap();
    let mut receiver = test_connection_with_fresh_handshake(MyRole::Initiator, 1000);
    install_new_key(&mut receiver, &NEW_KEY, None);

    let mut lengths = Vec::new();
    let mut guard = 0usize;
    while sender.file_splitter.i_have_some_send() {
        let (bytes, ctr, result) = send_one_data(&mut sender, FakeMode::Real);
        assert!(result.is_sent());
        let (head, payload) = decrypt_data(&sender, &bytes, ctr);
        assert!(!head.is_fake());
        assert!(!head.need_trim(), "Data must never add padding");
        assert!(!payload.is_empty());
        lengths.push(payload.len());
        let outcome = receive_bytes(&mut receiver, &bytes);
        assert!(!outcome.fback_processed);
        guard += 1;
        assert!(guard < 100, "sender must eventually drain the file");
    }

    assert!(
        lengths.len() > 1,
        "random chunking should need multiple packets: {lengths:?}"
    );
    let files = receiver.get_files();
    assert_eq!(
        files.first().map(|file| file.as_slice()),
        Some(body.as_slice())
    );
}

#[test]
fn fake_data_with_trim_uses_unmarked_filler_and_keeps_file() {
    let mut conn = trim_conn(MyRole::Initiator, 1001, 64);
    let body = vec![0x5A; 4];
    conn.file_splitter
        .write_new_rc_file(Rcc::new(body.clone().into_boxed_slice()))
        .unwrap();
    let remaining_before = conn.file_splitter.remaining_len_of_send_file().unwrap();
    let overhead = data_topology(&conn).overhead_len();
    let expected = crate::tests::t5padding_test_helpers::expected_padding_len_with_range(
        &conn, overhead, 64, 0, true,
    );

    let (bytes, ctr, result) = send_one_data(&mut conn, FakeMode::Fake);
    assert!(result.is_fake());
    let (head, payload) = decrypt_data(&conn, &bytes, ctr);
    assert!(head.is_fake());
    assert!(!head.need_trim());
    assert_eq!(payload.len(), expected);
    assert!(payload.iter().all(|&byte| byte == 0));
    assert_eq!(
        conn.file_splitter.remaining_len_of_send_file().unwrap(),
        remaining_before
    );
    let mut entries = Vec::with_capacity(conn.wait_queue.capacity());
    conn.wait_queue
        .get_elements_to(f32::MAX, Some(&mut entries))
        .unwrap();
    assert_eq!(entries.len(), 1);
    assert!(entries[0].2.is_fake);
    assert!(entries[0].2.payload.is_empty());
}

#[test]
fn fake_fback_with_trim_uses_unmarked_filler_and_preserves_queue() {
    let mut conn = trim_conn(MyRole::Initiator, 1002, 64);
    conn.fback_queue
        .try_borrow_mut()
        .unwrap()
        .push(0, NOW - 5.0)
        .unwrap();
    let before = conn.fback_queue.try_borrow().unwrap().test_get_state();
    let overhead = fback_topology(&conn).overhead_len();
    let sent_ctr = conn.my_ctr_fback();
    let expected = crate::tests::t5padding_test_helpers::expected_padding_len_with_range(
        &conn, overhead, 64, 0, true,
    );
    let mut sent = None;

    let outcome = conn
        .send_fback(
            FakeMode::Fake,
            |bytes| {
                sent = Some(bytes.to_vec());
                Ok(())
            },
            NOW,
        )
        .unwrap()
        .into_outcome()
        .unwrap();
    assert!(outcome.is_fake);
    assert_eq!(outcome.sent_len, overhead + expected);
    let bytes = sent.unwrap();
    let (head, payload) = decrypt_fback(&conn, &bytes, sent_ctr);
    assert!(head.is_fake());
    assert!(!head.need_trim());
    assert_eq!(payload.len(), expected);
    assert!(payload.iter().all(|&byte| byte == 0));
    assert_eq!(
        conn.fback_queue.try_borrow().unwrap().test_get_state(),
        before
    );
}

#[test]
fn close_kill_and_last_with_trim_use_unmarked_fake_filler() {
    let mut kill_conn = trim_conn(MyRole::Initiator, 1003, 64);
    kill_conn.kill().unwrap();
    let overhead = data_topology(&kill_conn).overhead_len();
    let kill_expected = crate::tests::t5padding_test_helpers::expected_padding_len_with_range(
        &kill_conn, overhead, 64, 0, true,
    );
    let (kill_bytes, kill_ctr, kill_result) = send_one_data(&mut kill_conn, FakeMode::Real);
    assert!(kill_result.is_fake());
    let (kill_head, kill_payload) = decrypt_data(&kill_conn, &kill_bytes, kill_ctr);
    assert!(kill_head.is_fake());
    assert!(kill_head.is_kill());
    assert!(!kill_head.is_last_packet_before_close());
    assert!(!kill_head.need_trim());
    assert_eq!(kill_payload.len(), kill_expected);
    assert!(kill_payload.iter().all(|&byte| byte == 0));
    assert_eq!(kill_conn.close_request_sent_counter(), Some(kill_ctr));

    let mut last_conn = trim_conn(MyRole::Passive, 1004, 64);
    let topology = one_topology();
    let mut kill_packet = crate::tests::t5recv_helpers::build_packet(
        0,
        PackType::Data,
        true,
        false,
        true,
        false,
        &NEW_KEY,
        &[],
    );
    let kill_info = parse_info(&mut kill_packet, &topology);
    last_conn
        .recv_data(parsed_from(&mut kill_packet, &topology, kill_info))
        .unwrap();
    assert!(last_conn.close_ack_pending());
    assert!(
        last_conn
            .send_fback(FakeMode::Real, |_bytes| Ok(()), NOW)
            .unwrap()
            .is_sent()
    );
    let last_expected = crate::tests::t5padding_test_helpers::expected_padding_len_with_range(
        &last_conn, overhead, 64, 0, true,
    );
    let (last_bytes, last_ctr, last_result) = send_one_data(&mut last_conn, FakeMode::Real);
    assert!(last_result.is_fake());
    let (last_head, last_payload) = decrypt_data(&last_conn, &last_bytes, last_ctr);
    assert!(last_head.is_fake());
    assert!(!last_head.is_kill());
    assert!(last_head.is_last_packet_before_close());
    assert!(!last_head.need_trim());
    assert_eq!(last_payload.len(), last_expected);
    assert!(last_payload.iter().all(|&byte| byte == 0));
    assert_eq!(last_conn.local_last_counter(), Some(last_ctr));
}

#[test]
fn padded_real_fback_is_trimmed_before_wait_queue_processing() {
    let range = 512;
    let mut sender = trim_conn(MyRole::Initiator, 1005, range);
    sender
        .fback_queue
        .try_borrow_mut()
        .unwrap()
        .push(0, NOW - 5.0)
        .unwrap();
    let serialized_len = sender
        .fback_queue
        .try_borrow()
        .unwrap()
        .payload_len_in_bytes()
        .unwrap();
    let overhead = fback_topology(&sender).overhead_len();
    let sent_ctr = sender.my_ctr_fback();
    let expected_padding = crate::tests::t5padding_test_helpers::expected_padding_len_with_range(
        &sender,
        overhead,
        range,
        serialized_len,
        false,
    );
    assert!(expected_padding > 0);
    let mut sent = None;

    let outcome = sender
        .send_fback(
            FakeMode::Real,
            |bytes| {
                sent = Some(bytes.to_vec());
                Ok(())
            },
            NOW,
        )
        .unwrap()
        .into_outcome()
        .unwrap();
    assert_eq!(
        outcome.sent_len,
        overhead + serialized_len + expected_padding
    );
    let bytes = sent.unwrap();
    let (head, payload) = decrypt_fback(&sender, &bytes, sent_ctr);
    assert!(head.need_trim());
    assert_eq!(payload.len(), serialized_len + expected_padding);

    let mut receiver = test_connection_with_fresh_handshake(MyRole::Initiator, 1005);
    install_new_key(&mut receiver, &NEW_KEY, None);
    receiver
        .wait_queue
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
    let recv_outcome = receive_bytes(&mut receiver, &bytes);
    assert!(recv_outcome.fback_processed);
    assert!(receiver.wait_queue.is_empty());
}

#[test]
fn padded_real_resend_is_trimmed_before_file_reassembly() {
    let range = 512;
    let body = b"resend-file-body";
    let payload = file_stream(body);
    let payload_len = payload.len();
    let mut sender = trim_conn(MyRole::Initiator, 1006, range);
    sender
        .wait_queue
        .push(
            0,
            NOW - 1.0,
            UnconfirmedPacket {
                attempts: 0,
                payload: Rc::from(payload.into_boxed_slice()),
                is_fake: false,
            },
        )
        .unwrap();
    let overhead = data_topology(&sender).overhead_len();
    let expected_padding = crate::tests::t5padding_test_helpers::expected_padding_len_with_range(
        &sender,
        overhead,
        range,
        payload_len,
        false,
    );
    assert!(expected_padding > 0);
    let mut sent = None;

    let outcome = sender
        .send_resending(
            |bytes| {
                sent = Some(bytes.to_vec());
                Ok(())
            },
            NOW,
        )
        .unwrap()
        .into_outcome()
        .unwrap();
    assert!(!outcome.is_fake);
    assert_eq!(outcome.sent_len, overhead + payload_len + expected_padding);
    let bytes = sent.unwrap();
    let (head, payload) = decrypt_data(&sender, &bytes, 0);
    assert!(head.need_trim());
    assert_eq!(payload.len(), payload_len + expected_padding);

    let mut receiver = test_connection_with_fresh_handshake(MyRole::Initiator, 1006);
    install_new_key(&mut receiver, &NEW_KEY, None);
    let recv_outcome = receive_bytes(&mut receiver, &bytes);
    assert!(!recv_outcome.fback_processed);
    let files = receiver.get_files();
    assert_eq!(
        files.first().map(|file| file.as_slice()),
        Some(body.as_slice())
    );
}

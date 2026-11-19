//! Tests for head-byte flags and the public local-close setter.

#![allow(clippy::unwrap_used)]

use crate::t1dumb_srct::{DumpEnc, DumpEndCrypt};
use crate::t5connecta::build_head_byte;
use crate::tests::harness_test::{TestConn, clear_send_file, test_connection};
use crate::w1types::{EncWis, HeadByteStruct, MyRole, Rcc, WTypeErr};

fn finish_handshake(connection: &mut TestConn) {
    connection
        .encrypt
        .install_new(
            <DumpEnc as EncWis<DumpEndCrypt>>::new(&[], None).unwrap(),
            None,
            None,
        )
        .unwrap();
    clear_send_file(connection);
}

fn rc_bytes(bytes: &[u8]) -> Rcc<Box<[u8]>> {
    Rcc::new(bytes.to_vec().into_boxed_slice())
}

#[test]
fn head_byte_flags_are_independent_and_mapped_to_bits() {
    for mask in 0u8..=0b1111 {
        let head_byte = build_head_byte(
            mask & 0b0001 != 0,
            mask & 0b0010 != 0,
            mask & 0b0100 != 0,
            mask & 0b1000 != 0,
        );

        assert_eq!(head_byte.to_byte(), mask);
        assert_eq!(head_byte.is_fake(), mask & 0b0001 != 0);
        assert_eq!(head_byte.need_trim(), mask & 0b0010 != 0);
        assert_eq!(head_byte.is_kill(), mask & 0b0100 != 0);
        assert_eq!(head_byte.is_last_packet_before_close(), mask & 0b1000 != 0);
    }
}

#[test]
fn fake_and_padding_flags_are_separate() {
    let fake = build_head_byte(true, false, false, false);
    assert!(fake.is_fake());
    assert!(!fake.need_trim());

    let padded = build_head_byte(false, true, false, false);
    assert!(!padded.is_fake());
    assert!(padded.need_trim());
}

#[test]
fn last_packet_bit_round_trips_and_keeps_compatibility_alias() {
    for byte in 0u8..=u8::MAX {
        let head_byte = HeadByteStruct::from_byte(byte);
        assert_eq!(head_byte.to_byte(), byte);
        assert_eq!(head_byte.is_last_packet_before_close(), byte & 0b1000 != 0);
        assert_eq!(
            head_byte.reserve_3(),
            head_byte.is_last_packet_before_close()
        );
    }

    let mut head_byte = HeadByteStruct::new();
    head_byte.set_reserve_3(true);
    assert!(head_byte.is_last_packet_before_close());
    head_byte.set_last_packet_before_close(false);
    assert!(!head_byte.reserve_3());
}

#[test]
fn kill_is_idempotent_and_blocks_new_files() {
    let mut connection = test_connection(MyRole::Initiator, 1001);
    finish_handshake(&mut connection);
    assert!(connection.check_paste_file());

    connection.kill().unwrap();
    assert!(!connection.check_paste_file());
    assert!(connection.kill().is_ok());

    let error = connection.paste_file(rc_bytes(b"abc")).unwrap_err();
    assert!(matches!(
        error,
        WTypeErr::WorkTimeErr(message) if message == "connect_is kill"
    ));
}

#[test]
fn kill_keeps_already_queued_file_for_drain() {
    let mut connection = test_connection(MyRole::Initiator, 1001);
    finish_handshake(&mut connection);
    connection.paste_file(rc_bytes(b"abc")).unwrap();
    assert!(connection.file_splitter.i_have_some_send());

    connection.kill().unwrap();
    assert!(connection.file_splitter.i_have_some_send());
}

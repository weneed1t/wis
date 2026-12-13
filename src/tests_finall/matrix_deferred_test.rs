//! Deferred-packet matrix.
//!
//! A packet rejected during an unfinished handshake may be retained only when
//! the intermediate queue exists and has free space. Every other combination
//! must drop it without changing connection state. Stored packets are retried
//! through the real authentication path before any state commit.

#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::as_conversions)]
#![allow(clippy::float_cmp)]
#![allow(clippy::indexing_slicing)]
#![allow(clippy::integer_division)]
#![allow(clippy::too_many_arguments)]
#![allow(clippy::unwrap_used)]

use std::borrow::Cow;

use crate::t5recv::{PacketBytes, ParsedPacket};
use crate::w1types::{Identified, IntermediatePackets, MyRole};

use crate::tests::t5recv_helpers::{
    Corruption, NEW_KEY, OLD_KEY, PacketKind, apply_corruption_keyed, auth_error,
    build_keyed_packet, keyed_connection, keyed_install_new_key, one_topology, parse_info,
    parsed_from, payload_for, recv_state_keyed,
};

#[derive(Clone, Copy, Debug)]
enum HandshakeState {
    Unfinished,
    Finished,
}

#[derive(Clone, Copy, Debug)]
enum QueueState {
    None,
    SomeEmpty,
    SomeFull,
}

#[derive(Clone, Copy, Debug)]
enum Failure {
    BadTag,
    WrongKey,
    CorruptedHeader,
}

impl Failure {
    fn corruption(self) -> Corruption {
        match self {
            Self::BadTag => Corruption::Tag,
            Self::WrongKey => Corruption::WrongKey,
            Self::CorruptedHeader => Corruption::Header,
        }
    }
}

fn dummy_deferred(bytes: &[u8]) -> ParsedPacket<'static, 'static> {
    ParsedPacket {
        pack: PacketBytes::PackBox(bytes.to_vec().into_boxed_slice()),
        topology: Cow::Owned(one_topology()),
        identified: Identified {
            my_metall_id: 1000,
            my_s_r_id: None,
            id_conn: Some((999, MyRole::Initiator)),
        },
        len: bytes.len(),
        ttl: Some(19),
        tricky_byte: None,
        current_time: 0.0,
    }
}

fn install_queue(conn: &mut crate::tests::t5recv_helpers::KeyedConn, state: QueueState) {
    match state {
        QueueState::None => {
            conn.intermediate_questionable_packages_queue = None;
        },
        QueueState::SomeEmpty => {
            conn.intermediate_questionable_packages_queue =
                Some(IntermediatePackets::new(4).unwrap());
        },
        QueueState::SomeFull => {
            let mut queue = IntermediatePackets::new(4).unwrap();
            for index in 0u8..4 {
                queue.push(dummy_deferred(&[index])).unwrap();
            }
            conn.intermediate_questionable_packages_queue = Some(queue);
        },
    }
}

fn expected_len(handshake: HandshakeState, queue: QueueState) -> Option<usize> {
    match queue {
        QueueState::None => None,
        QueueState::SomeEmpty => Some(matches!(handshake, HandshakeState::Unfinished) as usize),
        QueueState::SomeFull => Some(4),
    }
}

fn key_for(handshake: HandshakeState, kind: PacketKind, counter: u64) -> &'static [u8] {
    if matches!(handshake, HandshakeState::Finished) && (kind.is_fback() || counter > 4) {
        &NEW_KEY
    } else {
        &OLD_KEY
    }
}

#[test]
fn deferred_storage_matrix_is_exact() {
    for kind in [
        PacketKind::DataReal,
        PacketKind::DataFake,
        PacketKind::FbackReal,
        PacketKind::FbackFake,
    ] {
        for handshake in [HandshakeState::Unfinished, HandshakeState::Finished] {
            for queue_state in [
                QueueState::None,
                QueueState::SomeEmpty,
                QueueState::SomeFull,
            ] {
                for failure in [Failure::BadTag, Failure::WrongKey, Failure::CorruptedHeader] {
                    let context = format!(
                        "kind={kind:?} handshake={handshake:?} queue={queue_state:?} \
                         failure={failure:?}"
                    );
                    let mut conn = keyed_connection(MyRole::Initiator, 1000);
                    install_queue(&mut conn, queue_state);
                    if matches!(handshake, HandshakeState::Finished) {
                        keyed_install_new_key(&mut conn, &NEW_KEY, Some(4));
                    }

                    let counter = if kind.is_fback() { 1 } else { 0 };
                    let key = key_for(handshake, kind, counter);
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
                    apply_corruption_keyed(
                        &mut bytes,
                        &topology,
                        counter,
                        key,
                        failure.corruption(),
                    );

                    let before = recv_state_keyed(&mut conn);
                    let parsed = parsed_from(&mut bytes, &topology, info);
                    let error = conn.recv_data(parsed).expect_err(&context);
                    assert_eq!(error, auth_error(), "{context}");
                    assert_eq!(recv_state_keyed(&mut conn), before, "{context}");
                    assert_eq!(
                        conn.intermediate_questionable_packages_queue
                            .as_ref()
                            .map(IntermediatePackets::len),
                        expected_len(handshake, queue_state),
                        "{context}"
                    );
                }
            }
        }
    }
}

#[test]
fn deferred_packet_is_reauthenticated_and_drained_once_after_key_install() {
    let mut conn = keyed_connection(MyRole::Initiator, 1000);
    conn.intermediate_questionable_packages_queue = Some(IntermediatePackets::new(4).unwrap());
    let topology = one_topology();

    let payload = payload_for(PacketKind::DataReal);
    let mut bytes = build_keyed_packet(
        0,
        crate::w1types::PackType::Data,
        false,
        false,
        false,
        false,
        &NEW_KEY,
        &payload,
    );
    let info = parse_info(&mut bytes, &topology);
    let parsed = parsed_from(&mut bytes, &topology, info);
    let error = conn
        .recv_data(parsed)
        .expect_err("packet encrypted for the future key must be deferred");
    assert_eq!(error, auth_error());
    assert_eq!(
        conn.intermediate_questionable_packages_queue
            .as_ref()
            .map(IntermediatePackets::len),
        Some(1)
    );

    keyed_install_new_key(&mut conn, &NEW_KEY, None);
    conn.replay_intermediate_packets();

    assert!(
        conn.intermediate_questionable_packages_queue.is_none(),
        "replay must clear the intermediate queue"
    );
    let files = conn.get_files();
    assert_eq!(files, vec![b"payload".to_vec()]);
    assert_eq!(
        conn.get_files(),
        Vec::<Vec<u8>>::new(),
        "completed files must be drained exactly once"
    );
}

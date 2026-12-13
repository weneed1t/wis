//! Authentication-before-state matrix with both old/new key boundaries.
//!
//! Every rejected packet must be rejected by the exact authentication error and
//! must leave counters, close state, wait/udp/fback queues, the file splitter,
//! and completed files unchanged.

#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::as_conversions)]
#![allow(clippy::float_cmp)]
#![allow(clippy::indexing_slicing)]
#![allow(clippy::integer_division)]
#![allow(clippy::too_many_arguments)]
#![allow(clippy::unwrap_used)]

use crate::w1types::{IntermediatePackets, MyRole, PackType};

use crate::tests::t5recv_helpers::{
    Corruption, KeySide, NEW_KEY, OLD_KEY, PacketKind, Sequence, apply_corruption_keyed,
    auth_error, build_keyed_packet, key_for_side, keyed_connection, keyed_install_new_key,
    parse_info, parsed_from, payload_for, recv_state_keyed,
};

#[derive(Clone, Copy, Debug)]
enum AuthCase {
    Payload,
    Tag,
    Header,
    WrongKeyOld,
    WrongKeyNew,
}

impl AuthCase {
    fn expected_corruption(self) -> Corruption {
        match self {
            Self::Payload => Corruption::Payload,
            Self::Tag => Corruption::Tag,
            Self::Header => Corruption::Header,
            Self::WrongKeyOld | Self::WrongKeyNew => Corruption::WrongKey,
        }
    }

    fn correct_key(self, fallback: &'static [u8]) -> &'static [u8] {
        match self {
            Self::WrongKeyOld => &OLD_KEY,
            Self::WrongKeyNew => &NEW_KEY,
            _ => fallback,
        }
    }
}

#[test]
fn authentication_failure_matrix_includes_old_and_new_key_sides() {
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
            for side in [KeySide::Below, KeySide::At, KeySide::Above] {
                for case in [
                    AuthCase::Payload,
                    AuthCase::Tag,
                    AuthCase::Header,
                    AuthCase::WrongKeyOld,
                    AuthCase::WrongKeyNew,
                ] {
                    for intermediate in [false, true] {
                        let context = format!(
                            "kind={kind:?} sequence={sequence:?} side={side:?} \
                             corruption={case:?} intermediate={intermediate}"
                        );
                        let mut conn = keyed_connection(MyRole::Initiator, 1000);
                        if intermediate {
                            conn.intermediate_questionable_packages_queue =
                                Some(IntermediatePackets::new(4).unwrap());
                        } else {
                            conn.intermediate_questionable_packages_queue = None;
                        }
                        keyed_install_new_key(&mut conn, &NEW_KEY, Some(4));

                        let (fallback_key, counter) = key_for_side(kind, side);
                        let key = case.correct_key(fallback_key);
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
                        let topology = crate::tests::t5recv_helpers::one_topology();
                        let info = parse_info(&mut bytes, &topology);
                        apply_corruption_keyed(
                            &mut bytes,
                            &topology,
                            counter,
                            key,
                            case.expected_corruption(),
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
                            if intermediate { Some(0) } else { None },
                            "{context}: finished handshake must not defer a rejected packet"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn authenticated_control_packets_are_not_deferred_or_counted_as_failures() {
    let mut conn = keyed_connection(MyRole::Initiator, 1000);
    conn.intermediate_questionable_packages_queue = Some(IntermediatePackets::new(4).unwrap());
    keyed_install_new_key(&mut conn, &NEW_KEY, Some(4));
    let topology = crate::tests::t5recv_helpers::one_topology();

    let payload = payload_for(PacketKind::DataReal);
    let mut bytes = build_keyed_packet(
        2,
        PackType::Data,
        false,
        false,
        false,
        false,
        &OLD_KEY,
        &payload,
    );
    let info = parse_info(&mut bytes, &topology);
    let before_data = conn.frend_ctr_data();
    let outcome = conn
        .recv_data(parsed_from(&mut bytes, &topology, info))
        .expect("old-side authenticated data must be accepted");
    assert!(!outcome.handshake_progressed);
    assert!(
        conn.frend_ctr_data() > before_data,
        "authenticated data must advance the peer data counter"
    );
    assert_eq!(
        conn.intermediate_questionable_packages_queue
            .as_ref()
            .map(IntermediatePackets::len),
        Some(0)
    );
}

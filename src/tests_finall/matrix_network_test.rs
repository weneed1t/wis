//! End-to-end matrix over role, topology, variant count, loss, and deferral.

#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::as_conversions)]
#![allow(clippy::float_cmp)]
#![allow(clippy::indexing_slicing)]
#![allow(clippy::integer_division)]
#![allow(clippy::too_many_arguments)]
#![allow(clippy::unwrap_used)]

use crate::w1types::{MyRole, PackScheme};

use super::matrix_support::{
    ImpairmentProfile, MatrixNet, SchemeSpec, TransferSpec, matrix_param, run_matrix_transfer,
};
use crate::tests::harness_test::test_connection_with_fresh_handshake;
use crate::tests::t5recv_helpers::{
    OLD_KEY, build_packet, file_stream, one_topology, parse_info, parsed_from,
};

const MAX_TICKS: u32 = 120_000;
const MAX_ATTEMPTS: usize = 1_000;

fn fill_file(byte: u8, len: usize) -> Vec<u8> {
    vec![byte; len]
}

fn files_for(seed: u64) -> Vec<Vec<u8>> {
    match seed % 3 {
        0 => vec![fill_file(0x11, 1600)],
        1 => vec![fill_file(0x22, 67), fill_file(0x33, 1600)],
        _ => vec![
            fill_file(0x44, 1),
            fill_file(0x55, 67),
            fill_file(0x66, 1600),
        ],
    }
}

fn seed_for(sender_role: MyRole, kind: SchemeSpec, instability: u32, intermediate: bool) -> u64 {
    let role: u64 = if sender_role.is_initiator() {
        0x11
    } else {
        0x22
    };
    let topology: u64 = match kind.kind {
        super::matrix_support::SchemeKind::OnePack => 0x100,
        super::matrix_support::SchemeKind::GroupPack => 0x200,
    };
    0xA5A5_0000_0000_0000
        ^ role
        ^ topology
        ^ (kind.variant_count as u64).wrapping_mul(0x9E37_79B9)
        ^ (u64::from(instability)).wrapping_mul(0x85EB_CA6B)
        ^ (intermediate as u64).wrapping_mul(0xC2B2_AE35)
}

#[test]
fn nested_transfer_matrix_covers_roles_topologies_variants_loss_and_deferral() {
    for sender_role in [MyRole::Initiator, MyRole::Passive] {
        let topology_cases = [
            SchemeSpec::one_pack(),
            SchemeSpec::group(1),
            SchemeSpec::group(50),
            SchemeSpec::group(100),
            SchemeSpec::group(255),
        ];
        for topology_case in topology_cases {
            let scheme = topology_case.build();
            if let PackScheme::GroupPack(group) = &scheme {
                assert_eq!(group.how_elems_in_me(), topology_case.variant_count);
                assert!(
                    group
                        .get_from_u8(0, crate::w1types::PackTypeGroup::Any)
                        .is_some()
                );
                if topology_case.variant_count >= 50 {
                    assert!(
                        group
                            .get_from_u8(
                                topology_case.variant_count as u8,
                                crate::w1types::PackTypeGroup::Any,
                            )
                            .is_none(),
                        "selector slots above the configured window must stay empty"
                    );
                }
            }
            for instability in [0u32, 10, 50, 80] {
                for intermediate in [false, true] {
                    let seed = seed_for(sender_role, topology_case, instability, intermediate);
                    let files = files_for(seed);
                    let profile = if instability == 0 {
                        ImpairmentProfile::CLEAN
                    } else {
                        ImpairmentProfile::mixed(instability)
                    };
                    let spec = TransferSpec {
                        sender_role,
                        scheme: scheme.clone(),
                        intermediate,
                        profile,
                        files: files.clone(),
                        max_ticks: MAX_TICKS,
                        max_attempts: MAX_ATTEMPTS,
                        instant_feedback: instability >= 50,
                        seed,
                    };
                    let context = format!(
                        "role={sender_role:?} topology={:?} variants={} instability={} \
                         intermediate={}",
                        topology_case.kind, topology_case.variant_count, instability, intermediate
                    );
                    let report = run_matrix_transfer(&spec)
                        .unwrap_or_else(|error| panic!("{context}: {error}"));
                    assert_eq!(report.received, files, "{context}");
                    assert_eq!(report.sender, spec.sender_node(), "{context}");
                    assert_eq!(report.receiver, spec.receiver_node(), "{context}");
                    assert!(
                        report.ticks < spec.max_ticks,
                        "{context}: transfer must finish before the tick budget"
                    );
                    assert!(report.sender_closed, "{context}: sender must close");
                    assert!(report.receiver_closed, "{context}: receiver must close");
                    assert!(!report.intermediate_active_after, "{context}");
                    assert_eq!(
                        report.sender_snapshot.my_data % 2,
                        0,
                        "{context}: outgoing data counters must be even"
                    );
                    assert_eq!(
                        report.sender_snapshot.my_fback % 2,
                        1,
                        "{context}: outgoing fback counters must be odd"
                    );
                    assert_eq!(report.receiver_snapshot.my_data % 2, 0, "{context}");
                    assert_eq!(report.receiver_snapshot.my_fback % 2, 1, "{context}");
                    assert!(report.stats.delivered > 0, "{context}");
                    let max_unstability = report
                        .sender_snapshot
                        .network_unstability
                        .max(report.receiver_snapshot.network_unstability);
                    assert!(
                        report.sender_snapshot.network_latency > 0.0,
                        "{context}: latency estimate must stay positive"
                    );
                    if instability == 0 {
                        assert_eq!(report.stats.dropped, 0, "{context}");
                        assert_eq!(report.stats.corrupted, 0, "{context}");
                        assert_eq!(report.stats.parse_errors, 0, "{context}");
                        assert_eq!(report.stats.auth_rejects, 0, "{context}");
                        assert_eq!(report.stats.semantic_rejects, 0, "{context}");
                        assert_eq!(max_unstability, 0.0, "{context}");
                    } else if instability >= 50 {
                        assert!(
                            max_unstability > 0.0,
                            "{context}: lossy transfer must raise the instability estimate"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn explicit_link_impairment_scenarios_cover_required_classes() {
    let files = vec![fill_file(0x77, 67), fill_file(0x88, 1600)];
    let cases = [
        (
            "duplicate",
            ImpairmentProfile {
                duplicate_percent: 100,
                ..ImpairmentProfile::CLEAN
            },
        ),
        (
            "corrupted",
            ImpairmentProfile {
                corrupt_percent: 50,
                ..ImpairmentProfile::CLEAN
            },
        ),
        (
            "reordering",
            ImpairmentProfile {
                reorder_percent: 100,
                ..ImpairmentProfile::CLEAN
            },
        ),
        (
            "loss-and-duplication",
            ImpairmentProfile {
                loss_percent: 30,
                duplicate_percent: 20,
                ..ImpairmentProfile::CLEAN
            },
        ),
        (
            "reordering-and-duplication",
            ImpairmentProfile {
                duplicate_percent: 20,
                reorder_percent: 100,
                ..ImpairmentProfile::CLEAN
            },
        ),
        (
            "reordering-duplication-loss-and-corruption",
            ImpairmentProfile {
                loss_percent: 30,
                duplicate_percent: 20,
                reorder_percent: 100,
                corrupt_percent: 10,
                long_hold_percent: 5,
            },
        ),
    ];

    for (index, (name, profile)) in cases.into_iter().enumerate() {
        let scheme = SchemeSpec::group(50).build();
        let spec = TransferSpec {
            sender_role: MyRole::Initiator,
            scheme,
            intermediate: true,
            profile,
            files: files.clone(),
            max_ticks: MAX_TICKS,
            max_attempts: MAX_ATTEMPTS,
            instant_feedback: true,
            seed: 0xDEAD_BEEF_0000_0000 ^ index as u64,
        };
        let report =
            run_matrix_transfer(&spec).unwrap_or_else(|error| panic!("scenario {name}: {error}"));
        assert_eq!(report.received, files, "scenario {name}");
        assert!(report.sender_closed, "scenario {name}");
        assert!(report.receiver_closed, "scenario {name}");
        match name {
            "duplicate" => assert!(report.stats.duplicated > 0, "{name}: {:?}", report.stats),
            "corrupted" => {
                assert!(report.stats.corrupted > 0, "{name}: {:?}", report.stats);
                assert!(
                    report.stats.parse_errors
                        + report.stats.auth_rejects
                        + report.stats.semantic_rejects
                        > 0,
                    "{name}: {:?}",
                    report.stats
                );
            },
            "reordering" => assert!(report.stats.reordered > 0, "{name}: {:?}", report.stats),
            "loss-and-duplication" => {
                assert!(report.stats.dropped > 0, "{name}: {:?}", report.stats);
                assert!(report.stats.duplicated > 0, "{name}: {:?}", report.stats);
            },
            "reordering-and-duplication" => {
                assert!(report.stats.reordered > 0, "{name}: {:?}", report.stats);
                assert!(report.stats.duplicated > 0, "{name}: {:?}", report.stats);
            },
            _ => {
                assert!(report.stats.delivered > 0, "{name}: {:?}", report.stats);
            },
        }
    }
}

#[test]
fn resend_attempt_limit_is_terminal_and_reports_the_counter() {
    let scheme = SchemeSpec::one_pack().build();
    let param = matrix_param(&scheme, false, 2, false);
    let mut net = MatrixNet::new(
        scheme,
        &param,
        ImpairmentProfile::loss_only(100),
        0x1234_5678_9ABC_DEF0,
    );

    let mut error_message = None;
    for _ in 0..2_000 {
        match net.pump() {
            Ok(()) => net.advance(),
            Err(error) => {
                error_message = Some(error);
                break;
            },
        }
    }
    let error = error_message.expect("the retry limit must eventually be exceeded");
    assert!(
        error.contains("max_num_attempts_resend_package"),
        "unexpected error: {error}"
    );
    assert!(
        net.a.was_killed,
        "attempt-limit failure must poison the connection"
    );
}

#[test]
fn encrypted_packet_in_wrong_handshake_position_is_terminal() {
    let mut conn = test_connection_with_fresh_handshake(MyRole::Passive, 1000);
    let topology = one_topology();
    let payload = file_stream(b"bad-handshake-order");
    let mut bytes = build_packet(
        0,
        crate::w1types::PackType::Data,
        false,
        false,
        false,
        false,
        &OLD_KEY,
        &payload,
    );
    let info = parse_info(&mut bytes, &topology);
    let error = conn
        .recv_data(parsed_from(&mut bytes, &topology, info))
        .expect_err("a validly encrypted but out-of-order handshake file must be rejected");
    match error {
        crate::w1types::WTypeErr::WorkTimeErr(message) => {
            assert!(
                message.contains("handshake.recv: Recv order error"),
                "{message}"
            );
        },
        other => panic!("unexpected error: {other:?}"),
    }
    assert!(
        conn.was_killed,
        "terminal receive error must poison the connection"
    );
}

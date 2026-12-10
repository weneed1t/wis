//! Contract tests for the shared send/receive types.

#![allow(clippy::unwrap_used)]

use crate::t5connecta::{
    PayloadErr, RecvOutcome, SendKind, SendOutcome, SendResult, WakeDeadline, WakeState,
};
use crate::t5coon_d3_rand::FakeMode;
use crate::tests::harness_test::{TestConn, test_connection_with_fresh_handshake};
use crate::w1types::{MyRole, WTypeErr};

fn fill_gate(gate: &mut [u8]) -> Result<(), WTypeErr> {
    let filler = |out: &mut [u8]| -> Result<(), PayloadErr> {
        if out.len() < 2 {
            return Err(PayloadErr::GateTooShort {
                requested: out.len(),
                available: 2,
            });
        }
        out.fill(7);
        Ok(())
    };

    filler(gate)?;
    Ok(())
}

#[test]
fn fake_mode_public_contract_covers_all_variants() {
    let modes = [FakeMode::Random, FakeMode::Real, FakeMode::Fake];
    assert_eq!(modes.len(), 3);
    assert_eq!(FakeMode::from_is_fake(false), FakeMode::Real);
    assert_eq!(FakeMode::from_is_fake(true), FakeMode::Fake);
    assert_eq!(FakeMode::Real.forced_is_fake(), Some(false));
    assert_eq!(FakeMode::Fake.forced_is_fake(), Some(true));
    assert_eq!(FakeMode::Random.forced_is_fake(), None);
    assert!(!FakeMode::Real.allows_empty_fback());
    assert!(FakeMode::Fake.allows_empty_fback());
    assert!(!FakeMode::Random.allows_empty_fback());
}

#[allow(dead_code)]
fn assert_send_signatures(connection: &mut TestConn) -> Result<(), WTypeErr> {
    let _data: SendResult =
        connection.send_data(FakeMode::Random, |_out: &[u8]| Ok::<(), String>(()), 0.0)?;
    let _fback: SendResult =
        connection.send_fback(FakeMode::Random, |_out: &[u8]| Ok::<(), String>(()), 0.0)?;
    let _resending: SendResult =
        connection.send_resending(|_out: &[u8]| Ok::<(), String>(()), 0.0)?;
    Ok(())
}

#[test]
fn payload_error_can_be_used_with_question_mark() {
    let mut gate = [0u8; 2];
    assert!(fill_gate(&mut gate).is_ok());
    assert_eq!(gate, [7, 7]);

    let mut too_short = [0u8; 1];
    let error = fill_gate(&mut too_short).unwrap_err();
    assert!(matches!(
        error,
        WTypeErr::LenSizeErr(message) if message.contains("gate too short")
    ));
}

#[test]
fn payload_error_keeps_reason_and_category() {
    let gate_error: WTypeErr = PayloadErr::GateTooLong {
        requested: 10,
        available: 4,
    }
    .into();
    assert!(matches!(
        gate_error,
        WTypeErr::LenSizeErr(message)
            if message.contains("requested 10") && message.contains("available 4")
    ));

    let source_error: WTypeErr = PayloadErr::WrongSourceKind {
        expected: "data",
        actual: "fback",
    }
    .into();
    assert!(matches!(
        source_error,
        WTypeErr::CompileFieldsErr(message)
            if message.contains("expected data") && message.contains("got fback")
    ));

    let no_data: WTypeErr = PayloadErr::NoData.into();
    assert!(matches!(
        no_data,
        WTypeErr::WorkTimeErr(message) if message.contains("no payload data")
    ));
}

#[test]
fn sent_packet_rejects_out_of_range_length_without_panicking() {
    let conn = test_connection_with_fresh_handshake(MyRole::Initiator, 1001);
    let len = conn.non_alloc_buf.len();

    assert_eq!(conn.sent_packet(0).unwrap().len(), 0);
    assert_eq!(conn.sent_packet(len).unwrap().len(), len);

    let too_long = len.checked_add(1).unwrap();
    let error = conn.sent_packet(too_long).unwrap_err();
    assert_eq!(
        error,
        WTypeErr::LenSizeErr(format!(
            "sent_len {too_long} exceeds non_alloc_buf length {len}"
        ))
    );
}

#[test]
fn send_result_classifies_nothing_fake_and_real() {
    let base = SendOutcome {
        sent_len: 7,
        is_fake: false,
        sent_kind: SendKind::Data,
        reported_next_resend_at: Some(1.5),
    };

    let nothing = SendResult::Nothing;
    assert!(nothing.is_nothing());
    assert!(!nothing.is_sent());
    assert!(!nothing.is_fake());
    assert!(nothing.outcome().is_none());
    assert!(nothing.into_outcome().is_none());

    let real = SendResult::from_outcome(base.clone());
    assert!(matches!(real, SendResult::RealSent(_)));
    assert!(real.is_sent());
    assert!(!real.is_fake());
    assert_eq!(real.outcome().map(|outcome| outcome.sent_len), Some(7));
    assert_eq!(
        real.into_outcome().map(|outcome| outcome.sent_kind),
        Some(SendKind::Data)
    );

    let fake = SendResult::from_outcome(SendOutcome {
        is_fake: true,
        ..base
    });
    assert!(matches!(fake, SendResult::FakeSent(_)));
    assert!(fake.is_sent());
    assert!(fake.is_fake());

    assert_eq!(SendResult::from_option(None), SendResult::Nothing);
    assert!(matches!(
        SendResult::from_option(Some(SendOutcome {
            is_fake: true,
            ..SendOutcome {
                sent_len: 0,
                is_fake: false,
                sent_kind: SendKind::Fback,
                reported_next_resend_at: None,
            }
        })),
        SendResult::FakeSent(_)
    ));
}

#[test]
fn send_outcome_exposes_public_fields() {
    let outcome = SendOutcome {
        sent_len: 42,
        is_fake: false,
        sent_kind: SendKind::Resending,
        reported_next_resend_at: Some(12.5),
    };

    assert_eq!(outcome.sent_len, 42);
    assert!(!outcome.is_fake);
    assert_eq!(outcome.sent_kind, SendKind::Resending);
    assert_eq!(outcome.reported_next_resend_at, Some(12.5));
}

#[test]
fn recv_outcome_defaults_to_no_work_and_reports_flags() {
    let mut outcome = RecvOutcome {
        handshake_progressed: true,
        ..RecvOutcome::default()
    };
    assert!(outcome.handshake_progressed);
    assert!(!outcome.fback_processed);
    assert!(!outcome.missing_packet_detected);

    outcome.fback_processed = true;
    outcome.missing_packet_detected = true;

    assert!(outcome.fback_processed);
    assert!(outcome.missing_packet_detected);
}

#[test]
fn wake_deadline_and_state_are_the_single_scheduling_contract() {
    assert!(WakeDeadline::None.is_none());
    assert!(!WakeDeadline::None.is_overdue());
    assert_eq!(WakeDeadline::None.is_some(), f32::INFINITY);

    assert!(!WakeDeadline::Some(1.5).is_none());
    assert!(!WakeDeadline::Some(1.5).is_overdue());
    assert_eq!(WakeDeadline::Some(1.5).is_some(), 1.5);

    assert!(!WakeDeadline::Overdue.is_none());
    assert!(WakeDeadline::Overdue.is_overdue());
    assert_eq!(WakeDeadline::Overdue.is_some(), 0.0);

    let states = [
        WakeState {
            fback: WakeDeadline::None,
            resend: WakeDeadline::None,
            close: WakeDeadline::None,
            send: false,
        },
        WakeState {
            fback: WakeDeadline::Overdue,
            resend: WakeDeadline::None,
            close: WakeDeadline::None,
            send: false,
        },
        WakeState {
            fback: WakeDeadline::None,
            resend: WakeDeadline::Some(0.0),
            close: WakeDeadline::None,
            send: false,
        },
        WakeState {
            fback: WakeDeadline::None,
            resend: WakeDeadline::None,
            close: WakeDeadline::Some(0.0),
            send: false,
        },
        WakeState {
            fback: WakeDeadline::None,
            resend: WakeDeadline::None,
            close: WakeDeadline::None,
            send: true,
        },
    ];
    assert!(!states[0].has_work());
    assert!(states[1].has_work());
    assert!(states[2].has_work());
    assert!(states[3].has_work());
    assert!(states[4].has_work());

    for fback in [
        WakeDeadline::None,
        WakeDeadline::Some(0.0),
        WakeDeadline::Overdue,
    ] {
        for resend in [
            WakeDeadline::None,
            WakeDeadline::Some(2.0),
            WakeDeadline::Overdue,
        ] {
            for close in [
                WakeDeadline::None,
                WakeDeadline::Some(4.0),
                WakeDeadline::Overdue,
            ] {
                for send in [false, true] {
                    let state = WakeState {
                        fback,
                        resend,
                        close,
                        send,
                    };
                    let expected =
                        send || !fback.is_none() || !resend.is_none() || !close.is_none();
                    assert_eq!(state.has_work(), expected);
                }
            }
        }
    }
}

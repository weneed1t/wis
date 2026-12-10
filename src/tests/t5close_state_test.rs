//! Pure `CloseState` validation and transition tests.

#![allow(clippy::float_cmp)]

use crate::t5close_state::{CloseState, FinalClose, LocalClose, PeerClose};

const NOW: f32 = 10.0;
const INIT: u64 = 10;
const ACK: u64 = 11;
const LAST: u64 = 12;

#[derive(Clone, Copy, Debug)]
struct Snapshots {
    init: Option<u64>,
    ack: Option<u64>,
    last: Option<u64>,
    same: bool,
}

const SNAPSHOTS: [Snapshots; 14] = [
    Snapshots {
        init: None,
        ack: None,
        last: None,
        same: false,
    },
    Snapshots {
        init: Some(INIT),
        ack: None,
        last: None,
        same: false,
    },
    Snapshots {
        init: Some(INIT),
        ack: Some(INIT),
        last: None,
        same: false,
    },
    Snapshots {
        init: Some(INIT),
        ack: Some(ACK),
        last: None,
        same: false,
    },
    Snapshots {
        init: Some(INIT),
        ack: Some(LAST),
        last: None,
        same: false,
    },
    Snapshots {
        init: None,
        ack: Some(ACK),
        last: None,
        same: false,
    },
    Snapshots {
        init: None,
        ack: None,
        last: Some(LAST),
        same: false,
    },
    Snapshots {
        init: Some(INIT),
        ack: None,
        last: Some(LAST),
        same: false,
    },
    Snapshots {
        init: Some(INIT),
        ack: Some(ACK),
        last: Some(LAST),
        same: false,
    },
    Snapshots {
        init: Some(INIT),
        ack: Some(ACK),
        last: Some(ACK),
        same: false,
    },
    Snapshots {
        init: Some(INIT),
        ack: Some(ACK),
        last: Some(ACK),
        same: true,
    },
    Snapshots {
        init: Some(INIT),
        ack: Some(LAST),
        last: Some(ACK),
        same: false,
    },
    Snapshots {
        init: Some(INIT),
        ack: Some(LAST),
        last: Some(LAST),
        same: false,
    },
    Snapshots {
        init: Some(INIT),
        ack: Some(INIT),
        last: Some(LAST),
        same: false,
    },
];

fn final_is_closed(final_phase: FinalClose) -> bool {
    matches!(
        final_phase,
        FinalClose::Sent
            | FinalClose::Received
            | FinalClose::SentAndReceived
            | FinalClose::TimedOut
            | FinalClose::Aborted
    )
}

fn final_is_received(final_phase: FinalClose) -> bool {
    matches!(
        final_phase,
        FinalClose::Received | FinalClose::SentAndReceived
    )
}

fn local_sent_ctr(local: LocalClose) -> Option<u64> {
    match local {
        LocalClose::Sent { ctr } => Some(ctr),
        LocalClose::Open | LocalClose::Requested => None,
    }
}

fn peer_ctr(peer: PeerClose) -> Option<u64> {
    match peer {
        PeerClose::Killed { ctr, .. } => Some(ctr),
        PeerClose::Open => None,
    }
}

fn expected_valid(
    local: LocalClose,
    peer: PeerClose,
    final_phase: FinalClose,
    snapshots: Snapshots,
    linger_until: Option<f32>,
) -> bool {
    let closed = final_is_closed(final_phase);
    let final_pending = matches!(final_phase, FinalClose::Pending);
    let final_sent = matches!(final_phase, FinalClose::Sent | FinalClose::SentAndReceived);
    let peer_killed = matches!(peer, PeerClose::Killed { .. });
    let ack_pending = matches!(
        peer,
        PeerClose::Killed {
            ack_pending: true,
            ..
        }
    );
    let local_sent = matches!(local, LocalClose::Sent { .. });

    if local_sent != snapshots.init.is_some() {
        return false;
    }
    if let Some(ack) = snapshots.ack {
        let Some(init) = snapshots.init else {
            return false;
        };
        if !local_sent || ack <= init {
            return false;
        }
    }
    if let Some(last) = snapshots.last {
        let Some(init) = snapshots.init else {
            return false;
        };
        let Some(ack) = snapshots.ack else {
            return false;
        };
        if !local_sent || last <= init {
            return false;
        }
        if snapshots.same {
            if last != ack {
                return false;
            }
        } else if last <= ack {
            return false;
        }
    }
    if snapshots.same && (snapshots.ack.is_none() || snapshots.last.is_none()) {
        return false;
    }
    if final_is_received(final_phase) && snapshots.last.is_none() {
        return false;
    }
    if snapshots.last.is_some() && !final_is_received(final_phase) {
        return false;
    }
    if closed && (final_pending || ack_pending || linger_until.is_some()) {
        return false;
    }
    if linger_until.is_some() && (!local_sent || closed) {
        return false;
    }
    if (final_pending || final_sent) && !peer_killed {
        return false;
    }
    if matches!(final_phase, FinalClose::TimedOut) && !local_sent {
        return false;
    }
    if let Some(deadline) = linger_until
        && !deadline.is_finite()
    {
        return false;
    }
    true
}

#[test]
fn close_state_validation_matrix() {
    for local in [
        LocalClose::Open,
        LocalClose::Requested,
        LocalClose::Sent { ctr: 0 },
        LocalClose::Sent { ctr: 2 },
    ] {
        for peer in [
            PeerClose::Open,
            PeerClose::Killed {
                ctr: 0,
                ack_pending: false,
            },
            PeerClose::Killed {
                ctr: 2,
                ack_pending: true,
            },
        ] {
            for final_phase in [
                FinalClose::None,
                FinalClose::Pending,
                FinalClose::Sent,
                FinalClose::Received,
                FinalClose::SentAndReceived,
                FinalClose::TimedOut,
                FinalClose::Aborted,
            ] {
                for snapshots in SNAPSHOTS {
                    for linger_until in [None, Some(NOW)] {
                        let state = CloseState::from_parts(
                            local,
                            peer,
                            final_phase,
                            snapshots.init,
                            snapshots.ack,
                            snapshots.last,
                            snapshots.same,
                            linger_until,
                        );
                        let context = format!(
                            "local={local:?} peer={peer:?} final={final_phase:?} \
                             snapshots={snapshots:?} linger={linger_until:?}"
                        );
                        let expected =
                            expected_valid(local, peer, final_phase, snapshots, linger_until);
                        assert_eq!(
                            state.validate().is_ok(),
                            expected,
                            "validation mismatch: {context}; state={state:?}; error={:?}",
                            state.validate()
                        );

                        let peer_killed = matches!(peer, PeerClose::Killed { .. });
                        let ack_pending = matches!(
                            peer,
                            PeerClose::Killed {
                                ack_pending: true,
                                ..
                            }
                        );
                        assert_eq!(
                            state.local_close_requested(),
                            !matches!(local, LocalClose::Open),
                            "local requested: {context}"
                        );
                        assert_eq!(
                            state.close_request_sent_ctr(),
                            local_sent_ctr(local),
                            "local sent ctr: {context}"
                        );
                        assert_eq!(
                            state.kill_sent_frend_fback(),
                            snapshots.init,
                            "init snapshot: {context}"
                        );
                        assert_eq!(
                            state.kill_ack_frend_fback(),
                            snapshots.ack,
                            "ack snapshot: {context}"
                        );
                        assert_eq!(
                            state.last_frend_fback(),
                            snapshots.last,
                            "last snapshot: {context}"
                        );
                        assert_eq!(
                            state.kill_ack_and_last_same_fback(),
                            snapshots.same,
                            "same-packet flag: {context}"
                        );
                        assert_eq!(
                            state.peer_kill_received(),
                            peer_killed,
                            "peer killed: {context}"
                        );
                        assert_eq!(
                            state.close_request_counter(),
                            peer_ctr(peer),
                            "peer ctr: {context}"
                        );
                        assert_eq!(
                            state.close_ack_pending(),
                            ack_pending,
                            "ack pending: {context}"
                        );
                        assert_eq!(
                            state.close_request_acknowledged(),
                            snapshots.ack.is_some(),
                            "acknowledged: {context}"
                        );
                        assert_eq!(
                            state.final_close_pending(),
                            matches!(final_phase, FinalClose::Pending),
                            "final pending: {context}"
                        );
                        assert_eq!(
                            state.final_close_sent(),
                            matches!(final_phase, FinalClose::Sent | FinalClose::SentAndReceived),
                            "final sent: {context}"
                        );
                        assert_eq!(
                            state.final_close_received(),
                            final_is_received(final_phase),
                            "final received: {context}"
                        );
                        assert_eq!(
                            state.is_closed(),
                            final_is_closed(final_phase),
                            "closed: {context}"
                        );
                        assert_eq!(state.linger_until(), linger_until, "linger: {context}");
                    }
                }
            }
        }
    }
}

#[test]
fn local_request_lifecycle_is_idempotent() {
    let mut state = CloseState::default();
    assert!(!state.local_close_requested());
    assert!(!state.close_request_needed());

    state.request_local();
    state.request_local();
    assert!(state.local_close_requested());
    assert_eq!(state.close_request_sent_ctr(), None);
    assert_eq!(state.kill_sent_frend_fback(), None);
    assert!(state.close_request_needed());
    assert!(state.validate().is_ok());

    state.mark_local_request_sent(4, INIT);
    state.mark_local_request_sent(6, INIT + 5);
    assert_eq!(state.close_request_sent_ctr(), Some(4));
    assert_eq!(state.kill_sent_frend_fback(), Some(INIT));
    assert!(!state.close_request_needed());
    assert!(state.validate().is_ok());
}

#[test]
fn peer_kill_keeps_first_counter_and_rearms_ack() {
    let mut state = CloseState::default();
    state.note_peer_kill(2);
    assert!(state.peer_kill_received());
    assert_eq!(state.close_request_counter(), Some(2));
    assert!(state.close_ack_pending());

    state.clear_ack_pending();
    assert!(!state.close_ack_pending());

    state.note_peer_kill(4);
    assert_eq!(state.close_request_counter(), Some(2));
    assert!(state.close_ack_pending());
    assert!(state.validate().is_ok());
}

#[test]
fn peer_kill_after_close_records_fact_without_arming_ack() {
    let mut state = CloseState::from_parts(
        LocalClose::Sent { ctr: 0 },
        PeerClose::Open,
        FinalClose::Sent,
        Some(INIT),
        None,
        None,
        false,
        None,
    );
    assert!(state.is_closed());

    state.note_peer_kill(2);
    assert!(state.peer_kill_received());
    assert_eq!(state.close_request_counter(), Some(2));
    assert!(!state.close_ack_pending());
    assert!(
        state.validate().is_ok(),
        "invalid state after terminal peer KILL: {state:?}"
    );
}

#[test]
fn final_pending_requires_peer_kill() {
    let mut without_peer = CloseState::default();
    without_peer.mark_final_pending();
    assert!(!without_peer.final_close_pending());
    assert!(without_peer.validate().is_ok());

    let mut with_peer = CloseState::default();
    with_peer.note_peer_kill(2);
    with_peer.mark_final_pending();
    assert!(with_peer.final_close_pending());
    assert!(with_peer.validate().is_ok());
}

#[test]
fn kill_ack_boundary_and_ordering_matrix() {
    for current in [INIT, INIT + 1, INIT + 2] {
        for ctr in [INIT, INIT + 1, INIT + 2, INIT + 3] {
            let mut state = CloseState::from_parts(
                LocalClose::Sent { ctr: 0 },
                PeerClose::Open,
                FinalClose::None,
                Some(INIT),
                None,
                None,
                false,
                None,
            );
            let result = state.note_fback_kill(ctr, current);
            let expected = ctr > INIT && ctr > current;
            assert_eq!(
                result.is_ok(),
                expected,
                "kill ack ctr={ctr} current={current} result={result:?}"
            );
            assert_eq!(
                state.kill_ack_frend_fback(),
                expected.then_some(ctr),
                "kill ack snapshot ctr={ctr} current={current}"
            );
            assert_eq!(
                state.close_request_acknowledged(),
                expected,
                "acknowledged ctr={ctr} current={current}"
            );
            assert!(
                state.validate().is_ok(),
                "invalid state ctr={ctr} current={current}: {state:?}"
            );
        }
    }
}

#[test]
fn kill_ack_requires_sent_local_close_request() {
    let mut state = CloseState::default();
    assert_eq!(
        state.note_fback_kill(ACK, INIT),
        Err("KILL fback without a sent local close request")
    );
    assert!(state.validate().is_ok());

    let mut requested = CloseState::default();
    requested.request_local();
    assert_eq!(
        requested.note_fback_kill(ACK, INIT),
        Err("KILL fback without a sent local close request")
    );
    assert!(requested.validate().is_ok());
}

#[test]
fn last_fback_requires_kill_ack_unless_same_packet() {
    let mut no_ack = CloseState::from_parts(
        LocalClose::Sent { ctr: 0 },
        PeerClose::Open,
        FinalClose::None,
        Some(INIT),
        None,
        None,
        false,
        None,
    );
    assert_eq!(
        no_ack.note_fback_last(LAST, INIT),
        Err("LAST fback before the KILL acknowledgment")
    );
    assert!(no_ack.validate().is_ok());

    let mut with_ack = CloseState::from_parts(
        LocalClose::Sent { ctr: 0 },
        PeerClose::Open,
        FinalClose::None,
        Some(INIT),
        Some(ACK),
        None,
        false,
        None,
    );
    assert_eq!(
        with_ack.note_fback_last(ACK, ACK),
        Err("LAST fback counter is not newer than frend_fback")
    );
    assert_eq!(
        with_ack.note_fback_last(ACK, ACK - 1),
        Err("LAST fback counter does not advance the KILL acknowledgment")
    );
    assert!(with_ack.note_fback_last(LAST, ACK).is_ok());
    assert!(with_ack.final_close_received());
    assert_eq!(with_ack.last_frend_fback(), Some(LAST));
    assert!(!with_ack.kill_ack_and_last_same_fback());
    assert!(with_ack.validate().is_ok());
}

#[test]
fn combined_kill_and_last_sets_equal_snapshots() {
    let mut state = CloseState::from_parts(
        LocalClose::Sent { ctr: 0 },
        PeerClose::Open,
        FinalClose::None,
        Some(INIT),
        None,
        None,
        false,
        None,
    );
    assert!(state.note_fback_kill_and_last(LAST, INIT).is_ok());
    assert!(state.final_close_received());
    assert_eq!(state.kill_ack_frend_fback(), Some(LAST));
    assert_eq!(state.last_frend_fback(), Some(LAST));
    assert!(state.kill_ack_and_last_same_fback());
    assert!(state.validate().is_ok());
}

#[test]
fn combined_kill_and_last_after_ack_keeps_strict_order() {
    let mut state = CloseState::from_parts(
        LocalClose::Sent { ctr: 0 },
        PeerClose::Open,
        FinalClose::None,
        Some(INIT),
        Some(ACK),
        None,
        false,
        None,
    );
    assert!(state.note_fback_kill_and_last(LAST, ACK).is_ok());
    assert_eq!(state.kill_ack_frend_fback(), Some(ACK));
    assert_eq!(state.last_frend_fback(), Some(LAST));
    assert!(!state.kill_ack_and_last_same_fback());
    assert!(state.validate().is_ok());
}

#[test]
fn last_counter_boundary_and_ordering_matrix() {
    for current in [INIT, ACK, LAST] {
        for ctr in [INIT, ACK, LAST, LAST + 1] {
            let mut state = CloseState::from_parts(
                LocalClose::Sent { ctr: 0 },
                PeerClose::Open,
                FinalClose::None,
                Some(INIT),
                Some(ACK),
                None,
                false,
                None,
            );
            let result = state.note_fback_last(ctr, current);
            let expected = ctr > INIT && ctr > current && ctr > ACK;
            assert_eq!(
                result.is_ok(),
                expected,
                "last ctr={ctr} current={current} result={result:?}"
            );
            assert_eq!(
                state.last_frend_fback(),
                expected.then_some(ctr),
                "last snapshot ctr={ctr} current={current}"
            );
            assert!(
                state.validate().is_ok(),
                "invalid state ctr={ctr} current={current}: {state:?}"
            );
        }
    }
}

#[test]
fn final_sent_closes_and_clears_pending_work() {
    for ack_pending in [false, true] {
        let mut state = CloseState::from_parts(
            LocalClose::Sent { ctr: 0 },
            PeerClose::Killed {
                ctr: 2,
                ack_pending,
            },
            FinalClose::Pending,
            Some(INIT),
            Some(ACK),
            None,
            false,
            Some(NOW),
        );
        state.note_final_sent();

        let context = format!("ack_pending={ack_pending}");
        assert!(state.final_close_sent(), "sent: {context}");
        assert!(!state.final_close_pending(), "pending: {context}");
        assert!(!state.close_ack_pending(), "ack: {context}");
        assert_eq!(state.linger_until(), None, "linger: {context}");
        assert!(state.is_closed(), "closed: {context}");
        assert!(
            state.validate().is_ok(),
            "validation: {context}; state={state:?}"
        );
    }
}

#[test]
fn final_received_matrix_closes_and_clears_pending_work() {
    for final_phase in [
        FinalClose::None,
        FinalClose::Pending,
        FinalClose::Sent,
        FinalClose::TimedOut,
    ] {
        for ack_pending in [false, true] {
            if final_is_closed(final_phase) && ack_pending {
                continue;
            }
            let linger_until = if matches!(final_phase, FinalClose::None | FinalClose::Pending) {
                Some(NOW)
            } else {
                None
            };
            let mut state = CloseState::from_parts(
                LocalClose::Sent { ctr: 0 },
                PeerClose::Killed {
                    ctr: 2,
                    ack_pending,
                },
                final_phase,
                Some(INIT),
                Some(ACK),
                None,
                false,
                linger_until,
            );
            let context = format!("final={final_phase:?} ack_pending={ack_pending}");
            assert!(state.validate().is_ok(), "precondition: {context}");

            assert!(state.note_fback_last(LAST, ACK).is_ok());
            let expected_sent =
                matches!(final_phase, FinalClose::Sent | FinalClose::SentAndReceived);
            assert!(state.final_close_received(), "received: {context}");
            assert_eq!(state.final_close_sent(), expected_sent, "sent: {context}");
            assert!(!state.final_close_pending(), "pending: {context}");
            assert!(!state.close_ack_pending(), "ack: {context}");
            assert_eq!(state.linger_until(), None, "linger: {context}");
            assert!(state.is_closed(), "closed: {context}");
            assert_eq!(state.last_frend_fback(), Some(LAST));
            assert!(
                state.validate().is_ok(),
                "validation: {context}; state={state:?}"
            );
        }
    }
}

#[test]
fn timeout_closes_and_clears_pending_work() {
    for local in [LocalClose::Sent { ctr: 0 }, LocalClose::Sent { ctr: 2 }] {
        for peer in [
            PeerClose::Open,
            PeerClose::Killed {
                ctr: 0,
                ack_pending: false,
            },
            PeerClose::Killed {
                ctr: 2,
                ack_pending: true,
            },
        ] {
            for final_phase in [FinalClose::None, FinalClose::Pending] {
                for linger_until in [None, Some(NOW)] {
                    if matches!(final_phase, FinalClose::Pending) && matches!(peer, PeerClose::Open)
                    {
                        continue;
                    }
                    let mut state = CloseState::from_parts(
                        local,
                        peer,
                        final_phase,
                        Some(INIT),
                        None,
                        None,
                        false,
                        linger_until,
                    );
                    let context = format!(
                        "local={local:?} peer={peer:?} final={final_phase:?} \
                         linger={linger_until:?}"
                    );
                    assert!(state.validate().is_ok(), "precondition: {context}");

                    state.note_timed_out();
                    assert!(state.is_closed(), "closed: {context}");
                    assert!(!state.final_close_pending(), "pending: {context}");
                    assert!(!state.close_ack_pending(), "ack: {context}");
                    assert_eq!(state.linger_until(), None, "linger: {context}");
                    assert!(
                        state.validate().is_ok(),
                        "validation: {context}; state={state:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn abort_is_terminal_and_clears_pending_work() {
    let mut open = CloseState::default();
    open.abort();
    assert!(open.is_closed());
    assert!(!open.final_close_received());
    assert!(open.validate().is_ok());

    let mut with_ack = CloseState::from_parts(
        LocalClose::Sent { ctr: 0 },
        PeerClose::Killed {
            ctr: 2,
            ack_pending: true,
        },
        FinalClose::None,
        Some(INIT),
        Some(ACK),
        None,
        false,
        Some(NOW),
    );
    assert!(with_ack.validate().is_ok());
    with_ack.abort();
    assert!(with_ack.is_closed());
    assert!(!with_ack.close_ack_pending());
    assert_eq!(with_ack.linger_until(), None);
    assert_eq!(with_ack.kill_ack_frend_fback(), Some(ACK));
    assert_eq!(
        with_ack.note_fback_kill(LAST, ACK),
        Err("KILL fback after the close protocol was aborted")
    );
    assert_eq!(
        with_ack.note_fback_last(LAST, ACK),
        Err("LAST fback after the close protocol was aborted")
    );
    assert!(with_ack.validate().is_ok());
}

#[test]
fn outbound_flags_follow_local_and_final_phases() {
    for local in [
        LocalClose::Open,
        LocalClose::Requested,
        LocalClose::Sent { ctr: 0 },
        LocalClose::Sent { ctr: 2 },
    ] {
        for pack_ctr in [0u64, 2, 4] {
            let init = matches!(local, LocalClose::Sent { .. }).then_some(INIT);
            let state = CloseState::from_parts(
                local,
                PeerClose::Open,
                FinalClose::None,
                init,
                None,
                None,
                false,
                None,
            );
            let expected = match local {
                LocalClose::Open => false,
                LocalClose::Requested => true,
                LocalClose::Sent { ctr } => ctr == pack_ctr,
            };
            assert_eq!(
                state.outbound_data_kill(pack_ctr),
                expected,
                "data kill local={local:?} pack_ctr={pack_ctr}"
            );
        }
    }

    for ack_pending in [false, true] {
        for final_phase in [
            FinalClose::None,
            FinalClose::Pending,
            FinalClose::Sent,
            FinalClose::Received,
        ] {
            let last = final_is_received(final_phase).then_some(LAST);
            let ack = final_is_received(final_phase).then_some(ACK);
            let state = CloseState::from_parts(
                LocalClose::Sent { ctr: 0 },
                PeerClose::Killed {
                    ctr: 2,
                    ack_pending,
                },
                final_phase,
                Some(INIT),
                ack,
                last,
                false,
                None,
            );
            let final_pending = matches!(final_phase, FinalClose::Pending);
            assert_eq!(
                state.outbound_fback_kill(),
                ack_pending || final_pending,
                "fback kill ack={ack_pending} final={final_phase:?}"
            );
            assert_eq!(
                state.outbound_last(),
                final_pending,
                "last ack={ack_pending} final={final_phase:?}"
            );
        }
    }
}

#[test]
fn legal_transition_sequences_keep_valid_state() {
    for local_close in [false, true] {
        for peer_close in [false, true] {
            for ack in [false, true] {
                for final_action in [0u8, 1, 2, 3] {
                    let mut state = CloseState::default();
                    let mut current = INIT;
                    if local_close {
                        state.request_local();
                        state.mark_local_request_sent(0, INIT);
                    }
                    if peer_close {
                        state.note_peer_kill(2);
                    }
                    if ack && local_close {
                        assert!(state.note_fback_kill(ACK, current).is_ok());
                        current = ACK;
                    }
                    if local_close {
                        state.arm_linger(NOW);
                    }
                    match final_action {
                        0 => {},
                        1 => {
                            if local_close && ack {
                                assert!(state.note_fback_last(LAST, current).is_ok());
                            } else {
                                assert!(state.note_fback_last(LAST, current).is_err());
                            }
                        },
                        2 => {
                            if local_close {
                                assert!(state.note_fback_kill_and_last(LAST, current).is_ok());
                            } else {
                                assert!(state.note_fback_kill_and_last(LAST, current).is_err());
                            }
                        },
                        3 => state.note_timed_out(),
                        _ => {},
                    }
                    let context = format!(
                        "local_close={local_close} peer_close={peer_close} ack={ack} \
                         final_action={final_action}"
                    );
                    assert!(
                        state.validate().is_ok(),
                        "validation: {context}; state={state:?}; error={:?}",
                        state.validate()
                    );
                }
            }
        }
    }
}

#[test]
fn snapshot_dependencies_are_rejected() {
    let cases = [
        ("ack without init", None, Some(ACK), None, false),
        ("last without init", None, None, Some(LAST), false),
        ("last without ack", Some(INIT), None, Some(LAST), false),
        ("same flag without snapshots", None, None, None, true),
    ];
    for (name, init, ack, last, same) in cases {
        let final_phase = if last.is_some() {
            FinalClose::Received
        } else {
            FinalClose::None
        };
        let state = CloseState::from_parts(
            LocalClose::Sent { ctr: 0 },
            PeerClose::Open,
            final_phase,
            init,
            ack,
            last,
            same,
            None,
        );
        assert!(
            state.validate().is_err(),
            "invalid snapshot dependency was accepted: {name}; state={state:?}"
        );
    }
}

#[test]
fn snapshot_counter_ordering_is_enforced() {
    let cases = [
        (
            "ack equals init",
            Some(INIT),
            Some(INIT),
            None,
            false,
            false,
        ),
        (
            "last equals ack without same flag",
            Some(INIT),
            Some(ACK),
            Some(ACK),
            false,
            false,
        ),
        (
            "last equals ack with same flag",
            Some(INIT),
            Some(ACK),
            Some(ACK),
            true,
            true,
        ),
        (
            "last before init",
            Some(INIT),
            Some(ACK),
            Some(INIT),
            false,
            false,
        ),
        (
            "last before ack",
            Some(INIT),
            Some(LAST),
            Some(ACK),
            false,
            false,
        ),
        (
            "strict order",
            Some(INIT),
            Some(ACK),
            Some(LAST),
            false,
            true,
        ),
    ];
    for (name, init, ack, last, same, expected) in cases {
        let final_phase = if last.is_some() {
            FinalClose::Received
        } else {
            FinalClose::None
        };
        let state = CloseState::from_parts(
            LocalClose::Sent { ctr: 0 },
            PeerClose::Open,
            final_phase,
            init,
            ack,
            last,
            same,
            None,
        );
        assert_eq!(
            state.validate().is_ok(),
            expected,
            "snapshot ordering mismatch: {name}; state={state:?}; error={:?}",
            state.validate()
        );
    }
}

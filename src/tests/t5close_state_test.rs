//! Unit tests for the KILL/LAST close state machine.
//!
//! The state machine stores only packet counters, acknowledgements, role decisions,
//! and the terminal fback window. All packet sending and queue handling lives in the
//! connection layer.

use crate::t5close_state::CloseState;
use crate::w1types::MyRole;

fn controller() -> CloseState {
    let mut state = CloseState::default();
    state.request_local(MyRole::Initiator);
    state.mark_local_kill_sent(0);
    state
}

fn responder() -> CloseState {
    let mut state = CloseState::default();
    state.note_peer_kill(0, MyRole::Passive);
    state
}

#[test]
fn controller_waits_for_peer_last_and_never_sends_last() {
    let mut state = controller();
    state.note_peer_kill(2, MyRole::Initiator);

    assert!(state.local_close_requested());
    assert_eq!(state.local_kill_ctr(), Some(0));
    assert!(state.peer_kill_received());
    assert_eq!(state.peer_kill_ctr(), Some(2));
    assert!(!state.peer_kill_accepted());
    assert!(!state.close_last_needed());
    assert!(state.validate().is_ok());

    state.note_peer_last_seen(4);
    assert!(!state.is_closed(), "LAST must wait for earlier data");
    state.note_peer_last(30.0);

    assert_eq!(state.peer_last_ctr(), Some(4));
    assert!(state.is_closed());
    assert!(state.is_hard_closed());
    assert_eq!(state.terminal_ack_until(), Some(30.0));
    assert!(!state.local_last_sent());
    assert!(state.validate().is_ok());
}

#[test]
fn responder_sends_last_after_kill_and_waits_for_ack() {
    let mut state = responder();

    assert!(state.peer_kill_received());
    assert!(state.peer_kill_accepted());
    assert!(state.close_last_needed());
    assert!(!state.local_last_sent());
    assert!(!state.is_closed());

    state.mark_local_last_sent(2);
    assert_eq!(state.local_last_ctr(), Some(2));
    assert!(state.is_hard_closed());
    assert!(
        !state.is_closed(),
        "responder waits for LAST acknowledgment"
    );

    state.note_local_last_acked(30.0);
    assert!(state.local_last_acked());
    assert!(state.is_closed());
    assert!(state.validate().is_ok());
}

#[test]
fn simultaneous_close_passive_demotes_its_kill_but_keeps_it_reliable() {
    let mut state = CloseState::default();
    state.request_local(MyRole::Passive);
    state.mark_local_kill_sent(0);
    state.note_peer_kill(2, MyRole::Passive);

    assert!(state.local_close_requested());
    assert_eq!(state.local_kill_ctr(), Some(0));
    assert!(state.local_kill_demoted());
    assert!(!state.close_kill_needed());
    assert!(state.peer_kill_accepted());
    assert!(state.close_last_needed());

    state.note_local_kill_acked();
    assert!(state.local_kill_acked());
    assert!(
        !state.is_closed(),
        "KILL ack alone never closes the connection"
    );

    state.mark_local_last_sent(4);
    state.note_local_last_acked(30.0);
    assert!(state.is_closed());
    assert!(state.validate().is_ok());
}

#[test]
fn simultaneous_close_initiator_rejects_peer_kill_and_controls() {
    let mut state = CloseState::default();
    state.request_local(MyRole::Initiator);
    state.mark_local_kill_sent(0);
    state.note_peer_kill(2, MyRole::Initiator);

    assert!(state.local_close_requested());
    assert_eq!(state.local_kill_ctr(), Some(0));
    assert!(state.peer_kill_received());
    assert!(!state.peer_kill_accepted());
    assert!(!state.local_kill_demoted());
    assert!(!state.close_last_needed());

    state.note_peer_last_seen(4);
    state.note_peer_last(20.0);
    assert!(state.is_closed());
    assert!(!state.local_last_sent());
    assert!(state.validate().is_ok());
}

#[test]
fn late_local_kill_after_last_is_idempotent() {
    // Responder: local LAST was already sent.
    let mut state = CloseState::default();
    state.note_peer_kill(0, MyRole::Passive);
    state.mark_local_last_sent(2);
    let before = state.test_snapshot();
    state.request_local(MyRole::Passive);
    assert_eq!(state.test_snapshot(), before);
    assert!(state.validate().is_ok());

    // Controller: peer LAST already completed the close.
    let mut state = CloseState::default();
    state.request_local(MyRole::Initiator);
    state.mark_local_kill_sent(0);
    state.note_peer_kill(2, MyRole::Initiator);
    state.note_peer_last_seen(4);
    state.note_peer_last(20.0);
    let closed = state.test_snapshot();
    state.request_local(MyRole::Initiator);
    assert_eq!(state.test_snapshot(), closed);
    assert!(state.validate().is_ok());
}

#[test]
fn initiator_takes_control_when_local_kill_comes_after_peer_kill() {
    let mut state = CloseState::default();
    state.note_peer_kill(0, MyRole::Initiator);
    assert!(state.peer_kill_accepted());

    state.request_local(MyRole::Initiator);
    assert!(!state.peer_kill_accepted());
    assert!(state.close_kill_needed());
    assert!(!state.close_last_needed());

    state.mark_local_kill_sent(2);
    state.note_peer_last_seen(4);
    state.note_peer_last(20.0);
    assert!(state.is_closed());
    assert!(state.validate().is_ok());
}

#[test]
fn terminal_window_is_checked_at_its_edges_and_rearmed_by_duplicates() {
    for role in [MyRole::Initiator, MyRole::Passive] {
        for duplicate in [false, true] {
            let mut state = CloseState::default();
            state.note_peer_kill(0, role);
            if role.is_passive() {
                state.mark_local_last_sent(2);
                state.note_local_last_acked(10.0);
            } else {
                state.note_peer_last_seen(4);
                state.note_peer_last(10.0);
            }
            if duplicate {
                state.rearm_terminal_ack(20.0);
            }

            let deadline = if duplicate { 20.0 } else { 10.0 };
            assert!(state.terminal_ack_active(9.0));
            assert!(state.terminal_ack_active(deadline));
            assert!(!state.terminal_ack_active(deadline + 1.0));
            assert!(state.validate().is_ok());
        }
    }
}

#[test]
fn abort_is_terminal_and_clears_the_terminal_window() {
    let mut state = responder();
    state.note_peer_last_seen(2);
    state.note_peer_last(10.0);
    assert!(state.is_closed());

    state.abort();
    assert!(state.is_closed());
    assert!(state.is_hard_closed());
    assert_eq!(state.terminal_ack_until(), None);
    assert!(state.validate().is_ok());
}

#[test]
fn transition_matrix_always_keeps_invariants() {
    for role in [MyRole::Initiator, MyRole::Passive] {
        for local_first in [false, true] {
            for kill_seen in [false, true] {
                for last_seen in [false, true] {
                    let mut state = CloseState::default();
                    if local_first {
                        state.request_local(role);
                        state.mark_local_kill_sent(0);
                    }
                    if kill_seen {
                        state.note_peer_kill(2, role);
                    }
                    if kill_seen && state.close_last_needed() {
                        state.mark_local_last_sent(4);
                    }
                    if last_seen && kill_seen {
                        state.note_peer_last_seen(6);
                        state.note_peer_last(50.0);
                    }
                    if state.local_last_sent() {
                        state.note_local_last_acked(30.0);
                    }
                    if state.local_kill_ctr().is_some() {
                        state.note_local_kill_acked();
                    }
                    assert!(
                        state.validate().is_ok(),
                        "role={role:?} local_first={local_first} kill={kill_seen} last={last_seen}: {:?}",
                        state.validate()
                    );
                }
            }
        }
    }
}

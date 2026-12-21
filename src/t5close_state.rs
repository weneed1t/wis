//! Close-protocol state and transitions.
//!
//! KILL and LAST are ordinary reliable fake-data packets. The only close-specific
//! facts stored here are packet counters, acknowledgements, and the terminal fback
//! window used after the peer's LAST has been accepted.
#![forbid(clippy::indexing_slicing)]
#![forbid(clippy::unwrap_used)]
#![forbid(clippy::as_conversions)]
#![forbid(clippy::arithmetic_side_effects)]
#![forbid(clippy::integer_division)]
#![forbid(clippy::expect_used)]
#![forbid(clippy::unreachable)]
#![forbid(clippy::todo)]
#![forbid(clippy::float_cmp)]
#![forbid(unsafe_code)]

use crate::w1types::MyRole;

/// Test-only snapshot of [`CloseState`].
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct CloseSnapshot {
    pub(crate) local_close_requested: bool,
    pub(crate) local_kill_ctr: Option<u64>,
    pub(crate) local_kill_acked: bool,
    pub(crate) local_kill_demoted: bool,
    pub(crate) peer_kill_ctr: Option<u64>,
    pub(crate) peer_kill_accepted: bool,
    pub(crate) local_last_ctr: Option<u64>,
    pub(crate) local_last_acked: bool,
    pub(crate) peer_last_ctr: Option<u64>,
    pub(crate) peer_last_fback_queued: bool,
    pub(crate) hard_closed: bool,
    pub(crate) fully_closed: bool,
    pub(crate) terminal_ack_until: Option<f32>,
    pub(crate) aborted: bool,
}

/// All close-protocol state for one connection.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub(crate) struct CloseState {
    local_close_requested: bool,
    local_kill_ctr: Option<u64>,
    local_kill_acked: bool,
    local_kill_demoted: bool,

    peer_kill_ctr: Option<u64>,
    peer_kill_accepted: bool,

    local_last_ctr: Option<u64>,
    local_last_acked: bool,

    peer_last_ctr: Option<u64>,
    peer_last_fback_queued: bool,

    hard_closed: bool,
    fully_closed: bool,
    terminal_ack_until: Option<f32>,
    aborted: bool,
}

impl CloseState {
    /// Whether the local caller requested a close.
    pub(crate) fn local_close_requested(&self) -> bool {
        self.local_close_requested
    }

    /// Data counter of the local KILL packet, once sent.
    pub(crate) fn local_kill_ctr(&self) -> Option<u64> {
        self.local_kill_ctr
    }

    /// Whether the local KILL was acknowledged by any fback.
    pub(crate) fn local_kill_acked(&self) -> bool {
        self.local_kill_acked
    }

    /// Whether the local KILL was demoted to an ordinary reliable packet.
    #[cfg(test)]
    pub(crate) fn local_kill_demoted(&self) -> bool {
        self.local_kill_demoted
    }

    /// Data counter of the local LAST packet, once sent.
    pub(crate) fn local_last_ctr(&self) -> Option<u64> {
        self.local_last_ctr
    }

    /// Whether the local LAST was acknowledged by an fback.
    #[cfg(test)]
    pub(crate) fn local_last_acked(&self) -> bool {
        self.local_last_acked
    }

    /// Whether the local LAST packet was sent.
    pub(crate) fn local_last_sent(&self) -> bool {
        self.local_last_ctr.is_some()
    }

    /// First observed peer KILL counter.
    pub(crate) fn peer_kill_ctr(&self) -> Option<u64> {
        self.peer_kill_ctr
    }

    /// Whether an authenticated peer KILL was seen.
    pub(crate) fn peer_kill_received(&self) -> bool {
        self.peer_kill_ctr.is_some()
    }

    /// Whether the peer KILL is authoritative for this side.
    pub(crate) fn peer_kill_accepted(&self) -> bool {
        self.peer_kill_accepted
    }

    /// First observed peer LAST counter.
    pub(crate) fn peer_last_ctr(&self) -> Option<u64> {
        self.peer_last_ctr
    }

    /// Whether the close protocol was aborted.
    pub(crate) fn is_aborted(&self) -> bool {
        self.aborted
    }

    /// Whether a fback for the peer LAST was queued at least once.
    pub(crate) fn peer_last_fback_queued(&self) -> bool {
        self.peer_last_fback_queued
    }

    /// Whether the connection may still send application data.
    pub(crate) fn is_hard_closed(&self) -> bool {
        self.hard_closed
    }

    /// Whether the close protocol is complete.
    pub(crate) fn is_closed(&self) -> bool {
        self.fully_closed || self.aborted
    }

    /// Absolute end of the terminal fback window.
    #[cfg(test)]
    pub(crate) fn terminal_ack_until(&self) -> Option<f32> {
        self.terminal_ack_until
    }

    /// Whether a terminal fback for a duplicate peer control packet is allowed.
    pub(crate) fn terminal_ack_active(&self, now: f32) -> bool {
        self.is_closed()
            && self
                .terminal_ack_until
                .is_some_and(|deadline| now <= deadline)
    }

    /// Whether a local KILL still needs to be sent.
    pub(crate) fn close_kill_needed(&self) -> bool {
        self.local_close_requested
            && !self.local_kill_demoted
            && self.local_kill_ctr.is_none()
            && !self.is_closed()
    }

    /// Whether a local LAST still needs to be sent.
    pub(crate) fn close_last_needed(&self) -> bool {
        self.peer_kill_accepted && self.local_last_ctr.is_none() && !self.is_closed()
    }

    /// Record a local close request.
    ///
    /// A late request after LAST is idempotent. If this side is the Initiator and
    /// the peer KILL was accepted before the local request, the Initiator takes
    /// control and the peer KILL stops being authoritative.
    pub(crate) fn request_local(&mut self, my_role: MyRole) {
        if self.is_closed() || self.local_last_sent() || self.peer_last_ctr.is_some() {
            return;
        }
        self.local_close_requested = true;
        if self.peer_kill_accepted {
            if my_role.is_initiator() {
                self.peer_kill_accepted = false;
            } else {
                self.local_kill_demoted = true;
            }
        }
    }

    /// Record that the local KILL packet was accepted by transport.
    pub(crate) fn mark_local_kill_sent(&mut self, ctr: u64) {
        if self.local_close_requested && self.local_kill_ctr.is_none() {
            self.local_kill_ctr = Some(ctr);
        }
    }

    /// Record that the local LAST packet was accepted by transport.
    pub(crate) fn mark_local_last_sent(&mut self, ctr: u64) {
        if self.peer_kill_accepted && self.local_last_ctr.is_none() {
            self.local_last_ctr = Some(ctr);
            self.hard_closed = true;
        }
    }

    /// Record an authenticated peer KILL.
    ///
    /// The first counter is kept. The KILL is accepted unless this side is the
    /// Initiator and already requested a local close. A Passive side yields its own
    /// KILL to the Initiator, but the already-queued packet stays reliable.
    pub(crate) fn note_peer_kill(&mut self, ctr: u64, my_role: MyRole) {
        if self.peer_kill_ctr.is_none() {
            self.peer_kill_ctr = Some(ctr);
        }
        let accept = !self.local_close_requested || my_role.is_passive();
        self.peer_kill_accepted = accept;
        if accept && self.local_close_requested && my_role.is_passive() {
            self.local_kill_demoted = true;
        }
    }

    /// Record that an authenticated peer LAST was observed.
    ///
    /// The connection is not terminal yet: all earlier data must still be drained and
    /// committed before the LAST can complete the close.
    pub(crate) fn note_peer_last_seen(&mut self, ctr: u64) {
        if self.peer_last_ctr.is_none() {
            self.peer_last_ctr = Some(ctr);
        }
    }

    /// Complete the peer LAST after all earlier data was drained.
    pub(crate) fn note_peer_last(&mut self, terminal_ack_until: f32) {
        if self.peer_last_ctr.is_some() {
            self.peer_last_fback_queued = true;
            self.hard_closed = true;
            self.fully_closed = true;
            self.terminal_ack_until = Some(terminal_ack_until);
        }
    }

    /// Extend the terminal fback window after a duplicate peer LAST.
    pub(crate) fn rearm_terminal_ack(&mut self, terminal_ack_until: f32) {
        if self.is_closed() {
            self.terminal_ack_until = Some(terminal_ack_until);
        }
    }

    /// Record an fback that removed the local KILL counter from `wait_queue`.
    pub(crate) fn note_local_kill_acked(&mut self) {
        if self.local_kill_ctr.is_some() {
            self.local_kill_acked = true;
        }
    }

    /// Record an fback that removed the local LAST counter from `wait_queue`.
    pub(crate) fn note_local_last_acked(&mut self, terminal_ack_until: f32) {
        if self.local_last_ctr.is_some() {
            self.local_last_acked = true;
            self.hard_closed = true;
            self.fully_closed = true;
            self.terminal_ack_until = Some(terminal_ack_until);
        }
    }

    /// Abort the close protocol.
    pub(crate) fn abort(&mut self) {
        self.aborted = true;
        self.hard_closed = true;
        self.fully_closed = true;
        self.terminal_ack_until = None;
    }

    /// Check cross-field invariants.
    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        if self.local_kill_ctr.is_some() && !self.local_close_requested {
            return Err("local KILL without a local close request");
        }
        if self.local_kill_acked && self.local_kill_ctr.is_none() {
            return Err("local KILL ack without a local KILL");
        }
        if self.local_last_ctr.is_some() && !self.peer_kill_accepted && !self.aborted {
            return Err("local LAST without an accepted peer KILL");
        }
        if self.local_last_acked && self.local_last_ctr.is_none() {
            return Err("local LAST ack without a local LAST");
        }
        if self.peer_kill_accepted && self.peer_kill_ctr.is_none() {
            return Err("accepted peer KILL without a peer KILL counter");
        }
        if self.peer_last_fback_queued && self.peer_last_ctr.is_none() {
            return Err("peer LAST fback without a peer LAST counter");
        }
        if self.fully_closed
            && self.local_last_ctr.is_some()
            && !self.local_last_acked
            && !self.aborted
        {
            return Err("fully closed with an unacknowledged local LAST");
        }
        if self.terminal_ack_until.is_some() && !self.fully_closed {
            return Err("terminal ack window on an open connection");
        }
        Ok(())
    }

    /// Test-only snapshot of the new close fields.
    #[cfg(test)]
    pub(crate) fn test_snapshot(&self) -> CloseSnapshot {
        CloseSnapshot {
            local_close_requested: self.local_close_requested,
            local_kill_ctr: self.local_kill_ctr,
            local_kill_acked: self.local_kill_acked,
            local_kill_demoted: self.local_kill_demoted,
            peer_kill_ctr: self.peer_kill_ctr,
            peer_kill_accepted: self.peer_kill_accepted,
            local_last_ctr: self.local_last_ctr,
            local_last_acked: self.local_last_acked,
            peer_last_ctr: self.peer_last_ctr,
            peer_last_fback_queued: self.peer_last_fback_queued,
            hard_closed: self.hard_closed,
            fully_closed: self.fully_closed,
            terminal_ack_until: self.terminal_ack_until,
            aborted: self.aborted,
        }
    }
}

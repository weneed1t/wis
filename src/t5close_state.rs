//! Close-protocol state and transitions.
//!
//! The connection stores all close-protocol facts in one [`CloseState`]. Mutations
//! go through the transition methods so terminal states clean up pending work and
//! [`CloseState::validate`] can check the cross-field invariants.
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

/// Local close-request lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum LocalClose {
    /// No local close has been requested.
    #[default]
    Open,
    /// `kill()` was called, but the close-request packet is not sent yet.
    Requested,
    /// The reliable data/fake-data close-request packet was accepted by the transport.
    Sent {
        /// Data counter of the close-request packet.
        ctr: u64,
    },
}

impl LocalClose {
    /// Whether the local caller requested a close.
    fn is_requested(self) -> bool {
        !matches!(self, Self::Open)
    }

    /// The close-request packet counter, when it was sent.
    fn sent_ctr(self) -> Option<u64> {
        match self {
            Self::Sent { ctr } => Some(ctr),
            Self::Open | Self::Requested => None,
        }
    }
}

/// Peer close-request lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum PeerClose {
    /// No authenticated peer KILL data packet has been seen.
    #[default]
    Open,
    /// An authenticated peer KILL data packet was accepted.
    Killed {
        /// First observed peer close-request counter.
        ctr: u64,
        /// Whether a KILL fback response is still pending.
        ack_pending: bool,
    },
}

impl PeerClose {
    /// Whether a peer close request was received.
    fn is_killed(self) -> bool {
        matches!(self, Self::Killed { .. })
    }

    /// The first observed peer close-request counter.
    fn counter(self) -> Option<u64> {
        match self {
            Self::Killed { ctr, .. } => Some(ctr),
            Self::Open => None,
        }
    }

    /// Whether a KILL fback response is pending.
    fn ack_pending(self) -> bool {
        matches!(
            self,
            Self::Killed {
                ack_pending: true,
                ..
            }
        )
    }
}

/// Final `LAST_PACKET_BEFORE_CLOSE` phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum FinalClose {
    /// No final close was requested, sent, or received.
    #[default]
    None,
    /// The final fback/fake fback with LAST must be sent.
    Pending,
    /// This side sent the final fback/fake fback with LAST.
    Sent,
    /// This side received an authenticated final fback/fake fback with LAST.
    Received,
    /// Both sides sent the final close packet.
    SentAndReceived,
    /// The bounded close wait expired before a final packet was sent or received.
    TimedOut,
    /// The close protocol was aborted because the peer sent an illegal close fback.
    Aborted,
}

impl FinalClose {
    /// Whether the connection is terminal.
    fn is_closed(self) -> bool {
        matches!(
            self,
            Self::Sent | Self::Received | Self::SentAndReceived | Self::TimedOut | Self::Aborted
        )
    }

    /// Whether the final close packet still must be sent.
    fn is_pending(self) -> bool {
        matches!(self, Self::Pending)
    }

    /// Whether this side sent the final close packet.
    fn is_sent(self) -> bool {
        matches!(self, Self::Sent | Self::SentAndReceived)
    }

    /// Whether this side received the final close packet.
    fn is_received(self) -> bool {
        matches!(self, Self::Received | Self::SentAndReceived)
    }
}

/// All close-protocol state for one connection.
///
/// `was_killed` deliberately stays outside this type: it also records resend-limit
/// failure and means “no new files”, not a close phase.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub(crate) struct CloseState {
    local: LocalClose,
    peer: PeerClose,
    final_phase: FinalClose,
    /// `frend_fback` when the local close-request packet was sent.
    kill_sent_frend_fback: Option<u64>,
    /// `frend_fback` reported by a fresh KILL acknowledgment fback.
    kill_ack_frend_fback: Option<u64>,
    /// `frend_fback` reported by a fresh LAST fback.
    last_frend_fback: Option<u64>,
    /// Whether one fback carried both KILL and LAST and supplied both snapshots.
    kill_ack_and_last_same_fback: bool,
    /// Absolute bounded close-wait deadline.
    linger_until: Option<f32>,
}

impl CloseState {
    /// Whether the local caller requested a close.
    pub(crate) fn local_close_requested(&self) -> bool {
        self.local.is_requested()
    }

    /// Data counter of the local close-request packet, once sent.
    pub(crate) fn close_request_sent_ctr(&self) -> Option<u64> {
        self.local.sent_ctr()
    }

    /// Whether a reliable close-request packet still needs to be sent.
    pub(crate) fn close_request_needed(&self) -> bool {
        !self.is_closed() && matches!(self.local, LocalClose::Requested)
    }

    /// `frend_fback` snapshot taken when the local close request was sent.
    pub(crate) fn kill_sent_frend_fback(&self) -> Option<u64> {
        self.kill_sent_frend_fback
    }

    /// `frend_fback` snapshot taken from the fresh KILL acknowledgment fback.
    pub(crate) fn kill_ack_frend_fback(&self) -> Option<u64> {
        self.kill_ack_frend_fback
    }

    /// `frend_fback` snapshot taken from the fresh LAST fback.
    pub(crate) fn last_frend_fback(&self) -> Option<u64> {
        self.last_frend_fback
    }

    /// Whether one fback supplied both KILL and LAST snapshots.
    pub(crate) fn kill_ack_and_last_same_fback(&self) -> bool {
        self.kill_ack_and_last_same_fback
    }

    /// Whether an authenticated peer close request was received.
    pub(crate) fn peer_kill_received(&self) -> bool {
        self.peer.is_killed()
    }

    /// First observed peer close-request data counter.
    pub(crate) fn close_request_counter(&self) -> Option<u64> {
        self.peer.counter()
    }

    /// Whether a KILL fback response is still pending.
    pub(crate) fn close_ack_pending(&self) -> bool {
        self.peer.ack_pending()
    }

    /// Whether an authenticated fback acknowledged the local close request.
    pub(crate) fn close_request_acknowledged(&self) -> bool {
        self.kill_ack_frend_fback.is_some()
    }

    /// Whether the final fback/fake fback with LAST must be sent.
    pub(crate) fn final_close_pending(&self) -> bool {
        self.final_phase.is_pending()
    }

    /// Whether this side sent the final fback/fake fback with LAST.
    pub(crate) fn final_close_sent(&self) -> bool {
        self.final_phase.is_sent()
    }

    /// Whether this side received the authenticated final close packet.
    pub(crate) fn final_close_received(&self) -> bool {
        self.final_phase.is_received()
    }

    /// Absolute bounded close-wait deadline, when armed.
    pub(crate) fn linger_until(&self) -> Option<f32> {
        self.linger_until
    }

    /// Whether the connection is terminal.
    pub(crate) fn is_closed(&self) -> bool {
        self.final_phase.is_closed()
    }

    /// Whether an outbound data packet at `pack_ctr` must carry KILL.
    pub(crate) fn outbound_data_kill(&self, pack_ctr: u64) -> bool {
        match self.local {
            LocalClose::Open => false,
            LocalClose::Requested => true,
            LocalClose::Sent { ctr } => ctr == pack_ctr,
        }
    }

    /// Whether an outbound fback must carry KILL.
    pub(crate) fn outbound_fback_kill(&self) -> bool {
        self.close_ack_pending() || self.final_close_pending()
    }

    /// Whether an outbound fback must carry `LAST_PACKET_BEFORE_CLOSE`.
    pub(crate) fn outbound_last(&self) -> bool {
        self.final_close_pending()
    }

    /// Record a local close request. Repeated calls are idempotent.
    pub(crate) fn request_local(&mut self) {
        if matches!(self.local, LocalClose::Open) {
            self.local = LocalClose::Requested;
        }
    }

    /// Record that the local reliable close-request packet was accepted.
    ///
    /// `frend_fback` is snapshotted here, not at [`Self::request_local`]: only the
    /// packet that actually carries KILL can be acknowledged by the peer.
    pub(crate) fn mark_local_request_sent(&mut self, ctr: u64, frend_fback: u64) {
        if matches!(self.local, LocalClose::Requested) {
            self.local = LocalClose::Sent { ctr };
            self.kill_sent_frend_fback = Some(frend_fback);
        }
    }

    /// Record an authenticated peer KILL data packet.
    ///
    /// The first observed counter is kept. A repeated KILL re-arms the fback ack
    /// while the connection is open; after terminal close it only records the fact.
    pub(crate) fn note_peer_kill(&mut self, ctr: u64) {
        let ack_pending = !self.is_closed();
        self.peer = match self.peer {
            PeerClose::Open => PeerClose::Killed { ctr, ack_pending },
            PeerClose::Killed { ctr: first, .. } => PeerClose::Killed {
                ctr: first,
                ack_pending,
            },
        };
    }

    /// Validate a KILL acknowledgment fback against the close-request snapshot.
    pub(crate) fn check_fback_kill(
        &self,
        ctr: u64,
        current_frend_fback: u64,
    ) -> Result<(), &'static str> {
        let Some(init) = self.kill_sent_frend_fback else {
            return Err("KILL fback without a sent local close request");
        };
        if !matches!(self.local, LocalClose::Sent { .. }) {
            return Err("KILL fback without a sent local close request");
        }
        if self.final_close_sent() {
            return Err("KILL fback after the local final close");
        }
        if matches!(self.final_phase, FinalClose::Aborted) {
            return Err("KILL fback after the close protocol was aborted");
        }
        if self.last_frend_fback.is_some() {
            return Err("KILL fback after LAST");
        }
        if ctr <= init {
            return Err("KILL fback counter does not advance the close-request snapshot");
        }
        if ctr <= current_frend_fback {
            return Err("KILL fback counter is not newer than frend_fback");
        }
        if let Some(ack) = self.kill_ack_frend_fback
            && ctr <= ack
        {
            return Err("KILL fback counter does not advance the prior KILL acknowledgment");
        }
        Ok(())
    }

    /// Record a valid KILL acknowledgment fback.
    pub(crate) fn note_fback_kill(
        &mut self,
        ctr: u64,
        current_frend_fback: u64,
    ) -> Result<(), &'static str> {
        self.check_fback_kill(ctr, current_frend_fback)?;
        self.kill_ack_frend_fback = Some(ctr);
        self.kill_ack_and_last_same_fback = false;
        Ok(())
    }

    /// Validate a LAST fback.
    ///
    /// A LAST without KILL in the same packet requires an earlier KILL
    /// acknowledgment. This is the strict ordering selected for step 13.2.
    pub(crate) fn check_fback_last(
        &self,
        ctr: u64,
        current_frend_fback: u64,
        kill_in_same_packet: bool,
    ) -> Result<(), &'static str> {
        let Some(init) = self.kill_sent_frend_fback else {
            return Err("LAST fback without a sent local close request");
        };
        if !matches!(self.local, LocalClose::Sent { .. }) {
            return Err("LAST fback without a sent local close request");
        }
        if matches!(self.final_phase, FinalClose::Aborted) {
            return Err("LAST fback after the close protocol was aborted");
        }
        if self.last_frend_fback.is_some() {
            return Err("duplicate LAST fback");
        }
        if ctr <= init {
            return Err("LAST fback counter does not advance the close-request snapshot");
        }
        if ctr <= current_frend_fback {
            return Err("LAST fback counter is not newer than frend_fback");
        }
        match self.kill_ack_frend_fback {
            Some(ack) if ctr <= ack => {
                Err("LAST fback counter does not advance the KILL acknowledgment")
            },
            Some(_) => Ok(()),
            None if kill_in_same_packet => Ok(()),
            None => Err("LAST fback before the KILL acknowledgment"),
        }
    }

    /// Record a valid separate LAST fback.
    ///
    /// The KILL acknowledgment must already have been observed.
    pub(crate) fn note_fback_last(
        &mut self,
        ctr: u64,
        current_frend_fback: u64,
    ) -> Result<(), &'static str> {
        self.check_fback_last(ctr, current_frend_fback, false)?;
        self.last_frend_fback = Some(ctr);
        self.kill_ack_and_last_same_fback = false;
        self.apply_final_received();
        Ok(())
    }

    /// Record one fback that carries both KILL and LAST.
    ///
    /// This is the only transition allowed to set equal KILL-ack and LAST snapshots.
    pub(crate) fn note_fback_kill_and_last(
        &mut self,
        ctr: u64,
        current_frend_fback: u64,
    ) -> Result<(), &'static str> {
        self.check_fback_last(ctr, current_frend_fback, true)?;
        if self.kill_ack_frend_fback.is_none() {
            self.kill_ack_frend_fback = Some(ctr);
            self.kill_ack_and_last_same_fback = true;
        } else {
            self.kill_ack_and_last_same_fback = false;
        }
        self.last_frend_fback = Some(ctr);
        self.apply_final_received();
        Ok(())
    }

    /// Abort the close protocol because the peer sent an illegal close fback.
    ///
    /// The terminal state stops `send_data`, `send_fback`, and `send_resending`.
    pub(crate) fn abort(&mut self) {
        if !self.is_closed() {
            self.final_phase = FinalClose::Aborted;
        }
        self.clear_ack_pending();
        self.linger_until = None;
    }

    /// Clear the pending KILL fback response after it was accepted by the transport.
    pub(crate) fn clear_ack_pending(&mut self) {
        if let PeerClose::Killed { ctr, .. } = self.peer {
            self.peer = PeerClose::Killed {
                ctr,
                ack_pending: false,
            };
        }
    }

    /// Latch the final close after all required data and queues are drained.
    pub(crate) fn mark_final_pending(&mut self) {
        if self.peer_kill_received()
            && !self.is_closed()
            && matches!(self.final_phase, FinalClose::None)
        {
            self.final_phase = FinalClose::Pending;
        }
    }

    /// Record that this side sent the final fback/fake fback with LAST.
    pub(crate) fn note_final_sent(&mut self) {
        if matches!(self.final_phase, FinalClose::Pending) {
            self.final_phase = FinalClose::Sent;
        }
        self.clear_ack_pending();
        self.linger_until = None;
    }

    /// Apply the final-received phase after a valid LAST transition.
    fn apply_final_received(&mut self) {
        self.final_phase = match self.final_phase {
            FinalClose::Sent => FinalClose::SentAndReceived,
            FinalClose::Received | FinalClose::SentAndReceived => self.final_phase,
            FinalClose::None | FinalClose::Pending | FinalClose::TimedOut => FinalClose::Received,
            FinalClose::Aborted => FinalClose::Aborted,
        };
        self.clear_ack_pending();
        self.linger_until = None;
    }

    /// Record bounded-wait expiry and clear all still-pending close work.
    pub(crate) fn note_timed_out(&mut self) {
        if !self.is_closed() && matches!(self.local, LocalClose::Sent { .. }) {
            self.final_phase = FinalClose::TimedOut;
            self.clear_ack_pending();
            self.linger_until = None;
        }
    }

    /// Arm the bounded close wait at an absolute deadline.
    pub(crate) fn arm_linger(&mut self, deadline: f32) {
        if !self.is_closed() && matches!(self.local, LocalClose::Sent { .. }) {
            self.linger_until = Some(deadline);
        }
    }

    /// Check cross-field invariants.
    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        let local_sent = matches!(self.local, LocalClose::Sent { .. });
        match self.local {
            LocalClose::Sent { .. } if self.kill_sent_frend_fback.is_none() => {
                return Err("sent local close request without a frend_fback snapshot");
            },
            LocalClose::Open | LocalClose::Requested if self.kill_sent_frend_fback.is_some() => {
                return Err("frend_fback snapshot without a sent local close request");
            },
            LocalClose::Open | LocalClose::Requested | LocalClose::Sent { .. } => {},
        }

        if matches!(self.final_phase, FinalClose::Aborted) && !self.is_closed() {
            return Err("aborted final phase must be terminal");
        }

        if let Some(ack) = self.kill_ack_frend_fback {
            let Some(init) = self.kill_sent_frend_fback else {
                return Err("KILL acknowledgment snapshot without a close-request snapshot");
            };
            if !local_sent {
                return Err("KILL acknowledgment snapshot without a sent local close request");
            }
            if ack <= init {
                return Err(
                    "KILL acknowledgment snapshot must be after the close-request snapshot",
                );
            }
        }

        if let Some(last) = self.last_frend_fback {
            let Some(init) = self.kill_sent_frend_fback else {
                return Err("LAST snapshot without a close-request snapshot");
            };
            let Some(ack) = self.kill_ack_frend_fback else {
                return Err("LAST snapshot without a KILL-acknowledgment snapshot");
            };
            if !local_sent {
                return Err("LAST snapshot without a sent local close request");
            }
            if last <= init {
                return Err("LAST snapshot must be after the close-request snapshot");
            }
            if self.kill_ack_and_last_same_fback {
                if last != ack {
                    return Err("same-packet KILL and LAST snapshots must be equal");
                }
            } else if last <= ack {
                return Err("LAST snapshot must be after the KILL-acknowledgment snapshot");
            }
        }

        if self.kill_ack_and_last_same_fback
            && (self.kill_ack_frend_fback.is_none() || self.last_frend_fback.is_none())
        {
            return Err("same-packet KILL and LAST flag without both snapshots");
        }
        if self.final_close_received() && self.last_frend_fback.is_none() {
            return Err("received final close without a LAST snapshot");
        }
        if self.last_frend_fback.is_some() && !self.final_close_received() {
            return Err("LAST snapshot without a received final close");
        }
        if self.is_closed() {
            if self.final_close_pending() {
                return Err("closed connection still has a pending final close");
            }
            if self.close_ack_pending() {
                return Err("closed connection still has a pending close ack");
            }
            if self.linger_until.is_some() {
                return Err("closed connection still has an armed linger");
            }
        }
        if self.linger_until.is_some() && (!local_sent || self.is_closed()) {
            return Err("linger requires a sent local request and an open connection");
        }
        if (self.final_close_pending() || self.final_close_sent()) && !self.peer_kill_received() {
            return Err("pending or sent final close requires a peer kill");
        }
        if matches!(self.final_phase, FinalClose::TimedOut) && !local_sent {
            return Err("close timeout requires a sent local request");
        }
        if let Some(deadline) = self.linger_until
            && !deadline.is_finite()
        {
            return Err("linger deadline must be finite");
        }
        Ok(())
    }

    /// Construct an arbitrary state for the exhaustive validation matrix.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_parts(
        local: LocalClose,
        peer: PeerClose,
        final_phase: FinalClose,
        kill_sent_frend_fback: Option<u64>,
        kill_ack_frend_fback: Option<u64>,
        last_frend_fback: Option<u64>,
        kill_ack_and_last_same_fback: bool,
        linger_until: Option<f32>,
    ) -> Self {
        Self {
            local,
            peer,
            final_phase,
            kill_sent_frend_fback,
            kill_ack_frend_fback,
            last_frend_fback,
            kill_ack_and_last_same_fback,
            linger_until,
        }
    }
}

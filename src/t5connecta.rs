//! Connection-level send orchestration and public send/receive contracts.
//!
//! Low-level payload adapters and packet construction live in `t5packets`.
//!
//! # Wake contract
//!
//! The caller owns the timer. `next_wake_in(now)` is the single scheduling API: it
//! reports the resend and fback deadlines, plus whether outgoing file data is ready.
//! A deadline is either absent, still in the future, or already overdue. The library
//! never runs an internal timer loop, thread, sleep, or yield.
//!
//! `now` and every timing parameter use caller-defined relative time units. The caller
//! may use milliseconds, seconds, minutes, or any other consistent scale.
//!
//! # Transport contract
//!
//! Every outbound path takes `send_api: FnMut(&[u8]) -> Result<(), String>`. The
//! callback is the caller's physical transport: it receives exactly
//! `non_alloc_buf[..sent_len]`, must copy or consume those bytes synchronously, and
//! must not borrow the connection or call back into it. The library never opens a
//! socket, spawns a thread, or retains a reference to the callback.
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
use crate::t5coon_d3_rand::FakeMode;
#[allow(unused_imports)]
pub(crate) use crate::t5packets::build_head_byte;
pub use crate::t5packets::{PayloadErr, SendKind, SendOutcome, SendResult};
pub(crate) use crate::t5packets::{PayloadSource, WhatSend, get_any_payload};

use crate::t3files_m::WSFileSplitter;
use crate::t5conn_new::*;
use crate::w1types::WTypeErr;
use crate::w1types::{
    AtomHandFile, Crcser, EncWis, EndCryptStuctor, HandMaker, Noncer, Randomer, Rcc, Thrasher,
    TrickyBMaker,
};
use std::rc::Rc;
/// Relative resend/fback deadline reported by [`WakeState`].
///
/// `None` means there is no deadline. `Some(remaining)` is a non-negative remaining
/// time in the same caller-defined units as the `now` argument. `Overdue` means the
/// deadline has already passed and the corresponding path should run immediately.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum WakeDeadline {
    /// No pending deadline.
    None,
    /// Remaining time in caller-defined relative units, always non-negative.
    Some(f32),
    /// The deadline has passed.
    Overdue,
}

impl WakeDeadline {
    /// Whether no deadline is pending.
    pub fn is_none(self) -> bool {
        matches!(self, Self::None)
    }

    /// Whether the deadline has already passed.
    pub fn is_overdue(self) -> bool {
        matches!(self, Self::Overdue)
    }

    /// Remaining time for `Some`, `0.0` for `Overdue`, and infinity for `None`.
    ///
    /// The value uses the same caller-defined relative units as the `now` argument.
    /// This is a convenience accessor. Match on the enum when the exact state matters.
    pub fn is_some(self) -> f32 {
        match self {
            Self::Some(remaining) => remaining,
            Self::Overdue => 0.0,
            Self::None => f32::INFINITY,
        }
    }
}

/// One scheduling snapshot for the caller.
///
/// This is the only flow-control signal. `send` means outgoing file data or a pending
/// close request is ready; `fback`, `resend`, and `close` report the timer paths.
/// `has_work` is true when any path needs attention.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WakeState {
    /// Deadline for sending the current fback batch.
    pub fback: WakeDeadline,
    /// Deadline for retransmitting the earliest wait-queue packet.
    pub resend: WakeDeadline,
    /// Bounded close-wait deadline after the local queues are drained.
    pub close: WakeDeadline,
    /// Whether `send_data` has a file or a close request ready.
    pub send: bool,
}

impl WakeState {
    /// Whether any send, resend, fback, or close work is pending.
    pub fn has_work(&self) -> bool {
        self.send || !self.fback.is_none() || !self.resend.is_none() || !self.close.is_none()
    }
}

/// Result of processing one inbound packet.
///
/// This is a report of work done by the current call. It is not a flow-control signal;
/// use [`WakeState`] / `next_wake_in()` to decide what to do next. Completed user files
/// are pulled separately with `get_files()`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct RecvOutcome {
    /// Whether the handshake state advanced during this call.
    pub handshake_progressed: bool,
    /// Whether an fback payload was processed.
    pub fback_processed: bool,
    /// Whether fback processing detected a missing data packet.
    pub missing_packet_detected: bool,
}

#[macro_export]
///macro to accelerate implementation
macro_rules! impl_ws_connection {
    ( $( $item:item )* ) => {
        impl<
            Tnoncer: Noncer,
            Tthrasher: Thrasher<FuserLogicBuf>,
            Tencrer: EncWis<EndCpt>,
            Trander: Randomer,
            Tcrcser: Crcser,
            Thmaker: HandMaker<EndCpt>,
            Ttricker: TrickyBMaker<FuserLogicBuf>,
            FuserLogicBuf: Clone,
            EndCpt: EndCryptStuctor + Clone,
        >
            WsConnection<
                Tnoncer, Tthrasher, Tencrer, Trander, Tcrcser,
                Thmaker, Ttricker, FuserLogicBuf, EndCpt,
            >
        {
            $( $item )*
        }
    };
}

impl_ws_connection! {
    /// Build and physically send one data packet when the file splitter has payload.
    ///
    /// Returns [`SendResult::Nothing`] when there is nothing to send. `send_api` is the physical
    /// transport sink: it is called exactly once with `non_alloc_buf[..sent_len]` and
    /// must copy or consume those bytes synchronously. It must not borrow the
    /// connection or call back into it.
    ///
    /// A successful real or fake packet is stored in `wait_queue` under its data
    /// counter and the counter advances only after the callback accepts the packet.
    /// Packet construction advances only the tentative `Drain::weak` cursor. The
    /// committed `Drain::strong` cursor moves forward only after the callback accepts
    /// a real packet; fake packets and every error path abort the tentative read. On
    /// callback error the wait queue entry is removed, and the file splitter, counter,
    /// handshake, and EMA are unchanged. Fake packets never commit file progress.
    /// `reported_next_resend_at` uses the priority actually stored by the queue, which
    /// may be promoted to an older packet's deadline. It is a report only; use
    /// `next_wake_in()` for scheduling.
    ///
    /// # Post-transport failures
    ///
    /// Once `send_api` returns `Ok`, the packet is treated as accepted by the
    /// transport. A later `commit_send` or handshake-advance failure cannot be
    /// rolled back safely. Such a failure is terminal: this function returns `Err`,
    /// sets `was_killed`, and aborts the close state. The caller must drop the
    /// connection instead of retrying; the same packet and counter cannot be replayed.
    /// The send EMA, reported resend deadline, and close state are still updated
    /// because the packet really left the local side.
    pub fn send_data<F>(
        &mut self,
        fake_mode: FakeMode,
        mut send_api: F,
        curent_time: f32,
    ) -> Result<SendResult, WTypeErr>
    where
        F: FnMut(&[u8]) -> Result<(), String>,
    {
        if self.close.is_closed() {
            return Ok(SendResult::Nothing);
        }
        let close_request = self.close_request_needed();
        let Some(remaining) = self
            .file_splitter
            .remaining_len_of_send_file()
            .map_err(WTypeErr::WorkTimeErr)?
        else {
            if close_request {
                return self.send_close_request_packet(&mut send_api, curent_time);
            }
            return Ok(SendResult::Nothing);
        };
        if remaining == 0 {
            if close_request {
                return self.send_close_request_packet(&mut send_api, curent_time);
            }
            return Ok(SendResult::Nothing);
        }

        let (pack_ctr, nctr) = self.prepare_data_packet_send()?;
        let close_on_this_packet = close_request
            && fake_mode == FakeMode::Real
            && remaining <= self.data_free_payload_zone()?;

        let (outcome, payload) =
            self.build_file_data_packet(fake_mode, remaining, pack_ctr, close_on_this_packet)?;

        let packet = UnconfirmedPacket {
            attempts: 0,
            payload,
            is_fake: outcome.is_fake,
        };
        let applied_p_order = match self.transport_reserved_data_packet(
            pack_ctr,
            outcome.sent_len,
            packet,
            curent_time,
            &mut send_api,
        ) {
            Ok(applied) => applied,
            Err(error) => {
                self.file_splitter.abort_send();
                return Err(error);
            },
        };

        // From this point on `send_api` has accepted the packet: it is already in
        // `wait_queue` and may already be on the wire. Any error below is therefore
        // post-transport and terminal; retrying would replay a consumed counter/file
        // or duplicate the queued packet.
        let commit_error = if outcome.is_fake {
            self.file_splitter.abort_send();
            None
        } else if let Err(error) = self.file_splitter.commit_send() {
            self.file_splitter.abort_send();
            Some(format!("commit_send: {error}"))
        } else {
            None
        };

        // The packet was sent, so commit its counter and record the send before the
        // fallible handshake tail. This keeps accounting truthful even when the
        // handshake step can no longer be advanced.
        self.commit_data_send_counter(nctr, pack_ctr, close_on_this_packet);
        let finalized = self.finalize_data_send(outcome, applied_p_order, curent_time);

        if let Some(error) = commit_error {
            // The file splitter could not commit the already-sent packet. It is now
            // inconsistent, so there is no recoverable continuation.
            return Err(self.abort_after_transport_success(error));
        }

        if let Err(error) = self.advance_handshake_after_empty_file() {
            // `advance_handshake_after_empty_file` may consume the handshake step
            // before failing. The packet is already sent, so the handshake cannot be
            // replayed and the connection must be treated as terminal.
            return Err(self.abort_after_transport_success(format!(
                "handshake advance after data send: {}",
                error.err_to_str()
            )));
        }

        Ok(finalized)
    }

    /// Send one reliable fake-data packet carrying the local close request.
    fn send_close_request_packet<F>(
        &mut self,
        send_api: &mut F,
        curent_time: f32,
    ) -> Result<SendResult, WTypeErr>
    where
        F: FnMut(&[u8]) -> Result<(), String>,
    {
        let (pack_ctr, nctr) = self.prepare_data_packet_send()?;
        let outcome = self.send_any_pack_with_flags(
            WhatSend::Data,
            FakeMode::Fake,
            Some(0),
            0,
            pack_ctr,
            true,
            false,
            |_gate| Ok(()),
        )?;
        let packet = UnconfirmedPacket {
            attempts: 0,
            payload: Rc::from(Vec::new().into_boxed_slice()),
            is_fake: true,
        };
        let applied_p_order = self.transport_reserved_data_packet(
            pack_ctr,
            outcome.sent_len,
            packet,
            curent_time,
            send_api,
        )?;

        self.commit_data_send_counter(nctr, pack_ctr, true);
        Ok(self.finalize_data_send(outcome, applied_p_order, curent_time))
    }

    /// Reserve wait-queue space and compute the counters for one data packet.
    ///
    /// Queue space is checked before either caller builds a packet, so a full queue
    /// cannot advance the tentative file cursor. `pack_ctr` identifies the packet being
    /// built; `nctr` is committed only after the transport callback accepts it.
    fn prepare_data_packet_send(&self) -> Result<(u64, u64), WTypeErr> {
        self.ensure_wait_queue_has_space()?;
        let pack_ctr = self.ctrs.my_data;
        let nctr = {
            let mut x = self.ctrs.my_data;
            add_two(&mut x).map_err(WTypeErr::WorkTimeErr)?;
            x
        };
        Ok((pack_ctr, nctr))
    }

    /// Queue one built data packet and pass its bytes to the transport callback.
    ///
    /// This helper owns only wait-queue and transport bookkeeping. It deliberately does
    /// not touch `file_splitter`: `send_data` aborts its tentative file read on any
    /// error, while the close-request path has no file progress to roll back. A packet
    /// that fails length conversion or the callback is removed from the wait queue
    /// before the error is returned.
    fn transport_reserved_data_packet<F>(
        &mut self,
        pack_ctr: u64,
        sent_len: usize,
        packet: UnconfirmedPacket,
        curent_time: f32,
        send_api: &mut F,
    ) -> Result<f32, WTypeErr>
    where
        F: FnMut(&[u8]) -> Result<(), String>,
    {
        let p_order = curent_time + self.network_latency;
        let applied_p_order = self.push_wait_packet(pack_ctr, p_order, packet)?;
        let packet_bytes = match self.sent_packet(sent_len) {
            Ok(bytes) => bytes,
            Err(error) => {
                let cause = error.err_to_str();
                self.remove_reserved_wait_packet(pack_ctr, &cause)?;
                return Err(error);
            },
        };
        if let Err(error) = send_api(packet_bytes) {
            let cause = format!("send_api: {error}");
            self.remove_reserved_wait_packet(pack_ctr, &cause)?;
            return Err(WTypeErr::WorkTimeErr(cause));
        }
        Ok(applied_p_order)
    }

    /// Commit a successfully transported data packet to the data counter.
    ///
    /// The close request is marked only after the transport callback accepted the
    /// packet, so a failed send leaves the request pending for a later attempt.
    fn commit_data_send_counter(
        &mut self,
        nctr: u64,
        pack_ctr: u64,
        close_on_this_packet: bool,
    ) {
        self.ctrs.my_data = nctr;
        if close_on_this_packet {
            self.close
                .mark_local_request_sent(pack_ctr, self.ctrs.frend_fback);
        }
    }

    /// Finish a successfully transported data packet.
    ///
    /// The caller must already have committed file progress and the data counter. This
    /// updates the send EMA, reports the queue's actual resend deadline, and refreshes
    /// close state in the same order as the original send paths. It is deliberately
    /// infallible so a post-transport failure in the handshake tail cannot skip these
    /// updates.
    fn finalize_data_send(
        &mut self,
        mut outcome: SendOutcome,
        applied_p_order: f32,
        curent_time: f32,
    ) -> SendResult {
        self.record_send();
        outcome.reported_next_resend_at = Some(f64::from(
            self.effective_resend_deadline(applied_p_order),
        ));
        self.refresh_close_state(curent_time);
        SendResult::from_outcome(outcome)
    }

    /// Convert a failure after transport acceptance into a terminal error.
    ///
    /// At this point the packet is already queued and may have left the process.
    /// Rolling the counter or file cursor back would desynchronize the peer, and
    /// retrying would duplicate the packet. Marking the connection terminal is the
    /// only safe outcome.
    fn abort_after_transport_success(&mut self, message: String) -> WTypeErr {
        self.was_killed = true;
        self.close.abort();
        WTypeErr::WorkTimeErr(format!(
            "{message}; connection aborted because the packet was already accepted by transport"
        ))
    }

    /// Borrow exactly the bytes of a built packet.
    ///
    /// `sent_len` comes from the packet builder and must fit into `non_alloc_buf`.
    /// Returning an error instead of slicing keeps a broken internal length from
    /// panicking on this responsible send path.
    pub(crate) fn sent_packet(&self, sent_len: usize) -> Result<&[u8], WTypeErr> {
        self.non_alloc_buf.get(..sent_len).ok_or_else(|| {
            WTypeErr::LenSizeErr(format!(
                "sent_len {sent_len} exceeds non_alloc_buf length {}",
                self.non_alloc_buf.len()
            ))
        })
    }

    /// Pass one built packet to the transport callback.
    ///
    /// The callback receives exactly `non_alloc_buf[..sent_len]`. A transport error is
    /// mapped to the common send-path error without changing any queue or counter state.
    fn deliver_packet<F>(&self, sent_len: usize, send_api: &mut F) -> Result<(), WTypeErr>
    where
        F: FnMut(&[u8]) -> Result<(), String>,
    {
        let packet_bytes = self.sent_packet(sent_len)?;
        send_api(packet_bytes)
            .map_err(|error| WTypeErr::WorkTimeErr(format!("send_api: {error}")))
    }

    /// Remove a reserved wait-queue entry after a pre-callback failure.
    ///
    /// The original failure stays as the leading text; a failed removal is appended so
    /// the caller can see both causes. This keeps a broken length from leaving an
    /// unsent packet queued for a later resend.
    fn remove_reserved_wait_packet(
        &mut self,
        packet_ctr: u64,
        cause: &str,
    ) -> Result<(), WTypeErr> {
        match self.wait_queue.remove(packet_ctr) {
            Ok(Some(_)) => Ok(()),
            Ok(None) => Err(WTypeErr::WorkTimeErr(format!(
                "{cause}; wait_queue packet {packet_ctr} disappeared"
            ))),
            Err(remove_error) => Err(WTypeErr::WorkTimeErr(format!(
                "{cause}; wait_queue.remove({packet_ctr}): {remove_error:?}"
            ))),
        }
    }

    /// Effective resend time: the raw RTO deadline plus batching and noise guards.
    ///
    /// `wait_queue` keeps the raw RTO in `p_order`. `sleep_time_fback` and
    /// `rto_noise_filtering` are added only when deciding when a resend may actually
    /// leave the library; neither is part of the stored RTO or the fback deadline.
    fn effective_resend_deadline(&self, p_order: f32) -> f32 {
        p_order
            + self.connect_param().sleep_time_fback()
            + self.connect_param().rto_noise_filtering()
    }

    /// Relative deadline for the earliest wait-queue packet, as an internal helper.
    ///
    /// The scan uses the queue's earliest applied `p_order`. `WSWaitQueue::push`
    /// promotes a smaller requested priority to the current maximum, so this is the
    /// actual deadline of the oldest packet, not necessarily the newest request.
    pub(crate) fn next_resend_in(&self, now: f32) -> WakeDeadline {
        if self.close.is_closed() {
            return WakeDeadline::None;
        }
        let Some((_, p_order)) = self.wait_queue.min_elem_id_and_p() else {
            return WakeDeadline::None;
        };
        let deadline = self.effective_resend_deadline(p_order);
        if deadline < now {
            WakeDeadline::Overdue
        } else {
            WakeDeadline::Some(deadline - now)
        }
    }

    /// Relative deadline for the current fback batch, as an internal helper.
    ///
    /// The deadline is based on the first packet that arrived in the current batch:
    /// `first_p_in_queue + sleep_time_fback`. Later arrivals do not move it, and
    /// `rto_noise_filtering` is deliberately not added. A gap detected with
    /// `instant_feedback_on_packet_loss` makes the batch immediately due without
    /// changing the stored arrival time used by the fback payload.
     pub (crate) fn next_fback_in(&self, now: f32) -> WakeDeadline {
        if self.close.is_closed() {
            return if self.cached_final_fback_may_retry() {
                WakeDeadline::Some(0.0)
            } else {
                WakeDeadline::None
            };
        }
        if self.close.close_ack_pending() || self.close.final_close_pending() {
            return WakeDeadline::Some(0.0);
        }
        // This read-only path never nests another fback borrow. A borrow conflict is
        // treated as "no deadline" instead of panicking.
        let Ok(queue) = self.fback_queue.try_borrow() else {
            return WakeDeadline::None;
        };
        let Some(first) = queue.first_p_in_queue() else {
            return WakeDeadline::None;
        };
        if self.fback_immediate {
            return WakeDeadline::Some(0.0);
        }
        let deadline = first + self.connect_param().sleep_time_fback();
        if deadline < now {
            WakeDeadline::Overdue
        } else {
            WakeDeadline::Some(deadline - now)
        }
    }

    /// Return the bounded close-wait deadline.
    ///
    /// `None` means no bounded wait is armed. `Some(0.0)` means the local queues are
    /// drained and the caller should call [`Self::poll_close`] to arm or fire the
    /// wait. `Overdue` means the wait has expired.
    pub fn next_close_in(&self, now: f32) -> WakeDeadline {
        if self.close.is_closed()
            || self.close.final_close_received()
            || self.close.final_close_sent()
        {
            return WakeDeadline::None;
        }
        if let Some(deadline) = self.close.linger_until() {
            return if deadline < now {
                WakeDeadline::Overdue
            } else {
                WakeDeadline::Some(deadline - now)
            };
        }
        if self.close.local_close_requested()
            && self.close.close_request_sent_ctr().is_some()
            && self.close_own_send_drained()
            && self.close_fback_drained()
        {
            return WakeDeadline::Some(0.0);
        }
        WakeDeadline::None
    }

    /// Return the single scheduling snapshot for this connection.
    ///
    /// `fback`, `resend`, and `close` are relative deadlines. `send` is true when the
    /// file splitter has outgoing data or a local close request has not been sent yet,
    /// so the caller should run `send_data`.
    pub fn next_wake_in(&self, now: f32) -> WakeState {
        WakeState {
            fback: self.next_fback_in(now),
            resend: self.next_resend_in(now),
            close: self.next_close_in(now),
            send: !self.close.is_closed()
                && (self.file_splitter.i_have_some_send() || self.close_request_needed()),
        }
    }

    /// Whether a local close request still needs a reliable data/fake-data packet.
    pub(crate) fn close_request_needed(&self) -> bool {
        self.close.close_request_needed()
    }

    /// Whether an outbound data/fback packet must carry `KILL=1`.
    #[cfg(test)]
    pub(crate) fn outbound_kill_flag(&self, what: WhatSend, pack_ctr: u64) -> bool {
        match what {
            WhatSend::Data | WhatSend::DataResending => self.close.outbound_data_kill(pack_ctr),
            WhatSend::Fback => self.close.outbound_fback_kill(),
        }
    }

    /// Whether an outbound fback must carry `LAST_PACKET_BEFORE_CLOSE=1`.
    #[cfg(test)]
    pub(crate) fn outbound_last_flag(&self, what: WhatSend) -> bool {
        matches!(what, WhatSend::Fback) && self.close.outbound_last()
    }

    /// Whether the local send file and retransmission queue are drained.
    pub(crate) fn close_own_send_drained(&self) -> bool {
        !self.file_splitter.i_have_some_send() && self.wait_queue.is_empty()
    }

    /// Whether the outgoing fback queue is drained.
    pub(crate) fn close_fback_drained(&self) -> bool {
        self.fback_queue
            .try_borrow()
            .map(|queue| queue.is_empty())
            .unwrap_or(false)
    }

    /// Recompute final-close and bounded-wait state after a public operation.
    pub(crate) fn refresh_close_state(&mut self, now: f32) {
        if self.close.is_closed() {
            self.assert_close_state();
            return;
        }
        if self.close.peer_kill_received()
            && self.data_through_close_received()
            && self.close_own_send_drained()
            && self.close_fback_drained()
        {
            self.close.mark_final_pending();
        }
        if self.close.local_close_requested()
            && self.close.close_request_sent_ctr().is_some()
            && !self.close.final_close_received()
            && !self.close.final_close_sent()
            && self.close_own_send_drained()
            && self.close_fback_drained()
        {
            let deadline = self
                .close
                .linger_until()
                .unwrap_or(now + self.connect_param().max_ms_latency());
            self.close.arm_linger(deadline);
            if now >= deadline {
                self.close.note_timed_out();
                self.was_killed = true;
            }
        }
        self.assert_close_state();
    }

    /// Assert the internal close-state invariants in debug builds.
    fn assert_close_state(&self) {
        debug_assert!(
            self.close.validate().is_ok(),
            "invalid close state: {:?}; error: {:?}",
            self.close,
            self.close.validate()
        );
    }

    /// Arm or fire the bounded close wait and return whether the connection is closed.
    pub fn poll_close(&mut self, now: f32) -> bool {
        self.refresh_close_state(now);
        self.close.is_closed()
    }

    /// Record one successful normal data send in the resend/send EMA.
    fn record_send(&mut self) {
        self.resend_share.next(0.0);
        self.refresh_unstability();
    }

    /// Record one successful physical resend in the resend/send EMA.
    ///
    /// Called once per packet whose bytes were accepted by the transport callback.
    fn record_resend(&mut self) {
        self.resend_share.next(1.0);
        self.refresh_unstability();
    }

    /// Recompute the public instability mirror from the EMA share.
    ///
    /// `share` is the estimated fraction of send attempts that were resends:
    /// `0.0` means no resends, `0.3` means about 30% resends, and `1.0` means
    /// every recorded attempt was a resend.
    fn refresh_unstability(&mut self) {
        let share = self.resend_share.get();
            self.network_unstability = share.clamp(0.0, 1.0);

    }

    /// Apply one multiplicative RTO backoff for a resend scan.
    ///
    /// The scan calls this at the first successful transport callback, not once per
    /// packet. Reinserted packets therefore use the backed-off RTO in their new
    /// `p_order`.
    fn backoff_latency_after_resend(&mut self) {
        let param = self.connect_param();
        let factor = 1.0 + param.latency_increase_coefficient();
        let next = (self.network_latency * factor).clamp(
            param.min_ms_latency(),
            param.max_ms_latency(),
        );
        if next.is_finite() {
            self.network_latency = next;
        }
    }

    /// Test-only hook for one normal-send EMA event.
    #[cfg(test)]
    pub(crate) fn f_record_send_event(&mut self) {
        self.record_send();
    }

    /// Test-only hook for one resend EMA event without RTO backoff.
    #[cfg(test)]
    pub(crate) fn f_record_resend_event(&mut self) {
        self.record_resend();
    }

    /// Test-only hook for the resend EMA and one-scan backoff.
    #[cfg(test)]
    pub(crate) fn f_record_resend_scan(&mut self) {
        self.record_resend();
        self.backoff_latency_after_resend();
    }

    /// Test-only access to the current EMA share.
    #[cfg(test)]
    pub(crate) fn f_resend_share_share(&self) -> f32 {
        self.resend_share.get()
    }

    /// Build one data packet using only the outgoing file handle.
    ///
    /// The send side is moved out temporarily so the payload closure does not borrow
    /// `self` while `send_any_pack` holds `&mut self`. No file bytes or splitter state
    /// are cloned: only the `Rcc` handle moves, and the receive side stays in place.
    /// `file_to_slices` advances `Drain::weak`; the caller commits or aborts it after
    /// the transport callback returns. Fake packets produce an empty stored payload.
    fn build_file_data_packet(
        &mut self,
        fake_mode: FakeMode,
        real_payload_len: usize,
        packet_ctr: u64,
        is_close_request: bool,
    ) -> Result<(SendOutcome, Rc<[u8]>), WTypeErr> {
        let staging = WSFileSplitter {
            max_len_of_file: self.file_splitter.max_len_of_file,
            send_file: self.file_splitter.send_file.take(),
            recv_data: None,

        };
        let mut captured = None;

        let result = {
            let mut source = PayloadSource::File(&staging);
            let force_payload_len = is_close_request.then_some(real_payload_len);
            self.send_any_pack_with_flags(
                WhatSend::Data,
                fake_mode,
                force_payload_len,
                real_payload_len,
                packet_ctr,
                is_close_request,
                false,
                |gate| {
                    if captured.is_some() {
                        return Err(PayloadErr::FileSplitter(
                            "payload callback was called twice in fn build file data packet"
                                .to_string(),
                        ));
                    }
                    get_any_payload(&mut source, gate)?;
                    captured = Some(Rc::from(gate));
                    Ok(())
                },
            )
        };

        if result.is_err() {
            staging.abort_send();
        }
        //straightforward, lightweight copying for fast RC and Drain operations
        self.file_splitter.send_file = staging.send_file.as_ref().map(|xf| (xf.0.get(),Rcc::clone(&xf.1)));

        let outcome = result?;
        let payload = captured.unwrap_or_else(|| Rc::from(Vec::new().into_boxed_slice()));
        Ok((outcome, payload))
    }

    /// Reject a data send when the retransmission queue has no free slot.
    fn ensure_wait_queue_has_space(&self) -> Result<(), WTypeErr> {
        let free = self
            .wait_queue
            .capacity()
            .checked_sub(self.wait_queue.elems_in_me())
            .ok_or_else(|| {
                WTypeErr::WorkTimeErr("wait_queue capacity is smaller than its length".to_string())
            })?;
        if free == 0 {
            return Err(WTypeErr::WorkTimeErr("wait_queue is full".to_string()));
        }
        Ok(())
    }

    /// Insert a data packet using the packet counter as the queue id.
    ///
    /// Returns the `p_order` actually stored by `WSWaitQueue`. The queue is ordered by
    /// insertion and promotes a smaller priority to the current maximum, so a packet
    /// requested for an earlier deadline may be stored at the later deadline already in
    /// the queue. Use the returned value for `reported_next_resend_at`; the input
    /// argument is only a request, not necessarily the applied deadline.
    fn push_wait_packet(
        &mut self,
        ctr: u64,
        p_order: f32,
        packet: UnconfirmedPacket,
    ) -> Result<f32, WTypeErr> {
        self.wait_queue
            .push(ctr, p_order, packet)
            .map_err(|error| WTypeErr::WorkTimeErr(format!("wait_queue.push: {error:?}")))
    }

    /// Queue the initiator's first handshake file during construction.
    ///
    /// Passive connections do not send at construction; they wait for the
    /// initiator's file before producing their own size file.
    pub(crate) fn initialize_initiator_handshake_file(&mut self) -> Result<(), WTypeErr> {
        if !self.my_role.is_initiator() {
            return Ok(());
        }

        let step = self.handshake.next().ok_or_else(|| {
            WTypeErr::WorkTimeErr(
                "initiator handshake: next() returned None before InitiatorFileSize".to_string(),
            )
        })?;
        if !step.is_initiator() {
            return Err(WTypeErr::WorkTimeErr(
                "initiator handshake: first step must be InitiatorFileSize, got another step"
                    .to_string(),
            ));
        }
        self.queue_handshake_file(&step)?;
        Ok(())
    }

    /// Advance the handshake after the last outgoing file byte has been consumed.
    ///
    /// Returns `true` when the handshake produced a new file or installed the key.
    /// Peer-owned size steps are left for the receive path and return `false`.
    /// Validation order: finished handshake, non-empty outgoing file, next step.
    ///
    /// Errors from installing the key or queueing the next file are terminal: the
    /// handshake step may already be consumed. Callers must stop using the
    /// connection after such an error.
    pub(crate) fn advance_handshake_after_empty_file(&mut self) -> Result<bool, WTypeErr> {
        if self.handshake_is_end() || self.file_splitter.i_have_some_send() {
            return Ok(false);
        }

        match self.handshake.next() {
            Some(AtomHandFile::EndOfHandMake(key)) => {
                self.install_handshake_key(key)?;
                Ok(true)
            },
            Some(step @ AtomHandFile::InitiatorFileSize(_)) if self.my_role.is_initiator() => {
                self.queue_handshake_file(&step)
            },
            Some(step @ AtomHandFile::PassiveFileSize(_)) if self.my_role.is_passive() => {
                self.queue_handshake_file(&step)
            },
            Some(AtomHandFile::InitiatorFileSize(_) | AtomHandFile::PassiveFileSize(_)) | None => {
                Ok(false)
            },
        }
    }

    /// Ask the handshake for the next local file and put it into the splitter.
    ///
    /// The role and splitter preconditions are checked before `handshake.send()`.
    /// A role mismatch, a busy splitter, a zero declared size, or a declared size
    /// above `max_len_of_file` is rejected without changing state.
    ///
    /// `HandMaker::send()` consumes the current handshake step. Any error from
    /// `send()` or from writing the returned file is therefore terminal: the step
    /// may already be consumed and cannot be replayed. Such errors set `was_killed`
    /// and abort the close state; the connection must not be used again.
    pub(crate) fn queue_handshake_file(
        &mut self,
        step: &AtomHandFile<EndCpt>,
    ) -> Result<bool, WTypeErr> {
        let declared_len = match step {
            AtomHandFile::InitiatorFileSize(len) | AtomHandFile::PassiveFileSize(len) => Some(*len),
            AtomHandFile::EndOfHandMake(_) => None,
        };
        let (step_name, local_must_send) = match step {
            AtomHandFile::InitiatorFileSize(_) => {
                ("InitiatorFileSize", self.my_role.is_initiator())
            },
            AtomHandFile::PassiveFileSize(_) => ("PassiveFileSize", self.my_role.is_passive()),
            AtomHandFile::EndOfHandMake(_) => ("EndOfHandMake", false),
        };
        if !local_must_send {
            return Err(WTypeErr::WorkTimeErr(format!(
                "handshake role/step mismatch: {:?} cannot send {step_name}",
                self.my_role
            )));
        }
        if self.file_splitter.i_have_some_send() {
            return Err(WTypeErr::WorkTimeErr(
                "handshake file would overwrite a pending outgoing file".to_string(),
            ));
        }
        if let Some(declared_len) = declared_len {
            if declared_len == 0 {
                return Err(WTypeErr::WorkTimeErr(format!(
                    "handshake {step_name} declares an empty file"
                )));
            }
            if let Some(max_len) = self.file_splitter.max_len_of_file
                && declared_len > max_len
            {
                return Err(WTypeErr::WorkTimeErr(format!(
                    "handshake {step_name} declares {declared_len} bytes, above max_len_of_file \
                     {max_len}"
                )));
            }
        }

        let file = match self.handshake.send() {
            Ok(file) => file,
            Err(error) => {
                return Err(self.abort_after_handshake_send_error(format!(
                    "handshake.send: {error}"
                )));
            },
        };
        if let Err(error) = self.file_splitter.write_new_rc_file(file) {
            return Err(self.abort_after_handshake_send_error(format!(
                "handshake {step_name} file: {error}"
            )));
        }
        Ok(true)
    }

    /// Abort the connection after a handshake step may already be consumed.
    ///
    /// `HandMaker::send()` consumes the current step. A failure after that point
    /// cannot be rolled back, so the only safe state is a terminal one.
    fn abort_after_handshake_send_error(&mut self, message: String) -> WTypeErr {
        self.was_killed = true;
        self.close.abort();
        WTypeErr::WorkTimeErr(format!(
            "{message}; connection aborted because the handshake step may already be consumed"
        ))
    }

    /// Install the handshake key and finalize both old-data boundaries.
    fn install_handshake_key(&mut self, key: EndCpt) -> Result<(), WTypeErr> {
        let new_key = Tencrer::new(&key.get_symmetric_key_byte_vec(), None)
            .map_err(|error| WTypeErr::WorkTimeErr(format!("new key: {error}")))?;
        let outgoing_old_data_until = self.ctrs.my_data.checked_sub(1);
        let incoming_old_data_until = self
            .incoming_data_seen
            .then_some(self.ctrs.frend_data);
        self.encrypt.install_new(
            new_key,
            outgoing_old_data_until,
            incoming_old_data_until,
        )?;

        // Retry pre-switch packets with the newly active key. Every stored packet is
        // re-authenticated; a failed retry is dropped without committing any state.
        self.replay_intermediate_packets();
        Ok(())
    }

    /// Whether the terminal close path still may replay the cached final LAST.
    fn cached_final_fback_may_retry(&self) -> bool {
        self.final_fback_retry_pending
            && self.final_fback_cache.is_some()
            && self.final_fback_resend_attempts
                < self.connect_param().max_num_attempts_resend_package()
    }

    /// Replay the exact cached final LAST after an authenticated duplicate close request.
    ///
    /// The terminal close path may not build a new fback: the fback counter, flags, and
    /// authentication tag must stay identical to the original final packet. The helper
    /// therefore sends the cached bytes verbatim under the same retry budget as an
    /// ordinary reliable packet. Once that budget is exhausted it stops responding
    /// silently; the peer's own close-request retry limit is the matching backstop.
    pub(crate) fn send_cached_final_fback<F>(
        &mut self,
        send_api: &mut F,
    ) -> Result<SendResult, WTypeErr>
    where
        F: FnMut(&[u8]) -> Result<(), String>,
    {
        // This helper is an internal transition, not a public "maybe send" method.
        // Its caller must first observe `final_fback_retry_pending`; reaching here
        // without that request means the close state machine and the caller disagree.
        if !self.final_fback_retry_pending {
            return Err(WTypeErr::WorkTimeErr(
                "send_cached_final_fback called without a pending retry".to_string(),
            ));
        }
        let Some(bytes) = self.final_fback_cache.as_ref() else {
            return Err(WTypeErr::WorkTimeErr(
                "send_cached_final_fback has no cached final packet".to_string(),
            ));
        };
        let attempt_limit = self.connect_param().max_num_attempts_resend_package();
        if self.final_fback_resend_attempts >= attempt_limit {
            self.final_fback_retry_pending = false;
            return Ok(SendResult::Nothing);
        }

        let sent_len = bytes.len();
        let is_fake = self.final_fback_is_fake;
        send_api(bytes)
            .map_err(|error| WTypeErr::WorkTimeErr(format!("send_api: {error}")))?;
        self.final_fback_resend_attempts = self.final_fback_resend_attempts.saturating_add(1);
        self.final_fback_retry_pending = false;
        Ok(SendResult::from_outcome(SendOutcome {
            sent_len,
            is_fake,
            sent_kind: SendKind::Fback,
            reported_next_resend_at: None,
        }))
    }

    /// Build and physically send one feedback packet from the fback queue.
    ///
    /// Returns [`SendResult::Nothing`] when the queue is empty and no fake fback was requested.
    /// `send_api` is the physical transport sink: it is called exactly once with
    /// `non_alloc_buf[..sent_len]` and must copy or consume those bytes synchronously.
    /// It must not borrow the connection or call back into it.
    ///
    /// A real fback consumes the queue only after the callback accepts the packet; a
    /// fake fback never consumes it. On callback error the queue, including its first
    /// arrival timestamp, remains untouched and the fback counter does not advance.
    /// Fback packets are best-effort and never enter `wait_queue`. The result reports
    /// only the send that this call performed; scheduling comes from `next_wake_in()`.
    pub fn send_fback<F>(
        &mut self,
        fake_mode: FakeMode,
        mut send_api: F,
        curent_time: f32,
    ) -> Result<SendResult, WTypeErr>
    where
        F: FnMut(&[u8]) -> Result<(), String>,
    {
        if self.close.is_closed() {
            // Calling `send_fback` after close without a retry request is a legal
            // no-op. Only an authenticated duplicate close request arms the cached
            // replay transition.
            if !self.final_fback_retry_pending {
                return Ok(SendResult::Nothing);
            }
            return self.send_cached_final_fback(&mut send_api);
        }
        let queue_empty = self
            .fback_queue
            .try_borrow()
            .map_err(|_| {
                WTypeErr::WorkTimeErr("fback_queue is already mutably borrowed".to_string())
            })?
            .is_empty();
        let close_pending = self.close.close_ack_pending() || self.close.final_close_pending();
        let explicit_fake = fake_mode.allows_empty_fback() || (queue_empty && close_pending);
        if queue_empty && !explicit_fake {
            return Ok(SendResult::Nothing);
        }
        let effective_fake = if queue_empty && close_pending {
            FakeMode::Fake
        } else {
            fake_mode
        };
        let serialized_len = if queue_empty {
            0
        } else {
            self.fback_queue
                .try_borrow()
                .map_err(|_| {
                    WTypeErr::WorkTimeErr("fback_queue is already mutably borrowed".to_string())
                })?
                .payload_len_in_bytes()
                .map_err(|error| {
                    WTypeErr::WorkTimeErr(format!(
                        "fback_queue payload_len_in_bytes: {error:?}"
                    ))
                })?
        };
        let close_ack = self.close.close_ack_pending();
        let final_close = self.close.final_close_pending();
        let nctr = {
            let mut x = self.ctrs.my_fback;
            add_two(&mut x).map_err(WTypeErr::WorkTimeErr)?;
            x
        };
        let outcome = self.build_fback_packet(
            effective_fake,
            serialized_len,
            self.ctrs.my_fback,
            close_ack,
            final_close,
            curent_time,
            &mut send_api,
        )?;

        self.ctrs.my_fback = nctr;
        if close_ack {
            self.close.clear_ack_pending();
        }
        if final_close {
            // The final LAST is a control packet, not a queued reliable packet. Keep an
            // exact copy so a later authenticated duplicate close request can trigger a
            // replay without rebuilding bytes or advancing the fback counter.
            let final_bytes = match self.sent_packet(outcome.sent_len) {
                Ok(bytes) => bytes.to_vec().into_boxed_slice(),
                Err(error) => {
                    return Err(self.abort_after_transport_success(format!(
                        "cache final fback: {}",
                        error.err_to_str()
                    )));
                },
            };
            self.final_fback_cache = Some(final_bytes);
            self.final_fback_retry_pending = false;
            self.final_fback_resend_attempts = 0;
            self.final_fback_is_fake = outcome.is_fake;
            self.close.note_final_sent();
            self.was_killed = true;
        }
        self.refresh_close_state(curent_time);
        Ok(SendResult::from_outcome(outcome))
    }

    /// Build and send one fback packet.
    ///
    /// The queue is read-only while the packet is built. It is cleared through
    /// `WSFbackQueue::clear()` only after the transport callback accepts the packet;
    /// build, length, or callback errors leave the batch untouched. The `Rc` handle is
    /// cloned so the payload closure can borrow the queue without borrowing `self`
    /// while `send_any_pack` holds `&mut self`.
    #[allow(clippy::too_many_arguments)]
    fn build_fback_packet<F>(
        &mut self,
        fake_mode: FakeMode,
        serialized_len: usize,
        packet_ctr: u64,
        close_ack: bool,
        final_close: bool,
        curent_time: f32,
        send_api: &mut F,
    ) -> Result<SendOutcome, WTypeErr>
    where
        F: FnMut(&[u8]) -> Result<(), String>,
    {
        let fback_queue = Rc::clone(&self.fback_queue);
        let outcome = self.send_any_pack_with_flags(
            WhatSend::Fback,
            fake_mode,
            Some(serialized_len),
            serialized_len,
            packet_ctr,
            close_ack || final_close,
            final_close,
            |gate| {
                let queue = fback_queue.try_borrow().map_err(|_| {
                    PayloadErr::FbackQueue(
                        "fback_queue is already mutably borrowed".to_string(),
                    )
                })?;
                get_any_payload(
                    &mut PayloadSource::Fback {
                        queue: &queue,
                        current_time: curent_time,
                    },
                    gate,
                )
            },
        )?;

        self.deliver_packet(outcome.sent_len, send_api)?;

        if !outcome.is_fake {
            self.fback_queue
                .try_borrow_mut()
                .map_err(|_| {
                    WTypeErr::WorkTimeErr("fback_queue is already borrowed".to_string())
                })?
                .clear();
            self.fback_immediate = false;
        }
        Ok(outcome)
    }

    /// Retransmit every data packet whose effective retransmission time has expired.
    ///
    /// A packet is due when
    /// `p_order + sleep_time_fback + rto_noise_filtering <= current_time`. The stored
    /// `p_order` remains the raw RTO deadline; the two guards give the fback batch time
    /// to return and absorb timer noise before an unnecessary resend is attempted.
    /// Packets keep their original counter and fake/real identity; the stored packet is
    /// the only source of truth, so there is no force-real/force-fake argument.
    ///
    /// `send_api` is the physical transport sink. It is called exactly once for every
    /// rebuilt packet, including fake data, with exactly the bytes in
    /// `non_alloc_buf[..sent_len]`; it must copy or consume those bytes synchronously.
    /// It must not borrow the connection mutably or call back into it. A callback error
    /// is mapped to `WTypeErr::WorkTimeErr("send_api: ...")` and leaves the current
    /// packet queued with unchanged attempts.
    ///
    /// A successful callback records one EMA resend event; the first success in the
    /// scan also applies the one-scan RTO backoff. Then the packet is removed, its
    /// attempts are incremented, and it is reinserted under the same counter. The
    /// snapshot contract only guarantees that the entry was present when the scan
    /// started. The remove/increment/push sequence can still fail on an inconsistent
    /// queue (missing entry, attempts overflow, or rejected reinsertion). Because the
    /// bytes were already sent, any such failure is terminal: the connection sets
    /// `was_killed` and aborts its close state instead of pretending the resend scan
    /// completed atomically. A callback failure happens before this boundary and leaves
    /// the current packet queued with unchanged attempts.
    /// Returns [`SendResult::Nothing`] when no packet is due. `reported_next_resend_at`
    /// is the effective deadline of the last reinserted packet, for reporting only.
    /// Use `next_wake_in()` for the next scheduling decision.
    pub fn send_resending<F>(
        &mut self,
        mut send_api: F,
        curent_time: f32,
    ) -> Result<SendResult, WTypeErr>
    where
        F: FnMut(&[u8]) -> Result<(), String>,
    {
        if self.close.is_closed() {
            return Ok(SendResult::Nothing);
        }
        let mut due = std::mem::take(&mut self.prealoc_buf_wait_queue);
        let result = self.resend_due_packets(&mut due, &mut send_api, curent_time);
        due.clear();
        self.prealoc_buf_wait_queue = due;
        let outcome = result.map(SendResult::from_option);
        if outcome.is_ok() {
            self.refresh_close_state(curent_time);
        }
        outcome
    }

    /// Scan the wait queue, rebuild each expired packet, and deliver it to `send_api`.
    fn resend_due_packets<F>(
        &mut self,
        due: &mut Vec<(u64, f32, UnconfirmedPacket)>,
        send_api: &mut F,
        curent_time: f32,
    ) -> Result<Option<SendOutcome>, WTypeErr>
    where
        F: FnMut(&[u8]) -> Result<(), String>,
    {
        let due_limit = curent_time
            - self.connect_param().sleep_time_fback()
            - self.connect_param().rto_noise_filtering();
        self.wait_queue
            .get_elements_to(due_limit, Some(due))
            .map_err(|error| {
                WTypeErr::WorkTimeErr(format!("wait_queue.get_elements_to: {error:?}"))
            })?;
        if due.is_empty() {
            return Ok(None);
        }

        let attempt_limit = self.connect_param().max_num_attempts_resend_package();
        let mut last_reinserted: Option<SendOutcome> = None;
        let mut backed_off = false;

        for (ctr, _p_order, packet) in due.iter() {
            if packet.attempts >= attempt_limit {
                self.was_killed = true;
                return Err(WTypeErr::WorkTimeErr(format!(
                    "packet ctr {ctr} has {} attempts, max_num_attempts_resend_package is \
                     {attempt_limit}",
                    packet.attempts
                )));
            }
            let outcome = self.send_one_resend(*ctr, packet, send_api, curent_time, &mut backed_off)?;
            last_reinserted = Some(outcome);
        }

        Ok(last_reinserted)
    }

    /// Build, physically send, and reinsert one due packet.
    ///
    /// The queue update happens only after the transport callback accepts the bytes.
    /// A callback failure therefore leaves the current packet with its old attempts and
    /// `p_order`; earlier successful packets in the same scan stay processed.
    ///
    /// Once `deliver_packet` succeeds, all remaining bookkeeping goes through
    /// [`Self::finish_resend_after_transport`]. That wrapper makes every post-transport
    /// error terminal in one place, so a future fallible step cannot leave the packet
    /// sent but missing from the retransmission queue.
    fn send_one_resend<F>(
        &mut self,
        ctr: u64,
        packet: &UnconfirmedPacket,
        send_api: &mut F,
        curent_time: f32,
        backed_off: &mut bool,
    ) -> Result<SendOutcome, WTypeErr>
    where
        F: FnMut(&[u8]) -> Result<(), String>,
    {
        let payload_len = packet.payload.len();
        let is_fake = packet.is_fake;
        let is_close_request =
            self.close.local_close_requested() && self.close.close_request_sent_ctr() == Some(ctr);
        let outcome = self.send_any_pack_with_flags(
            WhatSend::DataResending,
            FakeMode::from_is_fake(is_fake),
            Some(payload_len),
            payload_len,
            ctr,
            is_close_request,
            false,
            |gate| get_any_payload(&mut PayloadSource::Resend(packet.payload.as_ref()), gate),
        )?;

        self.deliver_packet(outcome.sent_len, send_api)?;
        self.finish_resend_after_transport(ctr, outcome, curent_time, backed_off)
    }

    /// Apply post-transport bookkeeping for one resent packet.
    ///
    /// This is the single terminal boundary for a packet whose bytes were already
    /// accepted by `send_api`. The inner function contains all queue mutations; any
    /// error escaping it means the packet was sent but its retransmission state could
    /// not be updated atomically. There is no safe rollback, so the connection is
    /// poisoned here rather than requiring every future error site to remember
    /// `was_killed` / `close.abort()`.
    fn finish_resend_after_transport(
        &mut self,
        ctr: u64,
        outcome: SendOutcome,
        curent_time: f32,
        backed_off: &mut bool,
    ) -> Result<SendOutcome, WTypeErr> {
        match self.finish_resend_after_transport_inner(ctr, outcome, curent_time, backed_off) {
            Ok(outcome) => Ok(outcome),
            Err(error) => Err(self.abort_after_transport_success(format!(
                "resend queue update for ctr {ctr}: {}",
                error.err_to_str()
            ))),
        }
    }

    /// Infallible-by-contract core of [`Self::finish_resend_after_transport`].
    ///
    /// Every returned error is post-transport and must be wrapped as terminal by the
    /// caller. EMA/backoff are recorded before the queue update because the packet was
    /// really sent even if the queue is inconsistent.
    fn finish_resend_after_transport_inner(
        &mut self,
        ctr: u64,
        mut outcome: SendOutcome,
        curent_time: f32,
        backed_off: &mut bool,
    ) -> Result<SendOutcome, WTypeErr> {
        self.record_resend();
        if !*backed_off {
            self.backoff_latency_after_resend();
            *backed_off = true;
        }

        let (mut stored, _old_p_order) = self
            .wait_queue
            .remove(ctr)
            .map_err(|error| WTypeErr::WorkTimeErr(format!("wait_queue.remove({ctr}): {error:?}")))?
            .ok_or_else(|| {
                WTypeErr::WorkTimeErr(format!(
                    "wait_queue.remove({ctr}): snapshot invariant violated: packet disappeared during resend scan"
                ))
            })?;

        stored.attempts = stored
            .attempts
            .checked_add(1)
            .ok_or_else(|| WTypeErr::WorkTimeErr("resend attempts overflow".to_string()))?;
        let p_order = curent_time + self.network_latency;
        let applied_p_order = self.push_wait_packet(ctr, p_order, stored)?;
        outcome.reported_next_resend_at = Some(f64::from(
            self.effective_resend_deadline(applied_p_order),
        ));
        Ok(outcome)
    }

    /// Test-only entry point for the post-transport resend boundary.
    #[cfg(test)]
    pub(crate) fn f_finish_resend_after_transport(
        &mut self,
        ctr: u64,
        outcome: SendOutcome,
        curent_time: f32,
        backed_off: &mut bool,
    ) -> Result<SendOutcome, WTypeErr> {
        self.finish_resend_after_transport(ctr, outcome, curent_time, backed_off)
    }
}

//micro tools!
impl_ws_connection! {
    /// Request a local close. No new files are accepted after this call.
    ///
    /// The call is idempotent. An already queued file and reliable packets in the
    /// retransmission queue may continue to drain according to the send rules.
    pub fn kill(&mut self) -> Result<(), WTypeErr> {
        self.was_killed = true;
        self.close.request_local();
        Ok(())
    }

    ///Create a new file to send; if a file already exists or the transfer is incomplete,
    /// an error will occur
    pub fn paste_file(&mut self, file: Rcc<Box<[u8]>>) -> Result<(), WTypeErr> {
        if self.was_killed {
            return Err(WTypeErr::WorkTimeErr("connect_is kill".to_string()));
        }
        if !self.handshake_is_end() {
            return Err(WTypeErr::WorkTimeErr(
                "connection during the key installation process".to_string(),
            ));
        }
        self.file_splitter
            .write_new_rc_file(file)
            .map_err(WTypeErr::WorkTimeErr)
    }

    ///Check if a file can be inserted
    pub fn check_paste_file(&self) -> bool {
        if self.was_killed {
            return false;
        }
        if !self.handshake_is_end() {
            return false;
        }
        !self.file_splitter.i_have_some_send()
    }
}

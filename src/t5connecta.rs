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
use crate::w1types::{
    AtomHandFile, Crcser, EncWis, EndCryptStuctor, HandMaker, Noncer, Randomer, Rcc, Thrasher,
    TrickyBMaker, WisErr,
};
use crate::w1types::{PackAddedStatus, WSQueueState, WTypeErr};
use std::rc::Rc;
/// Relative resend/fback deadline reported by [`WakeState`].
///
/// `None` means there is no deadline. `Some(seconds)` is a non-negative remaining
/// time. `Overdue` means the deadline has already passed and the corresponding path
/// should run immediately.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum WakeDeadline {
    /// No pending deadline.
    None,
    /// Remaining time in seconds, always non-negative.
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

    /// Remaining seconds for `Some`, `0.0` for `Overdue`, and infinity for `None`.
    ///
    /// This is a convenience accessor. Match on the enum when the exact state matters.
    pub fn is_some(self) -> f32 {
        match self {
            Self::Some(seconds) => seconds,
            Self::Overdue => 0.0,
            Self::None => f32::INFINITY,
        }
    }
}

/// One scheduling snapshot for the caller.
///
/// This is the only flow-control signal. `send` means outgoing file data is ready;
/// `fback` and `resend` report the two timer paths. `has_work` is true when any path
/// needs attention.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WakeState {
    /// Deadline for sending the current fback batch.
    pub fback: WakeDeadline,
    /// Deadline for retransmitting the earliest wait-queue packet.
    pub resend: WakeDeadline,
    /// Whether the file splitter has outgoing data ready for `send_data`.
    pub send: bool,
}

impl WakeState {
    /// Whether any send, resend, or fback work is pending.
    pub fn has_work(&self) -> bool {
        self.send || !self.fback.is_none() || !self.resend.is_none()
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
    pub fn send_data<F>(
        &mut self,
        fake_mode: FakeMode,
        mut send_api: F,
        curent_time: f32,
    ) -> Result<SendResult, WTypeErr>
    where
        F: FnMut(&[u8]) -> Result<(), String>,
    {
        let Some(remaining) = self
            .file_splitter
            .remaining_len_of_send_file()
            .map_err(WTypeErr::WorkTimeErr)?
        else {
            return Ok(SendResult::Nothing);
        };
        if remaining == 0 {
            return Ok(SendResult::Nothing);
        }

        self.ensure_wait_queue_has_space()?;

        let pack_ctr = self.ctrs.my_data;
        let nctr = {
            let mut x = self.ctrs.my_data;
            add_two(&mut x).map_err(WTypeErr::WorkTimeErr)?;
            x
        };

        let (mut outcome, payload) =
            self.build_file_data_packet(fake_mode, remaining, pack_ctr)?;

        let p_order = curent_time + self.network_latency;
        let packet = UnconfirmedPacket {
            attempts: 0,
            payload,
            is_fake: outcome.is_fake,
        };
        let applied_p_order = match self.push_wait_packet(pack_ctr, p_order, packet) {
            Ok(priority) => priority,
            Err(error) => {
                self.file_splitter.abort_send();
                return Err(error);
            },
        };
        let packet_bytes = match self.sent_packet(outcome.sent_len) {
            Ok(bytes) => bytes,
            Err(error) => {
                self.file_splitter.abort_send();
                let cause = error.err_to_str();
                self.remove_reserved_wait_packet(pack_ctr, &cause)?;
                return Err(error);
            },
        };

        if let Err(error) = send_api(packet_bytes) {
            self.file_splitter.abort_send();
            let cause = format!("send_api: {error}");
            self.remove_reserved_wait_packet(pack_ctr, &cause)?;
            return Err(WTypeErr::WorkTimeErr(cause));
        }

        if outcome.is_fake {
            self.file_splitter.abort_send();
        } else if let Err(error) = self.file_splitter.commit_send() {
            self.file_splitter.abort_send();
            return Err(WTypeErr::WorkTimeErr(error));
        }

        self.ctrs.my_data = nctr;
        self.advance_handshake_after_empty_file()?;

        self.record_send();
        outcome.reported_next_resend_at = Some(f64::from(
            self.effective_resend_deadline(applied_p_order),
        ));
        Ok(SendResult::from_outcome(outcome))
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

    /// Return the single scheduling snapshot for this connection.
    ///
    /// `fback` and `resend` are relative deadlines. `send` is true when the file
    /// splitter has outgoing data, so the caller should run `send_data`.
    pub fn next_wake_in(&self, now: f32) -> WakeState {
        WakeState {
            fback: self.next_fback_in(now),
            resend: self.next_resend_in(now),
            send: self.file_splitter.i_have_some_send(),
        }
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
    ) -> Result<(SendOutcome, Rc<[u8]>), WTypeErr> {
        let staging = WSFileSplitter {
            max_len_of_file: self.file_splitter.max_len_of_file,
            send_file: self.file_splitter.send_file.take(),
            recv_data: None,

        };
        let mut captured = None;

        let result = {
            let mut source = PayloadSource::File(&staging);
            self.send_any_pack(
                WhatSend::Data,
                fake_mode,
                None,
                real_payload_len,
                packet_ctr,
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
    /// The step must belong to this role and the splitter must be free; otherwise
    /// the state is left unchanged and a deterministic error is returned.
    pub(crate) fn queue_handshake_file(
        &mut self,
        step: &AtomHandFile<EndCpt>,
    ) -> Result<bool, WTypeErr> {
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

        let file = self
            .handshake
            .send()
            .map_err(|error| WTypeErr::WorkTimeErr(format!("handshake.send: {error}")))?;
        self.file_splitter
            .write_new_rc_file(file)
            .map_err(|error| WTypeErr::WorkTimeErr(format!("handshake file: {error}")))?;
        Ok(true)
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

    /// Build and physically send one feedback packet from the fback queue.
    ///
    /// Returns [`SendResult::Nothing`] when the queue is empty and no fake fback was requested.
    /// `send_api` is the physical transport sink: it is called exactly once with
    /// `non_alloc_buf[..sent_len]` and must copy or consume those bytes synchronously.
    /// It must not borrow the connection or call back into it.
    ///
    /// A real fback consumes the queue only after the callback accepts the packet; a
    /// fake fback never consumes it. On callback error the queue, including its first
    /// arrival timestamp, is restored and the fback counter does not advance. Fback
    /// packets are best-effort and never enter `wait_queue`. The result reports only
    /// the send that this call performed; scheduling comes from `next_wake_in()`.
    pub fn send_fback<F>(
        &mut self,
        fake_mode: FakeMode,
        mut send_api: F,
        curent_time: f32,
    ) -> Result<SendResult, WTypeErr>
    where
        F: FnMut(&[u8]) -> Result<(), String>,
    {

        let explicit_fake = fake_mode.allows_empty_fback();
        let serialized_len = {
            let queue = self.fback_queue.try_borrow().map_err(|_| {
                WTypeErr::WorkTimeErr("fback_queue is already mutably borrowed".to_string())
            })?;
            if queue.is_empty() && !explicit_fake {
                return Ok(SendResult::Nothing);
            }
            if queue.is_empty() {
                0
            } else {
                queue.payload_len_in_bytes().map_err(|error| {
                    WTypeErr::WorkTimeErr(format!(
                        "fback_queue payload_len_in_bytes: {error:?}"
                    ))
                })?
            }
        };
        let nctr = {
            let mut x = self.ctrs.my_fback;
            add_two(&mut x).map_err(WTypeErr::WorkTimeErr)?;
            x
        };
        let outcome = self.build_fback_packet(
            fake_mode,
            serialized_len,
            self.ctrs.my_fback,
            curent_time,
            &mut send_api,
        )?;

        self.ctrs.my_fback = nctr;
        Ok(SendResult::from_outcome(outcome))
    }

    /// Build and send one fback packet.
    ///
    /// The queue is read-only while the packet is built. It is cleared through
    /// `WSFbackQueue::clear()` only after the transport callback accepts the packet;
    /// build, length, or callback errors leave the batch untouched. The `Rc` handle is
    /// cloned so the payload closure can borrow the queue without borrowing `self`
    /// while `send_any_pack` holds `&mut self`.
    fn build_fback_packet<F>(
        &mut self,
        fake_mode: FakeMode,
        serialized_len: usize,
        packet_ctr: u64,
        curent_time: f32,
        send_api: &mut F,
    ) -> Result<SendOutcome, WTypeErr>
    where
        F: FnMut(&[u8]) -> Result<(), String>,
    {
        let fback_queue = Rc::clone(&self.fback_queue);
        let outcome = self.send_any_pack(
            WhatSend::Fback,
            fake_mode,
            Some(serialized_len),
            serialized_len,
            packet_ctr,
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

        let packet_bytes = self.sent_packet(outcome.sent_len)?;
        if let Err(error) = send_api(packet_bytes) {
            return Err(WTypeErr::WorkTimeErr(format!("send_api: {error}")));
        }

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
    /// snapshot contract guarantees that every packet yielded by `get_elements_to` is
    /// still present for the matching `remove(ctr)` in the same scan, so a successful
    /// send is never silently dropped and never produces a duplicate.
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
        let mut due = std::mem::take(&mut self.prealoc_buf_wait_queue);
        let result = self.resend_due_packets(&mut due, &mut send_api, curent_time);
        due.clear();
        self.prealoc_buf_wait_queue = due;
        result.map(SendResult::from_option)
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
    /// `packet` came from the snapshot taken by this same `resend_due_packets` call, so
    /// `wait_queue.remove(ctr)` must find it. A missing entry is an internal invariant
    /// violation, reported as an error instead of being treated as a successful no-op.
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
        let mut outcome = self.send_any_pack(
            WhatSend::DataResending,
            FakeMode::from_is_fake(is_fake),
            Some(payload_len),
            payload_len,
            ctr,
            |gate| get_any_payload(&mut PayloadSource::Resend(packet.payload.as_ref()), gate),
        )?;

        let packet_bytes = self.sent_packet(outcome.sent_len)?;
        send_api(packet_bytes)
            .map_err(|error| WTypeErr::WorkTimeErr(format!("send_api: {error}")))?;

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
}

//micro tools!
impl_ws_connection! {
    ///adds a packet to both the fback and udp queues simultaneously
    pub(crate) fn get_queque_process(
        &mut self,
        ctr: u64,
        ctr_p: f32,
        data_pack: Rc<[u8]>,
    ) -> Result<PackAddedStatus, WisErr<String, String>> {
        let fback_queue = Rc::clone(&self.fback_queue);
        let mut fback_queue = fback_queue.try_borrow_mut().map_err(|_| {
            WisErr::Critical("fback_queue is already borrowed".to_string())
        })?;

        if fback_queue.free_space()? > 0 {
            if WSQueueState::ElemIdIsBig != self.udp_queue.insert(ctr, &data_pack) {
                fback_queue.push(ctr, ctr_p).map_err(|err| match err {
                    WisErr::Warning(message) => {
                        WisErr::Warning(format!("fback_queue err: {message}"))
                    }
                    WisErr::Critical(message) => {
                        WisErr::Critical(format!("critical fback_queue err: {message}"))
                    }
                })?;

                return Ok(PackAddedStatus::WasAdded);
            }
            return Ok(PackAddedStatus::UdpQueueCtrIsBig);
        }
        Ok(PackAddedStatus::FbackQueueIsfull)
    }

    /// Request a local close. No new files are accepted after this call.
    ///
    /// The call is idempotent. An already queued file and reliable packets in the
    /// retransmission queue may continue to drain according to the send rules.
    pub fn kill(&mut self) -> Result<(), WTypeErr> {
        self.was_killed = true;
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

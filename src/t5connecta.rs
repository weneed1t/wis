//! Connection-level send orchestration and public send/receive contracts.
//!
//! Low-level payload adapters and packet construction live in `t5packets`.

#[allow(unused_imports)]
pub(crate) use crate::t5packets::build_head_byte;
pub use crate::t5packets::{PayloadErr, SendKind, SendOutcome};
pub(crate) use crate::t5packets::{PayloadSource, WhatSend, get_any_payload};

use crate::t3files_m::WSFileSplitter;
use crate::t5conn_new::*;
use crate::w1types::{
    AtomHandFile, Crcser, EncWis, EndCryptStuctor, HandMaker, Noncer, Randomer, Rcc, Thrasher,
    TrickyBMaker, WisErr,
};
use crate::w1types::{PackAddedStatus, WSQueueState, WTypeErr};
use std::rc::Rc;

/// Result of processing one inbound packet.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct RecvOutcome {
    /// Fully reassembled user file, when this call completed one.
    pub completed_file: Option<Rcc<Box<[u8]>>>,
    /// Whether the handshake state advanced during this call.
    pub handshake_progressed: bool,
    /// Whether an fback payload was processed.
    pub fback_processed: bool,
    /// Whether fback processing detected a missing data packet.
    pub missing_packet_detected: bool,
    /// Whether the file splitter still has outgoing file data.
    pub file_splitter_has_send_data: bool,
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
    /// Build one data packet when the file splitter has payload to send.
    ///
    /// Returns `Ok(None)` when there is nothing to send. A successful real or fake
    /// packet is stored in `wait_queue` under its data counter and the counter
    /// advances only after the packet has been built.
    pub fn send_data<F>(
        &mut self,
        force_no_edit_pack_type: Option<bool>,
        _paste_api: F,
        curent_time: f32,
    ) -> Result<Option<SendOutcome>, WTypeErr>
    where
        F: FnMut(&mut [u8]) -> Result<(), PayloadErr>,
    {
        let Some(remaining) = self
            .file_splitter
            .remaining_len_of_send_file()
            .map_err(WTypeErr::WorkTimeErr)?
        else {
            return Ok(None);
        };
        if remaining == 0 {
            return Ok(None);
        }

        self.ensure_wait_queue_has_space()?;

        let packet_ctr = self.ctrs.my_data;
        let mut next_ctr = packet_ctr;
        add_two(&mut next_ctr).map_err(WTypeErr::WorkTimeErr)?;

        let (mut outcome, payload) =
            self.build_file_data_packet(force_no_edit_pack_type, remaining, packet_ctr)?;

        self.ctrs.my_data = next_ctr;
        let p_order = curent_time + self.network_latency;
        let packet = UnconfirmedPacket {
            attempts: 0,
            payload: Rc::from(payload.into_boxed_slice()),
            is_fake: outcome.is_fake,
        };
        self.push_wait_packet(packet_ctr, p_order, packet)?;

        self.advance_handshake_after_empty_file()?;

        self.record_send();
        outcome.next_resend_at = Some(f64::from(self.effective_resend_deadline(p_order)));
        Ok(Some(outcome))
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

    /// Record one successful normal data send in the resend/send EMA.
    fn record_send(&mut self) {
        self.resend_share.next(0.0);
        self.refresh_unstability();
    }

    /// Record one successful physical resend in the resend/send EMA.
    ///
    /// Wired by the transport callback in step 11_3.
    #[allow(dead_code)]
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
        #[allow(clippy::as_conversions)]
        {
            self.network_unstability = share.clamp(0.0, 1.0) as f32;
        }
    }

    /// Apply one multiplicative RTO backoff for a resend scan.
    ///
    /// The caller applies this once per scan, not once per packet. Wired by step 11_3.
    #[allow(dead_code)]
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
    pub(crate) fn f_resend_share_share(&self) -> f64 {
        self.resend_share.get()
    }

    /// Build one data packet from the file splitter and capture its useful payload.
    ///
    /// The splitter is moved out temporarily so the packet builder can borrow the
    /// connection mutably while the payload callback reads file bytes.
    fn build_file_data_packet(
        &mut self,
        force_no_edit_pack_type: Option<bool>,
        real_payload_len: usize,
        packet_ctr: u64,
    ) -> Result<(SendOutcome, Vec<u8>), WTypeErr> {
        let max_len = self.connect_param().max_len_file();
        let placeholder = WSFileSplitter::new(max_len).map_err(WTypeErr::WorkTimeErr)?;
        let mut splitter = std::mem::replace(&mut self.file_splitter, placeholder);
        let mut captured = Vec::new();
        let mut source = PayloadSource::File(&mut splitter);

        let result = self.send_any_pack(
            WhatSend::Data,
            force_no_edit_pack_type,
            None,
            real_payload_len,
            packet_ctr,
            |gate| {
                captured.clear();
                get_any_payload(&mut source, gate)?;
                captured.extend_from_slice(gate);
                Ok(())
            },
        );

        self.file_splitter = splitter;
        result.map(|outcome| (outcome, captured))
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
    fn push_wait_packet(
        &mut self,
        ctr: u64,
        p_order: f32,
        packet: UnconfirmedPacket,
    ) -> Result<(), WTypeErr> {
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

    /// Build one feedback packet from the fback queue.
    ///
    /// Returns `Ok(None)` when the queue is empty and no fake fback was requested.
    /// A real fback consumes the queue only after a successful packet build; a fake
    /// fback never consumes it. Fback packets are best-effort and never enter
    /// `wait_queue`.
    pub fn send_fback<F>(
        &mut self,
        force_no_edit_pack_type: Option<bool>,
        _paste_api: F,
        curent_time: f32,
    ) -> Result<Option<SendOutcome>, WTypeErr>
    where
        F: FnMut(&mut [u8]) -> Result<(), PayloadErr>,
    {
        let explicit_fake = matches!(force_no_edit_pack_type, Some(false));
        if self.fback_queue.is_empty() && !explicit_fake {
            return Ok(None);
        }

        let packet_ctr = self.ctrs.my_fback;
        let mut next_ctr = packet_ctr;
        add_two(&mut next_ctr).map_err(WTypeErr::WorkTimeErr)?;

        let serialized_len = if self.fback_queue.is_empty() {
            0
        } else {
            self.fback_queue
                .payload_len_in_bytes()
                .map_err(|error| {
                    WTypeErr::WorkTimeErr(format!(
                        "fback_queue payload_len_in_bytes: {error:?}"
                    ))
                })?
        };

        let outcome = self.build_fback_packet(
            force_no_edit_pack_type,
            serialized_len,
            packet_ctr,
            curent_time,
        )?;
        self.ctrs.my_fback = next_ctr;
        Ok(Some(outcome))
    }

    /// Build one fback packet and restore the queue if the build fails.
    ///
    /// The queue is moved out so the payload callback can borrow it while
    /// `send_any_pack` borrows the connection mutably.
    fn build_fback_packet(
        &mut self,
        force_no_edit_pack_type: Option<bool>,
        serialized_len: usize,
        packet_ctr: u64,
        curent_time: f32,
    ) -> Result<SendOutcome, WTypeErr> {
        let placeholder = self.fback_queue.clone();
        let mut queue = std::mem::replace(&mut self.fback_queue, placeholder);
        let backup = queue.clone();

        let result = self.send_any_pack(
            WhatSend::Fback,
            force_no_edit_pack_type,
            Some(serialized_len),
            serialized_len,
            packet_ctr,
            |gate| {
                get_any_payload(
                    &mut PayloadSource::Fback {
                        queue: &mut queue,
                        current_time: curent_time,
                    },
                    gate,
                )
            },
        );

        self.fback_queue = if result.is_ok() { queue } else { backup };
        result
    }

    /// Retransmit every data packet whose effective retransmission time has expired.
    ///
    /// A packet is due when
    /// `p_order + sleep_time_fback + rto_noise_filtering <= current_time`. The stored
    /// `p_order` remains the raw RTO deadline; the two guards give the fback batch time
    /// to return and absorb timer noise before an unnecessary resend is attempted.
    /// Packets keep their original counter and fake/real identity. A successful resend
    /// removes and reinserts exactly one queue entry with an incremented attempt count.
    /// The hint is the effective deadline of the last successfully reinserted packet.
    pub fn send_resending<F>(
        &mut self,
        _force_no_edit_pack_type: Option<bool>,
        _paste_api: F,
        curent_time: f32,
    ) -> Result<Option<SendOutcome>, WTypeErr>
    where
        F: FnMut(&mut [u8]) -> Result<(), PayloadErr>,
    {
        let mut due = std::mem::take(&mut self.prealoc_buf_wait_queue);
        let result = self.resend_due_packets(&mut due, curent_time);
        due.clear();
        self.prealoc_buf_wait_queue = due;
        result
    }

    /// Scan the wait queue and rebuild each expired packet.
    fn resend_due_packets(
        &mut self,
        due: &mut Vec<(u64, f32, UnconfirmedPacket)>,
        curent_time: f32,
    ) -> Result<Option<SendOutcome>, WTypeErr> {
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

        for (ctr, _p_order, packet) in due.iter() {
            if packet.attempts >= attempt_limit {
                self.was_killed = true;
                return Err(WTypeErr::WorkTimeErr(format!(
                    "packet ctr {ctr} has {} attempts, max_num_attempts_resend_package is \
                     {attempt_limit}",
                    packet.attempts
                )));
            }

            let payload_len = packet.payload.len();
            let is_fake = packet.is_fake;
            let mut outcome = self.send_any_pack(
                WhatSend::DataResending,
                Some(!is_fake),
                Some(payload_len),
                payload_len,
                *ctr,
                |gate| get_any_payload(&mut PayloadSource::Resend(packet.payload.as_ref()), gate),
            )?;

            let removed = self.wait_queue.remove(*ctr).map_err(|error| {
                WTypeErr::WorkTimeErr(format!("wait_queue.remove({ctr}): {error:?}"))
            })?;
            let Some((mut stored, _old_p_order)) = removed else {
                continue;
            };

            stored.attempts = stored
                .attempts
                .checked_add(1)
                .ok_or_else(|| WTypeErr::WorkTimeErr("resend attempts overflow".to_string()))?;
            // Keep the queue priority as the raw RTO; the effective resend time adds
            // sleep_time_fback + rto_noise_filtering for the public hint and due scan.
            let p_order = curent_time + self.network_latency;
            self.push_wait_packet(*ctr, p_order, stored)?;
            outcome.next_resend_at = Some(f64::from(self.effective_resend_deadline(p_order)));
            last_reinserted = Some(outcome);
        }

        Ok(last_reinserted)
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
        if self.fback_queue.free_space()? > 0 {
            if WSQueueState::ElemIdIsBig != self.udp_queue.insert(ctr, &data_pack) {
                self.fback_queue.push(ctr, ctr_p).map_err(|err| match err {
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

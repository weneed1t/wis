//! Inbound packet processing: authenticate first, then commit state.
//!
//! The public caller parses a packet once with `get_all_pub_info_of_package` and passes
//! the public metadata here as [`ParsedPacket`]. `recv_data` reconstructs the full
//! counter from the compact public field and the current committed peer counters with
//! `get_counter`; the caller never supplies or reconstructs that counter itself. All
//! values in [`ParsedPacket`] are still untrusted candidates. `recv_data` changes
//! counters, close state, queues, or files only after `crypt` has authenticated the
//! packet.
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
use crate::impl_ws_connection;
use crate::t0pology::PackTopology;
use crate::t1fields;
use crate::t1queues::WSFbackQueue;
use crate::t5conn_new::WsConnection;
use crate::t5connecta::RecvOutcome;
use crate::w1types::{
    Crcser, Cryptlag, EncWis, EndCryptStuctor, HandMaker, HeadByteStruct, Identified, Noncer,
    PackType, Randomer, Thrasher, TrickyBMaker, WSQueueState, WTypeErr, WisErr,
};
use std::borrow::Cow;
use std::rc::Rc;

/// Storage for one packet's mutable bytes.
///
/// The normal receive path borrows the caller's buffer, so `recv_data` decrypts it in
/// place without copying. A packet retained in the intermediate queue owns its bytes
/// instead, because the queue outlives the caller's receive buffer.
#[derive(Debug)]
pub enum PacketBytes<'pack> {
    /// Borrowed packet bytes for the immediate `recv_data` call.
    PackRef(&'pack mut [u8]),
    /// Owned packet bytes for an element stored in the intermediate queue.
    PackBox(Box<[u8]>),
}

impl PacketBytes<'_> {
    /// Returns the packet bytes as a shared slice.
    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::PackRef(bytes) => bytes,
            Self::PackBox(bytes) => bytes,
        }
    }

    /// Returns the packet bytes as a mutable slice.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        match self {
            Self::PackRef(bytes) => bytes,
            Self::PackBox(bytes) => bytes,
        }
    }
}

impl Clone for PacketBytes<'_> {
    fn clone(&self) -> Self {
        match self {
            Self::PackRef(bytes) => Self::PackBox(bytes.to_vec().into_boxed_slice()),
            Self::PackBox(bytes) => Self::PackBox(bytes.clone()),
        }
    }
}

impl PartialEq for PacketBytes<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

/// One packet whose public fields have already been parsed.
///
/// The packet is **not authenticated**. `recv_data` treats every field as a candidate
/// until decryption succeeds. The head byte is deliberately absent: it lives inside the
/// encrypted region and is only read after authentication. The full counter and packet
/// kind are deliberately absent too: `recv_data` reconstructs them from the compact
/// public counter and the current committed peer counters.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedPacket<'pack, 'topo> {
    /// Packet bytes. Borrowed for the immediate receive path, owned when queued.
    pub pack: PacketBytes<'pack>,
    /// Topology selected for this packet. Borrowed for immediate receive, owned when queued.
    pub topology: Cow<'topo, PackTopology>,
    /// Publicly parsed connection identifiers.
    pub identified: Identified,
    /// Length accepted by public parsing.
    pub len: usize,
    /// TTL after the public parser's single decrement.
    pub ttl: Option<u64>,
    /// Public tricky byte, when configured.
    pub tricky_byte: Option<u8>,
    /// Caller time used to schedule acknowledgements.
    pub current_time: f32,
}

impl<'pack, 'topo> ParsedPacket<'pack, 'topo> {
    /// Builds a receive record from the tuple returned by
    /// `get_all_pub_info_of_package`.
    pub fn from_public_parse(
        (identified, len, ttl, tricky_byte, pack): (
            Identified,
            usize,
            Option<u64>,
            Option<u8>,
            &'pack mut [u8],
        ),
        topology: &'topo PackTopology,
        current_time: f32,
    ) -> Self {
        Self {
            pack: PacketBytes::PackRef(pack),
            topology: Cow::Borrowed(topology),
            identified,
            len,
            ttl,
            tricky_byte,
            current_time,
        }
    }

    /// Converts this record into an owned queue element, replacing the packet bytes
    /// with the pre-decryption copy retained on authentication failure.
    pub(crate) fn into_owned_with_bytes(self, bytes: Box<[u8]>) -> ParsedPacket<'static, 'static> {
        ParsedPacket {
            pack: PacketBytes::PackBox(bytes),
            topology: Cow::Owned(self.topology.into_owned()),
            identified: self.identified,
            len: self.len,
            ttl: self.ttl,
            tricky_byte: self.tricky_byte,
            current_time: self.current_time,
        }
    }
}

/// Map a queue error to a protocol error without exposing a panic path.
fn map_wis_err(context: &str, error: WisErr<String, String>) -> WTypeErr {
    match error {
        WisErr::Warning(message) => WTypeErr::PackageDamaged(format!("{context}: {message}")),
        WisErr::Critical(message) => WTypeErr::WorkTimeErr(format!("{context}: {message}")),
    }
}

/// Convert a protocol data counter into a consecutive reorder-queue slot.
///
/// Data counters advance by two because the low bit is carried inside the compact
/// counter field. The reorder queue advances by one slot per packet, so the protocol bit
/// must be removed before insertion.
fn data_counter_to_reorder_slot(counter: u64) -> Result<u64, WTypeErr> {
    counter
        .checked_shr(1)
        .ok_or_else(|| WTypeErr::WorkTimeErr("data counter shift by one failed".to_string()))
}

impl_ws_connection! {
    /// Process one inbound packet.
    ///
    /// The full counter and packet kind are reconstructed here with
    /// `t1fields::get_counter` from the compact public counter and the currently
    /// committed peer counters. The caller must not supply either value.
    ///
    /// Authentication is the first mutating boundary. A failed authentication returns a
    /// recoverable `PackageDamaged` warning and, only during an unfinished handshake with
    /// a non-full intermediate queue, retains the untouched packet for a later retry.
    ///
    /// Data ordering is deliberate: the packet is inserted into the reorder queue
    /// first. `ElemIdIsBig` means it was not inserted, so the call returns without an
    /// fback, counter update, drain, or any other state change. An accepted data packet
    /// is acknowledged and then updates `frend_data`/`incoming_data_seen` before
    /// `drain_udp_queue`, because a handshake key install reads those values while the
    /// drain processes the completed handshake file. An fback updates `frend_fback` only
    /// after its decrypted payload has been processed successfully.
    ///
    /// The returned `RecvOutcome` reports only what this call did. Use `next_wake_in()`
    /// for the next scheduling decision.
    ///
    /// # Post-authentication drain failures
    ///
    /// Once a data packet is authenticated and inserted into the reorder queue, draining
    /// that queue first removes the contiguous batch from `udp_queue` and then feeds it
    /// to the file splitter and handshake. An error in that second phase cannot restore
    /// the already removed packets, the advanced `last_give_ctr`, or a partially
    /// consumed file stream. Such an error is terminal: this method sets `was_killed`,
    /// aborts the close state, and returns `Err`. The caller must drop the connection.
    pub fn recv_data(
        &mut self,
        mut parsed: ParsedPacket<'_, '_>,
    ) -> Result<RecvOutcome, WTypeErr> {
        let len = parsed.len;
        let (counter, pack_type, deferred_bytes, decrypt_result) = {
            let pack = parsed.pack.as_mut_slice();
            let pack = pack.get_mut(..len).ok_or_else(|| {
                WTypeErr::LenSizeErr(format!(
                    "recv_data: parsed len {len} exceeds packet length"
                ))
            })?;
            let topology = parsed.topology.as_ref();
            let (counter, pack_type) = t1fields::get_counter(
                pack,
                topology,
                self.ctrs.frend_fback,
                self.ctrs.frend_data,
            )?;

            // `crypt` is destructive by contract: after a failed authentication the
            // original wire bytes are gone. Preserve the complete packet before calling
            // it only while a deferred retry is still possible.
            let can_defer = !self.handshake_is_end()
                && self
                    .intermediate_questionable_packages_queue
                    .as_ref()
                    .is_some_and(|queue| queue.free_space() > 0);
            let deferred_bytes = can_defer.then(|| pack.to_vec().into_boxed_slice());
            let decrypt_result = self.decrypt_incoming(pack, topology, pack_type, counter);
            (counter, pack_type, deferred_bytes, decrypt_result)
        };

        if let Err(error) = decrypt_result {
            if matches!(error, WTypeErr::PackageDamaged(_))
                && let Some(bytes) = deferred_bytes
            {
                let deferred = parsed.into_owned_with_bytes(bytes);
                if let Some(queue) = self.intermediate_questionable_packages_queue.as_mut() {
                    // Deliberate best-effort retention: such packets usually arrived
                    // before the key that can decrypt them. If the queue is full, the
                    // packet is probably malformed; otherwise the sender will retransmit
                    // it, so dropping it loses no data.
                    let _ = queue.push(deferred);
                }
            }
            return Err(error);
        }

        // The packet is authentic; the pre-decryption copy is no longer needed.
        drop(deferred_bytes);

        // From here the packet is authentic. Flags may be validated and then applied.
        let pack = parsed.pack.as_mut_slice();
        let topology = parsed.topology.as_ref();
        let head = t1fields::get_headbyte(pack, topology)?;
        Self::validate_received_flags(pack_type, head)?;

        let mut outcome = RecvOutcome::default();

        // A terminal connection is receive-inert. Authentication and public flag
        // validation still run, but no counter, queue, file, or close state may change.
        // The sole exception is an authenticated repeat of the peer close request: it
        // asks us to replay the cached final LAST, so record only that request.
        if self.close.is_closed() {
            if pack_type.is_data()
                && head.is_kill()
                && self.close.close_request_counter() == Some(counter)
                && self.close.final_close_sent()
                && self.final_fback_cache.is_some()
            {
                self.final_fback_retry_pending = true;
            }
            return Ok(outcome);
        }

        // An authenticated fback whose counter was already committed cannot carry new
        // information. Duplicates and delayed older fbacks are therefore idempotent:
        // they must not touch close state, queues, timing, or counters. This also makes
        // a duplicated KILL acknowledgment harmless instead of a protocol abort.
        if pack_type.is_fback()
            && self.incoming_fback_seen
            && counter <= self.ctrs.frend_fback
        {
            return Ok(outcome);
        }

        if pack_type.is_fback() {
            self.recv_fback_packet(
                pack,
                topology,
                head,
                counter,
                parsed.current_time,
                &mut outcome,
            )?;
            self.incoming_fback_seen = true;
            if counter > self.ctrs.frend_fback {
                self.ctrs.frend_fback = counter;
            }
        } else {
            let accepted =
                self.recv_data_packet(pack, topology, counter, head, parsed.current_time)?;
            if !accepted {
                // The packet is outside the reorder window. It was not inserted, not
                // acknowledged, and must not change any connection state.
                return Ok(outcome);
            }

            if counter > self.ctrs.frend_data {
                self.ctrs.frend_data = counter;
            }
            self.incoming_data_seen = true;
            self.drain_udp_queue(&mut outcome)?;
        }

        self.fback_immediate = if self.connect_param().instant_feedback_on_packet_loss()
            && self.udp_queue.gap_in_queue()
        {
            outcome.missing_packet_detected = true;
            true
        } else {
            // Once the gap is filled, the earlier immediate request no longer applies.
            false
        };

        self.refresh_close_state(parsed.current_time);
        Ok(outcome)
    }

    /// Return and remove all fully reassembled user files.
    ///
    /// This is the single pull API for received files, analogous to
    /// [`Self::next_wake_in`] for scheduling. Files are returned in stream order.
    /// Handshake files are consumed internally and never appear here. A deferred
    /// replay or a key installation can complete files outside `recv_data`, so the
    /// queue is drained only by this method.
    pub fn get_files(&mut self) -> Vec<Vec<u8>> {
        self.completed_files.drain(..).collect()
    }
}

impl_ws_connection! {
    /// Select a key and authenticate one packet.
    ///
    /// Fback has no retransmission boundary and therefore always uses the currently
    /// active key. After a local key switch, a late fback encrypted with the old key is
    /// deliberately not accepted: fback is best-effort and is not retransmitted, so the
    /// protocol does not define an old-key fback fallback.
    ///
    /// Data is different. Data packets may be retransmitted and can arrive after the
    /// receiver has installed the new key. `incoming_data_key(counter)` therefore
    /// selects the old key for counters at or below the incoming old-data boundary and
    /// the new key for counters above it.
    ///
    /// `pack_type` and `counter` are still public candidates until `crypt` succeeds.
    /// This helper only chooses a key and authenticates the packet in place; it must not
    /// mutate any connection state.
    ///
    /// Decryption is destructive and in-place by contract. On both success and error,
    /// `pack` no longer contains the original wire packet: success leaves plaintext,
    /// while failure leaves unspecified bytes. A caller that needs the original packet
    /// must copy it before calling this helper.
    fn decrypt_incoming(
        &self,
        pack: &mut [u8],
        topology: &PackTopology,
        pack_type: PackType,
        counter: u64,
    ) -> Result<(), WTypeErr> {
        let key = if pack_type.is_fback() {
            self.encrypt.active_key()?
        } else {
            self.encrypt.incoming_data_key(counter)?
        };

        t1fields::crypt::<Tencrer, Tnoncer, EndCpt>(
            pack,
            topology,
            Cryptlag::Decrypt,
            key,
            Some(&counter),
            None,
        )
    }

    /// Reject flag combinations that have no meaning for the packet kind.
    ///
    /// This check runs after authentication and before any counter, close, queue, or
    /// file state is changed.
    fn validate_received_flags(
        pack_type: PackType,
        head: HeadByteStruct,
    ) -> Result<(), WTypeErr> {
        if pack_type.is_data() && head.is_last_packet_before_close() {
            return Err(WTypeErr::CompileFieldsErr(
                "LAST_PACKET_BEFORE_CLOSE is only valid on fback packets".to_string(),
            ));
        }
        if pack_type.is_fback() && head.need_trim() {
            return Err(WTypeErr::CompileFieldsErr(
                "NEDT is only valid on data packets".to_string(),
            ));
        }
        Ok(())
    }

    /// Apply an authenticated data or fake-data packet.
    ///
    /// Returns `false` when the reorder queue reports `ElemIdIsBig`. In that case the
    /// packet was not inserted, is not acknowledged, and no connection state may be
    /// changed. Returns `true` when the packet was accepted into the reorder queue and
    /// the fback queue. The caller updates `frend_data`/`incoming_data_seen` and drains
    /// the reorder queue only after `true`.
    fn recv_data_packet(
        &mut self,
        pack: &[u8],
        topology: &PackTopology,
        counter: u64,
        head: HeadByteStruct,
        current_time: f32,
    ) -> Result<bool, WTypeErr> {
        let payload = t1fields::payload_sls(pack, topology)?;
        let useful = if head.need_trim() {
            let len = crate::w1utils::pad_trim(payload);
            payload.get(..len).ok_or_else(|| {
                WTypeErr::LenSizeErr("NEDT trim returned an invalid length".to_string())
            })?
        } else {
            payload
        };

        let reorder_counter = data_counter_to_reorder_slot(counter)?;

        // A packet outside the reorder window cannot be acknowledged yet. It is
        // authentic, but it is not committed, so the peer can retransmit it. Do not
        // touch the fback queue or any counter in this case.
        //
        // Build the queued payload lazily: `insert_with` calls the closure only when
        // the packet will actually be inserted. Duplicate and out-of-window packets
        // therefore do not allocate an `Rc<[u8]>` that is immediately discarded.
        let queue_state = self.udp_queue.insert_with(reorder_counter, || {
            if head.is_fake() {
                Rc::from(Vec::<u8>::new().into_boxed_slice())
            } else {
                Rc::from(useful.to_vec().into_boxed_slice())
            }
        });
        if queue_state == WSQueueState::ElemIdIsBig {
            return Ok(false);
        }

        let free = self
            .fback_queue.try_borrow().map_err(|_| WTypeErr::WorkTimeErr("unreal state fback_queue.try_borrow().map_err is borrow ".to_string()))?
            .free_space()
            .map_err(|error| map_wis_err("fback_queue.free_space", error))?;
        if free == 0 {
            return Err(WTypeErr::WorkTimeErr("fback_queue is full".to_string()));
        }
        // Store raw local arrival time. The fback hold time is measured from the
        // first packet in the batch, so adding network_latency here would make the
        // receiver-side wait appear shorter by one one-way latency.
        self.fback_queue.try_borrow_mut().map_err(|_| WTypeErr::WorkTimeErr("unreal state fback_queue.try_borrow_mut().push is borrow ".to_string()))?
            .push(counter, current_time)
            .map_err(|error| map_wis_err("fback_queue.push", error))?;

        if head.is_kill() {
            self.close.note_peer_kill(counter);
            self.was_killed = true;
        }

        Ok(true)
    }

    /// Apply an authenticated fback or fake-fback packet.
    ///
    /// Close flags are validated before the wait queue or timing state is mutated; an
    /// illegal close fback aborts the connection without acknowledging data. A real
    /// fback removes the acknowledged counters from `wait_queue` and updates
    /// RTT/jitter/RTO from the oldest removed deadline. A fake fback only applies close
    /// flags. The final close transitions run after payload processing and may set
    /// `was_killed`.
    ///
    /// Sets `outcome.fback_processed` as soon as the packet enters this path.
    ///
    /// # Errors
    ///
    /// Returns an error when the fback payload or counter field is invalid, when queue
    /// removal fails, or when close validation aborts the connection.
    fn recv_fback_packet(
        &mut self,
        pack: &[u8],
        topology: &PackTopology,
        head: HeadByteStruct,
        counter: u64,
        current_time: f32,
        outcome: &mut RecvOutcome,
    ) -> Result<(), WTypeErr> {
        outcome.fback_processed = true;

        // Validate close flags before mutating the wait queue or timing state. An
        // illegal close fback aborts the connection without acknowledging anything.
        let current_frend_fback = self.ctrs.frend_fback;
        let kill = head.is_kill();
        let last = head.is_last_packet_before_close();
        if kill && last {
            if let Err(reason) = self
                .close
                .check_fback_last(counter, current_frend_fback, true)
            {
                return Err(self.abort_close_protocol(reason));
            }
        } else if last {
            if let Err(reason) = self
                .close
                .check_fback_last(counter, current_frend_fback, false)
            {
                return Err(self.abort_close_protocol(reason));
            }
        } else if kill
            && let Err(reason) = self.close.check_fback_kill(counter, current_frend_fback)
        {
            return Err(self.abort_close_protocol(reason));
        }

        if !head.is_fake() {
            let payload = t1fields::payload_sls(pack, topology)?;
            let counter_len = topology
                .counter_slice()
                .ok_or_else(|| {
                    WTypeErr::CompileFieldsErr(
                        "fback packet topology has no counter field".to_string(),
                    )
                })?
                .2;
            let (removed, min_removed, _max_removed, p_my) =
                WSFbackQueue::<f32>::delete_ctrs_in_byte_pack_from_ws_wait_queue(
                    payload,
                    counter_len,
                    &mut self.wait_queue,
                )
                .map_err(|error| map_wis_err("fback payload", error))?;

            if removed > 0 {
                self.update_timing_on_confirmation(current_time, removed, min_removed, p_my);
            }
        }

        if kill && last {
            if self.data_through_close_received() {
                if let Err(reason) = self
                    .close
                    .note_fback_kill_and_last(counter, current_frend_fback)
                {
                    return Err(self.abort_close_protocol(reason));
                }
                self.was_killed = true;
            } else {
                if let Err(reason) =
                    self.close
                        .check_fback_last(counter, current_frend_fback, true)
                {
                    return Err(self.abort_close_protocol(reason));
                }
                if let Err(reason) = self.close.note_fback_kill(counter, current_frend_fback) {
                    return Err(self.abort_close_protocol(reason));
                }
            }
        } else if last {
            if let Err(reason) = self
                .close
                .check_fback_last(counter, current_frend_fback, false)
            {
                return Err(self.abort_close_protocol(reason));
            }
            if self.data_through_close_received()
                && let Err(reason) = self.close.note_fback_last(counter, current_frend_fback)
            {
                return Err(self.abort_close_protocol(reason));
            }
            if self.close.final_close_received() {
                self.was_killed = true;
            }
        } else if kill
            && let Err(reason) = self.close.note_fback_kill(counter, current_frend_fback)
        {
            return Err(self.abort_close_protocol(reason));
        }

        Ok(())
    }

    /// Abort the connection after an illegal close fback and return the protocol error.
    fn abort_close_protocol(&mut self, reason: &'static str) -> WTypeErr {
        self.close.abort();
        self.was_killed = true;
        WTypeErr::CompileFieldsErr(format!("illegal close fback: {reason}"))
    }

    /// Update RTT/jitter/RTO from one authenticated fback confirmation.
    ///
    /// The sample is derived from the earliest removed wait-queue deadline and the
    /// fback hold time carried by the payload. The hold time is measured from the
    /// first packet that arrived in the batch, so the earliest send deadline is the
    /// closest available raw timestamp; it matches exactly for in-order delivery.
    /// Invalid or negative samples leave `srtt`, `jitter`, and `network_latency`
    /// unchanged.
    fn update_timing_on_confirmation(
        &mut self,
        now: f32,
        removed: usize,
        min_removed_deadline: Option<f32>,
        p_my: f32,
    ) {
        if removed == 0 {
            return;
        }
        let Some(min_deadline) = min_removed_deadline else {
            return;
        };
        if !now.is_finite() || !p_my.is_finite() || !min_deadline.is_finite() {
            return;
        }

        let sample = now - p_my - min_deadline + self.network_latency;
        if !sample.is_finite() || sample < 0.0 {
            return;
        }

        let param = self.connect_param();
        let min = param.min_ms_latency();
        let max = param.max_ms_latency();
        let sample = sample.clamp(min, max);

        let old_srtt = self.srtt;
        let new_srtt = (7.0 / 8.0) * old_srtt + (1.0 / 8.0) * sample;
        let sample_jitter = (old_srtt - sample).abs();
        let new_jitter: f32 =
            ((3.0 / 4.0) * self.jitter + (1.0 / 4.0) * sample_jitter).max(0.0_f32);
        let loss_margin = new_srtt * self.network_unstability;
        let target = new_srtt + 4.0 * new_jitter + loss_margin;
        let new_latency = ((9.0 / 10.0) * self.network_latency + (1.0 / 10.0) * target)
            .clamp(min, max);

        if !new_srtt.is_finite() || !new_jitter.is_finite() || !new_latency.is_finite() {
            return;
        }

        self.srtt = new_srtt;
        self.jitter = new_jitter;
        self.network_latency = new_latency;
    }

    /// Test-only hook for the confirmation timing update.
    #[cfg(test)]
    pub(crate) fn f_update_timing(
        &mut self,
        now: f32,
        removed: usize,
        min_removed_deadline: Option<f32>,
        p_my: f32,
    ) {
        self.update_timing_on_confirmation(now, removed, min_removed_deadline, p_my);
    }

    /// Whether every data counter through an observed close request has arrived in order.
    pub(crate) fn data_through_close_received(&self) -> bool {
        let Some(close_counter) = self.close.close_request_counter() else {
            return true;
        };
        self.ctrs.frend_data >= close_counter && !self.udp_queue.gap_in_queue()
    }

    /// Drain all contiguous reordered packets and feed real payloads to the splitter.
    fn drain_udp_queue(&mut self, outcome: &mut RecvOutcome) -> Result<(), WTypeErr> {
        let mut drained = std::mem::take(&mut self.prealoc_buf_udp_queue);
        debug_assert!(drained.is_empty(),"Error: 'drained' must always be empty before filling!");
        let result = self.drain_udp_queue_inner(&mut drained, outcome);
        drained.clear();
        self.prealoc_buf_udp_queue = drained;
        result
    }

    /// Inner drain split out so the reusable buffer is always restored.
    ///
    /// `get_queue` is the commit point: on success it has already removed the packet
    /// batch from `udp_queue` and advanced `last_give_ctr`. Everything after that is
    /// routed through one terminal boundary. Any file-splitter, commit, completed-file,
    /// or handshake error means the stream can no longer be replayed from the queue, so
    /// the connection must not be used again.
    fn drain_udp_queue_inner(
        &mut self,
        drained: &mut Vec<(u64, Rc<[u8]>)>,
        outcome: &mut RecvOutcome,
    ) -> Result<(), WTypeErr> {
        self.udp_queue
            .get_queue(Some(drained))
            .map_err(|error| map_wis_err("udp_queue.get_queue", error))?;

        self.process_drained_udp_queue(drained, outcome)
            .map_err(|error| self.abort_after_recv_commit(error))
    }

    /// Process a batch that `udp_queue.get_queue` already removed.
    ///
    /// Errors here are internal/invalid-stream failures after the receive commit. The
    /// caller maps every one of them to a terminal connection state, so this function
    /// must not try to compensate by reinserting counters or rolling splitter state
    /// back.
    fn process_drained_udp_queue(
        &mut self,
        drained: &mut [(u64, Rc<[u8]>)],
        outcome: &mut RecvOutcome,
    ) -> Result<(), WTypeErr> {
        let mut files: Vec<Vec<u8>> = Vec::new();

        for (_counter, payload) in drained.iter() {
            // Fake data is authenticated and acknowledged, but contributes no bytes.
            if payload.is_empty() {
                continue;
            }

            files.clear();
            self.file_splitter
                .slices_to_files_as_iter(payload.as_ref(), |file| {
                    files.push(std::mem::take(file));
                    Ok(())
                })
                .map_err(|error| WTypeErr::WorkTimeErr(format!("file splitter: {error}")))?;
            self.file_splitter
                .commit_recv()
                .map_err(|error| WTypeErr::WorkTimeErr(format!("file splitter: {error}")))?;

            for file in files.drain(..) {
                self.handle_completed_file(file, outcome)?;
            }
        }

        Ok(())
    }

    /// Convert a post-`get_queue` receive failure into a terminal error.
    ///
    /// The packets are already gone from `udp_queue` and `last_give_ctr` has advanced,
    /// so reinsertion is rejected and the splitter may be partially consumed. This is
    /// the single place that poisons the connection for all drain processing errors.
    fn abort_after_recv_commit(&mut self, error: WTypeErr) -> WTypeErr {
        self.was_killed = true;
        self.close.abort();
        WTypeErr::WorkTimeErr(format!(
            "{}; connection aborted because the received packet batch was already removed from \
             udp_queue",
            error.err_to_str()
        ))
    }

    /// Route a completed file into the handshake or into the public outcome queue.
    fn handle_completed_file(
        &mut self,
        file: Vec<u8>,
        outcome: &mut RecvOutcome,
    ) -> Result<(), WTypeErr> {
        if self.handshake_is_end() {
            self.completed_files.push_back(file);
            return Ok(());
        }

        self.handshake
            .recv(&file)
            .map_err(|error| WTypeErr::WorkTimeErr(format!("handshake.recv: {error}")))?;
        outcome.handshake_progressed = true;

        if self.advance_handshake_after_empty_file()? {
            outcome.handshake_progressed = true;
        }
        Ok(())
    }

    /// Retry packets deferred before the key switch, authenticating each one again.
    ///
    /// Errors are best-effort drops: a deferred packet has never committed any state.
    /// Every file that completes during this internal retry stays in `completed_files`
    /// in stream order for the next `get_files` call.
    pub(crate) fn replay_intermediate_packets(&mut self) {
        let Some(queue) = self.intermediate_questionable_packages_queue.take() else {
            return;
        };

        for deferred in queue.take_all() {
            // Replay is best-effort. A critical error will also surface on later
            // `recv_data` calls; a damaged-packet error is local to this deferred packet
            // and must not stop the loop. The counter and packet kind are reconstructed
            // from the current committed counters, not from values stored at deferral
            // time. Completed files are queued by `handle_completed_file`.
            let _ = self.recv_data(deferred);
        }
    }
}

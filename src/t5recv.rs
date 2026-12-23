//! Inbound packet processing: authenticate first, then commit state.
//!
//! The caller normally parses a packet once with [`crate::parse_packet_with_scheme`] or,
//! for relay/custom topology selection, with
//! [`crate::deep::t5pack_flds::get_all_pub_info_of_package`], then passes the result here
//! as [`crate::ParsedPacket`]. `recv_data` reconstructs the full counter from the compact public
//! field and the current committed peer counters with `get_counter`; the caller never
//! supplies or reconstructs that counter itself. All values in [`crate::ParsedPacket`] are still
//! untrusted candidates. `recv_data` changes counters, close state, queues, or files only
//! after `crypt` has authenticated the packet. Real Data and Fback payloads with the NEDT
//! marker have trailing `pad_maker` padding trimmed before file reassembly or fback
//! counter parsing; fake payloads are ignored after authentication.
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
use crate::w1rcc::WsRc;
use crate::w1types::{
    Crcser, Cryptlag, EncWis, EndCryptStuctor, HandMaker, HeadByteStruct, Identified, Noncer,
    PackType, Randomer, Thrasher, TrickyBMaker, WSQueueState, WTypeErr, WisErr,
};
use std::borrow::Cow;
use std::cell::{RefCell, RefMut};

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
    /// TTL read by public parsing. When the caller requested an edit, this is the value
    /// after the single decrement/increment; otherwise it is the unmodified packet value.
    pub ttl: Option<u64>,
    /// Public tricky byte, when configured.
    pub tricky_byte: Option<u8>,
    /// Caller time used to schedule acknowledgements.
    pub current_time: f32,
}

impl<'pack, 'topo> ParsedPacket<'pack, 'topo> {
    /// Builds a receive record from the tuple returned by
    /// [`crate::deep::t5pack_flds::get_all_pub_info_of_package`]. The high-level
    /// [`crate::parse_packet_with_scheme`] wrapper also constructs this record.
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

/// Acquire the fback queue before any receive queue commit, preserving the
/// borrow-failure mapping of the former separate read and write borrows.
fn try_borrow_fback_for_push<'a>(
    handle: &'a WsRc<RefCell<WSFbackQueue<f32>>>,
) -> Result<RefMut<'a, WSFbackQueue<f32>>, WTypeErr> {
    match handle.try_borrow_mut() {
        Ok(queue) => Ok(queue),
        Err(_) => {
            let message = if handle.try_borrow().is_err() {
                "unreal state fback_queue.try_borrow().map_err is borrow "
            } else {
                "unreal state fback_queue.try_borrow_mut().push is borrow "
            };
            Err(WTypeErr::WorkTimeErr(message.to_string()))
        },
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

/// Extract the useful payload region and strip NEDT padding when present.
///
/// Both data and real fback packets may carry padding in their trailing payload bytes.
/// Fake packets ignore the region entirely.
fn try_get_useful_payload<'a>(
    pack: &'a [u8],
    topology: &PackTopology,
    head: HeadByteStruct,
) -> Result<&'a [u8], WTypeErr> {
    let payload = t1fields::payload_sls(pack, topology)?;
    if head.need_trim() {
        let len = crate::w1utils::pad_trim(payload);
        payload
            .get(..len)
            .ok_or_else(|| WTypeErr::LenSizeErr("NEDT trim returned an invalid length".to_string()))
    } else {
        Ok(payload)
    }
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
        // From here the packet is authentic. Flags may be validated and then applied.
        let (counter, pack_type, deferred_bytes, decrypt_result,pack) = {
            let pack = parsed.pack.as_mut_slice().get_mut(..len).ok_or_else(|| {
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
            (counter, pack_type, deferred_bytes, decrypt_result,pack)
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

        let topology = parsed.topology.as_ref();
        let head = t1fields::get_headbyte(pack, topology)?;
        Self::validate_received_flags(pack_type, head)?;

        let mut outcome = RecvOutcome::default();

        // A terminal connection is receive-inert. Authentication and public flag
        // validation still run, but no counter, file, or close state may change. The
        // sole exception is a retransmitted peer LAST inside the terminal window: it is
        // acknowledged with a fresh ordinary fback so the peer can remove its LAST from
        // the reliable queue.
        if self.close.is_closed() {
            let known_control = pack_type.is_data()
                && ((head.is_kill() && self.close.peer_kill_ctr() == Some(counter))
                    || (head.is_last_packet_before_close()
                        && self.close.peer_last_ctr() == Some(counter)));
            if known_control && self.close.terminal_ack_active(parsed.current_time) {
                let until = parsed.current_time + self.terminal_ack_window();
                self.close.rearm_terminal_ack(until);
                if let Ok(mut queue) = self.fback_queue.try_borrow_mut()
                    && queue.push(counter, parsed.current_time).is_ok() {
                        self.fback_immediate = true;
                    }
            }
            return Ok(outcome);
        }

        // The fback packet counter is a high-water mark for the fback stream, not a
        // cumulative data-ack watermark. An older fback can still carry data counters
        // that are absent from a newer one, so every authenticated fback payload must
        // be processed. Wait-queue removal and close-ack handling are idempotent.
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
        let kill = head.is_kill();
        let last = head.is_last_packet_before_close();
        if kill && last {
            return Err(WTypeErr::CompileFieldsErr(
                "KILL and LAST_PACKET_BEFORE_CLOSE must never share one packet".to_string(),
            ));
        }
        if pack_type.is_fback() && (kill || last) {
            return Err(WTypeErr::CompileFieldsErr(
                "fback carries no KILL or LAST_PACKET_BEFORE_CLOSE flags".to_string(),
            ));
        }
        if pack_type.is_data() && !head.is_fake() && (kill || last) {
            return Err(WTypeErr::CompileFieldsErr(
                "KILL and LAST_PACKET_BEFORE_CLOSE are allowed only on fake data".to_string(),
            ));
        }
        // NEDT is valid on data and fback packets: the receiver trims the trailing
        // padding before file reassembly or fback counter parsing.
        Ok(())
    }

    /// Apply an authenticated data or fake-data packet.
    ///
    /// Returns `false` when the reorder queue reports `ElemIdIsBig`. In that case the
    /// packet was not inserted, is not acknowledged, and no connection state may be
    /// changed. Returns `true` when the packet was accepted into the reorder queue and
    /// the fback queue. The caller updates `frend_data`/`incoming_data_seen` and drains
    /// the reorder queue only after `true`.
    ///
    /// Queue validation is atomic: both the reorder insertion and the fback push are
    /// prepared before either queue is committed. Any fback failure, including a full
    /// queue, returns without mutating either queue, the close flags, or counters.
    fn recv_data_packet(
        &mut self,
        pack: &[u8],
        topology: &PackTopology,
        counter: u64,
        head: HeadByteStruct,
        current_time: f32,
    ) -> Result<bool, WTypeErr> {
        if !self.handshake_is_end()
            && (head.is_kill() || head.is_last_packet_before_close())
        {
            return Err(WTypeErr::CompileFieldsErr(
                "KILL and LAST_PACKET_BEFORE_CLOSE are forbidden before the handshake completes"
                    .to_string(),
            ));
        }
        let useful = try_get_useful_payload(pack, topology, head)?;

        let reorder_counter = data_counter_to_reorder_slot(counter)?;

        // A packet outside the reorder window cannot be acknowledged yet. It is
        // authentic, but it is not committed, so the peer can retransmit it. Do not
        // touch the fback queue or any counter in this case.
        let prepared_udp = match self.udp_queue.prepare_insert(reorder_counter) {
            Ok(prepared) => Some(prepared),
            Err(WSQueueState::ElemIdIsBig) => return Ok(false),
            Err(_) => None,
        };

        // Acquire the fback queue before committing any reorder insertion. All
        // fallible fback work is prepared before either queue is mutated.
        let fback_handle = WsRc::clone(&self.fback_queue);
        let mut fback = try_borrow_fback_for_push(&fback_handle)?;
        let free = fback
            .free_space()
            .map_err(|error| map_wis_err("fback_queue.free_space", error))?;
        if free == 0 {
            return Err(WTypeErr::WorkTimeErr("fback_queue is full".to_string()));
        }
        // Store raw local arrival time. The fback hold time is measured from the
        // first packet in the batch, so adding network_latency here would make the
        // receiver-side wait appear shorter by one one-way latency.
        let prepared_fback = fback
            .prepare_push(counter, current_time)
            .map_err(|error| map_wis_err("fback_queue.push", error))?;

        // Build the queued payload lazily: only a successful reorder insertion needs
        // an owned payload. Both commits below are infallible after validation.
        let payload_item = prepared_udp.as_ref().map(|_| {
            if head.is_fake() {
                WsRc::from(Vec::<u8>::new().into_boxed_slice())
            } else {
                WsRc::from(useful.to_vec().into_boxed_slice())
            }
        });
        fback.commit_push(prepared_fback);
        if let (Some(prepared), Some(item)) = (prepared_udp, payload_item) {
            self.udp_queue.commit_insert(prepared, item);
        }

        self.apply_data_close_flags(counter, head);

        Ok(true)
    }

    /// Apply close flags after both queues have accepted the data packet.
    fn apply_data_close_flags(&mut self, counter: u64, head: HeadByteStruct) {
        if head.is_kill() {
            self.close.note_peer_kill(counter, self.my_role);
            self.was_killed = true;
        }
        if head.is_last_packet_before_close() {
            self.close.note_peer_last_seen(counter);
        }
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
        _counter: u64,
        current_time: f32,
        outcome: &mut RecvOutcome,
    ) -> Result<(), WTypeErr> {
        outcome.fback_processed = true;

        if !head.is_fake() {
            let payload = try_get_useful_payload(pack, topology, head)?;
            let counter_len = topology
                .counter_slice()
                .ok_or_else(|| {
                    WTypeErr::CompileFieldsErr(
                        "fback packet topology has no counter field".to_string(),
                    )
                })?
                .2;
            let kill_target = self.close.local_kill_ctr();
            let last_target = self.close.local_last_ctr();
            let mut kill_acked = false;
            let mut last_acked = false;
            let (removed, min_removed, _max_removed, p_my) =
                WSFbackQueue::<f32>::delete_ctrs_in_byte_pack_from_ws_wait_queue(
                    payload,
                    counter_len,
                    &mut self.wait_queue,
                    kill_target.map(|ctr| (&mut kill_acked, ctr)),
                    last_target.map(|ctr| (&mut last_acked, ctr)),
                    None,
                    None,
                )
                .map_err(|error| map_wis_err("fback payload", error))?;

            if kill_acked {
                self.close.note_local_kill_acked();
            }
            if last_acked {
                let until = current_time + self.terminal_ack_window();
                self.close.note_local_last_acked(until);
            }
            if removed > 0 {
                self.update_timing_on_confirmation(current_time, removed, min_removed, p_my);
            }
        }

        Ok(())
    }

    /// Abort the connection after an illegal close fback and return the protocol error.
    #[cfg(test)]
    #[allow(dead_code)]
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

    /// Whether every data counter through the observed KILL or LAST has arrived in order.
    pub(crate) fn data_through_close_received(&self) -> bool {
        let Some(close_counter) = self
            .close
            .peer_last_ctr()
            .or_else(|| self.close.peer_kill_ctr())
        else {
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
        drained: &mut Vec<(u64, WsRc<[u8]>)>,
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
        drained: &mut [(u64, WsRc<[u8]>)],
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

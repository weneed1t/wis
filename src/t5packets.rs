//! Payload adapters and low-level outbound packet construction.
//!
//! This module owns the payload callback contract, packet length/fake decisions,
//! head-byte creation, and `send_any_pack`. Connection-level orchestration
//! (`send_data`, `send_fback`, `send_resending`, close/file APIs) lives in
//! `t5connecta` and re-exports the public contracts from here.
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
use crate::t1queues::WSFbackQueue;
use crate::t3files_m::WSFileSplitter;
use crate::t4param::WsConnectParam;
use crate::t5conn_new::*;
use crate::t5pack_flds::MutCockSuck;
use crate::w1types::{
    Crcser, EncWis, EndCryptStuctor, HandMaker, Identified, Noncer, Randomer, Rcc, Thrasher,
    TrickyBMaker,
};

use crate::t0pology::PackTopology;
use crate::t5coon_d3_rand::{FakeMode, get_pack_len_and_is_fake};
use crate::t5pack_flds::init_all_pack_to_send;
use crate::w1utils::pad_maker;
//#[cfg(test)]
use crate::w1types::{HeadByteStruct, PackType, PackTypeGroup, Ttl, WTypeErr};

/// Error returned by the payload filler used by send paths.
///
/// The filler is called only for real packets, receives only useful payload bytes
/// (never padding), must fill the whole gate, and must leave its source unchanged
/// when it returns an error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PayloadErr {
    /// The selected source has no useful payload to provide.
    NoData,
    /// The requested gate is larger than the bytes available in the source.
    GateTooLong {
        /// Requested gate length.
        requested: usize,
        /// Available useful payload length.
        available: usize,
    },
    /// The requested gate is smaller than the fixed-size source payload.
    GateTooShort {
        /// Requested gate length.
        requested: usize,
        /// Required source payload length.
        available: usize,
    },
    /// File splitter failed while producing payload.
    FileSplitter(String),
    /// Fback queue failed while producing payload.
    FbackQueue(String),
    /// Retransmission queue failed while producing payload.
    WaitQueue(String),
    /// The payload source does not match the requested send kind.
    WrongSourceKind {
        /// Expected source name.
        expected: &'static str,
        /// Actual source name.
        actual: &'static str,
    },
}

impl std::fmt::Display for PayloadErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoData => write!(f, "no payload data available"),
            Self::GateTooLong {
                requested,
                available,
            } => write!(
                f,
                "payload gate too long: requested {requested}, available {available}"
            ),
            Self::GateTooShort {
                requested,
                available,
            } => write!(
                f,
                "payload gate too short: requested {requested}, required {available}"
            ),
            Self::FileSplitter(message) => write!(f, "file splitter error: {message}"),
            Self::FbackQueue(message) => write!(f, "fback queue error: {message}"),
            Self::WaitQueue(message) => write!(f, "wait queue error: {message}"),
            Self::WrongSourceKind { expected, actual } => {
                write!(f, "wrong payload source: expected {expected}, got {actual}")
            },
        }
    }
}

impl std::error::Error for PayloadErr {}

impl From<PayloadErr> for WTypeErr {
    fn from(value: PayloadErr) -> Self {
        let message = format!("get_any_payload: {value}");
        match value {
            PayloadErr::GateTooLong { .. } | PayloadErr::GateTooShort { .. } => {
                Self::LenSizeErr(message)
            },
            PayloadErr::WrongSourceKind { .. } => Self::CompileFieldsErr(message),
            PayloadErr::NoData
            | PayloadErr::FileSplitter(_)
            | PayloadErr::FbackQueue(_)
            | PayloadErr::WaitQueue(_) => Self::WorkTimeErr(message),
        }
    }
}

/// Mutable payload source selected for one real outbound packet.
///
/// A source is consumed only after its gate length has been validated. A file source
/// advances only `Drain::weak`; the send caller commits it with `commit_send` after
/// the transport accepts the packet and aborts it for fake packets or errors. The
/// fback caller clears the queue after acceptance; the resend source is read-only.
pub(crate) enum PayloadSource<'a> {
    /// File splitter owned by the connection.
    File(&'a WSFileSplitter),
    /// Fback queue and the timestamp used to serialize its time field.
    Fback {
        /// Queue whose counters are copied. Serialization is read-only; the caller
        /// must call `WSFbackQueue::clear()` after the transport accepts the packet.
        queue: &'a WSFbackQueue<f32>,
        /// Sender clock used for the serialized elapsed-time field.
        current_time: f32,
    },
    /// Payload of a packet being retransmitted.
    Resend(&'a [u8]),
}

/// Fill exactly `gate.len()` useful payload bytes from `source`.
///
/// This function never writes padding and never includes padding in the gate.
/// On `Err`, the source must remain usable: file sources are checked before they are
/// consumed, fback serialization is read-only, and the resend source is read-only. A
/// successful file send must be followed by `WSFileSplitter::commit_send()` (or
/// `abort_send()` for fake/error paths); a successful fback send must be followed by
/// `WSFbackQueue::clear()`.
pub(crate) fn get_any_payload(
    source: &mut PayloadSource<'_>,
    gate: &mut [u8],
) -> Result<(), PayloadErr> {
    match source {
        PayloadSource::File(splitter) => fill_from_file(splitter, gate),
        PayloadSource::Fback {
            queue,
            current_time,
        } => fill_from_fback(queue, *current_time, gate),
        PayloadSource::Resend(payload) => fill_from_resend(payload, gate),
    }
}

/// Fill a gate from the file splitter, leaving the file usable if the gate is too long.
fn fill_from_file(splitter: &WSFileSplitter, gate: &mut [u8]) -> Result<(), PayloadErr> {
    let available = splitter
        .remaining_len_of_send_file()
        .map_err(PayloadErr::FileSplitter)?
        .ok_or(PayloadErr::NoData)?;

    if available == 0 {
        return Err(PayloadErr::NoData);
    }
    if gate.len() > available {
        return Err(PayloadErr::GateTooLong {
            requested: gate.len(),
            available,
        });
    }

    splitter
        .file_to_slices(gate)
        .map_err(PayloadErr::FileSplitter)?;
    Ok(())
}

/// Fill a gate with the exact fback serialization without mutating the queue.
///
/// The caller clears the batch with `WSFbackQueue::clear()` after the packet is
/// accepted by the transport.
fn fill_from_fback(
    queue: &WSFbackQueue<f32>,
    current_time: f32,
    gate: &mut [u8],
) -> Result<(), PayloadErr> {
    if queue.is_empty() {
        return Err(PayloadErr::NoData);
    }

    let available = queue
        .payload_len_in_bytes()
        .map_err(|error| PayloadErr::FbackQueue(error.to_string()))?;

    if gate.len() < available {
        return Err(PayloadErr::GateTooShort {
            requested: gate.len(),
            available,
        });
    }
    if gate.len() > available {
        return Err(PayloadErr::GateTooLong {
            requested: gate.len(),
            available,
        });
    }

    let (written, _) = queue
        .copy_ctrs_pack_to_slice(current_time, gate, false)
        .map_err(|error| PayloadErr::FbackQueue(error.to_string()))?;
    debug_assert_eq!(written, available);
    Ok(())
}

/// Fill a gate with a stored retransmission payload, which must match exactly.
fn fill_from_resend(payload: &[u8], gate: &mut [u8]) -> Result<(), PayloadErr> {
    if gate.len() < payload.len() {
        return Err(PayloadErr::GateTooShort {
            requested: gate.len(),
            available: payload.len(),
        });
    }
    if gate.len() > payload.len() {
        return Err(PayloadErr::GateTooLong {
            requested: gate.len(),
            available: payload.len(),
        });
    }

    gate.copy_from_slice(payload);
    Ok(())
}

/// Which send path produced a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendKind {
    /// A normal data packet.
    Data,
    /// A feedback packet carrying acknowledged counters.
    Fback,
    /// A retransmission of a packet from the wait queue.
    Resending,
}

/// Report of one outbound packet built and delivered by the current call.
///
/// This is not a flow-control signal. Scheduling decisions belong to `next_wake_in()`.
#[derive(Debug, Clone, PartialEq)]
pub struct SendOutcome {
    /// Number of valid bytes in the connection's non-allocating send buffer.
    ///
    /// The transport callback received exactly `[..sent_len]`; the buffer still holds
    /// those bytes when this value is returned, but the next build overwrites it.
    pub sent_len: usize,
    /// Whether the packet carries no useful payload.
    pub is_fake: bool,
    /// Send path that produced the packet.
    pub sent_kind: SendKind,
    /// Report-only absolute effective time of the next retransmission, when the packet
    /// is reliable. Do not use this field for flow control; call `next_wake_in()`.
    ///
    /// This includes `sleep_time_fback` and `rto_noise_filtering`; the raw RTO stored
    /// in `wait_queue` includes neither.
    pub reported_next_resend_at: Option<f64>,
}

/// Public result of a send/resend/fback call.
///
/// This distinguishes "nothing to send" from a fake packet and a real packet
/// without relying on an ambiguous `Option`. The payload is report-only; flow
/// control is the caller's job via `next_wake_in`.
#[derive(Debug, Clone, PartialEq)]
pub enum SendResult {
    /// The path had no packet to send and did not call the transport.
    Nothing,
    /// A fake packet was sent; it carries no file bytes.
    FakeSent(SendOutcome),
    /// A real packet was sent.
    RealSent(SendOutcome),
}

impl SendResult {
    /// Classify a successfully sent packet by its fake flag.
    pub fn from_outcome(outcome: SendOutcome) -> Self {
        if outcome.is_fake {
            Self::FakeSent(outcome)
        } else {
            Self::RealSent(outcome)
        }
    }

    /// Convert the internal optional outcome used by resend scans.
    pub fn from_option(outcome: Option<SendOutcome>) -> Self {
        outcome.map_or(Self::Nothing, Self::from_outcome)
    }

    /// Borrow the report for a sent packet.
    pub fn outcome(&self) -> Option<&SendOutcome> {
        match self {
            Self::Nothing => None,
            Self::FakeSent(outcome) | Self::RealSent(outcome) => Some(outcome),
        }
    }

    /// Take the report for a sent packet.
    pub fn into_outcome(self) -> Option<SendOutcome> {
        match self {
            Self::Nothing => None,
            Self::FakeSent(outcome) | Self::RealSent(outcome) => Some(outcome),
        }
    }

    /// Whether no packet was sent.
    pub fn is_nothing(&self) -> bool {
        matches!(self, Self::Nothing)
    }

    /// Whether a fake or real packet was sent.
    pub fn is_sent(&self) -> bool {
        !self.is_nothing()
    }

    /// Whether the sent packet was fake. `Nothing` is not fake.
    pub fn is_fake(&self) -> bool {
        matches!(self, Self::FakeSent(_))
    }
}

#[allow(clippy::too_many_arguments)]
/// Serialize an initialized packet into `pack` using the supplied topology.
///
/// This is the production serialization path for every outbound packet.
fn init_all_pack_to_send_wrapper<
    Tenc: EncWis<EndCpt>,
    Tnoncer: Noncer,
    Tcrc: Crcser,
    Trshr: Thrasher<FuserLogicBuf>,
    FuserLogicBuf,
    EndCpt: EndCryptStuctor + Clone,
>(
    pack: &mut [u8],
    topology: &PackTopology,
    head_byte: HeadByteStruct,
    ctr: &u64,
    pack_type: PackType,
    all_id: &Identified,
    tricky_byte: Option<u8>,
    ttl: Option<(Ttl, bool)>,
    mtu: &usize,
    encrypt: &Tenc,
    fuck_mut: &mut MutCockSuck<Tnoncer, Tcrc, Trshr, FuserLogicBuf, EndCpt>,
) -> Result<(), WTypeErr> {
    init_all_pack_to_send(
        pack,
        topology,
        head_byte,
        ctr,
        pack_type,
        all_id,
        tricky_byte,
        ttl,
        mtu,
        encrypt,
        fuck_mut,
    )
}

#[derive(Debug, PartialEq, Clone, Copy)]
struct SendPlan {
    mtu: usize,
    ttl: Option<(Ttl, bool)>,
    id: Identified,
    tb: Option<u8>,
    ptype: PackTypeGroup,
    can_trim: bool,
    what_should_send: WhatSend,
    pack_ctr: u64,
    payload_len_real: usize,
    payload_len_final: usize,
    payload_len_is_forced: bool,
    owerhead: usize,
    is_fake: bool,
    needs_trim: bool,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(crate) enum WhatSend {
    Fback,
    Data,
    DataResending,
}

impl WhatSend {
    /// Map the internal send selector to the public send kind.
    fn send_kind(self) -> SendKind {
        match self {
            Self::Fback => SendKind::Fback,
            Self::Data => SendKind::Data,
            Self::DataResending => SendKind::Resending,
        }
    }

    /// Counter/type bit carried by this send path.
    pub(crate) fn pack_type(self) -> PackType {
        match self {
            Self::Fback => PackType::Fback,
            Self::Data | Self::DataResending => PackType::Data,
        }
    }

    /// Topology group used to select the packet layout.
    pub(crate) fn pack_type_group(self) -> PackTypeGroup {
        match self {
            Self::Fback => PackTypeGroup::Fback,
            Self::Data | Self::DataResending => PackTypeGroup::Data,
        }
    }
}

/// Return the payload space left after packet overhead.
pub(crate) fn free_payload_zone(mtu: usize, overhead: usize) -> Result<usize, WTypeErr> {
    mtu.checked_sub(overhead).ok_or_else(|| {
        WTypeErr::WorkTimeErr(format!(
            "mtu {mtu} is smaller than packet overhead {overhead}"
        ))
    })
}

/// Data packets may be larger than one MTU; send only the part that fits.
fn capped_real_payload_len(
    what_should_send: WhatSend,
    force_payload_len: Option<usize>,
    real_payload_len: usize,
    free_payload_zone: usize,
) -> usize {
    if force_payload_len.is_none() && matches!(what_should_send, WhatSend::Data) {
        real_payload_len.min(free_payload_zone)
    } else {
        real_payload_len
    }
}

/// Enforce the data/fback counter parity convention in debug builds.
fn debug_assert_counter_parity(what_should_send: WhatSend, pack_ctr: u64) {
    let expected_parity = match what_should_send {
        WhatSend::Fback => FBACK_START_CTR & 1,
        WhatSend::Data | WhatSend::DataResending => DATA_START_CTR & 1,
    };
    debug_assert_eq!(
        pack_ctr & 1,
        expected_parity,
        "wrong counter parity for {what_should_send:?}: {pack_ctr}"
    );
}

/// Build the outbound head byte from independent packet flags.
pub(crate) fn build_head_byte(
    is_fake: bool,
    needs_trim: bool,
    is_kill: bool,
    is_last_before_close: bool,
) -> HeadByteStruct {
    let mut head_byte = HeadByteStruct::new();
    head_byte.set_is_fake(is_fake);
    head_byte.set_need_trim_is_pad(needs_trim);
    head_byte.set_is_kill(is_kill);
    head_byte.set_last_packet_before_close(is_last_before_close);
    head_byte
}

/// Fill the useful payload through the callback and add `pad_maker` padding.
///
/// The callback sees only useful bytes. A forced payload length must be filled exactly
/// by the callback. Otherwise, when padding was requested, only the declared real
/// payload is useful and the rest is filled with `pad_maker`.
fn fill_real_payload<F>(
    pack: &mut [u8],
    sp: &SendPlan,
    tp: &PackTopology,
    get_payload: &mut F,
) -> Result<(), WTypeErr>
where
    F: FnMut(&mut [u8]) -> Result<(), PayloadErr>,
{
    let payload_start = tp.content_start_pos();
    let payload_end = payload_start
        .checked_add(sp.payload_len_final)
        .ok_or_else(|| WTypeErr::LenSizeErr("payload end overflow".to_string()))?;
    let payload = pack.get_mut(payload_start..payload_end).ok_or_else(|| {
        WTypeErr::LenSizeErr(format!(
            "payload slice {payload_start}..{payload_end} is outside the packet"
        ))
    })?;

    let useful_len = if sp.payload_len_is_forced {
        sp.payload_len_final
    } else {
        sp.payload_len_final.min(sp.payload_len_real)
    };
    let useful = payload.get_mut(..useful_len).ok_or_else(|| {
        WTypeErr::LenSizeErr(format!("useful payload slice 0..{useful_len} is invalid"))
    })?;

    get_payload(useful).map_err(WTypeErr::from)?;

    if sp.needs_trim && !pad_maker(payload, useful_len) {
        return Err(WTypeErr::LenSizeErr(
            "padding requested but pad_maker has no room".to_string(),
        ));
    }
    Ok(())
}
impl_ws_connection! {

    /// Return the payload bytes available in one real data packet.
    pub(crate) fn data_free_payload_zone(&self) -> Result<usize, WTypeErr> {
        let cp = self.connect_param();
        free_payload_zone(cp.mtu(), cp.sheme().data_max_minimal_len())
    }

    /// Build one outbound packet into `non_alloc_buf[..sent_len]`.
    ///
    /// `fake_mode`: `Random` keeps the random fake decision, `Real` forces a real
    /// packet, and `Fake` forces a fake packet. Fake packets get zero useful payload
    /// and never call the payload callback.
    /// `force_payload_len` bypasses random length trimming for resends and fback.
    pub(crate) fn send_any_pack<F>(
        &mut self,
        what_should_send: WhatSend,
        fake_mode: FakeMode,
        force_payload_len: Option<usize>,
        real_payload_len: usize,
        pack_ctr: u64,
        get_payload: F,
    ) -> Result<SendOutcome, WTypeErr>
    where
        F: FnMut(&mut [u8]) -> Result<(), PayloadErr>,
    {
        let is_kill = self.outbound_kill_flag(what_should_send, pack_ctr);
        let is_last_before_close = self.outbound_last_flag(what_should_send);
        self.send_any_pack_with_flags(
            what_should_send,
            fake_mode,
            force_payload_len,
            real_payload_len,
            pack_ctr,
            is_kill,
            is_last_before_close,
            get_payload,
        )
    }

    /// Build one outbound packet with explicit close flags.
    ///
    /// Connection-level send paths decide whether this particular packet is the close
    /// request or the final close packet. The public wrapper above derives the flags
    /// from connection state for low-level callers and tests.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn send_any_pack_with_flags<F>(
        &mut self,
        what_should_send: WhatSend,
        fake_mode: FakeMode,
        force_payload_len: Option<usize>,
        real_payload_len: usize,
        pack_ctr: u64,
        is_kill: bool,
        is_last_before_close: bool,
        get_payload: F,
    ) -> Result<SendOutcome, WTypeErr>
    where
        F: FnMut(&mut [u8]) -> Result<(), PayloadErr>,
    {
        let cp = self.connect_param();
        let mut sp = self.get_send_plan(&cp, pack_ctr, what_should_send);
        // `sp.tb` is absent when no tricky byte is configured. For `OnePack`,
        // `PackScheme::get_topol` ignores the selector and returns the scheme's sole
        // topology, so `0` is only a placeholder here. `GroupPack` carries a real
        // tricky-byte selector.
        let topol = cp.sheme().get_topol(sp.tb.unwrap_or(0), sp.ptype);

        let topol = topol.ok_or_else(|| {
            WTypeErr::WorkTimeErr(
                "The value generated by `tricky_byter.get_tricky_byte` does not match any \
                 packet in the packet scheme."
                    .to_string(),
            )
        })?;
        sp.owerhead = topol.overhead_len();
        let free_payload_zone = free_payload_zone(sp.mtu, sp.owerhead)?;
        sp.payload_len_real = capped_real_payload_len(
            what_should_send,
            force_payload_len,
            real_payload_len,
            free_payload_zone,
        );
        sp.payload_len_is_forced = force_payload_len.is_some();
        debug_assert_counter_parity(what_should_send, pack_ctr);

        let (r_u32, r_usize) = if let Some(rnd) = self.random_gener.as_mut() {
            (Some(rnd.gen_rand_u32()), Some(rnd.gen_rand_usize()))
        } else {
            (None, None)
        };

        let (payload_len_final, is_fake, needs_trim) = get_pack_len_and_is_fake(
            &cp,
            fake_mode,
            force_payload_len,
            sp.can_trim,
            &sp.payload_len_real,
            &sp.owerhead,
            r_u32,
            r_usize,
        )
        .map_err(WTypeErr::WorkTimeErr)?;

        sp.payload_len_final = payload_len_final;
        sp.is_fake = is_fake;
        sp.needs_trim = needs_trim;

        debug_assert_ne!(sp.payload_len_final, usize::MAX);
        debug_assert_ne!(sp.owerhead, usize::MAX);
        //
        debug_assert_eq!(sp.is_fake , is_fake);
        debug_assert_eq!(sp.needs_trim, needs_trim);

        let sent_len = self.serialize_packet_into_local_buf(
            &sp,
            topol,
            is_kill,
            is_last_before_close,
            get_payload,
        )?;

        Ok(SendOutcome {
            sent_len,
            is_fake: sp.is_fake,
            sent_kind: what_should_send.send_kind(),
            reported_next_resend_at: None,
        })
    }

    /// Serialize one complete outbound packet into the connection-owned `non_alloc_buf`.
    ///
    /// The payload/padding, header, and authentication fields are written to
    /// `non_alloc_buf[..all_pack_len]`; the returned length excludes unused tail bytes.
    /// The buffer stays owned by the connection and is valid only until the next
    /// packet-building call, so the transport callback must copy or consume it
    /// synchronously. This function does not send the packet and does not update queues
    /// or counters.
    ///
    /// # Errors
    ///
    /// Returns `LenSizeErr` when the total length overflows, exceeds the MTU, or does not
    /// fit in `non_alloc_buf`. Payload, key-selection, and field-serialization errors are
    /// returned to the caller.
    fn serialize_packet_into_local_buf<F>(
        &mut self,
        sp: &SendPlan,
        tp: &PackTopology,
        is_kill: bool,
        is_last_before_close: bool,
        mut get_payload: F,
    ) -> Result<usize, WTypeErr>
    where
        F: FnMut(&mut [u8]) -> Result<(), PayloadErr>,
    {
        let all_pack_len = sp
            .payload_len_final
            .checked_add(sp.owerhead)
            .ok_or_else(|| {
                WTypeErr::LenSizeErr(format!(
                    "payload_len_final + overhead overflow {} {}",
                    sp.payload_len_final, sp.owerhead
                ))
            })?;

        if all_pack_len > sp.mtu {
            return Err(WTypeErr::LenSizeErr(format!(
                "packet length {all_pack_len} exceeds mtu {}",
                sp.mtu
            )));
        }

        let enc = match sp.what_should_send {
            WhatSend::Fback => self.encrypt.active_key()?,
            WhatSend::Data | WhatSend::DataResending => {
                self.encrypt.outgoing_data_key(sp.pack_ctr)?
            },
        };
        let hb = build_head_byte(sp.is_fake, sp.needs_trim, is_kill, is_last_before_close);
        let mut_fms = self.fuck_mut_struct.get_mut();

        let buffer_operating_range =
            self.non_alloc_buf
                .get_mut(..all_pack_len)
                .ok_or_else(|| {
                    WTypeErr::LenSizeErr(format!(
                        "non_alloc_buf cannot hold {all_pack_len} bytes (mtu {})",
                        sp.mtu
                    ))
                })?;

        // Clear the whole used range so a shorter packet never exposes older bytes.
        buffer_operating_range.fill(0);
        if !sp.is_fake {
            fill_real_payload(buffer_operating_range, sp, tp, &mut get_payload)?;
        }

        init_all_pack_to_send_wrapper(
            buffer_operating_range,
            tp,
            hb,
            &sp.pack_ctr,
            sp.what_should_send.pack_type(),
            &sp.id,
            sp.tb,
            sp.ttl,
            &sp.mtu,
            enc,
            mut_fms,
        )?;
        Ok(all_pack_len)
    }


}

//micro tools!
impl_ws_connection! {
    fn get_tb(&mut self, pack_type: PackType, pack_ctr: &u64) -> Option<u8> {
        if let Some(x) = &self.tricky_byter {
            let m_ub = self.fuck_mut_struct.get_mut().user_buf.as_mut();

            Some(x.get_tricky_byte(pack_type, pack_ctr, m_ub))
        } else {
            debug_assert!(self.tricky_byter.is_none());

            None
        }
    }

    fn get_send_plan(
        &mut self,
        cp: &Rcc<WsConnectParam>,
        pack_ctr: u64,
        what_should_send: WhatSend,

    ) -> SendPlan {
        let pack_type = what_should_send.pack_type();
        let tb = self.get_tb(pack_type, &pack_ctr);

        SendPlan {
            mtu: cp.mtu(),
            // ttl start -> true
            ttl: cp.ttl_max_start_cost().map(|x| (x, true)),
            id: *self.identified(),
            tb,
            ptype: what_should_send.pack_type_group(),
            can_trim: matches!(&what_should_send, WhatSend::Data),
            what_should_send,
            pack_ctr,
            payload_len_real: 0,
            payload_len_final: usize::MAX,
            payload_len_is_forced: false,
            owerhead: usize::MAX,
            is_fake: false,
            needs_trim: false,
        }
    }
}

//! Deterministic virtual network and packet-topology helpers for the final matrix.

#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::as_conversions)]
#![allow(clippy::float_cmp)]
#![allow(clippy::indexing_slicing)]
#![allow(clippy::integer_division)]
#![allow(clippy::too_many_arguments)]
#![allow(clippy::unwrap_used)]

use std::borrow::Cow;
use std::cmp::Ordering;

use crate::t0grouper::GroupTopology;
use crate::t0pology::{PackFields, PackTopology};
use crate::t1dumb_srct::DumpCrcser;
use crate::t4param::{WsConnectParam, base_builder_pub_with_scheme};
use crate::t5connecta::{RecvOutcome, WakeDeadline};
use crate::t5coon_d3_rand::FakeMode;
use crate::t5pack_flds::get_all_pub_info_of_package;
use crate::t5recv::{PacketBytes, ParsedPacket};
use crate::t5validation::validated_for_tests;
use crate::w1types::{Crcser, Identified, Ids, MyRole, PackScheme, PackTypeGroup, Ttl, WTypeErr};

use crate::tests::harness_test::{ConnectionSnapshot, NodeId, test_seeds};
use crate::tests::t5recv_helpers::KeyedConn;

pub const MATRIX_MTU: usize = 1400;
pub const MATRIX_CONN_ID: u64 = 0x5A5A_5A5A;
pub const A_METAL_ID: u64 = 10_001;
pub const B_METAL_ID: u64 = 10_002;
pub const OLD_KEY: [u8; 4] = [1, 1, 1, 1];

/// One topology family used by the matrix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SchemeKind {
    OnePack,
    GroupPack,
}

/// A deterministic scheme specification. For `OnePack`, `variant_count` is ignored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchemeSpec {
    pub kind: SchemeKind,
    pub variant_count: usize,
}

impl SchemeSpec {
    pub fn one_pack() -> Self {
        Self {
            kind: SchemeKind::OnePack,
            variant_count: 1,
        }
    }

    pub fn group(variant_count: usize) -> Self {
        Self {
            kind: SchemeKind::GroupPack,
            variant_count,
        }
    }

    pub fn build(self) -> PackScheme {
        match self.kind {
            SchemeKind::OnePack => PackScheme::OnePack(matrix_one_topology()),
            SchemeKind::GroupPack => PackScheme::GroupPack(
                build_group(self.variant_count.clamp(1, 255))
                    .expect("matrix group topology must be valid"),
            ),
        }
    }
}

/// The shared field layout. The first two fields are fixed so every group
/// variant has the tricky byte at the same position; the remaining fields are
/// permuted to produce distinct valid layouts with identical field lengths.
pub fn matrix_fields() -> Vec<PackFields> {
    vec![
        PackFields::Counter(7),
        PackFields::TrickyByte,
        PackFields::IdConnect(6),
        PackFields::IdSender(6),
        PackFields::IdReceiver(6),
        PackFields::UserField(10),
        PackFields::HeadCRC(4),
        PackFields::TTL(4),
    ]
}

pub fn matrix_one_topology() -> PackTopology {
    PackTopology::new(5, &matrix_fields(), true, false).expect("matrix one topology must build")
}

pub fn matrix_ttl() -> Ttl {
    Ttl::new(100, -1, 20, false).expect("matrix TTL must build")
}

fn nth_permutation<T: Clone>(pool: &[T], mut index: usize) -> Vec<T> {
    let mut source = pool.to_vec();
    let mut out = Vec::with_capacity(source.len());
    let len = source.len();
    let mut factor = (1..=len).product::<usize>();
    for position in 0..len {
        factor /= len - position;
        let selected = index.checked_div(factor).unwrap_or(0);
        index = index.checked_rem(factor).unwrap_or(0);
        let selected = selected.min(source.len().saturating_sub(1));
        out.push(source.remove(selected));
    }
    out
}

fn build_group(variant_count: usize) -> Result<GroupTopology, String> {
    let suffix = [
        PackFields::IdConnect(6),
        PackFields::IdSender(6),
        PackFields::IdReceiver(6),
        PackFields::UserField(10),
        PackFields::HeadCRC(4),
        PackFields::TTL(4),
    ];
    let mut input = Vec::with_capacity(variant_count);
    for index in 0..variant_count {
        let mut fields = vec![PackFields::Counter(7), PackFields::TrickyByte];
        fields.extend(nth_permutation(&suffix, index));
        input.push((fields.into_boxed_slice(), PackTypeGroup::Any, index as u8));
    }
    GroupTopology::new(&input, 5, true, false)
}

pub fn matrix_identity(metal_id: u64, peer_id: u64, role: MyRole, conn_id: u64) -> Identified {
    Identified {
        my_metall_id: metal_id,
        my_s_r_id: Some(Ids {
            id_sender: metal_id,
            id_receiver: peer_id,
        }),
        id_conn: Some((conn_id, role)),
    }
}

pub fn matrix_param(
    scheme: &PackScheme,
    intermediate: bool,
    max_attempts: usize,
    instant_feedback: bool,
) -> WsConnectParam {
    base_builder_pub_with_scheme(scheme.clone())
        .mtu(MATRIX_MTU)
        .max_ms_latency(50.0)
        .min_ms_latency(5.0)
        .start_ms_latency(25.0)
        .latency_increase_coefficient(0.5)
        .sleep_time_fback(0.0)
        .max_num_attempts_resend_package(max_attempts)
        .maximum_length_udp_queue_packages(100)
        .maximum_length_fback_queue_packages(32)
        .maximum_length_queue_unconfirmed_packages(64)
        .max_len_file(None)
        .instant_feedback_on_packet_loss(instant_feedback)
        .intermediate_questionable_packages_queue(intermediate)
        .ttl_max_start_cost(matrix_ttl())
        .build()
        .expect("matrix parameters must build")
}

pub fn matrix_connection(
    param: &WsConnectParam,
    role: MyRole,
    metal_id: u64,
    peer_id: u64,
) -> KeyedConn {
    let seeds = test_seeds();
    let identified = matrix_identity(metal_id, peer_id, role, MATRIX_CONN_ID);
    let validated = validated_for_tests(param, &OLD_KEY, &seeds);
    <KeyedConn>::new(&validated, role, &identified).expect("matrix connection must build")
}

/// Select one deterministic group variant. The same helper is used by both
/// endpoints so a group run covers the whole selector window.
pub fn topology_for_packet(scheme: &PackScheme, bytes: &[u8]) -> Result<PackTopology, String> {
    match scheme {
        PackScheme::OnePack(topology) => Ok(topology.clone()),
        PackScheme::GroupPack(group) => {
            // `GroupTopology::tricky_position` is only recorded when the group has more
            // than one variant. A single-variant group still carries the tricky field
            // on the wire, but selection is trivial: use its only topology.
            let Some(position) = group.tricky_position() else {
                return group
                    .get_from_u8(0, PackTypeGroup::Any)
                    .cloned()
                    .ok_or_else(|| "single-variant group has no topology".to_string());
            };
            let tbyte = *bytes
                .get(position)
                .ok_or_else(|| format!("packet shorter than tricky position {position}"))?;
            group
                .get_from_u8(tbyte, PackTypeGroup::Any)
                .cloned()
                .ok_or_else(|| format!("group selector rejected tricky byte {tbyte}"))
        },
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum DeliveryError {
    PublicParse(WTypeErr),
    Select(String),
    Receive(WTypeErr),
}

/// Parse one packet through the public metadata path and then pass it to
/// `recv_data`. This keeps the two error phases distinct for the caller.
pub fn deliver_packet(
    conn: &mut KeyedConn,
    scheme: &PackScheme,
    bytes: &mut [u8],
    now: f32,
    metal_id: u64,
    ttl: Ttl,
) -> Result<RecvOutcome, DeliveryError> {
    let topology = topology_for_packet(scheme, bytes).map_err(DeliveryError::Select)?;
    let seeds = test_seeds();
    let mut crc = <DumpCrcser as Crcser>::new(seeds.crc.as_deref().unwrap())
        .expect("matrix CRC generator must build");
    let (identified, len, ttl_value, tricky_byte, pack) = get_all_pub_info_of_package(
        metal_id,
        bytes,
        &topology,
        Some(&mut crc),
        Some((&ttl, true)),
    )
    .map_err(DeliveryError::PublicParse)?;
    let parsed = ParsedPacket {
        pack: PacketBytes::PackRef(pack),
        topology: Cow::Owned(topology),
        identified,
        len,
        ttl: ttl_value,
        tricky_byte,
        current_time: now,
    };
    conn.recv_data(parsed).map_err(DeliveryError::Receive)
}

/// Deterministic xorshift generator. It is deliberately local to the tests.
#[derive(Clone, Debug)]
pub struct TestRng {
    state: u64,
}

impl TestRng {
    pub fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            },
        }
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut value = self.state;
        value ^= value << 13;
        value ^= value >> 7;
        value ^= value << 17;
        self.state = value;
        value
    }

    pub fn percent(&mut self) -> u32 {
        (self.next_u64() % 100) as u32
    }

    pub fn range(&mut self, low: u64, high_inclusive: u64) -> u64 {
        if high_inclusive <= low {
            return low;
        }
        low + (self.next_u64() % (high_inclusive - low + 1))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImpairmentProfile {
    pub loss_percent: u32,
    pub duplicate_percent: u32,
    pub reorder_percent: u32,
    pub corrupt_percent: u32,
    pub long_hold_percent: u32,
}

impl ImpairmentProfile {
    pub const CLEAN: Self = Self {
        loss_percent: 0,
        duplicate_percent: 0,
        reorder_percent: 0,
        corrupt_percent: 0,
        long_hold_percent: 0,
    };

    pub fn loss_only(percent: u32) -> Self {
        Self {
            loss_percent: percent,
            ..Self::CLEAN
        }
    }

    pub fn mixed(percent: u32) -> Self {
        Self {
            loss_percent: percent,
            duplicate_percent: if percent >= 50 { 10 } else { 0 },
            reorder_percent: if percent >= 10 { percent / 2 } else { 0 },
            corrupt_percent: if percent >= 80 { 5 } else { 0 },
            long_hold_percent: if percent >= 80 { 2 } else { 0 },
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkStats {
    pub queued: usize,
    pub dropped: usize,
    pub duplicated: usize,
    pub reordered: usize,
    pub corrupted: usize,
    pub long_held: usize,
    pub delivered: usize,
    pub parse_errors: usize,
    pub auth_rejects: usize,
    /// A corrupted packet authenticated but then failed semantic validation.
    ///
    /// The test cipher is intentionally weak, so this is still a rejected packet;
    /// `recv_data` must have returned before mutating connection state.
    pub semantic_rejects: usize,
}

#[derive(Clone, Debug)]
struct QueuedPacket {
    from: NodeId,
    to: NodeId,
    due: f32,
    sequence: u64,
    corrupted: bool,
    bytes: Vec<u8>,
}

pub struct MatrixNet {
    pub a: KeyedConn,
    pub b: KeyedConn,
    pub scheme: PackScheme,
    pub ttl: Ttl,
    pub now: f32,
    pending: Vec<QueuedPacket>,
    next_sequence: u64,
    profile: ImpairmentProfile,
    rng: TestRng,
    variant_index: usize,
    pub stats: LinkStats,
}

impl MatrixNet {
    pub fn new(
        scheme: PackScheme,
        param: &WsConnectParam,
        profile: ImpairmentProfile,
        seed: u64,
    ) -> Self {
        let a = matrix_connection(param, MyRole::Initiator, A_METAL_ID, B_METAL_ID);
        let b = matrix_connection(param, MyRole::Passive, B_METAL_ID, A_METAL_ID);
        Self {
            a,
            b,
            scheme,
            ttl: matrix_ttl(),
            now: 0.0,
            pending: Vec::new(),
            next_sequence: 0,
            profile,
            rng: TestRng::new(seed),
            variant_index: 0,
            stats: LinkStats::default(),
        }
    }

    pub fn advance(&mut self) {
        self.now += 1.0;
    }

    pub fn variant_byte(&self, index: usize) -> Option<u8> {
        match &self.scheme {
            PackScheme::OnePack(_) => None,
            PackScheme::GroupPack(group) => {
                let count = group.how_elems_in_me().max(1);
                Some((index % count) as u8)
            },
        }
    }

    fn enqueue(&mut self, from: NodeId, bytes: Vec<u8>, tbyte: Option<u8>) {
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.wrapping_add(1);
        if self.profile.loss_percent > 0 && self.rng.percent() < self.profile.loss_percent {
            self.stats.dropped += 1;
            return;
        }

        let duplicate = self.profile.duplicate_percent > 0
            && self.rng.percent() < self.profile.duplicate_percent;
        let corrupt =
            self.profile.corrupt_percent > 0 && self.rng.percent() < self.profile.corrupt_percent;
        let reorder =
            self.profile.reorder_percent > 0 && self.rng.percent() < self.profile.reorder_percent;
        let long_hold = self.profile.long_hold_percent > 0
            && self.rng.percent() < self.profile.long_hold_percent;

        if duplicate {
            self.stats.duplicated += 1;
        }
        if reorder {
            self.stats.reordered += 1;
        }
        if long_hold {
            self.stats.long_held += 1;
        }

        let copies = if duplicate { 2 } else { 1 };
        for copy_index in 0..copies {
            let mut wire = bytes.clone();
            if corrupt {
                corrupt_wire_bytes(&mut wire, &self.scheme, tbyte, sequence + copy_index);
                self.stats.corrupted += 1;
            }
            let mut delay = 1.0;
            if reorder {
                delay += self.rng.range(1, 7) as f32;
            }
            if long_hold {
                delay += 20.0;
            }
            self.pending.push(QueuedPacket {
                from,
                to: from.peer(),
                due: self.now + delay,
                sequence: sequence.wrapping_add(copy_index),
                corrupted: corrupt,
                bytes: wire,
            });
            self.stats.queued += 1;
        }
    }

    pub(crate) fn conn_mut(&mut self, node: NodeId) -> &mut KeyedConn {
        match node {
            NodeId::A => &mut self.a,
            NodeId::B => &mut self.b,
        }
    }

    pub(crate) fn conn_ref(&self, node: NodeId) -> &KeyedConn {
        match node {
            NodeId::A => &self.a,
            NodeId::B => &self.b,
        }
    }

    pub fn kill(&mut self, node: NodeId) -> Result<(), String> {
        self.conn_mut(node)
            .kill()
            .map_err(|error| format!("kill {node:?}: {error:?}"))
    }

    /// Run every non-data path that becomes immediately due.
    ///
    /// The scheduler is re-read after each action. In particular, a full fback queue
    /// is due now and must be drained before another received packet can hit the same
    /// queue state.
    fn pump_immediate_node(&mut self, from: NodeId) -> Result<(), String> {
        const MAX_STEPS: usize = 16;
        let now = self.now;
        for _ in 0..MAX_STEPS {
            let wake = self.conn_ref(from).next_wake_in(now);
            let mut progressed = false;
            if deadline_due(wake.resend) {
                self.pump_resend_node(from)?;
                progressed = true;
            }
            if deadline_due(wake.fback) {
                self.pump_fback_node(from)?;
                progressed = true;
            }
            if deadline_due(wake.close) {
                self.pump_close_node(from, now);
                progressed = true;
            }
            if !progressed {
                break;
            }
        }
        Ok(())
    }

    fn pump_data_node(&mut self, from: NodeId) -> Result<(), String> {
        let now = self.now;
        let mut emitted = 0;
        loop {
            if emitted >= 64 {
                return Err(format!(
                    "send_data loop limit reached at {now} from {from:?}"
                ));
            }
            let has_send = self.conn_ref(from).next_wake_in(now).send;
            if !has_send {
                break;
            }
            let tbyte = self.variant_byte(self.variant_index);
            let mut sent = Vec::new();
            let result = {
                let conn = self.conn_mut(from);
                apply_variant(conn, tbyte);
                conn.send_data(
                    FakeMode::Real,
                    |bytes| {
                        sent.push(bytes.to_vec());
                        Ok(())
                    },
                    now,
                )
            };
            match result {
                Ok(result) => {
                    if !result.is_sent() {
                        break;
                    }
                    self.variant_index = self.variant_index.wrapping_add(1);
                    emitted += 1;
                },
                Err(WTypeErr::WorkTimeErr(message)) if message.contains("wait_queue is full") => {
                    break;
                },
                Err(error) => {
                    return Err(format!(
                        "send_data at {now} from {from:?} failed: {error:?}"
                    ));
                },
            }
            for bytes in sent {
                self.enqueue(from, bytes, tbyte);
            }
            self.pump_immediate_node(from)?;
        }
        Ok(())
    }

    fn pump_resend_node(&mut self, from: NodeId) -> Result<(), String> {
        let now = self.now;
        let due = deadline_due(self.conn_ref(from).next_wake_in(now).resend);
        if !due {
            return Ok(());
        }
        let tbyte = self.variant_byte(self.variant_index);
        let mut sent = Vec::new();
        let result = {
            let conn = self.conn_mut(from);
            apply_variant(conn, tbyte);
            conn.send_resending(
                |bytes| {
                    sent.push(bytes.to_vec());
                    Ok(())
                },
                now,
            )
        };
        match result {
            Ok(result) => {
                if result.is_sent() {
                    self.variant_index = self.variant_index.wrapping_add(1);
                }
            },
            Err(error) => {
                return Err(format!(
                    "send_resending at {now} from {from:?} failed: {error:?}"
                ));
            },
        }
        for bytes in sent {
            self.enqueue(from, bytes, tbyte);
        }
        Ok(())
    }

    fn pump_fback_node(&mut self, from: NodeId) -> Result<(), String> {
        let now = self.now;
        for _ in 0..4 {
            let due = deadline_due(self.conn_ref(from).next_wake_in(now).fback);
            if !due {
                break;
            }
            let tbyte = self.variant_byte(self.variant_index);
            let mut sent = Vec::new();
            let result = {
                let conn = self.conn_mut(from);
                apply_variant(conn, tbyte);
                conn.send_fback(
                    FakeMode::Real,
                    |bytes| {
                        sent.push(bytes.to_vec());
                        Ok(())
                    },
                    now,
                )
            };
            match result {
                Ok(result) => {
                    if !result.is_sent() {
                        break;
                    }
                    self.variant_index = self.variant_index.wrapping_add(1);
                },
                Err(error) => {
                    return Err(format!(
                        "send_fback at {now} from {from:?} failed: {error:?}"
                    ));
                },
            }
            for bytes in sent {
                self.enqueue(from, bytes, tbyte);
            }
        }
        Ok(())
    }

    fn pump_close_node(&mut self, from: NodeId, now: f32) {
        let due = deadline_due(self.conn_ref(from).next_close_in(now));
        if due {
            self.conn_mut(from).poll_close(now);
        }
    }

    fn deliver_due(&mut self, now: f32) -> Result<(), String> {
        let mut due = Vec::new();
        let mut future = Vec::new();
        for packet in self.pending.drain(..) {
            if packet.due <= now {
                due.push(packet);
            } else {
                future.push(packet);
            }
        }
        self.pending = future;
        due.sort_by(|left, right| {
            left.due
                .total_cmp(&right.due)
                .then_with(|| left.sequence.cmp(&right.sequence))
                .then(Ordering::Equal)
        });
        for packet in due {
            self.deliver_one(packet, now)?;
        }
        Ok(())
    }

    fn deliver_one(&mut self, mut packet: QueuedPacket, now: f32) -> Result<(), String> {
        let metal_id = match packet.to {
            NodeId::A => A_METAL_ID,
            NodeId::B => B_METAL_ID,
        };
        let ttl = self.ttl;
        let result = match packet.to {
            NodeId::A => deliver_packet(
                &mut self.a,
                &self.scheme,
                &mut packet.bytes,
                now,
                metal_id,
                ttl,
            ),
            NodeId::B => deliver_packet(
                &mut self.b,
                &self.scheme,
                &mut packet.bytes,
                now,
                metal_id,
                ttl,
            ),
        };
        match result {
            Ok(_) => {
                self.stats.delivered += 1;
            },
            Err(DeliveryError::PublicParse(_)) | Err(DeliveryError::Select(_)) => {
                self.stats.parse_errors += 1;
            },
            Err(DeliveryError::Receive(WTypeErr::PackageDamaged(_))) => {
                self.stats.auth_rejects += 1;
            },
            Err(DeliveryError::Receive(_error)) if packet.corrupted => {
                // A one-bit-flip (or test-cipher collision) may authenticate and then
                // fail semantic flag validation. It is still a damaged packet and the
                // receive path must have rejected it before changing state.
                self.stats.semantic_rejects += 1;
            },
            Err(DeliveryError::Receive(error)) => {
                return Err(format!(
                    "recv_data at {now} on {:?} from {:?} failed: {error:?}",
                    packet.to, packet.from
                ));
            },
        }
        self.pump_immediate_node(packet.to)?;
        Ok(())
    }

    pub fn pump(&mut self) -> Result<(), String> {
        let now = self.now;
        self.pump_data_node(NodeId::A)?;
        self.pump_data_node(NodeId::B)?;
        self.pump_resend_node(NodeId::A)?;
        self.pump_resend_node(NodeId::B)?;
        self.deliver_due(now)?;
        self.pump_fback_node(NodeId::A)?;
        self.pump_fback_node(NodeId::B)?;
        // A delivered handshake file may have queued the next local handshake
        // file, so give the data path one more chance in the same tick.
        self.pump_data_node(NodeId::A)?;
        self.pump_data_node(NodeId::B)?;
        self.pump_close_node(NodeId::A, now);
        self.pump_close_node(NodeId::B, now);
        Ok(())
    }

    pub fn ready_to_close(&self, receiver: NodeId, expected_files: usize) -> bool {
        let sender_node = receiver.peer();
        let sender = self.conn_ref(sender_node);
        let receiver = self.conn_ref(receiver);
        // Closing is a bilateral drain point. The receiver may still have its own
        // handshake/data packets in flight even after it has assembled every user file;
        // killing before those are acknowledged makes the receiver unable to send its
        // final LAST once the initiator's bounded close wait expires.
        self.pending.is_empty()
            && sender.wait_queue.is_empty()
            && receiver.wait_queue.is_empty()
            && !sender.file_splitter.i_have_some_send()
            && !receiver.file_splitter.i_have_some_send()
            && sender
                .fback_queue
                .try_borrow()
                .map(|queue| queue.is_empty())
                .unwrap_or(false)
            && receiver
                .fback_queue
                .try_borrow()
                .map(|queue| queue.is_empty())
                .unwrap_or(false)
            && receiver.udp_queue.how_items_in_me() == 0
            && receiver.completed_files.len() >= expected_files
    }

    pub fn both_closed(&self) -> bool {
        self.a.is_closed() && self.b.is_closed()
    }

    pub fn snapshot(&self, node: NodeId) -> ConnectionSnapshot {
        matrix_snapshot(self.conn_ref(node))
    }
}

fn matrix_snapshot(connection: &KeyedConn) -> ConnectionSnapshot {
    ConnectionSnapshot {
        my_role: connection.my_role(),
        my_data: connection.my_ctr_data(),
        my_fback: connection.my_ctr_fback(),
        frend_data: connection.frend_ctr_data(),
        frend_fback: connection.frend_ctr_fback(),
        wait_queue_len: connection.wait_queue.elems_in_me(),
        wait_queue_capacity: connection.wait_queue.capacity(),
        udp_queue_len: connection.udp_queue.how_items_in_me(),
        udp_queue_capacity: connection.udp_queue.capacity(),
        fback_queue_len: connection
            .fback_queue
            .try_borrow()
            .expect("fback_queue must not be mutably borrowed")
            .elems_in_me(),
        fback_queue_capacity: connection
            .fback_queue
            .try_borrow()
            .expect("fback_queue must not be mutably borrowed")
            .capacity(),
        handshake_finished: connection.handshake_is_end(),
        was_killed: connection.was_killed,
        local_close_requested: connection.local_close_requested(),
        close_request_sent_ctr: connection.close_request_sent_counter(),
        peer_kill_received: connection.peer_kill_received(),
        close_request_counter: connection.close_request_counter(),
        close_ack_pending: connection.close_ack_pending(),
        close_request_acknowledged: connection.close_request_acknowledged(),
        kill_sent_frend_fback: connection.close.test_snapshot().local_kill_ctr,
        kill_ack_frend_fback: connection
            .close
            .test_snapshot()
            .local_kill_acked
            .then_some(0),
        last_frend_fback: connection.close.test_snapshot().local_last_ctr,
        kill_ack_and_last_same_fback: connection.close.test_snapshot().local_last_acked,
        final_close_pending: connection.final_close_pending(),
        final_close_sent: connection.final_close_sent(),
        final_close_received: connection.final_close_received(),
        linger_until: connection.close.test_snapshot().terminal_ack_until,
        closed: connection.is_closed(),
        completed_files_len: connection.completed_files.len(),
        intermediate_queue_active: connection
            .intermediate_questionable_packages_queue
            .is_some(),
        network_latency: connection.network_latency(),
        network_unstability: connection.network_unstability(),
    }
}

fn apply_variant(conn: &mut KeyedConn, tbyte: Option<u8>) {
    if let (Some(conn_tricker), Some(tbyte)) = (conn.tricky_byter.as_ref(), tbyte) {
        conn_tricker.set_byte(tbyte);
    }
}

fn deadline_due(deadline: WakeDeadline) -> bool {
    match deadline {
        WakeDeadline::None => false,
        WakeDeadline::Some(remaining) => remaining <= 0.0,
        WakeDeadline::Overdue => true,
    }
}

fn corrupt_wire_bytes(bytes: &mut [u8], scheme: &PackScheme, tbyte: Option<u8>, sequence: u64) {
    if bytes.is_empty() {
        return;
    }
    let position = match sequence % 3 {
        0 => 0,
        1 => {
            let topology = scheme.get_topol(tbyte.unwrap_or(0), PackTypeGroup::Any);
            topology.map(PackTopology::encrypt_start_pos).unwrap_or(0)
        },
        _ => bytes.len() - 1,
    };
    if let Some(byte) = bytes.get_mut(position) {
        *byte ^= 0x5A;
    }
}

pub use super::matrix_transfer::{TransferSpec, matrix_file_stream, run_matrix_transfer};

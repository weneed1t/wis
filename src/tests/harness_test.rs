//! Deterministic two-node harness for send/receive tests.
//!
//! The harness owns two real `WsConnection` instances and a virtual packet link.
//! It never uses sockets, wall-clock time, or random OS state.

#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::as_conversions)]
#![allow(clippy::indexing_slicing)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::float_cmp)]
#![allow(dead_code)]

use std::borrow::Cow;
use std::collections::VecDeque;
use std::rc::Rc;

use crate::t0pology::{PackFields, PackTopology};
use crate::t1dumb_srct::{
    DumpCrcser, DumpEnc, DumpEndCrypt, DumpHandMaker, DumpNonser, DumpRandomer, DumpThrasher,
    DumpTricker,
};
use crate::t3files_m::WSFileSplitter;
use crate::t4param;
use crate::t5conn_new::{Seeds, UnconfirmedPacket, WsConnection};
use crate::t5recv::{PacketBytes, ParsedPacket};
use crate::t5validation::validated_for_tests;
use crate::w1types::{HandMaker, Identified, MyRole, PackScheme, Ttl};

/// Connection type used by the deterministic test harness.
pub type TestConn = WsConnection<
    DumpNonser,
    DumpThrasher<String>,
    DumpEnc,
    DumpRandomer,
    DumpCrcser,
    DumpHandMaker<DumpEndCrypt>,
    DumpTricker<String>,
    String,
    DumpEndCrypt,
>;

/// Build a deferred-packet record for queue bookkeeping tests.
///
/// The bytes are not authenticated and are intended only for tests that inspect
/// queue capacity or draining.
pub fn dummy_deferred_packet(
    connection: &TestConn,
    bytes: &[u8],
) -> ParsedPacket<'static, 'static> {
    let topology = match connection.connect_param().sheme() {
        PackScheme::OnePack(topology) => topology.clone(),
        PackScheme::GroupPack(_) => panic!("test parameters use one topology"),
    };
    ParsedPacket {
        pack: PacketBytes::PackBox(bytes.to_vec().into_boxed_slice()),
        topology: Cow::Owned(topology),
        identified: *connection.identified(),
        len: bytes.len(),
        ttl: Some(19),
        tricky_byte: None,
        current_time: 0.0,
    }
}

/// One endpoint of the two-node test link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeId {
    /// First endpoint, normally the initiator.
    A,
    /// Second endpoint, normally the passive peer.
    B,
}

impl NodeId {
    /// Returns the opposite endpoint.
    pub fn peer(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }
}

/// A packet captured by the virtual link.
#[derive(Debug, Clone, PartialEq)]
pub struct TestPacket {
    /// Sender endpoint.
    pub from: NodeId,
    /// Receiver endpoint.
    pub to: NodeId,
    /// Raw packet bytes.
    pub bytes: Vec<u8>,
    /// Virtual time when the packet was queued.
    pub sent_at: f32,
    /// Monotonic packet sequence used by duplication tests.
    pub sequence: u64,
}

/// Read-only connection state used by assertions.
#[derive(Debug, Clone, PartialEq)]
pub struct ConnectionSnapshot {
    /// Role of this endpoint.
    pub my_role: MyRole,
    /// Outgoing data counter.
    pub my_data: u64,
    /// Outgoing fback counter.
    pub my_fback: u64,
    /// Last reconstructed peer data counter.
    pub frend_data: u64,
    /// Last reconstructed peer fback counter.
    pub frend_fback: u64,
    /// Number of packets in the retransmission queue.
    pub wait_queue_len: usize,
    /// Capacity of the retransmission queue.
    pub wait_queue_capacity: usize,
    /// Number of packets waiting for in-order delivery.
    pub udp_queue_len: usize,
    /// Capacity of the in-order delivery queue.
    pub udp_queue_capacity: usize,
    /// Number of confirmations waiting to be sent.
    pub fback_queue_len: usize,
    /// Capacity of the confirmation queue.
    pub fback_queue_capacity: usize,
    /// Whether the handshake has installed the new key.
    pub handshake_finished: bool,
    /// Whether the local side has been killed/closed.
    pub was_killed: bool,
    /// Whether the local caller requested a close.
    pub local_close_requested: bool,
    /// Data counter of our close-request packet, once sent.
    pub close_request_sent_ctr: Option<u64>,
    /// Whether an authenticated peer close request was received.
    pub peer_kill_received: bool,
    /// Peer close-request data counter, when observed.
    pub close_request_counter: Option<u64>,
    /// Whether a KILL fback response is still pending.
    pub close_ack_pending: bool,
    /// Whether an fback acknowledged our close request.
    pub close_request_acknowledged: bool,
    /// `frend_fback` snapshot taken when our close request was sent.
    pub kill_sent_frend_fback: Option<u64>,
    /// `frend_fback` snapshot reported by the KILL acknowledgment fback.
    pub kill_ack_frend_fback: Option<u64>,
    /// `frend_fback` snapshot reported by the LAST fback.
    pub last_frend_fback: Option<u64>,
    /// Whether one fback carried both KILL and LAST.
    pub kill_ack_and_last_same_fback: bool,
    /// Whether the final fback/fake fback with LAST is pending.
    pub final_close_pending: bool,
    /// Whether the final fback/fake fback was accepted by the transport.
    pub final_close_sent: bool,
    /// Whether the authenticated final close packet was received.
    pub final_close_received: bool,
    /// Whether the bounded close wait is armed.
    pub linger_until: Option<f32>,
    /// Whether the connection is closed.
    pub closed: bool,
    /// Number of completed files waiting for the next receive outcome.
    pub completed_files_len: usize,
    /// Whether the intermediate packet queue is active.
    pub intermediate_queue_active: bool,
    /// Current adaptive latency estimate.
    pub network_latency: f32,
    /// Current adaptive instability estimate.
    pub network_unstability: f32,
}

/// Build a deterministic seed set for harness connections.
pub fn test_seeds() -> Seeds {
    test_seeds_with_salt(0)
}

/// Build deterministic seeds with a small caller-controlled salt.
pub fn test_seeds_with_salt(salt: u8) -> Seeds {
    let add = |byte: u8| byte.wrapping_add(salt);
    let nonce = [2u8, 2, 2, 2].map(add);
    let random = [3u8, 3, 3, 3].map(add);
    let user_field = [5u8, 5, 5, 5].map(add);
    let crc = [6u8, 4, 4, 4].map(add);
    let handmaker = [9u8, 9, 9, 9].map(add);
    let tricky = [7u8, 7, 7, 7].map(add);

    Seeds {
        nonce: Some(Box::new(nonce)),
        random: Some(Box::new(random)),
        user_field: Some(Box::new(user_field)),
        crc: Some(Box::new(crc)),
        handmaker: Box::new(handmaker),
        tricky: Some(Box::new(tricky)),
    }
}

/// Build the shared deterministic connection parameters.
pub fn test_param() -> t4param::WsConnectParam {
    test_param_with_trim(None)
}

/// Build the shared deterministic parameters with an optional length-trimming range.
pub fn test_param_with_trim(length_trimming_range: Option<usize>) -> t4param::WsConnectParam {
    test_param_with_random(None, length_trimming_range)
}

fn test_param_builder() -> t4param::WsConnectParamBuilder {
    let fields = vec![
        PackFields::Counter(7),
        PackFields::IdConnect(6),
        PackFields::UserField(10),
        PackFields::HeadCRC(4),
        PackFields::TTL(4),
    ];
    let topology = PackTopology::new(5, &fields, true, false).expect("test topology must build");
    let ttl = Ttl::new(100, -1, 20, false).expect("test ttl must build");

    t4param::base_builder_pub(topology).ttl_max_start_cost(ttl)
}

/// Build the shared deterministic parameters with optional random send settings.
pub fn test_param_with_random(
    percent_fake_any_packets: Option<f32>,
    length_trimming_range: Option<usize>,
) -> t4param::WsConnectParam {
    test_param_builder()
        .percent_fake_any_packets(percent_fake_any_packets)
        .length_trimming_range(length_trimming_range)
        .build()
        .expect("test connection parameters must build")
}

/// Build deterministic parameters with an explicit fback batching delay.
pub fn test_param_with_sleep_time_fback(sleep_time_fback: f32) -> t4param::WsConnectParam {
    test_param_builder()
        .sleep_time_fback(sleep_time_fback)
        .build()
        .expect("test connection parameters must build")
}

/// Build deterministic parameters with explicit fback and resend-noise guards.
pub fn test_param_with_timing(
    sleep_time_fback: f32,
    rto_noise_filtering: f32,
) -> t4param::WsConnectParam {
    test_param_builder()
        .sleep_time_fback(sleep_time_fback)
        .rto_noise_filtering(rto_noise_filtering)
        .build()
        .expect("test connection parameters must build")
}

/// Build deterministic parameters with an explicit instant-feedback mode.
pub fn test_param_with_instant_feedback(
    instant_feedback_on_packet_loss: bool,
) -> t4param::WsConnectParam {
    test_param_builder()
        .instant_feedback_on_packet_loss(instant_feedback_on_packet_loss)
        .build()
        .expect("test connection parameters must build")
}

/// Build deterministic parameters with timing guards and instant feedback.
pub fn test_param_with_timing_and_instant_feedback(
    sleep_time_fback: f32,
    rto_noise_filtering: f32,
    instant_feedback_on_packet_loss: bool,
) -> t4param::WsConnectParam {
    test_param_builder()
        .sleep_time_fback(sleep_time_fback)
        .rto_noise_filtering(rto_noise_filtering)
        .instant_feedback_on_packet_loss(instant_feedback_on_packet_loss)
        .build()
        .expect("test connection parameters must build")
}

/// Build one deterministic connection endpoint.
pub fn test_connection(role: MyRole, metal_id: u64) -> TestConn {
    test_connection_with_trim(role, metal_id, None)
}

/// Build one deterministic endpoint with a caller-selected trimming range.
pub fn test_connection_with_trim(
    role: MyRole,
    metal_id: u64,
    length_trimming_range: Option<usize>,
) -> TestConn {
    test_connection_with_random(role, metal_id, None, length_trimming_range)
}

/// Build one deterministic endpoint with an explicit packet scheme and MTU.
pub fn test_connection_with_scheme(
    scheme: PackScheme,
    mtu: usize,
    role: MyRole,
    metal_id: u64,
) -> TestConn {
    let param = t4param::base_builder_pub_with_scheme(scheme)
        .mtu(mtu)
        .build()
        .expect("test connection parameters must build");
    test_connection_with_param(&param, role, metal_id)
}

fn test_connection_with_param(
    param: &t4param::WsConnectParam,
    role: MyRole,
    metal_id: u64,
) -> TestConn {
    let seeds = test_seeds();
    let identified = Identified {
        my_metall_id: metal_id,
        my_s_r_id: None,
        id_conn: Some((999, role)),
    };

    let key = [1u8, 1, 1, 1];
    let validated = validated_for_tests(param, &key, &seeds);
    <TestConn>::new(&validated, role, &identified).expect("test connection must build")
}

/// Build one deterministic endpoint with caller-selected random send settings.
pub fn test_connection_with_random(
    role: MyRole,
    metal_id: u64,
    percent_fake_any_packets: Option<f32>,
    length_trimming_range: Option<usize>,
) -> TestConn {
    let param = test_param_with_random(percent_fake_any_packets, length_trimming_range);
    test_connection_with_param(&param, role, metal_id)
}

/// Build one deterministic endpoint with an explicit fback batching delay.
pub fn test_connection_with_sleep_time_fback(
    role: MyRole,
    metal_id: u64,
    sleep_time_fback: f32,
) -> TestConn {
    let param = test_param_with_sleep_time_fback(sleep_time_fback);
    test_connection_with_param(&param, role, metal_id)
}

/// Build one deterministic endpoint with explicit fback and resend-noise guards.
pub fn test_connection_with_timing(
    role: MyRole,
    metal_id: u64,
    sleep_time_fback: f32,
    rto_noise_filtering: f32,
) -> TestConn {
    let param = test_param_with_timing(sleep_time_fback, rto_noise_filtering);
    test_connection_with_param(&param, role, metal_id)
}

/// Remove any queued outgoing file, including the initiator's initial handshake file.
pub fn clear_send_file(conn: &mut TestConn) {
    conn.file_splitter =
        WSFileSplitter::new(conn.connect_param().max_len_file()).expect("splitter must build");
}

/// Reset the deterministic handshake to its step-zero state and clear the splitter.
///
/// Most send-path tests predate construction-time initiator files and need the old
/// "handshake not advanced yet" baseline. Construction itself is tested separately.
pub fn test_connection_with_fresh_handshake(role: MyRole, metal_id: u64) -> TestConn {
    let mut conn = test_connection(role, metal_id);
    clear_send_file(&mut conn);
    conn.handshake =
        DumpHandMaker::new(role, &test_seeds().handmaker).expect("handshake must build");
    conn
}

/// Build a fresh-handshake endpoint with an explicit fback batching delay.
pub fn test_connection_with_fresh_handshake_and_sleep(
    role: MyRole,
    metal_id: u64,
    sleep_time_fback: f32,
) -> TestConn {
    let mut conn = test_connection_with_sleep_time_fback(role, metal_id, sleep_time_fback);
    clear_send_file(&mut conn);
    conn.handshake =
        DumpHandMaker::new(role, &test_seeds().handmaker).expect("handshake must build");
    conn
}

/// Build a fresh-handshake endpoint with fback and resend-noise guards.
pub fn test_connection_with_fresh_handshake_and_timing(
    role: MyRole,
    metal_id: u64,
    sleep_time_fback: f32,
    rto_noise_filtering: f32,
) -> TestConn {
    let mut conn =
        test_connection_with_timing(role, metal_id, sleep_time_fback, rto_noise_filtering);
    clear_send_file(&mut conn);
    conn.handshake =
        DumpHandMaker::new(role, &test_seeds().handmaker).expect("handshake must build");
    conn
}

/// Build a fresh-handshake endpoint with an explicit instant-feedback mode.
pub fn test_connection_with_fresh_handshake_and_instant_feedback(
    role: MyRole,
    metal_id: u64,
    instant_feedback_on_packet_loss: bool,
) -> TestConn {
    let param = test_param_with_instant_feedback(instant_feedback_on_packet_loss);
    let mut conn = test_connection_with_param(&param, role, metal_id);
    clear_send_file(&mut conn);
    conn.handshake =
        DumpHandMaker::new(role, &test_seeds().handmaker).expect("handshake must build");
    conn
}

/// Build a fresh-handshake endpoint with timing guards and instant feedback.
pub fn test_connection_with_fresh_handshake_and_timing_instant_feedback(
    role: MyRole,
    metal_id: u64,
    sleep_time_fback: f32,
    rto_noise_filtering: f32,
    instant_feedback_on_packet_loss: bool,
) -> TestConn {
    let param = test_param_with_timing_and_instant_feedback(
        sleep_time_fback,
        rto_noise_filtering,
        instant_feedback_on_packet_loss,
    );
    let mut conn = test_connection_with_param(&param, role, metal_id);
    clear_send_file(&mut conn);
    conn.handshake =
        DumpHandMaker::new(role, &test_seeds().handmaker).expect("handshake must build");
    conn
}

/// Read the observable state of a test connection.
pub fn snapshot(connection: &TestConn) -> ConnectionSnapshot {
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

/// One harness node: a connection plus its received packets.
pub struct TestNode {
    /// Endpoint identity.
    pub id: NodeId,
    /// Real connection owned by this endpoint.
    pub connection: TestConn,
    /// Packets delivered to this endpoint and not yet consumed.
    pub inbox: VecDeque<TestPacket>,
}

impl TestNode {
    /// Construct a node with a deterministic connection.
    pub fn new(id: NodeId, role: MyRole, metal_id: u64) -> Self {
        Self {
            id,
            connection: test_connection(role, metal_id),
            inbox: VecDeque::new(),
        }
    }

    /// Return the current observable connection state.
    pub fn snapshot(&self) -> ConnectionSnapshot {
        snapshot(&self.connection)
    }
}

/// Virtual link that records, mutates, and delivers packets deterministically.
pub struct TestLink {
    pending: VecDeque<TestPacket>,
    delivered: Vec<TestPacket>,
    dropped: Vec<TestPacket>,
    duplicated: Vec<TestPacket>,
    corrupted: Vec<TestPacket>,
    now: f32,
    next_sequence: u64,
}

impl TestLink {
    /// Create an empty link at virtual time `0.0`.
    pub fn new() -> Self {
        Self {
            pending: VecDeque::new(),
            delivered: Vec::new(),
            dropped: Vec::new(),
            duplicated: Vec::new(),
            corrupted: Vec::new(),
            now: 0.0,
            next_sequence: 0,
        }
    }

    /// Current virtual time.
    pub fn now(&self) -> f32 {
        self.now
    }

    /// Advance virtual time by a non-negative finite amount.
    pub fn advance(&mut self, delta: f32) {
        assert!(delta.is_finite(), "time delta must be finite");
        assert!(delta >= 0.0, "time delta must be non-negative");
        self.now += delta;
    }

    /// Queue a packet from `from` to its peer.
    pub fn enqueue(&mut self, from: NodeId, bytes: impl Into<Vec<u8>>) -> TestPacket {
        self.enqueue_between(from, from.peer(), bytes)
    }

    /// Queue a packet with an explicit destination.
    pub fn enqueue_between(
        &mut self,
        from: NodeId,
        to: NodeId,
        bytes: impl Into<Vec<u8>>,
    ) -> TestPacket {
        let packet = TestPacket {
            from,
            to,
            bytes: bytes.into(),
            sent_at: self.now,
            sequence: self.next_sequence,
        };
        self.next_sequence = self.next_sequence.wrapping_add(1);
        self.pending.push_back(packet.clone());
        packet
    }

    /// Number of packets still waiting to be delivered, dropped, or mutated.
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Number of packets delivered so far.
    pub fn delivered_len(&self) -> usize {
        self.delivered.len()
    }

    /// Number of packets explicitly dropped.
    pub fn dropped_len(&self) -> usize {
        self.dropped.len()
    }

    /// Number of packets duplicated.
    pub fn duplicated_len(&self) -> usize {
        self.duplicated.len()
    }

    /// Number of packets corrupted.
    pub fn corrupted_len(&self) -> usize {
        self.corrupted.len()
    }

    /// Deliver the next packet and record it as delivered.
    pub fn deliver_next(&mut self) -> Option<TestPacket> {
        let packet = self.pending.pop_front()?;
        self.delivered.push(packet.clone());
        Some(packet)
    }

    /// Deliver every pending packet in FIFO order.
    pub fn deliver_all(&mut self) -> Vec<TestPacket> {
        let mut result = Vec::new();
        while let Some(packet) = self.deliver_next() {
            result.push(packet);
        }
        result
    }

    /// Drop the next packet without delivering it.
    pub fn drop_next(&mut self) -> Option<TestPacket> {
        let packet = self.pending.pop_front()?;
        self.dropped.push(packet.clone());
        Some(packet)
    }

    /// Duplicate the next packet and put the copy at the front of the link.
    pub fn duplicate_next(&mut self) -> Option<TestPacket> {
        let mut duplicate = self.pending.front()?.clone();
        duplicate.sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.wrapping_add(1);
        self.duplicated.push(duplicate.clone());
        self.pending.push_front(duplicate.clone());
        Some(duplicate)
    }

    /// Flip the first byte of the next packet and keep it at the front.
    pub fn corrupt_next(&mut self) -> Option<TestPacket> {
        let mut packet = self.pending.pop_front()?;
        if let Some(first) = packet.bytes.get_mut(0) {
            *first ^= 0xFF;
        } else {
            self.pending.push_front(packet);
            return None;
        }
        self.corrupted.push(packet.clone());
        self.pending.push_front(packet.clone());
        Some(packet)
    }

    /// Swap the next two pending packets.
    pub fn reorder_next_two(&mut self) -> bool {
        if self.pending.len() < 2 {
            return false;
        }
        self.pending.swap(0, 1);
        true
    }
}

impl Default for TestLink {
    fn default() -> Self {
        Self::new()
    }
}

/// Two-node network with a deterministic virtual link.
pub struct TestNetwork {
    /// Initiator endpoint.
    pub a: TestNode,
    /// Passive endpoint.
    pub b: TestNode,
    /// Shared virtual packet link.
    pub link: TestLink,
}

impl TestNetwork {
    /// Construct two ready connections and an empty link.
    pub fn new() -> Self {
        Self {
            a: TestNode::new(NodeId::A, MyRole::Initiator, 1001),
            b: TestNode::new(NodeId::B, MyRole::Passive, 1002),
            link: TestLink::new(),
        }
    }

    /// Borrow one endpoint.
    pub fn node(&self, id: NodeId) -> &TestNode {
        match id {
            NodeId::A => &self.a,
            NodeId::B => &self.b,
        }
    }

    /// Mutably borrow one endpoint.
    pub fn node_mut(&mut self, id: NodeId) -> &mut TestNode {
        match id {
            NodeId::A => &mut self.a,
            NodeId::B => &mut self.b,
        }
    }

    /// Borrow one connection.
    pub fn connection(&self, id: NodeId) -> &TestConn {
        &self.node(id).connection
    }

    /// Mutably borrow one connection.
    pub fn connection_mut(&mut self, id: NodeId) -> &mut TestConn {
        &mut self.node_mut(id).connection
    }

    /// Read one endpoint's observable state.
    pub fn snapshot(&self, id: NodeId) -> ConnectionSnapshot {
        self.node(id).snapshot()
    }

    /// Queue a packet from one endpoint to its peer.
    pub fn send(&mut self, from: NodeId, bytes: impl Into<Vec<u8>>) -> TestPacket {
        self.link.enqueue(from, bytes)
    }

    /// Deliver the next pending packet to its destination inbox.
    pub fn deliver_next(&mut self) -> Option<TestPacket> {
        let packet = self.link.deliver_next()?;
        self.node_mut(packet.to).inbox.push_back(packet.clone());
        Some(packet)
    }

    /// Deliver all pending packets in FIFO order.
    pub fn deliver_all(&mut self) -> Vec<TestPacket> {
        let mut result = Vec::new();
        while let Some(packet) = self.deliver_next() {
            result.push(packet);
        }
        result
    }

    /// Drop the next pending packet.
    pub fn drop_next(&mut self) -> Option<TestPacket> {
        self.link.drop_next()
    }

    /// Duplicate the next pending packet.
    pub fn duplicate_next(&mut self) -> Option<TestPacket> {
        self.link.duplicate_next()
    }

    /// Corrupt the next pending packet.
    pub fn corrupt_next(&mut self) -> Option<TestPacket> {
        self.link.corrupt_next()
    }

    /// Reorder the next two pending packets.
    pub fn reorder_next_two(&mut self) -> bool {
        self.link.reorder_next_two()
    }

    /// Number of packets waiting in one endpoint's inbox.
    pub fn inbox_len(&self, id: NodeId) -> usize {
        self.node(id).inbox.len()
    }

    /// Remove and return the next packet from one endpoint's inbox.
    pub fn take_inbox(&mut self, id: NodeId) -> Option<TestPacket> {
        self.node_mut(id).inbox.pop_front()
    }

    /// Current virtual time.
    pub fn now(&self) -> f32 {
        self.link.now()
    }

    /// Advance virtual time.
    pub fn advance(&mut self, delta: f32) {
        self.link.advance(delta);
    }
}

impl Default for TestNetwork {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::w1types::MyRole;

    #[test]
    fn two_nodes_construct_with_deterministic_state() {
        let net = TestNetwork::new();
        let a = net.snapshot(NodeId::A);
        let b = net.snapshot(NodeId::B);

        assert_eq!(a.my_role, MyRole::Initiator);
        assert_eq!(b.my_role, MyRole::Passive);
        assert_eq!(a.my_data, 0);
        assert_eq!(a.my_fback, 1);
        assert_eq!(b.my_data, 0);
        assert_eq!(b.my_fback, 1);
        assert_eq!(a.wait_queue_len, 0);
        assert!(a.wait_queue_capacity > 0);
        assert_eq!(a.fback_queue_len, 0);
        assert!(a.fback_queue_capacity > 0);
        assert_eq!(a.network_latency, b.network_latency);
        assert_eq!(a.network_unstability, 0.0);
    }

    #[test]
    fn one_packet_uses_virtual_time_and_reaches_peer_inbox() {
        let mut net = TestNetwork::new();
        net.advance(1.5);

        let sent = net.send(NodeId::A, b"hello".to_vec());
        assert_eq!(sent.from, NodeId::A);
        assert_eq!(sent.to, NodeId::B);
        assert_eq!(sent.sent_at, 1.5);
        assert_eq!(net.link.pending_len(), 1);

        let delivered = net.deliver_next().unwrap();
        assert_eq!(delivered.sequence, sent.sequence);
        assert_eq!(net.link.pending_len(), 0);
        assert_eq!(net.link.delivered_len(), 1);
        assert_eq!(net.inbox_len(NodeId::B), 1);

        let received = net.take_inbox(NodeId::B).unwrap();
        assert_eq!(received.bytes, b"hello");
        assert_eq!(net.inbox_len(NodeId::B), 0);
    }

    #[test]
    fn link_reorders_and_duplicates_deterministically() {
        let mut net = TestNetwork::new();
        let first = net.send(NodeId::A, b"first".to_vec());
        let second = net.send(NodeId::A, b"second".to_vec());

        assert!(net.reorder_next_two());
        let reordered = net.deliver_next().unwrap();
        assert_eq!(reordered.sequence, second.sequence);
        let original = net.deliver_next().unwrap();
        assert_eq!(original.sequence, first.sequence);

        let duplicate = net.duplicate_next();
        assert!(duplicate.is_none(), "empty link has nothing to duplicate");

        let third = net.send(NodeId::B, b"third".to_vec());
        let duplicate = net.duplicate_next().unwrap();
        assert_ne!(duplicate.sequence, third.sequence);
        assert_eq!(net.link.duplicated_len(), 1);

        let copy = net.deliver_next().unwrap();
        let source = net.deliver_next().unwrap();
        assert_eq!(copy.bytes, source.bytes);
        assert_eq!(copy.sequence, duplicate.sequence);
        assert_eq!(source.sequence, third.sequence);
    }

    #[test]
    fn link_drops_and_corrupts_packets() {
        let mut net = TestNetwork::new();
        net.send(NodeId::A, b"drop".to_vec());
        let dropped = net.drop_next().unwrap();
        assert_eq!(dropped.bytes, b"drop");
        assert_eq!(net.link.dropped_len(), 1);
        assert_eq!(net.link.pending_len(), 0);

        net.send(NodeId::A, vec![1, 2, 3]);
        let corrupted = net.corrupt_next().unwrap();
        assert_ne!(corrupted.bytes, vec![1, 2, 3]);
        assert_eq!(net.link.corrupted_len(), 1);
        assert_eq!(net.link.pending_len(), 1);

        let delivered = net.deliver_next().unwrap();
        assert_eq!(delivered.bytes, corrupted.bytes);
        assert_eq!(delivered.bytes, vec![254, 2, 3]);
    }

    #[test]
    fn snapshot_reflects_wait_queue_changes() {
        let mut net = TestNetwork::new();
        let before = net.snapshot(NodeId::A);
        assert_eq!(before.wait_queue_len, 0);

        let payload: Rc<[u8]> = Rc::from(vec![1u8, 2, 3]);
        net.connection_mut(NodeId::A)
            .wait_queue
            .push(
                7,
                1.0,
                UnconfirmedPacket {
                    attempts: 0,
                    payload,
                    is_fake: false,
                },
            )
            .unwrap();

        let after = net.snapshot(NodeId::A);
        assert_eq!(after.wait_queue_len, 1);
        assert_eq!(after.wait_queue_capacity, before.wait_queue_capacity);
    }
}

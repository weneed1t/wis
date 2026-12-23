//! One mesh256 node: real parse, handler selection, receive/send pump, and forwarding.

#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::as_conversions)]
#![allow(clippy::float_cmp)]
#![allow(clippy::indexing_slicing)]
#![allow(clippy::integer_division)]
#![allow(clippy::too_many_arguments)]
#![allow(clippy::unwrap_used)]
#![allow(dead_code)]

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use crate::t1fields::{set_get_head_crc, set_ttl};
use crate::t4param::WsConnectParam;
use crate::t5connecta::WakeDeadline;
use crate::t5coon_d3_rand::FakeMode;
use crate::t5pack_flds::get_all_pub_info_of_package;
use crate::t5recv::ParsedPacket;
use crate::t5validation::validated_for_tests;
use crate::tests::tests_finall::matrix_support::TestRng;
use crate::tests::tests_finall::mesh256_network::{
    CopyKind, DropReason, Mesh256Network, PacketMeta, PacketTrace, QueuedPacket, file_digest,
};
use crate::tests::tests_finall::mesh256_spec::{
    MESH256_TTL_MAX, Mesh256Conn, Mesh256Pair, Mesh256Spec, PathDirection, mesh256_crc,
    mesh256_identity, mesh256_seeds, mesh256_topology_for_packet,
};
use crate::w1types::{Crcser, Identified, MyRole, PackScheme, Rcc, Ttl, WTypeErr};

pub type FileDigest = (usize, u64);

#[derive(Default)]
pub struct Mesh256PumpStats {
    pub sent_total: usize,
    pub data_packets: usize,
    pub resend_packets: usize,
    pub fback_packets: usize,
}

pub struct Mesh256Handler {
    pub conn: Mesh256Conn,
    pub node_id: u64,
    pub pair_id: usize,
    pub direction: PathDirection,
    pub peer_node: u64,
    pub peer_send_id: u64,
    pub peer_recv_id: u64,
    pub node_recv_id: u64,
    pub id_connect: u64,
    pub role: MyRole,
    pub path_id: u32,
    pub outbound: VecDeque<Rcc<Box<[u8]>>>,
    pub expected_in: Vec<FileDigest>,
    pub received: Vec<FileDigest>,
    pub killed: bool,
    pub data_packets_sent: usize,
    pub resend_packets_sent: usize,
    pub fback_packets_sent: usize,
    pub data_bytes_sent: usize,
}

impl Mesh256Handler {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        param: &WsConnectParam,
        node_id: u64,
        node_send_id: u64,
        node_recv_id: u64,
        peer: &Mesh256Peer,
        pair: &Mesh256Pair,
        direction: PathDirection,
        id_connect: u64,
        role: MyRole,
        handler_index: u64,
        outbound: Vec<Rcc<Box<[u8]>>>,
        expected_in: Vec<FileDigest>,
    ) -> Result<Self, String> {
        let seeds = mesh256_seeds(node_id, handler_index);
        let identified = mesh256_identity(node_id, node_send_id, peer.recv_id, role, id_connect);
        let validated = validated_for_tests(param, &[1, 1, 1, 1], &seeds);
        let conn = <Mesh256Conn>::new(&validated, role, &identified)
            .map_err(|error| format!("build mesh256 connection: {error:?}"))?;
        Ok(Self {
            conn,
            node_id,
            pair_id: pair.id,
            direction,
            peer_node: peer.node_id,
            peer_send_id: peer.send_id,
            peer_recv_id: peer.recv_id,
            node_recv_id,
            id_connect,
            role,
            path_id: pair.path_id(direction),
            outbound: outbound.into_iter().collect(),
            expected_in,
            received: Vec::new(),
            killed: false,
            data_packets_sent: 0,
            resend_packets_sent: 0,
            fback_packets_sent: 0,
            data_bytes_sent: 0,
        })
    }

    fn due(deadline: WakeDeadline) -> bool {
        matches!(deadline, WakeDeadline::Overdue)
            || matches!(deadline, WakeDeadline::Some(remaining) if remaining <= 0.0)
    }

    fn meta(&self, network: &Mesh256Network) -> PacketMeta {
        PacketMeta {
            packet_id: 0,
            pair_id: self.pair_id,
            direction: self.direction,
            origin: self.node_id,
            destination: self.peer_node,
            path_id: self.path_id,
            hop_index: 0,
            created_tick: network.now(),
            ready_tick: network.now(),
            copy_kind: CopyKind::Immediate,
            trace: Rc::new(RefCell::new(PacketTrace::default())),
        }
    }

    fn emit_sent(
        &mut self,
        network: &mut Mesh256Network,
        sent: Vec<Vec<u8>>,
    ) -> Result<(), String> {
        for bytes in sent {
            let meta = self.meta(network);
            network.emit_created(self.node_id, bytes, meta)?;
        }
        Ok(())
    }

    fn pump_due(
        &mut self,
        network: &mut Mesh256Network,
        now: u64,
        allow_data: bool,
    ) -> Result<Mesh256PumpStats, String> {
        const MAX_STEPS: usize = 64;
        let mut stats = Mesh256PumpStats::default();
        let mut data_allowed = allow_data;

        for _ in 0..MAX_STEPS {
            let wake = self.conn.next_wake_in(now as f32);
            let mut progressed = false;

            if data_allowed && wake.send {
                let mut sent = Vec::new();
                let mut data_packets = 0usize;
                let mut data_bytes = 0usize;
                let result = self
                    .conn
                    .send_data(
                        FakeMode::Real,
                        |bytes| {
                            data_packets = data_packets.saturating_add(1);
                            data_bytes = data_bytes.saturating_add(bytes.len());
                            sent.push(bytes.to_vec());
                            Ok(())
                        },
                        now as f32,
                    )
                    .map_err(|error| {
                        format!(
                            "mesh256 send_data node {} handler {}: {error:?}",
                            self.node_id, self.id_connect
                        )
                    })?;
                data_allowed = false;
                if result.is_sent() {
                    progressed = true;
                    stats.data_packets = stats.data_packets.saturating_add(data_packets);
                    self.data_packets_sent = self.data_packets_sent.saturating_add(data_packets);
                    self.data_bytes_sent = self.data_bytes_sent.saturating_add(data_bytes);
                }
                self.emit_sent(network, sent)?;
            }

            if Self::due(wake.resend) {
                let mut sent = Vec::new();
                let mut resend_packets = 0usize;
                let result = self
                    .conn
                    .send_resending(
                        |bytes| {
                            resend_packets = resend_packets.saturating_add(1);
                            sent.push(bytes.to_vec());
                            Ok(())
                        },
                        now as f32,
                    )
                    .map_err(|error| {
                        format!(
                            "mesh256 send_resending node {} handler {}: {error:?}",
                            self.node_id, self.id_connect
                        )
                    })?;
                if result.is_sent() {
                    progressed = true;
                    stats.resend_packets = stats.resend_packets.saturating_add(resend_packets);
                    self.resend_packets_sent =
                        self.resend_packets_sent.saturating_add(resend_packets);
                }
                self.emit_sent(network, sent)?;
            }

            if Self::due(wake.fback) {
                let mut sent = Vec::new();
                let mut fback_packets = 0usize;
                let result = self
                    .conn
                    .send_fback(
                        FakeMode::Real,
                        |bytes| {
                            fback_packets = fback_packets.saturating_add(1);
                            sent.push(bytes.to_vec());
                            Ok(())
                        },
                        now as f32,
                    )
                    .map_err(|error| {
                        format!(
                            "mesh256 send_fback node {} handler {}: {error:?}",
                            self.node_id, self.id_connect
                        )
                    })?;
                if result.is_sent() {
                    progressed = true;
                    stats.fback_packets = stats.fback_packets.saturating_add(fback_packets);
                    self.fback_packets_sent = self.fback_packets_sent.saturating_add(fback_packets);
                }
                self.emit_sent(network, sent)?;
            }

            self.conn.poll_close(now as f32);
            if !progressed {
                break;
            }
        }

        stats.sent_total = stats
            .data_packets
            .saturating_add(stats.resend_packets)
            .saturating_add(stats.fback_packets);
        Ok(stats)
    }

    pub fn pump_immediate(&mut self, network: &mut Mesh256Network, now: u64) -> Result<(), String> {
        self.pump_due(network, now, false)?;
        self.drain_files()?;
        Ok(())
    }

    pub fn pump(&mut self, network: &mut Mesh256Network, now: u64) -> Result<(), String> {
        if !self.outbound.is_empty() && self.conn.handshake_is_end() && self.conn.check_paste_file()
        {
            let file = self
                .outbound
                .front()
                .cloned()
                .ok_or("mesh256 outbound queue changed during paste_file")?;
            self.conn.paste_file(file).map_err(|error| {
                format!(
                    "mesh256 paste_file node {} handler {}: {error:?}",
                    self.node_id, self.id_connect
                )
            })?;
            self.outbound.pop_front();
        }

        self.pump_due(network, now, true)?;
        self.drain_files()?;

        if !self.killed
            && self.conn.handshake_is_end()
            && self.outbound.is_empty()
            && !self.conn.file_splitter.i_have_some_send()
            && self.conn.wait_queue.is_empty()
            && self.received.len() >= self.expected_in.len()
        {
            self.conn.kill().map_err(|error| {
                format!(
                    "mesh256 kill node {} handler {}: {error:?}",
                    self.node_id, self.id_connect
                )
            })?;
            self.killed = true;
        }
        Ok(())
    }

    fn drain_files(&mut self) -> Result<(), String> {
        for file in self.conn.get_files() {
            let digest = file_digest(&file);
            let expected = self
                .expected_in
                .get(self.received.len())
                .copied()
                .ok_or_else(|| {
                    format!(
                        "mesh256 unexpected file node {} handler {}: got len {}",
                        self.node_id, self.id_connect, digest.0
                    )
                })?;
            if digest != expected {
                return Err(format!(
                    "mesh256 file mismatch node {} handler {}: got {digest:?}, expected {expected:?}",
                    self.node_id, self.id_connect
                ));
            }
            self.received.push(digest);
        }
        Ok(())
    }

    pub fn complete(&self) -> bool {
        self.conn.is_closed() && self.received == self.expected_in
    }
}

pub struct Mesh256Peer {
    pub node_id: u64,
    pub send_id: u64,
    pub recv_id: u64,
}

pub struct Mesh256Node {
    pub node_id: u64,
    pub recv_id: u64,
    pub send_id: u64,
    pub relay_count: usize,
    pub scheme: PackScheme,
    pub ttl: Ttl,
    pub handlers: Vec<Mesh256Handler>,
    ttl_rng: TestRng,
}

impl Mesh256Node {
    pub fn new(spec: &Mesh256Spec, node_index: usize, handlers: Vec<Mesh256Handler>) -> Self {
        let meta = spec
            .nodes
            .get(node_index)
            .expect("mesh256 node metadata must exist");
        Self {
            node_id: meta.id,
            recv_id: meta.recv_id,
            send_id: meta.send_id,
            relay_count: spec.relay_count,
            scheme: spec.scheme.clone(),
            ttl: spec.ttl,
            handlers,
            ttl_rng: TestRng::new(spec.seed ^ 0x5454_4C48_414C_5601 ^ meta.id),
        }
    }

    pub fn process(
        &mut self,
        network: &mut Mesh256Network,
        packets: Vec<QueuedPacket>,
        now: u64,
    ) -> Result<(), String> {
        for packet in packets {
            self.process_one(network, packet, now)?;
        }
        self.pump_local(network, now)
    }

    fn select_handler(&self, identified: &Identified) -> Result<usize, String> {
        let ids = identified
            .my_s_r_id
            .as_ref()
            .ok_or("mesh256 packet has no sender/receiver ids")?;
        let (id_connect, role) = identified
            .id_conn
            .as_ref()
            .ok_or("mesh256 packet has no id_connect")?;
        let mut found = None;
        for (index, handler) in self.handlers.iter().enumerate() {
            if handler.id_connect != *id_connect {
                continue;
            }
            if handler.role == *role {
                continue;
            }
            if handler.node_recv_id != ids.id_receiver {
                continue;
            }
            if handler.peer_send_id != ids.id_sender {
                continue;
            }
            if found.is_some() {
                return Err(format!(
                    "mesh256 packet matched two handlers on node {} id {}",
                    self.node_id, id_connect
                ));
            }
            found = Some(index);
        }
        found.ok_or_else(|| {
            format!(
                "mesh256 no handler for id {} on node {}",
                id_connect, self.node_id
            )
        })
    }

    fn ttl_expired_error(error: &WTypeErr) -> bool {
        matches!(
            error,
            WTypeErr::PackageDamaged(message) if message == "TTL pack is 0"
        )
    }

    fn process_one(
        &mut self,
        network: &mut Mesh256Network,
        mut packet: QueuedPacket,
        now: u64,
    ) -> Result<(), String> {
        if let Ok(mut state) = packet.meta.trace.try_borrow_mut() {
            state.first_arrival_tick.get_or_insert(now);
            state.last_arrival_tick = Some(now);
        }
        let path = network.path(packet.meta.path_id)?;
        let current = path
            .get(packet.meta.hop_index)
            .copied()
            .ok_or_else(|| "mesh256 packet hop outside path".to_string())?;
        let damaged = packet
            .meta
            .trace
            .try_borrow()
            .map(|state| state.damaged)
            .unwrap_or(false);
        if current != self.node_id {
            if damaged {
                network.note_drop(&packet, DropReason::WrongNode, "damaged wrong node");
                return Ok(());
            }
            return Err(format!(
                "mesh256 packet for node {current} delivered to node {}",
                self.node_id
            ));
        }
        let topology = match mesh256_topology_for_packet(&self.scheme, &packet.bytes) {
            Ok(topology) => topology,
            Err(error) => {
                if damaged {
                    network.note_drop(&packet, DropReason::ParseRejected, &error);
                    return Ok(());
                }
                return Err(error);
            },
        };

        let mut crc = mesh256_crc()?;
        let has_crc = topology.head_crc_slice().is_some();
        let crc_arg = if has_crc { Some(&mut crc) } else { None };
        let parsed = get_all_pub_info_of_package(
            self.node_id,
            &mut packet.bytes,
            &topology,
            crc_arg,
            Some((&self.ttl, true)),
        );
        let (identified, len, ttl_value, tricky_byte, pack) = match parsed {
            Ok(fields) => fields,
            Err(error) => {
                if damaged {
                    network.note_drop(&packet, DropReason::ParseRejected, &format!("{error:?}"));
                    return Ok(());
                }
                if Self::ttl_expired_error(&error) {
                    network.note_drop(&packet, DropReason::TtlExpired, "ttl reached zero");
                    return Ok(());
                }
                return Err(format!(
                    "mesh256 public parse node {}: {error:?}",
                    self.node_id
                ));
            },
        };

        let ids = identified
            .my_s_r_id
            .as_ref()
            .ok_or_else(|| "mesh256 parsed packet has no ids".to_string())?;
        let mine = ids.id_receiver == self.recv_id;
        if mine && self.node_id != packet.meta.destination {
            if damaged {
                network.note_drop(&packet, DropReason::WrongNode, "damaged wrong destination");
                return Ok(());
            }
            return Err(format!(
                "mesh256 node {} claimed packet for destination {}",
                self.node_id, packet.meta.destination
            ));
        }
        if !mine && self.node_id == packet.meta.destination {
            if damaged {
                network.note_drop(&packet, DropReason::WrongNode, "damaged destination reject");
                return Ok(());
            }
            return Err(format!(
                "mesh256 destination {} did not recognize its packet",
                self.node_id
            ));
        }

        if !mine {
            if self.node_id as usize >= self.relay_count {
                if damaged {
                    network.note_drop(&packet, DropReason::WrongNode, "damaged non-relay");
                    return Ok(());
                }
                return Err(format!(
                    "mesh256 non-relay node {} tried to forward",
                    self.node_id
                ));
            }
            let Some(ttl_now) = ttl_value else {
                network.note_drop(&packet, DropReason::TtlExpired, "missing ttl");
                return Ok(());
            };
            if ttl_now <= 1 {
                network.note_drop(&packet, DropReason::TtlExpired, "ttl at relay");
                return Ok(());
            }
            // Independent 0.5% chance per relay node and packet to halve TTL.
            if self.ttl_rng.next_u64() % 1000 < 5 {
                let half = i64::try_from(ttl_now / 2).unwrap_or(1);
                let temp = Ttl::new(MESH256_TTL_MAX, -half, ttl_now, true)
                    .map_err(|error| format!("mesh256 dynamic ttl: {error}"))?;
                if set_ttl(&mut packet.bytes, &topology, &temp, false).is_err() {
                    network.note_drop(&packet, DropReason::TtlExpired, "ttl halving");
                    return Ok(());
                }
            }
            if has_crc {
                set_get_head_crc(true, &mut packet.bytes, &topology, |data, out| {
                    crc.gen_crc(data, out)
                })
                .map_err(|error| format!("mesh256 relay CRC repair: {error:?}"))?;
            }
            network.maybe_damage(self.node_id, &mut packet.bytes, &packet.meta.trace);
            network.forward(self.node_id, packet)?;
            return Ok(());
        }

        let handler_index = match self.select_handler(&identified) {
            Ok(index) => index,
            Err(error) => {
                if damaged {
                    network.note_drop(&packet, DropReason::AuthRejected, &error);
                    return Ok(());
                }
                return Err(error);
            },
        };
        let parsed_packet = ParsedPacket::from_public_parse(
            (identified, len, ttl_value, tricky_byte, pack),
            &topology,
            now as f32,
        );
        let handler = self
            .handlers
            .get_mut(handler_index)
            .ok_or("mesh256 handler disappeared")?;
        match handler.conn.recv_data(parsed_packet) {
            Ok(_) => {},
            Err(error) => {
                if damaged || matches!(error, WTypeErr::PackageDamaged(_)) {
                    network.note_drop(&packet, DropReason::AuthRejected, &format!("{error:?}"));
                    return Ok(());
                }
                let trace_state = packet.meta.trace.try_borrow().ok();
                return Err(format!(
                    "mesh256 recv_data node {} handler {}: {error:?}; packet={} kind={:?} damaged={:?} len={}",
                    self.node_id,
                    handler.id_connect,
                    packet.meta.packet_id,
                    packet.meta.copy_kind,
                    trace_state
                        .as_ref()
                        .map(|state| (state.damaged, state.damage_kind)),
                    packet.bytes.len()
                ));
            },
        }
        if let Ok(mut state) = packet.meta.trace.try_borrow_mut() {
            if let Some(previous) = state.valid_processed_by
                && previous != self.node_id
            {
                return Err(format!(
                    "mesh256 packet {} already processed by node {previous}",
                    packet.meta.packet_id
                ));
            }
            state.valid_processed_by = Some(self.node_id);
            state.valid_processed_tick = Some(now);
        }
        handler.pump_immediate(network, now)?;
        Ok(())
    }

    fn pump_local(&mut self, network: &mut Mesh256Network, now: u64) -> Result<(), String> {
        for handler in &mut self.handlers {
            handler.pump(network, now)?;
        }
        Ok(())
    }

    pub fn complete(&self) -> bool {
        self.handlers.iter().all(Mesh256Handler::complete)
    }
}

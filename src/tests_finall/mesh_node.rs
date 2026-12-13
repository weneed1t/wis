//! Node/handler model for the virtual mesh.

#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::as_conversions)]
#![allow(clippy::float_cmp)]
#![allow(clippy::indexing_slicing)]
#![allow(clippy::integer_division)]
#![allow(clippy::too_many_arguments)]
#![allow(clippy::unwrap_used)]
#![allow(dead_code)]

use std::collections::VecDeque;

use crate::t1dumb_srct::DumpCrcser;
use crate::t5conn_new::Seeds;
use crate::t5connecta::WakeDeadline;
use crate::t5coon_d3_rand::FakeMode;
use crate::t5pack_flds::get_all_pub_info_of_package;
use crate::t5recv::{PacketBytes, ParsedPacket};
use crate::tests::harness_test::test_seeds;
use crate::tests::tests_finall::mesh_network::{
    Addressing, MeshNetwork, PacketMeta, ReceivedPacket,
};
use crate::tests::tests_finall::mesh_topology::{
    MeshConn, decrement_packet_ttl, mesh_identity, mesh_seeds, topology_for_packet,
};
use crate::w1types::{Crcser, MyRole, PackScheme, Rcc, Ttl, WTypeErr};
use std::borrow::Cow;

pub struct MeshHandler {
    pub conn: MeshConn,
    pub node_id: u64,
    pub peer_node: u64,
    pub peer_send_id: u64,
    pub peer_recv_id: u64,
    pub node_recv_id: u64,
    pub id_connect: u64,
    pub addressing: Addressing,
    pub role: MyRole,
    pub outbound: VecDeque<Vec<u8>>,
    pub expected_in: Vec<Vec<u8>>,
    pub received: Vec<Vec<u8>>,
    pub next_out: usize,
    pub killed: bool,
    pub data_packets_sent: usize,
    pub resend_packets_sent: usize,
    pub fback_packets_sent: usize,
    pub data_bytes_sent: usize,
    pub first_file_submitted_tick: Option<u64>,
    pub first_data_sent_tick: Option<u64>,
    pub close_started_tick: Option<u64>,
    pub received_ticks: Vec<u64>,
    pub trace_enabled: bool,
    pub trace: Vec<String>,
}

impl MeshHandler {
    pub fn new(
        param: &crate::t4param::WsConnectParam,
        node_id: u64,
        node_send_id: u64,
        node_recv_id: u64,
        peer: &MeshPeer,
        id_connect: u64,
        role: MyRole,
        addressing: Addressing,
        handler_index: u64,
        outbound: Vec<Vec<u8>>,
        expected_in: Vec<Vec<u8>>,
    ) -> Result<Self, String> {
        let seeds: Seeds = mesh_seeds(node_id, handler_index);
        let identified = mesh_identity(node_id, node_send_id, peer.recv_id, role, id_connect);
        let conn = <MeshConn>::new(param, &[1, 1, 1, 1], role, &seeds, &identified)
            .map_err(|error| format!("build mesh connection: {error:?}"))?;
        Ok(Self {
            conn,
            node_id,
            peer_node: peer.node_id,
            peer_send_id: peer.send_id,
            peer_recv_id: peer.recv_id,
            node_recv_id,
            id_connect,
            addressing,
            role,
            outbound: outbound.into_iter().collect(),
            expected_in,
            received: Vec::new(),
            next_out: 0,
            killed: false,
            data_packets_sent: 0,
            resend_packets_sent: 0,
            fback_packets_sent: 0,
            data_bytes_sent: 0,
            first_file_submitted_tick: None,
            first_data_sent_tick: None,
            close_started_tick: None,
            received_ticks: Vec::new(),
            trace_enabled: std::env::var("WIS_MESH_TRACE").is_ok(),
            trace: Vec::new(),
        })
    }

    fn meta(&self) -> PacketMeta {
        PacketMeta {
            logical_destination: self.peer_node,
            addressing: self.addressing,
            id_connect: self.id_connect,
            peer_recv_id: self.peer_recv_id,
            ttl_probe: false,
            expected_topology: 0,
        }
    }

    fn due(deadline: WakeDeadline) -> bool {
        matches!(deadline, WakeDeadline::Overdue)
            || matches!(deadline, WakeDeadline::Some(remaining) if remaining <= 0.0)
    }

    fn preflight(&self, bytes: &[u8], scheme: &PackScheme, ttl: Ttl) -> Result<Vec<u8>, String> {
        let topology = topology_for_packet(scheme, bytes)?;
        let mut wire = bytes.to_vec();
        decrement_packet_ttl(&mut wire, &topology, &ttl)?;
        Ok(wire)
    }

    fn trace_emit(
        &mut self,
        tick: u64,
        action: &str,
        sent_total: usize,
        data: usize,
        resend: usize,
        fback: usize,
        files: usize,
    ) {
        if !self.trace_enabled || self.trace.len() >= 4000 {
            return;
        }
        self.trace.push(format!(
            "tick={tick} node={} peer={} role={:?} action={action} sent_total={sent_total} data={data} resend={resend} fback={fback} files={files} received={} expected={} my_data={} my_fback={} peer_data={} peer_fback={} killed={} close_req={} close_ack={} final_pending={} final_sent={} final_recv={} peer_kill={} closed={}",
            self.node_id,
            self.peer_node,
            self.role,
            self.received.len(),
            self.expected_in.len(),
            self.conn.my_ctr_data(),
            self.conn.my_ctr_fback(),
            self.conn.frend_ctr_data(),
            self.conn.frend_ctr_fback(),
            self.conn.was_killed,
            self.conn.local_close_requested(),
            self.conn.close_request_acknowledged(),
            self.conn.final_close_pending(),
            self.conn.final_close_sent(),
            self.conn.final_close_received(),
            self.conn.peer_kill_received(),
            self.conn.is_closed(),
        ));
    }

    pub fn pump(&mut self, network: &mut MeshNetwork, now: u64) -> Result<(), String> {
        if self.next_out < self.outbound.len()
            && self.conn.handshake_is_end()
            && self.conn.check_paste_file()
        {
            let file = self
                .outbound
                .get(self.next_out)
                .cloned()
                .unwrap_or_default();
            self.conn
                .paste_file(Rcc::new(file.into_boxed_slice()))
                .map_err(|error| {
                    format!(
                        "mesh paste_file node {} handler {}: {error:?}",
                        self.node_id, self.id_connect
                    )
                })?;
            self.next_out = self.next_out.saturating_add(1);
            if self.first_file_submitted_tick.is_none() {
                self.first_file_submitted_tick = Some(now);
            }
        }

        let wake = self.conn.next_wake_in(now as f32);
        let mut sent = Vec::new();
        let track_data = self.first_file_submitted_tick.is_some();
        let mut data_packets = 0usize;
        let mut data_bytes = 0usize;
        if wake.send {
            self.conn
                .send_data(
                    FakeMode::Real,
                    |bytes| {
                        if track_data {
                            data_packets = data_packets.saturating_add(1);
                            data_bytes = data_bytes.saturating_add(bytes.len());
                        }
                        sent.push(bytes.to_vec());
                        Ok(())
                    },
                    now as f32,
                )
                .map_err(|error| format!("mesh send_data node {}: {error:?}", self.node_id))?;
        }
        self.data_packets_sent = self.data_packets_sent.saturating_add(data_packets);
        self.data_bytes_sent = self.data_bytes_sent.saturating_add(data_bytes);
        if data_packets > 0 && self.first_data_sent_tick.is_none() {
            self.first_data_sent_tick = Some(now);
        }

        let mut resend_packets = 0usize;
        if Self::due(wake.resend) {
            self.conn
                .send_resending(
                    |bytes| {
                        if track_data {
                            resend_packets = resend_packets.saturating_add(1);
                        }
                        sent.push(bytes.to_vec());
                        Ok(())
                    },
                    now as f32,
                )
                .map_err(|error| format!("mesh send_resending node {}: {error:?}", self.node_id))?;
        }
        self.resend_packets_sent = self.resend_packets_sent.saturating_add(resend_packets);

        let mut fback_packets = 0usize;
        if Self::due(wake.fback) {
            self.conn
                .send_fback(
                    FakeMode::Real,
                    |bytes| {
                        fback_packets = fback_packets.saturating_add(1);
                        sent.push(bytes.to_vec());
                        Ok(())
                    },
                    now as f32,
                )
                .map_err(|error| format!("mesh send_fback node {}: {error:?}", self.node_id))?;
        }
        self.fback_packets_sent = self.fback_packets_sent.saturating_add(fback_packets);
        self.conn.poll_close(now as f32);

        let scheme = network.scheme.clone();
        let ttl = network.ttl;
        let sent_total = sent.len();
        for bytes in sent {
            let wire = self.preflight(&bytes, &scheme, ttl)?;
            network.send(self.node_id, wire, self.meta())?;
        }

        if !self.killed
            && self.conn.handshake_is_end()
            && self.next_out == self.outbound.len()
            && !self.conn.file_splitter.i_have_some_send()
            && self.conn.wait_queue.is_empty()
            && self.received.len() >= self.expected_in.len()
        {
            self.close_started_tick = Some(now);
            self.conn
                .kill()
                .map_err(|error| format!("mesh kill node {}: {error:?}", self.node_id))?;
            self.killed = true;
        }

        let received_before = self.received.len();
        for file in self.conn.get_files() {
            self.received.push(file);
            self.received_ticks.push(now);
        }
        let new_files = self.received.len().saturating_sub(received_before);
        let action = if resend_packets > 0 {
            "resend"
        } else if fback_packets > 0 {
            "fback"
        } else if data_packets > 0 {
            "data"
        } else if new_files > 0 {
            "file"
        } else {
            "state"
        };
        if sent_total > 0 || new_files > 0 || self.killed || self.trace.len() < 20 {
            self.trace_emit(
                now,
                action,
                sent_total,
                data_packets,
                resend_packets,
                fback_packets,
                new_files,
            );
        }
        Ok(())
    }

    pub fn matches(&self, network: &MeshNetwork, packet: &ReceivedPacket) -> Result<bool, String> {
        let topology = packet.topology.clone();
        let mut bytes = packet.bytes.clone();
        let seeds = test_seeds();
        let mut crc = <DumpCrcser as Crcser>::new(seeds.crc.as_deref().unwrap())
            .map_err(|_| "mesh CRC generator failed".to_string())?;
        let parsed_fields = get_all_pub_info_of_package(
            self.node_id,
            &mut bytes,
            &topology,
            Some(&mut crc),
            Some((&network.ttl, true)),
        );
        let (identified, _len, _ttl, _tricky, _pack) = match parsed_fields {
            Ok(fields) => fields,
            Err(_error) if packet.corrupted => return Ok(false),
            Err(error) => return Err(format!("mesh public parse failed: {error:?}")),
        };
        let ids = identified.my_s_r_id.as_ref();
        if let Some(ids) = ids
            && ids.id_sender != self.peer_send_id
        {
            return Ok(false);
        }
        let accept = match self.addressing {
            Addressing::IdConnectOnly => identified
                .id_conn
                .as_ref()
                .is_some_and(|(id, role)| *id == self.id_connect && *role != self.role),
            Addressing::SenderReceiverOnly => {
                ids.is_some_and(|ids| ids.id_receiver == self.node_recv_id)
            },
            Addressing::Both => {
                identified
                    .id_conn
                    .as_ref()
                    .is_some_and(|(id, role)| *id == self.id_connect && *role != self.role)
                    && ids.is_some_and(|ids| ids.id_receiver == self.node_recv_id)
            },
        };
        Ok(accept)
    }

    pub fn receive_ready(
        &mut self,
        network: &MeshNetwork,
        packet: &mut ReceivedPacket,
    ) -> Result<bool, String> {
        let topology = packet.topology.clone();
        let seeds = test_seeds();
        let mut crc = <DumpCrcser as Crcser>::new(seeds.crc.as_deref().unwrap())
            .map_err(|_| "mesh CRC generator failed".to_string())?;
        let parsed_fields = get_all_pub_info_of_package(
            self.node_id,
            &mut packet.bytes,
            &topology,
            Some(&mut crc),
            Some((&network.ttl, true)),
        );
        let (identified, len, ttl_value, tricky_byte, pack) = match parsed_fields {
            Ok(fields) => fields,
            Err(_error) if packet.corrupted => return Ok(false),
            Err(error) => return Err(format!("mesh public parse failed: {error:?}")),
        };

        let ids = identified.my_s_r_id.as_ref();
        if let Some(ids) = ids
            && ids.id_sender != self.peer_send_id
        {
            return Ok(false);
        }

        let accept = match self.addressing {
            Addressing::IdConnectOnly => identified
                .id_conn
                .as_ref()
                .is_some_and(|(id, role)| *id == self.id_connect && *role != self.role),
            Addressing::SenderReceiverOnly => {
                ids.is_some_and(|ids| ids.id_receiver == self.node_recv_id)
            },
            Addressing::Both => {
                identified
                    .id_conn
                    .as_ref()
                    .is_some_and(|(id, role)| *id == self.id_connect && *role != self.role)
                    && ids.is_some_and(|ids| ids.id_receiver == self.node_recv_id)
            },
        };
        if !accept {
            return Ok(false);
        }

        let parsed = ParsedPacket {
            pack: PacketBytes::PackRef(pack),
            topology: Cow::Owned(topology),
            identified,
            len,
            ttl: ttl_value,
            tricky_byte,
            current_time: network.now as f32,
        };
        match self.conn.recv_data(parsed) {
            Ok(_outcome) => {},
            // Authentication may legitimately fail for a packet that arrived before the
            // handshake installed the peer key, for a damaged packet, or for a duplicate
            // that no longer fits the receive window. The sender retransmits reliable
            // data; the mesh treats the reject as a drop, exactly like the matrix driver.
            Err(_error) if packet.corrupted => return Ok(true),
            Err(WTypeErr::PackageDamaged(_)) => return Ok(true),
            Err(error) => {
                return Err(format!(
                    "mesh recv_data node {} handler {} from {}: {error:?}",
                    self.node_id, self.id_connect, self.peer_node
                ));
            },
        }
        for file in self.conn.get_files() {
            self.received.push(file);
            self.received_ticks.push(network.now);
        }
        Ok(true)
    }

    pub fn complete(&self) -> bool {
        self.conn.is_closed() && self.received == self.expected_in
    }
}

pub struct MeshNode {
    pub node_id: u64,
    pub recv_id: u64,
    pub send_id: u64,
    pub handlers: Vec<MeshHandler>,
}

impl MeshNode {
    pub fn new(node_id: u64, recv_id: u64, send_id: u64, handlers: Vec<MeshHandler>) -> Self {
        Self {
            node_id,
            recv_id,
            send_id,
            handlers,
        }
    }

    pub fn deliver(
        &mut self,
        network: &MeshNetwork,
        mut packets: Vec<ReceivedPacket>,
    ) -> Result<(), String> {
        for packet in &mut packets {
            let mut matched: Option<usize> = None;
            for (index, handler) in self.handlers.iter().enumerate() {
                if handler.matches(network, packet)? {
                    if matched.is_some() {
                        return Err(format!(
                            "mesh packet matched two handlers on node {}",
                            self.node_id
                        ));
                    }
                    matched = Some(index);
                }
            }
            if let Some(index) = matched
                && let Some(handler) = self.handlers.get_mut(index)
            {
                handler.receive_ready(network, packet)?;
            }
        }
        Ok(())
    }

    pub fn pump(&mut self, network: &mut MeshNetwork, now: u64) -> Result<(), String> {
        for handler in &mut self.handlers {
            handler.pump(network, now)?;
        }
        Ok(())
    }

    pub fn complete(&self) -> bool {
        self.handlers.iter().all(MeshHandler::complete)
    }
}

pub struct MeshPeer {
    pub node_id: u64,
    pub recv_id: u64,
    pub send_id: u64,
}

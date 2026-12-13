//! Pair families and the mesh run loop.

#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::as_conversions)]
#![allow(clippy::float_cmp)]
#![allow(clippy::indexing_slicing)]
#![allow(clippy::integer_division)]
#![allow(clippy::too_many_arguments)]
#![allow(clippy::unwrap_used)]
#![allow(dead_code)]

use crate::tests::tests_finall::matrix_support::{ImpairmentProfile, TestRng};
use crate::tests::tests_finall::mesh_network::{Addressing, MeshNetwork, NodeMeta};
use crate::tests::tests_finall::mesh_node::{MeshHandler, MeshNode, MeshPeer};
use crate::tests::tests_finall::mesh_topology::{mesh_param, mesh_scheme};
use crate::w1types::MyRole;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairFamily {
    IdConnectOnly,
    SenderReceiverOnly,
    MultiHandler,
}

#[derive(Clone, Copy, Debug)]
pub struct MeshConfig {
    pub node_count: usize,
    pub pair_count: usize,
    pub min_messages: usize,
    pub max_messages: usize,
    pub min_message_len: usize,
    pub max_message_len: usize,
    pub max_ticks: u64,
    pub seed: u64,
    pub profile: ImpairmentProfile,
    pub ttl_probes: bool,
}

impl MeshConfig {
    pub fn smoke() -> Self {
        Self {
            node_count: 32,
            pair_count: 16,
            min_messages: 1,
            max_messages: 2,
            min_message_len: 1,
            max_message_len: 96,
            max_ticks: 200_000,
            seed: 0x5EED_0001,
            profile: ImpairmentProfile::loss_only(2),
            ttl_probes: true,
        }
    }

    pub fn full(profile: ImpairmentProfile, seed: u64) -> Self {
        Self {
            node_count: 1000,
            pair_count: 500,
            min_messages: 20,
            max_messages: 200,
            min_message_len: 1,
            max_message_len: 10_000,
            max_ticks: 10_000_000,
            seed,
            profile,
            ttl_probes: true,
        }
    }
}

pub struct MeshWorld {
    pub nodes: Vec<MeshNode>,
    pub network: MeshNetwork,
    pub max_ticks: u64,
    pub pair_count: usize,
    pub handlers: usize,
}

#[derive(Clone, Debug)]
pub struct MeshReport {
    pub ticks: u64,
    pub sent: usize,
    pub forwarded: usize,
    pub delivered: usize,
    pub dropped_ttl: usize,
    pub dropped_loss: usize,
    pub corrupted: usize,
    pub duplicated: usize,
    pub long_held: usize,
    pub received_files: usize,
    pub handlers: usize,
    pub bytes_expected: usize,
    pub bytes_received: usize,
    pub data_packets_sent: usize,
    pub resend_packets_sent: usize,
    pub fback_packets_sent: usize,
    pub wire_bytes_sent: usize,
    pub wire_bytes_forwarded: usize,
    pub wire_bytes_delivered: usize,
    pub wire_bytes_lost: usize,
    pub max_queue_depth: usize,
    pub avg_route_len: f64,
    pub max_route_len: usize,
}

pub fn build_world(config: MeshConfig) -> Result<MeshWorld, String> {
    if config.node_count != config.pair_count.saturating_mul(2) {
        return Err("mesh requires exactly two nodes per pair".to_string());
    }
    if config.node_count < 2 {
        return Err("mesh requires at least one pair".to_string());
    }
    let scheme = mesh_scheme();
    let param = mesh_param(scheme.clone());
    let node_meta: Vec<NodeMeta> = (0..config.node_count)
        .map(|node| NodeMeta {
            node_id: node as u64,
            recv_id: 100_000u64.saturating_add(node as u64),
            send_id: 200_000u64.saturating_add(node as u64),
        })
        .collect();
    let mut handlers_by_node: Vec<Vec<MeshHandler>> =
        (0..config.node_count).map(|_| Vec::new()).collect();

    let (idc_pairs, sr_pairs) = family_counts(config.pair_count);
    let mut rng = TestRng::new(config.seed ^ 0xA5A5_5A5A_1234_5678);
    for pair_index in 0..config.pair_count {
        let family = if pair_index < idc_pairs {
            PairFamily::IdConnectOnly
        } else if pair_index < idc_pairs.saturating_add(sr_pairs) {
            PairFamily::SenderReceiverOnly
        } else {
            PairFamily::MultiHandler
        };
        let addressing = match family {
            PairFamily::IdConnectOnly => Addressing::IdConnectOnly,
            PairFamily::SenderReceiverOnly => Addressing::SenderReceiverOnly,
            PairFamily::MultiHandler => Addressing::Both,
        };
        // Pair initiators with passive nodes from the second half so that most
        // sessions cross the mesh instead of being adjacent ring neighbors.
        let initiator_index = pair_index;
        let passive_index = pair_index.saturating_add(config.pair_count);
        let initiator_meta = node_meta
            .get(initiator_index)
            .cloned()
            .ok_or("missing initiator metadata")?;
        let passive_meta = node_meta
            .get(passive_index)
            .cloned()
            .ok_or("missing passive metadata")?;
        let peer_initiator = MeshPeer {
            node_id: initiator_meta.node_id,
            recv_id: initiator_meta.recv_id,
            send_id: initiator_meta.send_id,
        };
        let peer_passive = MeshPeer {
            node_id: passive_meta.node_id,
            recv_id: passive_meta.recv_id,
            send_id: passive_meta.send_id,
        };
        let handler_count = if family == PairFamily::MultiHandler {
            10
        } else {
            1
        };
        let (handler_min, handler_max) = if handler_count > 1 {
            (
                config.min_messages.div_ceil(handler_count).max(1),
                config.max_messages.div_ceil(handler_count).max(1),
            )
        } else {
            (config.min_messages, config.max_messages)
        };
        for handler_index in 0..handler_count {
            let id_connect = 1_000_000u64
                .saturating_add(pair_index as u64)
                .saturating_mul(100)
                .saturating_add(handler_index as u64);
            let init_messages = random_messages(&mut rng, &config, handler_min, handler_max);
            let passive_messages = random_messages(&mut rng, &config, handler_min, handler_max);
            handlers_by_node
                .get_mut(initiator_index)
                .ok_or("missing initiator handler slot")?
                .push(MeshHandler::new(
                    &param,
                    initiator_meta.node_id,
                    initiator_meta.send_id,
                    initiator_meta.recv_id,
                    &peer_passive,
                    id_connect,
                    MyRole::Initiator,
                    addressing,
                    handler_index as u64,
                    init_messages.clone(),
                    passive_messages.clone(),
                )?);
            handlers_by_node
                .get_mut(passive_index)
                .ok_or("missing passive handler slot")?
                .push(MeshHandler::new(
                    &param,
                    passive_meta.node_id,
                    passive_meta.send_id,
                    passive_meta.recv_id,
                    &peer_initiator,
                    id_connect,
                    MyRole::Passive,
                    addressing,
                    handler_index as u64,
                    passive_messages,
                    init_messages,
                )?);
        }
    }

    let mut nodes = Vec::with_capacity(config.node_count);
    for (index, mut handlers) in handlers_by_node.into_iter().enumerate() {
        let meta = node_meta.get(index).ok_or("missing node metadata")?;
        handlers.sort_by_key(|handler| handler.id_connect);
        nodes.push(MeshNode::new(
            meta.node_id,
            meta.recv_id,
            meta.send_id,
            handlers,
        ));
    }
    let handler_total = nodes.iter().map(|node| node.handlers.len()).sum();
    let mut network = MeshNetwork::new(node_meta, scheme, config.profile, config.seed)?;
    if config.ttl_probes {
        network.enable_ttl_probes();
    }
    Ok(MeshWorld {
        nodes,
        network,
        max_ticks: config.max_ticks,
        pair_count: config.pair_count,
        handlers: handler_total,
    })
}

/// Build one fixed initiator/passive pair on an otherwise empty mesh.
///
/// This is the controlled transfer used by the synthetic performance matrix:
/// only link impairments vary between profiles, while the route, seed, file
/// size and addressing are fixed.
#[allow(clippy::too_many_arguments)]
pub fn build_single_transfer_world(
    seed: u64,
    profile: ImpairmentProfile,
    node_count: usize,
    from: u64,
    to: u64,
    file: Vec<u8>,
    max_ticks: u64,
) -> Result<MeshWorld, String> {
    if node_count < 2 {
        return Err("single-transfer mesh needs at least two nodes".to_string());
    }
    if from == to {
        return Err("single-transfer source and destination must differ".to_string());
    }
    if from as usize >= node_count || to as usize >= node_count {
        return Err("single-transfer endpoint is outside the mesh".to_string());
    }
    let scheme = mesh_scheme();
    let param = mesh_param(scheme.clone());
    let node_meta: Vec<NodeMeta> = (0..node_count)
        .map(|node| NodeMeta {
            node_id: node as u64,
            recv_id: 100_000u64.saturating_add(node as u64),
            send_id: 200_000u64.saturating_add(node as u64),
        })
        .collect();
    let from_meta = node_meta
        .get(from as usize)
        .cloned()
        .ok_or("missing source metadata")?;
    let to_meta = node_meta
        .get(to as usize)
        .cloned()
        .ok_or("missing destination metadata")?;
    let peer_from = MeshPeer {
        node_id: from_meta.node_id,
        recv_id: from_meta.recv_id,
        send_id: from_meta.send_id,
    };
    let peer_to = MeshPeer {
        node_id: to_meta.node_id,
        recv_id: to_meta.recv_id,
        send_id: to_meta.send_id,
    };
    let id_connect = 9_000_000u64;
    let mut handlers_by_node: Vec<Vec<MeshHandler>> = (0..node_count).map(|_| Vec::new()).collect();
    handlers_by_node
        .get_mut(from as usize)
        .ok_or("missing source handler slot")?
        .push(MeshHandler::new(
            &param,
            from_meta.node_id,
            from_meta.send_id,
            from_meta.recv_id,
            &peer_to,
            id_connect,
            MyRole::Initiator,
            Addressing::IdConnectOnly,
            0,
            vec![file.clone()],
            Vec::new(),
        )?);
    handlers_by_node
        .get_mut(to as usize)
        .ok_or("missing destination handler slot")?
        .push(MeshHandler::new(
            &param,
            to_meta.node_id,
            to_meta.send_id,
            to_meta.recv_id,
            &peer_from,
            id_connect,
            MyRole::Passive,
            Addressing::IdConnectOnly,
            0,
            Vec::new(),
            vec![file],
        )?);

    let mut nodes = Vec::with_capacity(node_count);
    for (index, mut handlers) in handlers_by_node.into_iter().enumerate() {
        let meta = node_meta.get(index).ok_or("missing node metadata")?;
        handlers.sort_by_key(|handler| handler.id_connect);
        nodes.push(MeshNode::new(
            meta.node_id,
            meta.recv_id,
            meta.send_id,
            handlers,
        ));
    }
    let handler_total = nodes.iter().map(|node| node.handlers.len()).sum();
    let network = MeshNetwork::new(node_meta, scheme, profile, seed)?;
    Ok(MeshWorld {
        nodes,
        network,
        max_ticks,
        pair_count: 1,
        handlers: handler_total,
    })
}

impl MeshWorld {
    pub fn run(&mut self) -> Result<MeshReport, String> {
        for tick in 0..self.max_ticks {
            self.network.advance(tick);
            for node in &mut self.nodes {
                let packets = self.network.poll(node.node_id);
                node.deliver(&self.network, packets)?;
                node.pump(&mut self.network, tick)?;
            }
            self.network.note_queue_depth();
            if self.nodes.iter().all(MeshNode::complete) {
                return Ok(self.report(tick));
            }
        }
        Err(format!(
            "mesh did not finish in {} ticks; complete nodes={}/{}; pending packets={}; telemetry={:?}",
            self.max_ticks,
            self.nodes.iter().filter(|node| node.complete()).count(),
            self.nodes.len(),
            self.network.pending_len(),
            self.network.telemetry().anomalies().len()
        ))
    }

    fn report(&self, ticks: u64) -> MeshReport {
        let telemetry = self.network.telemetry();
        let received_files = self
            .nodes
            .iter()
            .flat_map(|node| &node.handlers)
            .map(|handler| handler.received.len())
            .sum();
        let bytes_expected = self
            .nodes
            .iter()
            .flat_map(|node| &node.handlers)
            .flat_map(|handler| &handler.expected_in)
            .map(Vec::len)
            .sum();
        let bytes_received = self
            .nodes
            .iter()
            .flat_map(|node| &node.handlers)
            .flat_map(|handler| &handler.received)
            .map(Vec::len)
            .sum();
        let data_packets_sent = self
            .nodes
            .iter()
            .flat_map(|node| &node.handlers)
            .map(|handler| handler.data_packets_sent)
            .sum();
        let resend_packets_sent = self
            .nodes
            .iter()
            .flat_map(|node| &node.handlers)
            .map(|handler| handler.resend_packets_sent)
            .sum();
        let fback_packets_sent = self
            .nodes
            .iter()
            .flat_map(|node| &node.handlers)
            .map(|handler| handler.fback_packets_sent)
            .sum();
        let counters = telemetry.counters();
        MeshReport {
            ticks,
            sent: telemetry.count(crate::tests::tests_finall::mesh_telemetry::TelemetryKind::Sent),
            forwarded: telemetry
                .count(crate::tests::tests_finall::mesh_telemetry::TelemetryKind::Forwarded),
            delivered: telemetry
                .count(crate::tests::tests_finall::mesh_telemetry::TelemetryKind::Delivered),
            dropped_ttl: telemetry
                .count(crate::tests::tests_finall::mesh_telemetry::TelemetryKind::DroppedTtl),
            dropped_loss: telemetry
                .count(crate::tests::tests_finall::mesh_telemetry::TelemetryKind::DroppedLoss),
            corrupted: telemetry
                .count(crate::tests::tests_finall::mesh_telemetry::TelemetryKind::Corrupted),
            duplicated: telemetry
                .count(crate::tests::tests_finall::mesh_telemetry::TelemetryKind::Duplicated),
            long_held: telemetry
                .count(crate::tests::tests_finall::mesh_telemetry::TelemetryKind::LongHeld),
            received_files,
            handlers: self.handlers,
            bytes_expected,
            bytes_received,
            data_packets_sent,
            resend_packets_sent,
            fback_packets_sent,
            wire_bytes_sent: self.network.wire_bytes_sent(),
            wire_bytes_forwarded: self.network.wire_bytes_forwarded(),
            wire_bytes_delivered: self.network.wire_bytes_delivered(),
            wire_bytes_lost: self.network.wire_bytes_lost(),
            max_queue_depth: self.network.max_queue_depth(),
            avg_route_len: counters.avg_path_len(),
            max_route_len: counters.max_path_len(),
        }
    }
}

fn family_counts(pair_count: usize) -> (usize, usize) {
    if pair_count == 500 {
        return (200, 200);
    }
    let idc = pair_count.saturating_mul(2) / 5;
    let sr = pair_count.saturating_mul(2) / 5;
    (idc, sr)
}

fn random_messages(
    rng: &mut TestRng,
    config: &MeshConfig,
    min_messages: usize,
    max_messages: usize,
) -> Vec<Vec<u8>> {
    let count = rng.range(min_messages as u64, max_messages as u64) as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let len = rng.range(config.min_message_len as u64, config.max_message_len as u64) as usize;
        let mut file = vec![0u8; len];
        for byte in &mut file {
            *byte = rng.range(0, 255) as u8;
        }
        out.push(file);
    }
    out
}

//! Deterministic virtual directed mesh with bounded paths, TTL, and impairments.

#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::as_conversions)]
#![allow(clippy::float_cmp)]
#![allow(clippy::indexing_slicing)]
#![allow(clippy::integer_division)]
#![allow(clippy::too_many_arguments)]
#![allow(clippy::unwrap_used)]
#![allow(dead_code)]

use std::collections::{BTreeMap, VecDeque};

use crate::t0pology::PackTopology;
use crate::tests::tests_finall::matrix_support::{ImpairmentProfile, TestRng};
use crate::tests::tests_finall::mesh_telemetry::{TelemetryEvent, TelemetryKind, TelemetryLog};
use crate::tests::tests_finall::mesh_topology::{
    MESH_MTU, decrement_packet_ttl, mesh_ttl, topology_for_packet,
};
use crate::w1types::{PackScheme, Ttl};

pub const MAX_MESH_FORWARDS: usize = 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Addressing {
    IdConnectOnly,
    SenderReceiverOnly,
    Both,
}

impl Addressing {
    pub fn needs_id_connect(self) -> bool {
        matches!(self, Self::IdConnectOnly | Self::Both)
    }

    pub fn needs_sender_receiver(self) -> bool {
        matches!(self, Self::SenderReceiverOnly | Self::Both)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PacketMeta {
    pub logical_destination: u64,
    pub addressing: Addressing,
    pub id_connect: u64,
    pub peer_recv_id: u64,
    pub ttl_probe: bool,
    pub expected_topology: u8,
}

#[derive(Clone, Debug)]
pub struct ReceivedPacket {
    pub bytes: Vec<u8>,
    pub topology: PackTopology,
    pub meta: PacketMeta,
    pub corrupted: bool,
    pub delivered_tick: u64,
}

#[derive(Clone, Debug)]
pub struct NodeMeta {
    pub node_id: u64,
    pub recv_id: u64,
    pub send_id: u64,
}

#[derive(Clone, Debug)]
struct Link {
    to: u64,
    base_delay: u64,
    jitter: u64,
}

#[derive(Clone, Debug)]
struct PacketInFlight {
    from: u64,
    to: u64,
    remaining: Vec<u64>,
    bytes: Vec<u8>,
    meta: PacketMeta,
    corrupted: bool,
    sequence: u64,
}

pub struct MeshNetwork {
    pub scheme: PackScheme,
    pub ttl: Ttl,
    pub profile: ImpairmentProfile,
    nodes: Vec<NodeMeta>,
    links: Vec<Vec<Link>>,
    /// `next_hop[source][destination]`; `u64::MAX` means unreachable.
    next_hop: Vec<Vec<u64>>,
    pending: BTreeMap<u64, Vec<PacketInFlight>>,
    delivered: BTreeMap<u64, Vec<ReceivedPacket>>,
    rng: TestRng,
    sequence: u64,
    telemetry: TelemetryLog,
    probe_enabled: bool,
    probe_forced: usize,
    probe_rng: TestRng,
    wire_bytes_sent: usize,
    wire_bytes_forwarded: usize,
    wire_bytes_delivered: usize,
    wire_bytes_lost: usize,
    max_queue_depth: usize,
    pub now: u64,
}

impl MeshNetwork {
    pub fn new(
        nodes: Vec<NodeMeta>,
        scheme: PackScheme,
        profile: ImpairmentProfile,
        seed: u64,
    ) -> Result<Self, String> {
        let node_count = nodes.len();
        if node_count < 2 {
            return Err("mesh needs at least two nodes".to_string());
        }
        let mut rng = TestRng::new(seed);
        let links = build_links(node_count, &mut rng)?;
        let next_hop = build_next_hops(&links, node_count)?;
        let network = Self {
            scheme,
            ttl: mesh_ttl(),
            profile,
            nodes,
            links,
            next_hop,
            pending: BTreeMap::new(),
            delivered: BTreeMap::new(),
            rng,
            sequence: 0,
            telemetry: TelemetryLog::default(),
            probe_enabled: false,
            probe_forced: 0,
            probe_rng: TestRng::new(seed ^ 0x7E57_0000_0000_0001),
            wire_bytes_sent: 0,
            wire_bytes_forwarded: 0,
            wire_bytes_delivered: 0,
            wire_bytes_lost: 0,
            max_queue_depth: 0,
            now: 0,
        };
        network.assert_bounded()?;
        Ok(network)
    }

    pub fn nodes(&self) -> &[NodeMeta] {
        &self.nodes
    }

    /// Arm synthetic TTL probes. The first send is always probed; afterwards one
    /// send in twenty is probed. A probe follows a 20-hop walk and is guaranteed to
    /// reach TTL expiry because probes bypass the impairment profile.
    pub fn enable_ttl_probes(&mut self) {
        self.probe_enabled = true;
        self.probe_forced = 1;
    }

    pub fn telemetry(&self) -> &TelemetryLog {
        &self.telemetry
    }

    pub fn telemetry_mut(&mut self) -> &mut TelemetryLog {
        &mut self.telemetry
    }

    /// Large matrices should disable the per-event log and use aggregate counters.
    pub fn set_event_logging(&mut self, enabled: bool) {
        self.telemetry.set_event_logging(enabled);
    }

    pub fn wire_bytes_sent(&self) -> usize {
        self.wire_bytes_sent
    }

    pub fn wire_bytes_forwarded(&self) -> usize {
        self.wire_bytes_forwarded
    }

    pub fn wire_bytes_delivered(&self) -> usize {
        self.wire_bytes_delivered
    }

    pub fn wire_bytes_lost(&self) -> usize {
        self.wire_bytes_lost
    }

    pub fn max_queue_depth(&self) -> usize {
        self.max_queue_depth
    }

    pub fn note_queue_depth(&mut self) {
        self.max_queue_depth = self.max_queue_depth.max(self.pending_len());
    }

    pub fn path_cost(&self, from: u64, to: u64) -> Result<u64, String> {
        let path = self.path(from, to)?;
        let mut cost = 0u64;
        let mut current = from;
        for next in path {
            let link = self
                .links
                .get(current as usize)
                .and_then(|links| links.iter().find(|link| link.to == next))
                .ok_or_else(|| format!("no link {current}->{next}"))?;
            cost = cost.saturating_add(link.base_delay);
            current = next;
        }
        Ok(cost)
    }

    pub fn out_degree(&self, node: u64) -> usize {
        self.links
            .get(node as usize)
            .map(Vec::len)
            .unwrap_or_default()
    }

    pub fn next_hop(&self, from: u64, to: u64) -> Option<u64> {
        let value = *self.next_hop.get(from as usize)?.get(to as usize)?;
        if value == u64::MAX { None } else { Some(value) }
    }

    pub fn path(&self, from: u64, to: u64) -> Result<Vec<u64>, String> {
        if from == to {
            return Ok(Vec::new());
        }
        let mut path = Vec::new();
        let mut current = from;
        loop {
            let next = self
                .next_hop(current, to)
                .ok_or_else(|| format!("no route from node {from} to {to}"))?;
            path.push(next);
            if next == to {
                break;
            }
            current = next;
            if path.len() > MAX_MESH_FORWARDS {
                return Err(format!("route from {from} to {to} exceeds bound"));
            }
        }
        Ok(path)
    }

    pub fn send(&mut self, from: u64, bytes: Vec<u8>, meta: PacketMeta) -> Result<(), String> {
        if bytes.len() > MESH_MTU {
            return Err(format!("packet {} exceeds MTU", bytes.len()));
        }
        let path = self.path(from, meta.logical_destination)?;
        if path.is_empty() {
            return Err("mesh cannot send to self".to_string());
        }
        if path.len() > MAX_MESH_FORWARDS {
            return Err(format!("path length {} exceeds bound", path.len()));
        }
        self.wire_bytes_sent = self.wire_bytes_sent.saturating_add(bytes.len());
        self.telemetry.push(TelemetryEvent {
            tick: self.now,
            from,
            to: path[0],
            logical_destination: meta.logical_destination,
            addressing: meta.addressing,
            kind: TelemetryKind::Sent,
            path_len: path.len(),
            ttl: Some(self.ttl.start()),
            sequence: self.sequence,
        });
        self.schedule_hop(
            from,
            path[0],
            path[1..].to_vec(),
            bytes.clone(),
            meta.clone(),
            false,
        );
        if self.probe_enabled && self.take_probe_slot() {
            let probe = self.probe_walk(from, MAX_MESH_FORWARDS);
            if probe.len() == MAX_MESH_FORWARDS {
                let mut probe_meta = meta;
                probe_meta.ttl_probe = true;
                if let Some(first) = probe.first().copied() {
                    self.schedule_hop(
                        from,
                        first,
                        probe.get(1..).unwrap_or(&[]).to_vec(),
                        bytes,
                        probe_meta,
                        false,
                    );
                }
            }
        }
        Ok(())
    }

    pub fn advance(&mut self, tick: u64) {
        self.now = tick;
        let due = self.pending.remove(&tick).unwrap_or_default();
        for packet in due {
            if packet.remaining.is_empty() {
                self.finish_hop(packet, tick);
            } else {
                self.forward_hop(packet, tick);
            }
        }
    }

    pub fn poll(&mut self, node_id: u64) -> Vec<ReceivedPacket> {
        self.delivered.remove(&node_id).unwrap_or_default()
    }

    pub fn pending_len(&self) -> usize {
        self.pending.values().map(Vec::len).sum()
    }

    fn take_probe_slot(&mut self) -> bool {
        if self.probe_forced > 0 {
            self.probe_forced = self.probe_forced.saturating_sub(1);
            return true;
        }
        self.probe_rng.percent() < 5
    }

    fn probe_walk(&mut self, from: u64, hops: usize) -> Vec<u64> {
        let mut current = from;
        let mut path = Vec::with_capacity(hops);
        for _ in 0..hops {
            let count = self.links.get(current as usize).map(Vec::len).unwrap_or(0);
            if count == 0 {
                return Vec::new();
            }
            let index = 0usize;
            let next = self
                .links
                .get(current as usize)
                .and_then(|links| links.get(index))
                .map(|link| link.to)
                .unwrap_or(from);
            path.push(next);
            current = next;
        }
        path
    }

    fn finish_hop(&mut self, mut packet: PacketInFlight, tick: u64) {
        let ttl = match self.decrement_ttl(&mut packet.bytes) {
            Ok(ttl) => ttl,
            Err(_error) => {
                self.telemetry.push(TelemetryEvent {
                    tick,
                    from: packet.from,
                    to: packet.to,
                    logical_destination: packet.meta.logical_destination,
                    addressing: packet.meta.addressing,
                    kind: TelemetryKind::DroppedNoRoute,
                    path_len: 0,
                    ttl: None,
                    sequence: packet.sequence,
                });
                return;
            },
        };
        if ttl <= 1 {
            self.telemetry.push(TelemetryEvent {
                tick,
                from: packet.from,
                to: packet.to,
                logical_destination: packet.meta.logical_destination,
                addressing: packet.meta.addressing,
                kind: TelemetryKind::DroppedTtl,
                path_len: 0,
                ttl: Some(ttl),
                sequence: packet.sequence,
            });
            self.wire_bytes_lost = self.wire_bytes_lost.saturating_add(packet.bytes.len());
            return;
        }
        let topology = match topology_for_packet(&self.scheme, &packet.bytes) {
            Ok(topology) => topology,
            Err(_) => return,
        };
        self.telemetry.push(TelemetryEvent {
            tick,
            from: packet.from,
            to: packet.to,
            logical_destination: packet.meta.logical_destination,
            addressing: packet.meta.addressing,
            kind: TelemetryKind::Delivered,
            path_len: 0,
            ttl: Some(ttl),
            sequence: packet.sequence,
        });
        self.wire_bytes_delivered = self.wire_bytes_delivered.saturating_add(packet.bytes.len());
        self.delivered
            .entry(packet.to)
            .or_default()
            .push(ReceivedPacket {
                bytes: packet.bytes,
                topology,
                meta: packet.meta,
                corrupted: packet.corrupted,
                delivered_tick: tick,
            });
    }

    fn forward_hop(&mut self, mut packet: PacketInFlight, tick: u64) {
        let ttl = match self.decrement_ttl(&mut packet.bytes) {
            Ok(ttl) => ttl,
            Err(_error) => {
                self.telemetry.push(TelemetryEvent {
                    tick,
                    from: packet.from,
                    to: packet.to,
                    logical_destination: packet.meta.logical_destination,
                    addressing: packet.meta.addressing,
                    kind: TelemetryKind::DroppedNoRoute,
                    path_len: packet.remaining.len() + 1,
                    ttl: None,
                    sequence: packet.sequence,
                });
                return;
            },
        };
        if ttl <= 1 {
            self.telemetry.push(TelemetryEvent {
                tick,
                from: packet.from,
                to: packet.to,
                logical_destination: packet.meta.logical_destination,
                addressing: packet.meta.addressing,
                kind: TelemetryKind::DroppedTtl,
                path_len: packet.remaining.len() + 1,
                ttl: Some(ttl),
                sequence: packet.sequence,
            });
            return;
        }
        self.telemetry.push(TelemetryEvent {
            tick,
            from: packet.from,
            to: packet.to,
            logical_destination: packet.meta.logical_destination,
            addressing: packet.meta.addressing,
            kind: TelemetryKind::Forwarded,
            path_len: packet.remaining.len() + 1,
            ttl: Some(ttl),
            sequence: packet.sequence,
        });
        if !packet.meta.ttl_probe {
            self.wire_bytes_forwarded =
                self.wire_bytes_forwarded.saturating_add(packet.bytes.len());
        }
        let next = packet.remaining.remove(0);
        self.schedule_hop(
            packet.to,
            next,
            packet.remaining,
            packet.bytes,
            packet.meta,
            packet.corrupted,
        );
    }

    fn schedule_hop(
        &mut self,
        from: u64,
        to: u64,
        remaining: Vec<u64>,
        bytes: Vec<u8>,
        meta: PacketMeta,
        already_corrupted: bool,
    ) {
        let Some(link) = self
            .links
            .get(from as usize)
            .and_then(|links| links.iter().find(|link| link.to == to))
            .cloned()
        else {
            self.telemetry.push(TelemetryEvent {
                tick: self.now,
                from,
                to,
                logical_destination: meta.logical_destination,
                addressing: meta.addressing,
                kind: TelemetryKind::DroppedNoRoute,
                path_len: remaining.len() + 1,
                ttl: None,
                sequence: self.sequence,
            });
            self.sequence = self.sequence.wrapping_add(1);
            return;
        };

        if meta.ttl_probe {
            let jitter = self.rng.range(0, link.jitter);
            let due = self
                .now
                .saturating_add(link.base_delay)
                .saturating_add(jitter);
            self.pending.entry(due).or_default().push(PacketInFlight {
                from,
                to,
                remaining,
                bytes,
                meta,
                corrupted: already_corrupted,
                sequence: self.sequence,
            });
            self.sequence = self.sequence.wrapping_add(1);
            return;
        }

        if self.profile.loss_percent > 0 && self.rng.percent() < self.profile.loss_percent {
            self.wire_bytes_lost = self.wire_bytes_lost.saturating_add(bytes.len());
            self.telemetry.push(TelemetryEvent {
                tick: self.now,
                from,
                to,
                logical_destination: meta.logical_destination,
                addressing: meta.addressing,
                kind: TelemetryKind::DroppedLoss,
                path_len: remaining.len() + 1,
                ttl: None,
                sequence: self.sequence,
            });
            self.sequence = self.sequence.wrapping_add(1);
            return;
        }

        let copies = if self.profile.duplicate_percent > 0
            && self.rng.percent() < self.profile.duplicate_percent
        {
            self.telemetry.push(TelemetryEvent {
                tick: self.now,
                from,
                to,
                logical_destination: meta.logical_destination,
                addressing: meta.addressing,
                kind: TelemetryKind::Duplicated,
                path_len: remaining.len() + 1,
                ttl: None,
                sequence: self.sequence,
            });
            2
        } else {
            1
        };

        for copy in 0..copies {
            let mut wire = bytes.clone();
            let mut corrupted = already_corrupted;
            if self.profile.corrupt_percent > 0
                && self.rng.percent() < self.profile.corrupt_percent
                && !wire.is_empty()
            {
                let position = self.rng.range(0, wire.len().saturating_sub(1) as u64) as usize;
                if let Some(byte) = wire.get_mut(position) {
                    *byte ^= 0x5A;
                    corrupted = true;
                }
                self.telemetry.push(TelemetryEvent {
                    tick: self.now,
                    from,
                    to,
                    logical_destination: meta.logical_destination,
                    addressing: meta.addressing,
                    kind: TelemetryKind::Corrupted,
                    path_len: remaining.len() + 1,
                    ttl: None,
                    sequence: self.sequence,
                });
            }
            let mut extra = 0u64;
            if self.profile.reorder_percent > 0 && self.rng.percent() < self.profile.reorder_percent
            {
                extra = extra.saturating_add(self.rng.range(1, 12));
                self.telemetry.push(TelemetryEvent {
                    tick: self.now,
                    from,
                    to,
                    logical_destination: meta.logical_destination,
                    addressing: meta.addressing,
                    kind: TelemetryKind::Reordered,
                    path_len: remaining.len() + 1,
                    ttl: None,
                    sequence: self.sequence,
                });
            }
            if self.profile.long_hold_percent > 0
                && self.rng.percent() < self.profile.long_hold_percent
            {
                extra = extra.saturating_add(self.rng.range(500, 5_000));
                self.telemetry.push(TelemetryEvent {
                    tick: self.now,
                    from,
                    to,
                    logical_destination: meta.logical_destination,
                    addressing: meta.addressing,
                    kind: TelemetryKind::LongHeld,
                    path_len: remaining.len() + 1,
                    ttl: None,
                    sequence: self.sequence,
                });
            }
            let jitter = if self.profile.reorder_percent == 0 {
                0
            } else {
                self.rng.range(0, link.jitter)
            };
            let due = self
                .now
                .saturating_add(link.base_delay)
                .saturating_add(jitter)
                .saturating_add(extra);
            self.pending.entry(due).or_default().push(PacketInFlight {
                from,
                to,
                remaining: remaining.clone(),
                bytes: wire,
                meta: meta.clone(),
                corrupted,
                sequence: self.sequence.wrapping_add(copy),
            });
            self.sequence = self.sequence.wrapping_add(1);
        }
    }

    fn decrement_ttl(&self, bytes: &mut [u8]) -> Result<u64, String> {
        let topology = topology_for_packet(&self.scheme, bytes)?;
        decrement_packet_ttl(bytes, &topology, &self.ttl)
    }

    fn assert_bounded(&self) -> Result<(), String> {
        let count = self.nodes.len();
        for from in 0..count {
            for to in 0..count {
                if from == to {
                    continue;
                }
                let distance = self
                    .path(from as u64, to as u64)
                    .map_err(|error| format!("bounded mesh route {from}->{to} missing: {error}"))?
                    .len();
                if distance > MAX_MESH_FORWARDS {
                    return Err(format!(
                        "bounded mesh route {from}->{to} is {distance} forwards"
                    ));
                }
            }
        }
        Ok(())
    }
}

fn build_links(node_count: usize, rng: &mut TestRng) -> Result<Vec<Vec<Link>>, String> {
    let lower = 20.min(node_count.saturating_sub(1));
    let upper = 50.min(node_count.saturating_sub(1));
    let mut links = vec![Vec::new(); node_count];
    for from in 0..node_count {
        let target = (from + 1) % node_count;
        add_link(&mut links, from, target, rng);
        // Bidirectional ring edges make short detours available for TTL probes and
        // keep the graph strongly connected even when random links are sparse.
        add_link(&mut links, target, from, rng);
        let desired = rng.range(lower as u64, upper as u64) as usize;
        let mut guard = 0usize;
        while links.get(from).map(Vec::len).unwrap_or(0) < desired {
            guard = guard.saturating_add(1);
            if guard > node_count.saturating_mul(8) {
                break;
            }
            let to = rng.range(0, node_count.saturating_sub(1) as u64) as usize;
            if to != from {
                add_link(&mut links, from, to, rng);
            }
        }
        // Deterministic fallback for small meshes where random draws happen to
        // keep missing the last target. This also guarantees the requested
        // out-degree instead of aborting a scenario.
        let mut step = 2usize;
        while links.get(from).map(Vec::len).unwrap_or(0) < desired {
            let to = (from.saturating_add(step)) % node_count;
            if to != from {
                add_link(&mut links, from, to, rng);
            }
            step = step.saturating_add(1);
            if step > node_count.saturating_mul(2) {
                return Err(format!("could not fill out-degree for node {from}"));
            }
        }
    }
    Ok(links)
}

fn add_link(links: &mut [Vec<Link>], from: usize, to: usize, rng: &mut TestRng) {
    let Some(out) = links.get_mut(from) else {
        return;
    };
    if out.iter().any(|link| link.to == to as u64) {
        return;
    }
    out.push(Link {
        to: to as u64,
        base_delay: rng.range(5, 20),
        jitter: rng.range(1, 5),
    });
}

fn build_next_hops(links: &[Vec<Link>], node_count: usize) -> Result<Vec<Vec<u64>>, String> {
    let mut next_hop = vec![vec![u64::MAX; node_count]; node_count];
    for source in 0..node_count {
        let mut first = vec![u64::MAX; node_count];
        let mut seen = vec![false; node_count];
        let mut queue = VecDeque::new();
        seen[source] = true;
        queue.push_back(source);
        while let Some(current) = queue.pop_front() {
            let Some(out) = links.get(current) else {
                continue;
            };
            for link in out {
                let target = link.to as usize;
                if target >= node_count || seen.get(target).copied().unwrap_or(true) {
                    continue;
                }
                seen[target] = true;
                let first_step = if current == source {
                    target as u64
                } else {
                    first.get(current).copied().unwrap_or(u64::MAX)
                };
                first[target] = first_step;
                queue.push_back(target);
            }
        }
        next_hop[source][..node_count].copy_from_slice(&first[..node_count]);
    }
    Ok(next_hop)
}

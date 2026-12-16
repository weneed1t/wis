//! Node-buffer network and packet metadata for the mesh256 harness.

#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::as_conversions)]
#![allow(clippy::float_cmp)]
#![allow(clippy::indexing_slicing)]
#![allow(clippy::integer_division)]
#![allow(clippy::too_many_arguments)]
#![allow(clippy::unwrap_used)]
#![allow(dead_code)]

use std::cell::RefCell;
use std::rc::Rc;

use crate::tests::tests_finall::matrix_support::TestRng;
use crate::tests::tests_finall::mesh256_spec::{
    MESH256_LONG_HOLD_MAX, MESH256_LONG_HOLD_MIN, Mesh256Spec, PathDirection,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyKind {
    Immediate,
    Duplicate,
    LongHeld,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DamageKind {
    Truncated,
    BitCorrupted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReason {
    Loss,
    TtlExpired,
    ParseRejected,
    AuthRejected,
    NoRoute,
    WrongHandler,
    WrongNode,
    AlreadyProcessed,
}

#[derive(Clone, Debug, Default)]
pub struct PacketTrace {
    pub duplicated: bool,
    pub long_held: bool,
    pub copies_created: u16,
    pub damaged: bool,
    pub damage_kind: Option<DamageKind>,
    pub valid_processed_by: Option<u64>,
    pub valid_processed_tick: Option<u64>,
    pub first_arrival_tick: Option<u64>,
    pub last_arrival_tick: Option<u64>,
    pub drop_reason: Option<DropReason>,
}

#[derive(Clone, Debug)]
pub struct PacketMeta {
    pub packet_id: u64,
    pub pair_id: usize,
    pub direction: PathDirection,
    pub origin: u64,
    pub destination: u64,
    pub path_id: u32,
    pub hop_index: usize,
    pub created_tick: u64,
    pub ready_tick: u64,
    pub copy_kind: CopyKind,
    pub trace: Rc<RefCell<PacketTrace>>,
}

#[derive(Clone, Debug)]
pub struct QueuedPacket {
    pub bytes: Vec<u8>,
    pub meta: PacketMeta,
}

#[derive(Clone, Copy, Debug)]
pub struct Mesh256Profile {
    pub shuffle_percent: u32,
    pub loss_percent: u32,
    pub duplicate_percent: u32,
    pub long_hold_percent: u32,
}

impl Mesh256Profile {
    pub const CLEAN: Self = Self {
        shuffle_percent: 0,
        loss_percent: 0,
        duplicate_percent: 0,
        long_hold_percent: 0,
    };

    pub fn new(shuffle: u32, loss: u32, duplicate: u32, long_hold: u32) -> Self {
        Self {
            shuffle_percent: shuffle,
            loss_percent: loss,
            duplicate_percent: duplicate,
            long_hold_percent: long_hold,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Mesh256Stats {
    pub created_packets: usize,
    pub created_copies: usize,
    pub loss_dropped: usize,
    pub duplicated: usize,
    pub long_held: usize,
    pub damage_events: usize,
    pub truncated: usize,
    pub bit_corrupted: usize,
    pub forwarded: usize,
    pub delivered: usize,
    pub dropped_ttl: usize,
    pub parse_rejected: usize,
    pub auth_rejected: usize,
    pub no_route: usize,
    pub wrong_node: usize,
    pub shuffled_relays: usize,
}

pub struct Mesh256Network {
    paths: Vec<Rc<[u64]>>,
    relay_count: usize,
    inboxes: Vec<Vec<QueuedPacket>>,
    held: Vec<QueuedPacket>,
    now: u64,
    pub profile: Mesh256Profile,
    creation_rng: TestRng,
    relay_rngs: Vec<TestRng>,
    corrupt_rngs: Vec<TestRng>,
    packet_seq: u64,
    pub stats: Mesh256Stats,
}

impl Mesh256Network {
    pub fn new(spec: &Mesh256Spec, profile: Mesh256Profile, seed: u64) -> Self {
        let node_count = spec.node_count;
        Self {
            paths: spec.paths.clone(),
            relay_count: spec.relay_count,
            inboxes: (0..node_count).map(|_| Vec::new()).collect(),
            held: Vec::new(),
            now: 0,
            profile,
            creation_rng: TestRng::new(seed ^ 0x4E45_5457_4F52_4B01),
            relay_rngs: (0..node_count)
                .map(|index| TestRng::new(seed ^ 0x5245_4C41_5900_0001 ^ index as u64))
                .collect(),
            corrupt_rngs: (0..node_count)
                .map(|index| TestRng::new(seed ^ 0x4441_4D41_4745_0001 ^ index as u64))
                .collect(),
            packet_seq: 0,
            stats: Mesh256Stats::default(),
        }
    }

    pub fn now(&self) -> u64 {
        self.now
    }

    pub fn path(&self, path_id: u32) -> Result<Rc<[u64]>, String> {
        self.paths
            .get(path_id as usize)
            .cloned()
            .ok_or_else(|| format!("mesh256 missing path {path_id}"))
    }

    pub fn take(&mut self, node_id: u64) -> Vec<QueuedPacket> {
        self.inboxes
            .get_mut(node_id as usize)
            .map(std::mem::take)
            .unwrap_or_default()
    }

    pub fn advance(&mut self, tick: u64) {
        self.now = tick;
        let mut pending = std::mem::take(&mut self.held);
        let mut still_held = Vec::new();
        for mut packet in pending.drain(..) {
            if packet.meta.ready_tick <= tick {
                if let Err(error) = self.enqueue_from_current(&mut packet) {
                    self.note_drop(&packet, DropReason::NoRoute, &error);
                }
            } else {
                still_held.push(packet);
            }
        }
        self.held = still_held;
    }

    pub fn shuffle_relays(&mut self) {
        let percent = self.profile.shuffle_percent;
        if percent == 0 {
            return;
        }
        for node in 0..self.relay_count {
            let due = self
                .relay_rngs
                .get_mut(node)
                .map(|rng| rng.percent() < percent)
                .unwrap_or(false);
            if !due {
                continue;
            }
            let Some(queue) = self.inboxes.get_mut(node) else {
                continue;
            };
            if queue.len() < 2 {
                continue;
            }
            let Some(rng) = self.relay_rngs.get_mut(node) else {
                continue;
            };
            for index in (1..queue.len()).rev() {
                let swap = rng.range(0, index as u64) as usize;
                queue.swap(index, swap);
            }
            self.stats.shuffled_relays = self.stats.shuffled_relays.saturating_add(1);
        }
    }

    pub fn emit_created(
        &mut self,
        _from: u64,
        bytes: Vec<u8>,
        mut meta: PacketMeta,
    ) -> Result<(), String> {
        meta.packet_id = self.packet_seq;
        self.packet_seq = self.packet_seq.wrapping_add(1);
        meta.created_tick = self.now;
        let trace = meta.trace.clone();
        self.stats.created_packets = self.stats.created_packets.saturating_add(1);

        if self.profile.loss_percent > 0 && self.creation_rng.percent() < self.profile.loss_percent
        {
            if let Ok(mut state) = trace.try_borrow_mut() {
                state.drop_reason = Some(DropReason::Loss);
            }
            self.stats.loss_dropped = self.stats.loss_dropped.saturating_add(1);
            return Ok(());
        }

        let duplicate = self.profile.duplicate_percent > 0
            && self.creation_rng.percent() < self.profile.duplicate_percent;
        let long_hold = self.profile.long_hold_percent > 0
            && self.creation_rng.percent() < self.profile.long_hold_percent;
        if let Ok(mut state) = trace.try_borrow_mut() {
            state.duplicated = duplicate;
            state.long_held = long_hold;
            state.copies_created = 1u16
                .saturating_add(u16::from(duplicate))
                .saturating_add(u16::from(long_hold));
        }
        if duplicate {
            self.stats.duplicated = self.stats.duplicated.saturating_add(1);
        }
        if long_hold {
            self.stats.long_held = self.stats.long_held.saturating_add(1);
        }

        let mut copies = vec![(CopyKind::Immediate, self.now)];
        if duplicate {
            copies.push((CopyKind::Duplicate, self.now));
        }
        if long_hold {
            let delay = self
                .creation_rng
                .range(MESH256_LONG_HOLD_MIN, MESH256_LONG_HOLD_MAX);
            copies.push((CopyKind::LongHeld, self.now.saturating_add(delay)));
        }

        for (kind, ready_tick) in copies {
            let mut copy = QueuedPacket {
                bytes: bytes.clone(),
                meta: meta.clone(),
            };
            copy.meta.copy_kind = kind;
            copy.meta.ready_tick = ready_tick;
            if ready_tick > self.now {
                self.held.push(copy);
                continue;
            }
            self.enqueue_from_current(&mut copy)?;
        }
        self.stats.created_copies = self
            .stats
            .created_copies
            .saturating_add(1 + usize::from(duplicate) + usize::from(long_hold));
        Ok(())
    }

    pub fn forward(&mut self, from: u64, mut packet: QueuedPacket) -> Result<(), String> {
        if packet.bytes.is_empty() {
            self.note_drop(&packet, DropReason::NoRoute, "empty packet");
            return Ok(());
        }
        let path = self.path(packet.meta.path_id)?;
        if path.get(packet.meta.hop_index).copied() != Some(from) {
            self.note_drop(&packet, DropReason::WrongNode, "forward from wrong hop");
            return Ok(());
        }
        if self.enqueue_from_current(&mut packet).is_err() {
            self.note_drop(&packet, DropReason::NoRoute, "forward route failed");
        } else {
            self.stats.forwarded = self.stats.forwarded.saturating_add(1);
        }
        Ok(())
    }

    fn enqueue_from_current(&mut self, packet: &mut QueuedPacket) -> Result<(), String> {
        let path = self.path(packet.meta.path_id)?;
        let current = *path
            .get(packet.meta.hop_index)
            .ok_or_else(|| "mesh256 hop index outside path".to_string())?;
        if current != packet.meta.origin && packet.meta.hop_index == 0 {
            return Err("mesh256 source does not match path".to_string());
        }
        let next_index = packet.meta.hop_index.saturating_add(1);
        let next = *path
            .get(next_index)
            .ok_or_else(|| "mesh256 forward past path end".to_string())?;
        packet.meta.hop_index = next_index;
        let inbox = self
            .inboxes
            .get_mut(next as usize)
            .ok_or_else(|| "mesh256 missing destination inbox".to_string())?;
        inbox.push(packet.clone());
        if next_index + 1 == path.len() {
            self.stats.delivered = self.stats.delivered.saturating_add(1);
        }
        Ok(())
    }

    pub fn maybe_damage(
        &mut self,
        node_id: u64,
        bytes: &mut Vec<u8>,
        trace: &Rc<RefCell<PacketTrace>>,
    ) -> bool {
        if node_id as usize >= self.relay_count || bytes.len() < 2 {
            return false;
        }
        let Some(rng) = self.corrupt_rngs.get_mut(node_id as usize) else {
            return false;
        };
        if rng.next_u64() % 1000 >= 5 {
            return false;
        }
        let truncate = rng.next_u64() & 1 == 0;
        let kind = if truncate {
            let max_len = bytes.len().saturating_div(2).max(1);
            let new_len = 1usize.saturating_add(rng.range(0, max_len as u64) as usize);
            bytes.truncate(new_len.min(bytes.len().saturating_sub(1)));
            DamageKind::Truncated
        } else {
            let index = rng.range(0, bytes.len().saturating_sub(1) as u64) as usize;
            if let Some(byte) = bytes.get_mut(index) {
                *byte ^= 0x5A;
            }
            DamageKind::BitCorrupted
        };
        if let Ok(mut state) = trace.try_borrow_mut() {
            state.damaged = true;
            state.damage_kind = Some(kind);
        }
        self.stats.damage_events = self.stats.damage_events.saturating_add(1);
        match kind {
            DamageKind::Truncated => {
                self.stats.truncated = self.stats.truncated.saturating_add(1);
            },
            DamageKind::BitCorrupted => {
                self.stats.bit_corrupted = self.stats.bit_corrupted.saturating_add(1);
            },
        }
        true
    }

    pub fn note_drop(&mut self, packet: &QueuedPacket, reason: DropReason, _detail: &str) {
        if let Ok(mut state) = packet.meta.trace.try_borrow_mut() {
            state.drop_reason = Some(reason);
        }
        match reason {
            DropReason::TtlExpired => {
                self.stats.dropped_ttl = self.stats.dropped_ttl.saturating_add(1);
            },
            DropReason::ParseRejected => {
                self.stats.parse_rejected = self.stats.parse_rejected.saturating_add(1);
            },
            DropReason::AuthRejected => {
                self.stats.auth_rejected = self.stats.auth_rejected.saturating_add(1);
            },
            DropReason::NoRoute => {
                self.stats.no_route = self.stats.no_route.saturating_add(1);
            },
            DropReason::WrongNode | DropReason::WrongHandler => {
                self.stats.wrong_node = self.stats.wrong_node.saturating_add(1);
            },
            DropReason::Loss | DropReason::AlreadyProcessed => {},
        }
    }

    pub fn pending_len(&self) -> usize {
        self.held.len() + self.inboxes.iter().map(std::vec::Vec::len).sum::<usize>()
    }
}

pub fn file_digest(bytes: &[u8]) -> (usize, u64) {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    (bytes.len(), hash)
}

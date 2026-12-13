//! Telemetry records for the virtual mesh.

#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::as_conversions)]
#![allow(clippy::float_cmp)]
#![allow(clippy::indexing_slicing)]
#![allow(clippy::integer_division)]
#![allow(clippy::too_many_arguments)]
#![allow(clippy::unwrap_used)]
#![allow(dead_code)]

use crate::tests::tests_finall::mesh_network::Addressing;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub enum TelemetryKind {
    Sent,
    Forwarded,
    Delivered,
    DroppedLoss,
    DroppedTtl,
    DroppedNoRoute,
    Corrupted,
    Duplicated,
    LongHeld,
    Reordered,
}

impl TelemetryKind {
    const COUNT: usize = 10;

    fn index(self) -> usize {
        match self {
            Self::Sent => 0,
            Self::Forwarded => 1,
            Self::Delivered => 2,
            Self::DroppedLoss => 3,
            Self::DroppedTtl => 4,
            Self::DroppedNoRoute => 5,
            Self::Corrupted => 6,
            Self::Duplicated => 7,
            Self::LongHeld => 8,
            Self::Reordered => 9,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TelemetryEvent {
    pub tick: u64,
    pub from: u64,
    pub to: u64,
    pub logical_destination: u64,
    pub addressing: Addressing,
    pub kind: TelemetryKind,
    pub path_len: usize,
    pub ttl: Option<u64>,
    pub sequence: u64,
}

#[derive(Clone, Debug, Default)]
pub struct TelemetryCounters {
    counts: [usize; TelemetryKind::COUNT],
    addressing: [usize; 3],
    path_len_sum: u64,
    path_len_max: usize,
    path_len_samples: usize,
    total: usize,
}

impl TelemetryCounters {
    fn addressing_index(addressing: Addressing) -> usize {
        match addressing {
            Addressing::IdConnectOnly => 0,
            Addressing::SenderReceiverOnly => 1,
            Addressing::Both => 2,
        }
    }

    fn record(&mut self, event: &TelemetryEvent) {
        let index = event.kind.index();
        if let Some(slot) = self.counts.get_mut(index) {
            *slot = slot.saturating_add(1);
        }
        let addressing = Self::addressing_index(event.addressing);
        if let Some(slot) = self.addressing.get_mut(addressing) {
            *slot = slot.saturating_add(1);
        }
        self.path_len_sum = self.path_len_sum.saturating_add(event.path_len as u64);
        self.path_len_max = self.path_len_max.max(event.path_len);
        self.path_len_samples = self.path_len_samples.saturating_add(1);
        self.total = self.total.saturating_add(1);
    }

    pub fn count(&self, kind: TelemetryKind) -> usize {
        self.counts.get(kind.index()).copied().unwrap_or_default()
    }

    pub fn total(&self) -> usize {
        self.total
    }

    pub fn addressing_count(&self, addressing: Addressing) -> usize {
        self.addressing
            .get(Self::addressing_index(addressing))
            .copied()
            .unwrap_or_default()
    }

    pub fn avg_path_len(&self) -> f64 {
        if self.path_len_samples == 0 {
            0.0
        } else {
            self.path_len_sum as f64 / self.path_len_samples as f64
        }
    }

    pub fn max_path_len(&self) -> usize {
        self.path_len_max
    }
}

#[derive(Clone, Debug)]
pub struct TelemetryLog {
    events: Vec<TelemetryEvent>,
    counters: TelemetryCounters,
    keep_events: bool,
}

impl Default for TelemetryLog {
    fn default() -> Self {
        Self {
            events: Vec::new(),
            counters: TelemetryCounters::default(),
            keep_events: true,
        }
    }
}

impl TelemetryLog {
    pub fn push(&mut self, event: TelemetryEvent) {
        self.counters.record(&event);
        if self.keep_events {
            self.events.push(event);
        }
    }

    /// Keep the full event stream for small diagnostics. Large matrices should
    /// disable it and read the aggregate counters instead.
    pub fn set_event_logging(&mut self, enabled: bool) {
        self.keep_events = enabled;
        if !enabled {
            self.events.clear();
        }
    }

    pub fn keep_events(&self) -> bool {
        self.keep_events
    }

    pub fn events(&self) -> &[TelemetryEvent] {
        &self.events
    }

    pub fn counters(&self) -> &TelemetryCounters {
        &self.counters
    }

    pub fn count(&self, kind: TelemetryKind) -> usize {
        self.counters.count(kind)
    }

    pub fn total(&self) -> usize {
        self.counters.total()
    }

    pub fn addressing_count(&self, addressing: Addressing) -> usize {
        self.counters.addressing_count(addressing)
    }

    pub fn anomalies(&self) -> Vec<&TelemetryEvent> {
        self.events
            .iter()
            .filter(|event| {
                matches!(
                    event.kind,
                    TelemetryKind::DroppedLoss
                        | TelemetryKind::DroppedTtl
                        | TelemetryKind::DroppedNoRoute
                        | TelemetryKind::Corrupted
                        | TelemetryKind::LongHeld
                )
            })
            .collect()
    }
}

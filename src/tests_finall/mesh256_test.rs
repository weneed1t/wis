//! Black-box tests for the mesh256 redesign.

#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::as_conversions)]
#![allow(clippy::float_cmp)]
#![allow(clippy::indexing_slicing)]
#![allow(clippy::integer_division)]
#![allow(clippy::too_many_arguments)]
#![allow(clippy::unwrap_used)]

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::tests::tests_finall::matrix_support::TestRng;
use crate::tests::tests_finall::mesh256_network::{Mesh256Network, Mesh256Profile, Mesh256Stats};
use crate::tests::tests_finall::mesh256_node::{
    FileDigest, Mesh256Handler, Mesh256Node, Mesh256Peer,
};
use crate::tests::tests_finall::mesh256_spec::{
    MESH256_CRC_VARIANTS, MESH256_MAX_FILE, MESH256_MAX_FILES_PER_HANDLER, MESH256_MIN_FILE,
    MESH256_MIN_FILES_PER_HANDLER, MESH256_VARIANTS, Mesh256Spec, PathDirection,
    RandomTrickyBMaker, mesh256_param, mesh256_scheme,
};
use crate::w1types::{MyRole, PackScheme, PackType, PackTypeGroup, Rcc, TrickyBMaker};

pub struct Mesh256World {
    pub spec: Mesh256Spec,
    pub nodes: Vec<Mesh256Node>,
    pub network: Mesh256Network,
    pub max_ticks: u64,
    pub handlers: usize,
}

#[derive(Clone, Debug)]
pub struct Mesh256Report {
    pub ticks: u64,
    pub handlers: usize,
    pub received_files: usize,
    pub bytes_received: usize,
    pub stats: Mesh256Stats,
    pub pending: usize,
}

impl Mesh256World {
    pub fn build(
        spec: Mesh256Spec,
        profile: Mesh256Profile,
        seed: u64,
        max_ticks: u64,
    ) -> Result<Self, String> {
        let param = mesh256_param(spec.scheme.clone());
        let mut handlers_by_node: Vec<Vec<Mesh256Handler>> =
            (0..spec.node_count).map(|_| Vec::new()).collect();
        let mut rng = TestRng::new(seed ^ 0x574F_524C_4432_3536);

        for pair in &spec.pairs {
            let a_meta = spec
                .nodes
                .get(pair.a as usize)
                .ok_or("missing pair endpoint a")?;
            let b_meta = spec
                .nodes
                .get(pair.b as usize)
                .ok_or("missing pair endpoint b")?;
            let peer_a = Mesh256Peer {
                node_id: a_meta.id,
                send_id: a_meta.send_id,
                recv_id: a_meta.recv_id,
            };
            let peer_b = Mesh256Peer {
                node_id: b_meta.id,
                send_id: b_meta.send_id,
                recv_id: b_meta.recv_id,
            };
            for handler_index in 0..pair.handlers_per_side {
                let id_connect = 1_000_000u64
                    .saturating_add(pair.id as u64)
                    .saturating_mul(100)
                    .saturating_add(handler_index as u64);
                let a_files = random_files(&mut rng);
                let b_files = random_files(&mut rng);
                let a_digests: Vec<FileDigest> =
                    a_files.iter().map(|file| digest(file.as_ref())).collect();
                let b_digests: Vec<FileDigest> =
                    b_files.iter().map(|file| digest(file.as_ref())).collect();

                handlers_by_node
                    .get_mut(pair.a as usize)
                    .ok_or("missing handler slot a")?
                    .push(Mesh256Handler::new(
                        &param,
                        a_meta.id,
                        a_meta.send_id,
                        a_meta.recv_id,
                        &peer_b,
                        pair,
                        PathDirection::Forward,
                        id_connect,
                        MyRole::Initiator,
                        handler_index as u64,
                        a_files,
                        b_digests,
                    )?);
                handlers_by_node
                    .get_mut(pair.b as usize)
                    .ok_or("missing handler slot b")?
                    .push(Mesh256Handler::new(
                        &param,
                        b_meta.id,
                        b_meta.send_id,
                        b_meta.recv_id,
                        &peer_a,
                        pair,
                        PathDirection::Reverse,
                        id_connect,
                        MyRole::Passive,
                        handler_index as u64,
                        b_files,
                        a_digests,
                    )?);
            }
        }

        let mut nodes = Vec::with_capacity(spec.node_count);
        for (index, mut handlers) in handlers_by_node.into_iter().enumerate() {
            handlers.sort_by_key(|handler| handler.id_connect);
            nodes.push(Mesh256Node::new(&spec, index, handlers));
        }
        let handlers = nodes.iter().map(|node| node.handlers.len()).sum();
        let network = Mesh256Network::new(&spec, profile, seed);
        Ok(Self {
            spec,
            nodes,
            network,
            max_ticks,
            handlers,
        })
    }

    pub fn run(&mut self) -> Result<Mesh256Report, String> {
        for tick in 0..self.max_ticks {
            self.network.advance(tick);
            self.network.shuffle_relays();
            for index in 0..self.nodes.len() {
                let node_id = self.nodes[index].node_id;
                let packets = self.network.take(node_id);
                self.nodes[index].process(&mut self.network, packets, tick)?;
            }
            if self.nodes.iter().all(Mesh256Node::complete) {
                return Ok(self.report(tick));
            }
        }
        Err(format!(
            "mesh256 did not finish in {} ticks; complete={}/{}; pending={}; stats={:?}",
            self.max_ticks,
            self.nodes.iter().filter(|node| node.complete()).count(),
            self.nodes.len(),
            self.network.pending_len(),
            self.network.stats
        ))
    }

    fn report(&self, ticks: u64) -> Mesh256Report {
        let received_files = self
            .nodes
            .iter()
            .flat_map(|node| &node.handlers)
            .map(|handler| handler.received.len())
            .sum();
        let bytes_received = self
            .nodes
            .iter()
            .flat_map(|node| &node.handlers)
            .flat_map(|handler| &handler.received)
            .map(|digest| digest.0)
            .sum();
        Mesh256Report {
            ticks,
            handlers: self.handlers,
            received_files,
            bytes_received,
            stats: self.network.stats.clone(),
            pending: self.network.pending_len(),
        }
    }
}

fn digest(bytes: &[u8]) -> FileDigest {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    (bytes.len(), hash)
}

fn random_files(rng: &mut TestRng) -> Vec<Rcc<Box<[u8]>>> {
    let count = rng.range(
        MESH256_MIN_FILES_PER_HANDLER as u64,
        MESH256_MAX_FILES_PER_HANDLER as u64,
    ) as usize;
    let mut out = Vec::with_capacity(count);
    for index in 0..count {
        let len = rng.range(MESH256_MIN_FILE as u64, MESH256_MAX_FILE as u64) as usize;
        let mut file = vec![0u8; len];
        for (offset, byte) in file.iter_mut().enumerate() {
            *byte = rng.next_u64() as u8;
            if offset == 0 {
                *byte = index as u8;
            }
        }
        out.push(Rcc::new(file.into_boxed_slice()));
    }
    out
}

#[test]
fn mesh256_setup_contract() {
    let spec = Mesh256Spec::full(0x5EED_2560).expect("mesh256 full spec must build");
    assert_eq!(spec.node_count, 800);
    assert_eq!(spec.relay_count, 100);
    assert_eq!(spec.pairs.len(), 800);
    assert_eq!(spec.paths.len(), 1600);
    assert_eq!(spec.handler_count(), 2240);
    assert!(spec.nodes.iter().all(|node| node.pairs.len() == 2));

    let mut forward_seen = BTreeSet::new();
    let mut reverse_seen = BTreeSet::new();
    let mut relays_used = BTreeSet::new();
    for pair in &spec.pairs {
        assert!(pair.handlers_per_side == 5 || pair.handlers_per_side == 1);
        for (direction, path) in [
            (PathDirection::Forward, &pair.forward),
            (PathDirection::Reverse, &pair.reverse),
        ] {
            assert!(path.len() >= 3 && path.len() <= 12);
            assert_eq!(
                path.first().copied(),
                Some(if direction == PathDirection::Forward {
                    pair.a
                } else {
                    pair.b
                })
            );
            assert_eq!(
                path.last().copied(),
                Some(if direction == PathDirection::Forward {
                    pair.b
                } else {
                    pair.a
                })
            );
            let intermediates = &path[1..path.len() - 1];
            assert!(!intermediates.is_empty() && intermediates.len() <= 10);
            let unique: BTreeSet<u64> = intermediates.iter().copied().collect();
            assert_eq!(unique.len(), intermediates.len());
            assert!(unique.iter().all(|node| *node < 100));
            relays_used.extend(unique);
            if direction == PathDirection::Forward {
                forward_seen.insert(path.to_vec());
            } else {
                reverse_seen.insert(path.to_vec());
            }
        }
        assert_ne!(pair.forward.as_ref(), pair.reverse.as_ref());
    }
    assert_eq!(forward_seen.len(), 800);
    assert_eq!(reverse_seen.len(), 800);
    assert_eq!(relays_used.len(), 100);

    match &spec.scheme {
        PackScheme::GroupPack(group) => {
            assert_eq!(group.how_elems_in_me(), MESH256_VARIANTS);
            assert_eq!(group.tricky_position(), Some(0));
            assert_eq!(group.all_have_idconn_field().map(|item| item.0), Some(true));
            assert_eq!(
                group
                    .all_have_id_sender_receiver_fields()
                    .map(|item| item.0),
                Some(true)
            );
            assert_eq!(group.all_have_ttl_field().map(|item| item.0), Some(true));
            assert_eq!(
                group.all_have_counter_field().map(|item| item.0),
                Some(true)
            );
            assert_eq!(group.all_have_crc_field().map(|item| item.0), Some(false));
            let mut crc_count = 0;
            for index in 0..MESH256_VARIANTS {
                let byte = u8::try_from(index).unwrap();
                let topology = group
                    .get_from_u8(byte, PackTypeGroup::Any)
                    .expect("every variant must exist");
                assert!(topology.idconn_slice().is_some());
                assert!(topology.id_of_sender_slice().is_some());
                assert!(topology.id_of_receiver_slice().is_some());
                assert!(topology.ttl_slice().is_some());
                assert!(topology.counter_slice().is_some());
                if topology.head_crc_slice().is_some() {
                    crc_count += 1;
                }
            }
            assert_eq!(crc_count, MESH256_CRC_VARIANTS);
        },
        PackScheme::OnePack(_) => panic!("mesh256 must use a group scheme"),
    }

    let maker = <RandomTrickyBMaker as TrickyBMaker<String>>::new(&[7u8; 32], spec.scheme.clone())
        .expect("mesh256 random topology selector must build");
    let mut selected = BTreeSet::new();
    for ctr in 0..256u64 {
        selected.insert(maker.get_tricky_byte(PackType::Data, &ctr, None));
    }
    assert!(
        selected.len() > 20,
        "one connection must use several topologies, got {}",
        selected.len()
    );
}

#[test]
fn mesh256_smoke_runs_real_connections() {
    let spec = Mesh256Spec::smoke(0x5EED_2561).expect("mesh256 smoke spec must build");
    assert_eq!(spec.handler_count(), 4 * 5 * 2 + 4 * 2);
    let mut world = Mesh256World::build(spec, Mesh256Profile::CLEAN, 0x5EED_2561, 200_000)
        .expect("mesh256 smoke world must build");
    let report = world.run().expect("mesh256 smoke must finish");
    assert_eq!(report.handlers, 48);
    assert!(report.received_files > 0);
    assert!(report.bytes_received > 0);
    assert_eq!(report.pending, 0);
}

#[test]
fn mesh256_smoke_impaired_and_corrupted() {
    let spec = Mesh256Spec::smoke(0x5EED_2563).expect("mesh256 smoke spec must build");
    let mut world = Mesh256World::build(
        spec,
        Mesh256Profile::new(20, 20, 20, 20),
        0x5EED_2563,
        500_000,
    )
    .expect("mesh256 impaired world must build");
    let report = world.run().expect("mesh256 impaired smoke must finish");
    assert!(report.received_files > 0);
    // Long-held copies may still be delayed when every handler has already
    // closed; that is expected and is why this is not asserted to be zero.
    assert!(report.pending < 1_000);

    let spec = Mesh256Spec::smoke(0x5EED_2564).expect("mesh256 smoke spec must build");
    let mut network = Mesh256Network::new(&spec, Mesh256Profile::CLEAN, 0x5EED_2564);
    let trace = Rc::new(RefCell::new(
        crate::tests::tests_finall::mesh256_network::PacketTrace::default(),
    ));
    let mut bytes = vec![0u8; 128];
    let mut damaged = false;
    for _ in 0..200_000 {
        if network.maybe_damage(0, &mut bytes, &trace) {
            damaged = true;
            break;
        }
    }
    assert!(damaged, "0.5% corruption must eventually trigger");
    let state = trace.borrow();
    assert!(state.damaged);
    assert!(state.damage_kind.is_some());
    assert!(network.stats.damage_events > 0);
}

#[test]
fn mesh256_reverse_path_is_distinct() {
    let spec = Mesh256Spec::smoke(0x5EED_2562).expect("mesh256 smoke spec must build");
    for pair in &spec.pairs {
        assert_eq!(pair.forward.first(), pair.reverse.last());
        assert_eq!(pair.forward.last(), pair.reverse.first());
        assert_ne!(pair.forward.as_ref(), pair.reverse.as_ref());
    }
}

const MESH256_FULL_MAX_TICKS: u64 = 10_000_000;
const MESH256_FULL_WORKERS: usize = 4;
const MESH256_PROGRESS_DEFAULT_PATH: &str = "target/mesh256_progress.json";

fn mesh256_full_profiles() -> Vec<Mesh256Profile> {
    let mut profiles = Vec::new();
    for shuffle in [0, 1, 5, 20] {
        for loss in [0, 1, 5, 20] {
            for duplicate in [0, 1, 5, 20] {
                for long_hold in [0, 1, 5, 20] {
                    profiles.push(Mesh256Profile::new(shuffle, loss, duplicate, long_hold));
                }
            }
        }
    }
    profiles
}

fn mesh256_full_profile_seed(index: usize) -> u64 {
    0x5EED_2560u64.wrapping_add(index as u64)
}

fn run_mesh256_full_profile(
    index: usize,
    profile: Mesh256Profile,
    seed: u64,
) -> Result<Mesh256Report, String> {
    let spec = Mesh256Spec::full(seed)
        .map_err(|error| format!("mesh256 profile {index:03} {profile:?} spec failed: {error}"))?;
    let mut world = Mesh256World::build(spec, profile, seed, MESH256_FULL_MAX_TICKS)
        .map_err(|error| format!("mesh256 profile {index:03} {profile:?} build failed: {error}"))?;
    let report = world
        .run()
        .map_err(|error| format!("mesh256 profile {index:03} {profile:?} failed: {error}"))?;
    if report.received_files == 0 {
        return Err(format!(
            "mesh256 profile {index:03} {profile:?} received no files"
        ));
    }
    if report.handlers != 2240 {
        return Err(format!(
            "mesh256 profile {index:03} {profile:?} handler count {} != 2240",
            report.handlers
        ));
    }
    if profile.long_hold_percent == 0 && report.pending != 0 {
        return Err(format!(
            "mesh256 profile {index:03} {profile:?} pending {} != 0",
            report.pending
        ));
    }
    Ok(report)
}

fn mesh256_progress_path() -> PathBuf {
    if let Some(path) = std::env::var_os("WIS_MESH256_PROGRESS") {
        return PathBuf::from(path);
    }
    PathBuf::from(MESH256_PROGRESS_DEFAULT_PATH)
}

fn mesh256_json_escape(input: &str) -> String {
    let mut output = String::with_capacity(input.len().saturating_add(2));
    for ch in input.chars() {
        match ch {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            ch if ch.is_control() => {
                output.push_str(&format!("\\u{:04x}", ch as u32));
            },
            ch => output.push(ch),
        }
    }
    output
}

fn mesh256_format_duration(seconds: f64) -> String {
    if !seconds.is_finite() || seconds < 0.0 {
        return "unknown".to_string();
    }
    let total = seconds.round() as u64;
    let hours = total / 3600;
    let minutes = (total % 3600) / 60;
    let secs = total % 60;
    if hours > 0 {
        format!("{hours}h{minutes:02}m{secs:02}s")
    } else if minutes > 0 {
        format!("{minutes}m{secs:02}s")
    } else {
        format!("{secs}s")
    }
}

fn mesh256_unix_now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs_f64())
        .unwrap_or(0.0)
}

#[derive(Clone)]
struct Mesh256ProgressLast {
    index: usize,
    profile: String,
    seconds: f64,
    ticks: u64,
    files: usize,
    bytes: usize,
    damage_events: usize,
}

struct Mesh256ProgressState {
    path: PathBuf,
    state: String,
    workers: usize,
    total: usize,
    completed: usize,
    passed: usize,
    failed: usize,
    active: BTreeMap<usize, String>,
    started_at: Instant,
    finished_at: Option<Instant>,
    total_profile_seconds: f64,
    last_completed: Option<Mesh256ProgressLast>,
    failures: Vec<String>,
}

impl Mesh256ProgressState {
    fn new(path: PathBuf, total: usize, workers: usize) -> Self {
        Self {
            path,
            state: "running".to_string(),
            workers,
            total,
            completed: 0,
            passed: 0,
            failed: 0,
            active: BTreeMap::new(),
            started_at: Instant::now(),
            finished_at: None,
            total_profile_seconds: 0.0,
            last_completed: None,
            failures: Vec::new(),
        }
    }

    fn render(&self) -> String {
        let now_instant = self.finished_at.unwrap_or_else(Instant::now);
        let elapsed = now_instant.duration_since(self.started_at).as_secs_f64();
        let remaining = self.total.saturating_sub(self.completed);
        let percent = if self.total == 0 {
            0.0
        } else {
            self.completed as f64 * 100.0 / self.total as f64
        };
        let average_profile_seconds = if self.completed == 0 {
            0.0
        } else {
            self.total_profile_seconds / self.completed as f64
        };
        let eta_seconds = if self.completed == 0 {
            None
        } else {
            Some(average_profile_seconds * remaining as f64 / self.workers.max(1) as f64)
        };
        let now_unix = mesh256_unix_now();
        let eta_at_unix = eta_seconds.map(|eta| now_unix + eta);
        let eta_text = eta_seconds
            .map(mesh256_format_duration)
            .unwrap_or_else(|| "unknown".to_string());
        let summary = format!(
            "{}: {}/{} ({:.1}%), remaining {}, active {}, elapsed {}, avg/profile {}, ETA {}",
            self.state,
            self.completed,
            self.total,
            percent,
            remaining,
            self.active.len(),
            mesh256_format_duration(elapsed),
            mesh256_format_duration(average_profile_seconds),
            eta_text
        );

        let mut active_json = String::from("[");
        for (position, (index, profile)) in self.active.iter().enumerate() {
            if position > 0 {
                active_json.push(',');
            }
            active_json.push_str(&format!(
                "{{\"index\":{index},\"profile\":\"{}\"}}",
                mesh256_json_escape(profile)
            ));
        }
        active_json.push(']');

        let last_json = match &self.last_completed {
            Some(last) => format!(
                "{{\"index\":{},\"profile\":\"{}\",\"seconds\":{:.2},\"ticks\":{},\"files\":{},\"bytes\":{},\"damage_events\":{}}}",
                last.index,
                mesh256_json_escape(&last.profile),
                last.seconds,
                last.ticks,
                last.files,
                last.bytes,
                last.damage_events
            ),
            None => "null".to_string(),
        };

        let mut failures_json = String::from("[");
        for (position, failure) in self.failures.iter().enumerate() {
            if position > 0 {
                failures_json.push(',');
            }
            failures_json.push('"');
            failures_json.push_str(&mesh256_json_escape(failure));
            failures_json.push('"');
        }
        failures_json.push(']');

        let eta_seconds_json = eta_seconds
            .map(|eta| format!("{eta:.2}"))
            .unwrap_or_else(|| "null".to_string());
        let eta_at_unix_json = eta_at_unix
            .map(|eta| format!("{eta:.0}"))
            .unwrap_or_else(|| "null".to_string());

        let mut output = String::new();
        output.push_str("{\n");
        output.push_str(&format!(
            "  \"summary\": \"{}\",\n",
            mesh256_json_escape(&summary)
        ));
        output.push_str(&format!(
            "  \"state\": \"{}\",\n",
            mesh256_json_escape(&self.state)
        ));
        output.push_str(&format!("  \"workers\": {},\n", self.workers));
        output.push_str(&format!("  \"total\": {},\n", self.total));
        output.push_str(&format!("  \"completed\": {},\n", self.completed));
        output.push_str(&format!("  \"passed\": {},\n", self.passed));
        output.push_str(&format!("  \"failed\": {},\n", self.failed));
        output.push_str(&format!("  \"remaining\": {remaining},\n"));
        output.push_str(&format!("  \"percent\": {percent:.1},\n"));
        output.push_str(&format!("  \"active\": {active_json},\n"));
        output.push_str(&format!("  \"elapsed_seconds\": {elapsed:.2},\n"));
        output.push_str(&format!(
            "  \"average_profile_seconds\": {average_profile_seconds:.2},\n"
        ));
        output.push_str(&format!("  \"eta_seconds\": {eta_seconds_json},\n"));
        output.push_str(&format!("  \"eta_at_unix\": {eta_at_unix_json},\n"));
        output.push_str(&format!("  \"updated_unix\": {now_unix:.0},\n"));
        output.push_str(&format!("  \"last_completed\": {last_json},\n"));
        output.push_str(&format!("  \"failures\": {failures_json}\n"));
        output.push_str("}\n");
        output
    }
}

fn write_mesh256_progress(progress: &Mesh256ProgressState) {
    if let Some(parent) = progress.path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = fs::create_dir_all(parent);
    }
    let file_name = progress
        .path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("mesh256_progress.json");
    let temp_path = progress.path.with_file_name(format!(".{file_name}.tmp"));
    let content = progress.render();
    if let Err(error) = fs::write(&temp_path, content) {
        eprintln!(
            "mesh256 progress write failed {}: {error}",
            temp_path.display()
        );
        return;
    }
    if let Err(error) = fs::rename(&temp_path, &progress.path) {
        eprintln!(
            "mesh256 progress rename failed {}: {error}",
            progress.path.display()
        );
    }
}

fn lock_mesh256_progress(
    progress: &Mutex<Mesh256ProgressState>,
) -> MutexGuard<'_, Mesh256ProgressState> {
    progress
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn mesh256_panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(message) = payload.downcast_ref::<&str>() {
        (*message).to_string()
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message.clone()
    } else {
        "unknown panic payload".to_string()
    }
}

/// Full-shape construction without running the expensive matrix.
#[test]
#[ignore = "builds 800 nodes and 2240 real connections"]
fn mesh256_full_world_builds() {
    let spec = Mesh256Spec::full(0x5EED_2570).expect("mesh256 full spec must build");
    let world = Mesh256World::build(spec, Mesh256Profile::CLEAN, 0x5EED_2570, 10_000_000)
        .expect("mesh256 full world must build");
    assert_eq!(world.spec.node_count, 800);
    assert_eq!(world.nodes.len(), 800);
    assert_eq!(world.handlers, 2240);
}

/// One full-size profile used as a fast sanity check before the 256 matrix.
/// It is profile 0 of `mesh256_full_256_profiles`, using the same helper.
#[test]
#[ignore = "builds and runs 800 nodes / 2240 handlers"]
fn mesh256_full_single_profile() {
    let index = 0usize;
    let profile = Mesh256Profile::CLEAN;
    let seed = mesh256_full_profile_seed(index);
    let report =
        run_mesh256_full_profile(index, profile, seed).unwrap_or_else(|error| panic!("{error}"));
    println!(
        "mesh256 single profile {profile:?} ticks={} files={} bytes={} stats={:?}",
        report.ticks, report.received_files, report.bytes_received, report.stats
    );
}

/// Full 256-profile matrix, run in four worker threads. Progress is written
/// atomically after every profile and by a one-second heartbeat to
/// `target/mesh256_progress.json` (override with `WIS_MESH256_PROGRESS`).
#[test]
#[ignore = "full mesh256 matrix is a release performance run"]
fn mesh256_full_256_profiles() {
    let profiles = Arc::new(mesh256_full_profiles());
    assert_eq!(profiles.len(), 256);
    let next_index = Arc::new(AtomicUsize::new(0));
    let progress_path = mesh256_progress_path();
    let progress = Arc::new(Mutex::new(Mesh256ProgressState::new(
        progress_path,
        profiles.len(),
        MESH256_FULL_WORKERS,
    )));
    {
        let state = lock_mesh256_progress(&progress);
        write_mesh256_progress(&state);
    }

    let stop_heartbeat = Arc::new(AtomicBool::new(false));
    let heartbeat_stop = Arc::clone(&stop_heartbeat);
    let heartbeat_progress = Arc::clone(&progress);
    let heartbeat = thread::spawn(move || {
        while !heartbeat_stop.load(Ordering::Relaxed) {
            {
                let state = lock_mesh256_progress(&heartbeat_progress);
                write_mesh256_progress(&state);
            }
            thread::sleep(Duration::from_secs(1));
        }
    });

    let mut workers = Vec::with_capacity(MESH256_FULL_WORKERS);
    for worker in 0..MESH256_FULL_WORKERS {
        let profiles = Arc::clone(&profiles);
        let next_index = Arc::clone(&next_index);
        let progress = Arc::clone(&progress);
        workers.push(thread::spawn(move || {
            loop {
                let index = next_index.fetch_add(1, Ordering::Relaxed);
                let Some(profile) = profiles.get(index).copied() else {
                    break;
                };
                {
                    let mut state = lock_mesh256_progress(&progress);
                    state.active.insert(index, format!("{profile:?}"));
                    write_mesh256_progress(&state);
                }

                let started = Instant::now();
                let result = catch_unwind(AssertUnwindSafe(|| {
                    let seed = mesh256_full_profile_seed(index);
                    run_mesh256_full_profile(index, profile, seed)
                }));
                let seconds = started.elapsed().as_secs_f64();
                let outcome = match result {
                    Ok(Ok(report)) => Ok(report),
                    Ok(Err(error)) => Err(error),
                    Err(payload) => Err(format!(
                        "mesh256 profile {index:03} {profile:?} panicked: {}",
                        mesh256_panic_message(payload.as_ref())
                    )),
                };

                match outcome {
                    Ok(report) => {
                        println!(
                            "mesh256 profile {index:03} {profile:?} worker={worker} secs={seconds:.2} ticks={} files={} bytes={} stats={:?}",
                            report.ticks,
                            report.received_files,
                            report.bytes_received,
                            report.stats
                        );
                        let mut state = lock_mesh256_progress(&progress);
                        state.active.remove(&index);
                        state.completed = state.completed.saturating_add(1);
                        state.passed = state.passed.saturating_add(1);
                        state.total_profile_seconds += seconds;
                        state.last_completed = Some(Mesh256ProgressLast {
                            index,
                            profile: format!("{profile:?}"),
                            seconds,
                            ticks: report.ticks,
                            files: report.received_files,
                            bytes: report.bytes_received,
                            damage_events: report.stats.damage_events,
                        });
                        write_mesh256_progress(&state);
                    },
                    Err(error) => {
                        eprintln!("{error}");
                        let mut state = lock_mesh256_progress(&progress);
                        state.active.remove(&index);
                        state.completed = state.completed.saturating_add(1);
                        state.failed = state.failed.saturating_add(1);
                        state.total_profile_seconds += seconds;
                        state.failures.push(error);
                        write_mesh256_progress(&state);
                    },
                }
            }
        }));
    }

    for worker in workers {
        if worker.join().is_err() {
            let mut state = lock_mesh256_progress(&progress);
            state
                .failures
                .push("mesh256 worker thread panicked".to_string());
            state.failed = state.failed.saturating_add(1);
        }
    }
    stop_heartbeat.store(true, Ordering::Relaxed);
    let _ = heartbeat.join();

    let (failed, failures) = {
        let mut state = lock_mesh256_progress(&progress);
        state.active.clear();
        state.finished_at = Some(Instant::now());
        state.state = if state.failed == 0 {
            "finished".to_string()
        } else {
            "failed".to_string()
        };
        write_mesh256_progress(&state);
        (state.failed, state.failures.clone())
    };
    if failed > 0 {
        panic!(
            "mesh256 full matrix failed: {failed} profile(s):\n{}",
            failures.join("\n")
        );
    }
}

#[test]
fn mesh256_topology_variants_are_usable() {
    let scheme = mesh256_scheme();
    let group = match &scheme {
        PackScheme::GroupPack(group) => group,
        PackScheme::OnePack(_) => panic!("expected group"),
    };
    for index in 0..MESH256_VARIANTS {
        let byte = u8::try_from(index).unwrap();
        let topology = group
            .get_from_u8(byte, PackTypeGroup::Any)
            .expect("variant must be present");
        assert_eq!(topology.tricky_byte(), Some(0));
        assert!(topology.overhead_len() > 0);
    }
}

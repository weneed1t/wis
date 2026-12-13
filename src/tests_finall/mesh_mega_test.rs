//! Step 14.1: deterministic P2P mesh mega-test.
//!
//! The smoke case runs in CI. The full 1000-node / 500-pair / 256-profile run is
//! release-only and is marked `#[ignore]`.

#![allow(dead_code)]

use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::tests::tests_finall::matrix_support::{ImpairmentProfile, TestRng};
use crate::tests::tests_finall::mesh_network::Addressing;
use crate::tests::tests_finall::mesh_node::MeshNode;
use crate::tests::tests_finall::mesh_scenarios::{MeshConfig, MeshReport, MeshWorld, build_world};

fn assert_all_families(world: &MeshWorld) {
    let telemetry = world.network.telemetry();
    assert!(
        telemetry.addressing_count(Addressing::IdConnectOnly) > 0,
        "id_connect-only family must send packets"
    );
    assert!(
        telemetry.addressing_count(Addressing::SenderReceiverOnly) > 0,
        "sender/receiver family must send packets"
    );
    assert!(
        telemetry.addressing_count(Addressing::Both) > 0,
        "multi-handler family must send packets"
    );
}

const FULL_MATRIX_TOTAL: usize = 256;
const FULL_MATRIX_DEFAULT_WORKERS: usize = 2;
const FULL_MATRIX_PROBE_LIMIT: Duration = Duration::from_secs(120);
const FULL_MATRIX_TEST_NAME: &str =
    "tests::tests_finall::mesh_mega_test::mesh_full_1000_nodes_500_pairs_256_profiles";

fn full_profiles() -> Vec<(usize, ImpairmentProfile, u64)> {
    let levels = [0u32, 1, 5, 20];
    let mut profiles = Vec::with_capacity(FULL_MATRIX_TOTAL);
    for reorder in levels {
        for corrupt in levels {
            for clone in levels {
                for long_hold in levels {
                    let index = profiles.len();
                    profiles.push((
                        index,
                        ImpairmentProfile {
                            loss_percent: 0,
                            duplicate_percent: clone,
                            reorder_percent: reorder,
                            corrupt_percent: corrupt,
                            long_hold_percent: long_hold,
                        },
                        0x14_1000_0000_0001u64.wrapping_add(index as u64),
                    ));
                }
            }
        }
    }
    if std::env::var("WIS_MESH_SHUFFLE").is_ok() {
        let mut rng = TestRng::new(0x14_1000_5EED_5EED);
        for index in (1..profiles.len()).rev() {
            let other = rng.range(0, index as u64) as usize;
            profiles.swap(index, other);
        }
    }
    profiles
}

fn progress_dir() -> Option<PathBuf> {
    std::env::var_os("WIS_MESH_PROGRESS_DIR").map(PathBuf::from)
}

fn write_progress_marker(index: usize) {
    let Some(dir) = progress_dir() else {
        return;
    };
    let _ = fs::create_dir_all(&dir);
    let _ = fs::write(dir.join(format!("{index:03}")), b"done");
}

fn run_full_profile(
    index: usize,
    profile: ImpairmentProfile,
    seed: u64,
) -> Result<MeshReport, String> {
    let mut world = build_world(MeshConfig::full(profile, seed))
        .map_err(|error| format!("profile {index} {profile:?} seed {seed}: build: {error}"))?;
    world.network.set_event_logging(false);
    if world.nodes.len() != 1000 {
        return Err(format!("profile {index}: nodes={}", world.nodes.len()));
    }
    if world.handlers != 2800 {
        return Err(format!("profile {index}: handlers={}", world.handlers));
    }
    let expected = expected_files(&world);
    let expected_bytes: usize = world
        .nodes
        .iter()
        .flat_map(|node| &node.handlers)
        .flat_map(|handler| &handler.expected_in)
        .map(Vec::len)
        .sum();
    let report = world
        .run()
        .map_err(|error| format!("profile {index} {profile:?} seed {seed}: run: {error}"))?;
    if report.received_files != expected {
        return Err(format!(
            "profile {index} {profile:?} seed {seed}: files {}/{expected}",
            report.received_files
        ));
    }
    if report.bytes_received != expected_bytes || report.bytes_received != report.bytes_expected {
        return Err(format!(
            "profile {index} {profile:?} seed {seed}: bytes {}/{}/{} expected {expected_bytes}",
            report.bytes_received, report.bytes_expected, report.wire_bytes_delivered
        ));
    }
    if report.dropped_ttl == 0 {
        return Err(format!("profile {index}: TTL probe did not expire"));
    }
    if !world.nodes.iter().all(MeshNode::complete) {
        return Err(format!("profile {index}: not all nodes completed"));
    }
    let telemetry = world.network.telemetry();
    for (family, count) in [
        (Addressing::IdConnectOnly, 0),
        (Addressing::SenderReceiverOnly, 0),
        (Addressing::Both, 0),
    ] {
        let actual = telemetry.addressing_count(family);
        if actual == 0 {
            return Err(format!("profile {index}: family {family:?} count={count}"));
        }
    }
    write_progress_marker(index);
    Ok(report)
}

fn worker_count() -> usize {
    std::env::var("WIS_MESH_WORKERS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(FULL_MATRIX_DEFAULT_WORKERS)
        .clamp(1, 4)
}

fn read_progress_markers(dir: &Path) -> usize {
    fs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter(|entry| entry.path().is_file())
                .count()
        })
        .unwrap_or_default()
}

fn expected_files(world: &MeshWorld) -> usize {
    world
        .nodes
        .iter()
        .flat_map(|node| &node.handlers)
        .map(|handler| handler.expected_in.len())
        .sum()
}

#[test]
fn mesh_smoke_covers_families_impairments_and_close() {
    let mut world = build_world(MeshConfig::smoke()).expect("smoke mesh must build");
    let expected = expected_files(&world);
    let expected_handlers = world.handlers;
    let report = world.run().expect("smoke mesh must finish");
    assert_eq!(report.received_files, expected);
    assert_eq!(report.handlers, expected_handlers);
    assert!(expected_handlers > 0);
    assert!(report.sent > 0);
    assert!(report.delivered > 0);
    assert!(report.forwarded > 0);
    assert!(report.ticks < world.max_ticks);
    assert!(report.dropped_ttl > 0, "the 20-hop TTL probe must expire");
    assert_all_families(&world);
    assert!(
        world.nodes.iter().all(|node| node.complete()),
        "every node must close and drain all expected files"
    );
}

#[test]
#[ignore = "release-only 1000-node / 500-pair / 256-profile mega-test"]
fn mesh_full_1000_nodes_500_pairs_256_profiles() {
    let profiles = full_profiles();
    if profiles.len() != FULL_MATRIX_TOTAL {
        panic!("profile count is {}", profiles.len());
    }
    let total = profiles.len();
    let workers = worker_count();
    let next = Arc::new(AtomicUsize::new(0));
    let completed = Arc::new(AtomicUsize::new(0));
    let started = Instant::now();
    eprintln!("MESH_MATRIX start profiles={total} workers={workers}");

    let mut results = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for _ in 0..workers {
            let profiles = &profiles;
            let next = Arc::clone(&next);
            let completed = Arc::clone(&completed);
            handles.push(scope.spawn(move || {
                let mut output = Vec::new();
                loop {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    let Some((profile_index, profile, seed)) = profiles.get(index).copied() else {
                        break;
                    };
                    let profile_started = Instant::now();
                    let result = catch_unwind(AssertUnwindSafe(|| {
                        run_full_profile(profile_index, profile, seed)
                    }))
                    .unwrap_or_else(|_| Err("worker panicked".to_string()));
                    let elapsed = profile_started.elapsed();
                    let done = completed.fetch_add(1, Ordering::Relaxed) + 1;
                    eprintln!(
                        "MESH_PROGRESS {done}/{total} index={profile_index} {profile:?} seed={seed} elapsed={:.2}s total={:.2}s",
                        elapsed.as_secs_f64(),
                        started.elapsed().as_secs_f64()
                    );
                    output.push((profile_index, profile, seed, result, elapsed));
                }
                output
            }));
        }
        let mut all = Vec::with_capacity(total);
        for handle in handles {
            match handle.join() {
                Ok(output) => all.extend(output),
                Err(_) => panic!("mesh matrix worker panicked"),
            }
        }
        all
    });
    results.sort_by_key(|(index, _, _, _, _)| *index);
    if results.len() != total {
        panic!("matrix completed {}/{total} profiles", results.len());
    }
    for (index, profile, seed, result, elapsed) in results {
        if let Err(error) = result {
            panic!("profile {index} {profile:?} seed {seed} failed: {error}");
        }
        eprintln!(
            "MESH_OK index={index} elapsed={:.2}s",
            elapsed.as_secs_f64()
        );
    }
    eprintln!(
        "MESH_MATRIX done profiles={total} workers={workers} wall={:.2}s",
        started.elapsed().as_secs_f64()
    );
}

#[test]
#[ignore = "2-minute runtime probe for the 256-profile matrix"]
fn mesh_full_matrix_probe() {
    let root = std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join("target/mesh-stats/probe-progress");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("probe progress directory must be creatable");
    let exe = std::env::current_exe().expect("test executable path");
    let mut child = Command::new(exe)
        .args(["--exact", FULL_MATRIX_TEST_NAME, "--ignored", "--nocapture"])
        .env("WIS_MESH_PROGRESS_DIR", &root)
        .env("WIS_MESH_WORKERS", worker_count().to_string())
        .env("WIS_MESH_SHUFFLE", "1")
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("matrix child must start");
    let started = Instant::now();
    let mut killed = false;
    loop {
        if child.try_wait().expect("child status").is_some() {
            break;
        }
        if started.elapsed() >= FULL_MATRIX_PROBE_LIMIT {
            let _ = child.kill();
            let _ = child.wait();
            killed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let elapsed = started.elapsed();
    let done = read_progress_markers(&root);
    eprintln!(
        "MESH_PROBE completed={done}/{FULL_MATRIX_TOTAL} elapsed={:.2}s killed={killed}",
        elapsed.as_secs_f64()
    );
    if done > 0 {
        let average = elapsed.as_secs_f64() / done as f64;
        let estimate = average * FULL_MATRIX_TOTAL as f64;
        eprintln!("MESH_PROBE average={average:.2}s/profile estimated_total={estimate:.2}s");
    } else {
        eprintln!(
            "MESH_PROBE no profile completed; increase the limit or inspect the child output"
        );
    }
    eprintln!(
        "MESH_PROBE note: profile order is shuffled, but extrapolation can still be optimistic"
    );
}

#[test]
fn mesh_setup_contract_is_exact() {
    use crate::tests::tests_finall::mesh_topology::{
        MESH_MTU, MESH_TTL_START, MESH_VARIANTS, mesh_param, mesh_scheme,
    };
    use crate::w1types::{PackScheme, PackTypeGroup};

    let scheme = mesh_scheme();
    let PackScheme::GroupPack(group) = &scheme else {
        panic!("mesh must use a group scheme");
    };
    for index in 0..MESH_VARIANTS {
        assert!(
            group.get_from_u8(index as u8, PackTypeGroup::Any).is_some(),
            "variant {index} must be populated"
        );
    }
    assert!(
        group
            .get_from_u8(MESH_VARIANTS as u8, PackTypeGroup::Any)
            .is_none(),
        "no variant exists above the 255-variant window"
    );
    assert!(group.all_have_counter_field().is_some());
    assert!(group.all_have_ttl_field().is_some());
    assert!(
        group.all_have_idconn_field().is_some()
            || group.all_have_id_sender_receiver_fields().is_some()
    );

    let param = mesh_param(scheme);
    assert_eq!(param.mtu(), MESH_MTU);
    let ttl = param.ttl_max_start_cost().expect("TTL config is required");
    assert_eq!(ttl.start(), MESH_TTL_START);
    assert_eq!(ttl.max(), 255);
    assert_eq!(ttl.edit(), -1);
    assert_eq!(param.max_num_attempts_resend_package(), 20);
    assert_eq!(param.sleep_time_fback(), 5.0);
    assert_eq!(param.rto_noise_filtering(), 1.0);
    assert!(param.instant_feedback_on_packet_loss());
    assert!(param.intermediate_questionable_packages_queue());
    assert_eq!(param.length_trimming_range(), Some(64));
    assert_eq!(param.max_len_file(), Some(10 * 1024));

    let full = MeshConfig::full(ImpairmentProfile::CLEAN, 1);
    assert_eq!(full.node_count, 1000);
    assert_eq!(full.pair_count, 500);
    assert_eq!(full.min_messages, 20);
    assert_eq!(full.max_messages, 200);
    assert_eq!(full.min_message_len, 1);
    assert_eq!(full.max_message_len, 10_000);
}

#[test]
#[ignore = "full-size topology build"]
fn mesh_full_network_build_is_bounded() {
    use crate::tests::tests_finall::mesh_network::{MeshNetwork, NodeMeta};
    use crate::tests::tests_finall::mesh_topology::mesh_scheme;

    let nodes = (0..1000)
        .map(|node| NodeMeta {
            node_id: node,
            recv_id: 100_000 + node,
            send_id: 200_000 + node,
        })
        .collect();
    let network = MeshNetwork::new(nodes, mesh_scheme(), ImpairmentProfile::CLEAN, 42)
        .expect("1000-node bounded mesh must build");
    for node in 0..1000 {
        let degree = network.out_degree(node);
        assert!(
            (20..=50).contains(&degree),
            "node {node} out-degree is {degree}"
        );
    }
    for from in 0..1000 {
        for to in 0..1000 {
            if from == to {
                continue;
            }
            assert!(
                network.path(from, to).expect("route must exist").len() <= 20,
                "route {from}->{to} exceeds 20 forwards"
            );
        }
    }
}

#[test]
fn mesh_smoke_mixed_impairments() {
    let mut config = MeshConfig::smoke();
    config.seed = 0x5EED_0BADC0DE;
    config.profile = ImpairmentProfile {
        loss_percent: 2,
        duplicate_percent: 1,
        reorder_percent: 1,
        corrupt_percent: 1,
        long_hold_percent: 1,
    };
    let mut world = build_world(config).expect("mixed smoke mesh must build");
    let expected = expected_files(&world);
    let report = world.run().expect("mixed smoke mesh must finish");
    assert_eq!(report.received_files, expected);
    assert!(report.dropped_ttl > 0);
    assert!(report.delivered > 0);
    assert!(report.corrupted > 0);
    assert!(report.duplicated > 0);
    assert!(report.long_held > 0);
    assert!(
        world.nodes.iter().all(|node| node.complete()),
        "mixed impairments must still close every node"
    );
}

#[test]
#[ignore = "full 1000-node shape with tiny messages"]
fn mesh_full_shape_smoke() {
    let mut config = MeshConfig::full(ImpairmentProfile::CLEAN, 0x14_1000_5A5A);
    config.min_messages = 1;
    config.max_messages = 1;
    config.min_message_len = 1;
    config.max_message_len = 8;
    config.max_ticks = 1_000_000;
    let mut world = build_world(config).expect("full-shape mesh must build");
    assert_eq!(world.nodes.len(), 1000);
    assert_eq!(world.handlers, 2800);
    let expected = expected_files(&world);
    let report = world.run().expect("full-shape mesh must finish");
    assert_eq!(report.received_files, expected);
    assert!(report.dropped_ttl > 0);
    assert!(world.nodes.iter().all(|node| node.complete()));
}

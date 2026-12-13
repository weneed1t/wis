//! Synthetic pipeline-efficiency matrix on one fixed mesh route.
//!
//! This is not a physical bandwidth measurement: the virtual mesh has no finite
//! per-link byte rate. It measures how impairments stretch a fixed transfer.

#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::as_conversions)]
#![allow(clippy::float_cmp)]
#![allow(clippy::indexing_slicing)]
#![allow(clippy::integer_division)]
#![allow(clippy::too_many_arguments)]
#![allow(clippy::unwrap_used)]
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use crate::tests::tests_finall::matrix_support::ImpairmentProfile;
use crate::tests::tests_finall::mesh_network::{MeshNetwork, NodeMeta};
use crate::tests::tests_finall::mesh_scenarios::{MeshReport, build_single_transfer_world};
use crate::tests::tests_finall::mesh_telemetry::TelemetryKind;
use crate::tests::tests_finall::mesh_topology::mesh_scheme;

const BENCH_NODES: usize = 64;
const BENCH_SEED: u64 = 0x14_1000_BE_0000_0001;
const BENCH_FILE_BYTES: usize = 10_000;
const BENCH_MAX_TICKS: u64 = 5_000_000;

#[derive(Clone, Copy, Debug)]
struct Route {
    from: u64,
    to: u64,
    hops: usize,
    path_cost: u64,
}

#[derive(Clone, Debug)]
struct PerformanceRow {
    name: &'static str,
    loss: u32,
    duplicate: u32,
    reorder: u32,
    corrupt: u32,
    long_hold: u32,
    path_cost: u64,
    hops: usize,
    packets: usize,
    retransmissions: usize,
    ideal_ticks: u64,
    actual_ticks: u64,
    close_ticks: u64,
    goodput: f64,
    efficiency: f64,
    latency_ratio: f64,
    protocol_overhead: f64,
    retry_ratio: f64,
    relative_speed: f64,
    wire_bytes_sent: usize,
    wire_bytes_delivered: usize,
    max_queue_depth: usize,
}

struct Profile {
    name: &'static str,
    profile: ImpairmentProfile,
}

fn profiles() -> Vec<Profile> {
    vec![
        Profile {
            name: "clean",
            profile: ImpairmentProfile::CLEAN,
        },
        Profile {
            name: "loss_1",
            profile: ImpairmentProfile::loss_only(1),
        },
        Profile {
            name: "loss_5",
            profile: ImpairmentProfile::loss_only(5),
        },
        Profile {
            name: "loss_10",
            profile: ImpairmentProfile::loss_only(10),
        },
        Profile {
            name: "loss_20",
            profile: ImpairmentProfile::loss_only(20),
        },
        Profile {
            name: "mixed_10",
            profile: ImpairmentProfile::mixed(10),
        },
        Profile {
            name: "mixed_20",
            profile: ImpairmentProfile::mixed(20),
        },
        Profile {
            name: "mixed_50",
            profile: ImpairmentProfile::mixed(50),
        },
    ]
}

fn select_route() -> Result<Route, String> {
    let nodes: Vec<NodeMeta> = (0..BENCH_NODES)
        .map(|node| NodeMeta {
            node_id: node as u64,
            recv_id: 100_000u64.saturating_add(node as u64),
            send_id: 200_000u64.saturating_add(node as u64),
        })
        .collect();
    let network = MeshNetwork::new(nodes, mesh_scheme(), ImpairmentProfile::CLEAN, BENCH_SEED)?;
    let mut best: Option<Route> = None;
    for from in 0..BENCH_NODES as u64 {
        for to in 0..BENCH_NODES as u64 {
            if from == to {
                continue;
            }
            let Ok(path) = network.path(from, to) else {
                continue;
            };
            let cost = network.path_cost(from, to)?;
            let candidate = Route {
                from,
                to,
                hops: path.len(),
                path_cost: cost,
            };
            let better = match best {
                None => true,
                Some(current) => {
                    candidate.hops > current.hops
                        || (candidate.hops == current.hops
                            && candidate.path_cost > current.path_cost)
                        || (candidate.hops == current.hops
                            && candidate.path_cost == current.path_cost
                            && (candidate.from, candidate.to) < (current.from, current.to))
                },
            };
            if better {
                best = Some(candidate);
            }
        }
    }
    let route = best.ok_or("no route in benchmark mesh")?;
    if route.hops < 2 {
        return Err(format!(
            "benchmark route {}->{} has only {} hop(s); topology is too shallow",
            route.from, route.to, route.hops
        ));
    }
    Ok(route)
}

fn run_profile(route: Route, spec: &Profile) -> Result<PerformanceRow, String> {
    let file = vec![0x5Au8; BENCH_FILE_BYTES];
    let mut world = build_single_transfer_world(
        BENCH_SEED,
        spec.profile,
        BENCH_NODES,
        route.from,
        route.to,
        file,
        BENCH_MAX_TICKS,
    )?;
    world.network.set_event_logging(false);
    let report: MeshReport = world.run()?;
    if report.received_files != 1 {
        return Err(format!(
            "{}: received files {}, expected one",
            spec.name, report.received_files
        ));
    }
    if report.bytes_received != BENCH_FILE_BYTES || report.bytes_expected != BENCH_FILE_BYTES {
        return Err(format!(
            "{}: bytes received {}/{}, expected {BENCH_FILE_BYTES}",
            spec.name, report.bytes_received, report.bytes_expected
        ));
    }
    let sender = world.nodes[route.from as usize]
        .handlers
        .first()
        .ok_or_else(|| format!("{}: missing sender handler", spec.name))?;
    let receiver = world.nodes[route.to as usize]
        .handlers
        .first()
        .ok_or_else(|| format!("{}: missing receiver handler", spec.name))?;
    let first_sent = sender
        .first_data_sent_tick
        .ok_or_else(|| format!("{}: sender never emitted file data", spec.name))?;
    let last_received = *receiver
        .received_ticks
        .last()
        .ok_or_else(|| format!("{}: receiver never delivered the file", spec.name))?;
    if last_received < first_sent {
        return Err(format!(
            "{}: receive tick {last_received} precedes send tick {first_sent}",
            spec.name
        ));
    }
    let actual_ticks = last_received.saturating_sub(first_sent).max(1);
    let packets = sender.data_packets_sent;
    if packets == 0 {
        return Err(format!("{}: no unique data packets counted", spec.name));
    }
    let retransmissions = sender.resend_packets_sent;
    let ideal_ticks = route
        .path_cost
        .saturating_add(packets.saturating_sub(1) as u64);
    let app_bytes = BENCH_FILE_BYTES as f64;
    let actual = actual_ticks as f64;
    let path_cost = route.path_cost.max(1) as f64;
    let close_ticks = receiver
        .close_started_tick
        .map(|tick| report.ticks.saturating_sub(tick))
        .unwrap_or_default();
    Ok(PerformanceRow {
        name: spec.name,
        loss: spec.profile.loss_percent,
        duplicate: spec.profile.duplicate_percent,
        reorder: spec.profile.reorder_percent,
        corrupt: spec.profile.corrupt_percent,
        long_hold: spec.profile.long_hold_percent,
        path_cost: route.path_cost,
        hops: route.hops,
        packets,
        retransmissions,
        ideal_ticks,
        actual_ticks,
        close_ticks,
        goodput: app_bytes / actual,
        efficiency: ideal_ticks as f64 / actual,
        latency_ratio: actual / path_cost,
        protocol_overhead: report.wire_bytes_sent as f64 / app_bytes,
        retry_ratio: retransmissions as f64 / packets as f64,
        relative_speed: 0.0,
        wire_bytes_sent: report.wire_bytes_sent,
        wire_bytes_delivered: report.wire_bytes_delivered,
        max_queue_depth: report.max_queue_depth,
    })
}

fn write_csv(rows: &[PerformanceRow], route: Route) -> Result<PathBuf, String> {
    let dir = PathBuf::from("target/mesh-stats");
    fs::create_dir_all(&dir).map_err(|error| format!("create stats directory: {error}"))?;
    let path = dir.join("mesh_performance.csv");
    let mut text = String::from(
        "profile,loss,duplicate,reorder,corrupt,long_hold,from,to,hops,path_cost,packets,retransmissions,ideal_ticks,actual_ticks,close_ticks,goodput,efficiency,latency_ratio,protocol_overhead,retry_ratio,relative_speed,wire_bytes_sent,wire_bytes_delivered,max_queue_depth\n",
    );
    for row in rows {
        text.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{:.6},{:.6},{:.6},{:.6},{:.6},{:.6},{},{},{}\n",
            row.name,
            row.loss,
            row.duplicate,
            row.reorder,
            row.corrupt,
            row.long_hold,
            route.from,
            route.to,
            row.hops,
            row.path_cost,
            row.packets,
            row.retransmissions,
            row.ideal_ticks,
            row.actual_ticks,
            row.close_ticks,
            row.goodput,
            row.efficiency,
            row.latency_ratio,
            row.protocol_overhead,
            row.retry_ratio,
            row.relative_speed,
            row.wire_bytes_sent,
            row.wire_bytes_delivered,
            row.max_queue_depth,
        ));
    }
    fs::write(&path, text).map_err(|error| format!("write {}: {error}", path.display()))?;
    Ok(path)
}

#[test]
#[ignore = "synthetic performance matrix on one fixed route"]
fn mesh_performance_matrix() {
    let route = select_route().expect("benchmark route must exist");
    println!(
        "MESH_PERF route={}->{} hops={} path_cost={} file={} seed={:#x}",
        route.from, route.to, route.hops, route.path_cost, BENCH_FILE_BYTES, BENCH_SEED
    );
    let mut rows = Vec::new();
    for spec in profiles() {
        let row = run_profile(route, &spec)
            .unwrap_or_else(|error| panic!("profile {} failed: {error}", spec.name));
        println!(
            "MESH_PERF {:<8} loss={:>2} dup={:>2} reorder={:>2} corrupt={:>2} hold={:>2} packets={} retries={} ideal={} actual={} close={} goodput={:.3} efficiency={:.3} latency={:.3} overhead={:.3} retry={:.3} queue={}",
            row.name,
            row.loss,
            row.duplicate,
            row.reorder,
            row.corrupt,
            row.long_hold,
            row.packets,
            row.retransmissions,
            row.ideal_ticks,
            row.actual_ticks,
            row.close_ticks,
            row.goodput,
            row.efficiency,
            row.latency_ratio,
            row.protocol_overhead,
            row.retry_ratio,
            row.max_queue_depth,
        );
        rows.push(row);
    }
    let clean_goodput = rows
        .first()
        .filter(|row| row.name == "clean")
        .map(|row| row.goodput)
        .ok_or("clean profile row is missing")
        .expect("clean profile must be first");
    for row in &mut rows {
        row.relative_speed = if clean_goodput > 0.0 {
            row.goodput / clean_goodput
        } else {
            0.0
        };
        println!(
            "MESH_PERF_REL {:<8} relative_speed={:.3}",
            row.name, row.relative_speed
        );
    }
    let path = write_csv(&rows, route).expect("performance CSV must be writable");
    println!("MESH_PERF_CSV {}", path.display());
    println!(
        "MESH_PERF_NOTE synthetic pipeline efficiency only; the mesh has no finite per-link byte rate"
    );
}

/// Focused diagnostic for the `mixed_10` retry-exhaustion failure.
///
/// Run with:
/// `WIS_MESH_TRACE=1 cargo test --lib tests_finall::mesh_performance_test::mesh_diagnose_mixed_10_close -- --ignored --nocapture`
#[test]
#[ignore = "diagnose mixed_10 close/retry behavior"]
fn mesh_diagnose_mixed_10_close() {
    let route = select_route().expect("benchmark route must exist");
    let file = vec![0x5Au8; BENCH_FILE_BYTES];
    let spec = ImpairmentProfile::mixed(10);
    let mut world = build_single_transfer_world(
        BENCH_SEED,
        spec,
        BENCH_NODES,
        route.from,
        route.to,
        file,
        BENCH_MAX_TICKS,
    )
    .expect("diagnostic world must build");
    let result = world.run();
    match &result {
        Ok(report) => println!(
            "DIAG_RESULT ok files={} ticks={} sent={} delivered={} dropped_loss={} retries={}",
            report.received_files,
            report.ticks,
            report.sent,
            report.delivered,
            report.dropped_loss,
            report.resend_packets_sent
        ),
        Err(error) => println!("DIAG_RESULT error={error}"),
    }

    let sender = world.nodes[route.from as usize]
        .handlers
        .first()
        .expect("sender handler");
    let receiver = world.nodes[route.to as usize]
        .handlers
        .first()
        .expect("receiver handler");
    println!(
        "DIAG_ROUTE from={} to={} hops={} path_cost={} seed={:#x}",
        route.from, route.to, route.hops, route.path_cost, BENCH_SEED
    );
    println!(
        "DIAG_SENDER counters data={} fback={} peer_data={} peer_fback={} resend_sent={} fback_sent={} trace={}",
        sender.conn.my_ctr_data(),
        sender.conn.my_ctr_fback(),
        sender.conn.frend_ctr_data(),
        sender.conn.frend_ctr_fback(),
        sender.resend_packets_sent,
        sender.fback_packets_sent,
        sender.trace.len()
    );
    println!(
        "DIAG_RECEIVER counters data={} fback={} peer_data={} peer_fback={} resend_sent={} fback_sent={} trace={}",
        receiver.conn.my_ctr_data(),
        receiver.conn.my_ctr_fback(),
        receiver.conn.frend_ctr_data(),
        receiver.conn.frend_ctr_fback(),
        receiver.resend_packets_sent,
        receiver.fback_packets_sent,
        receiver.trace.len()
    );
    for (index, line) in sender.trace.iter().enumerate() {
        println!("DIAG_TRACE_SENDER {index:03} {line}");
    }
    for (index, line) in receiver.trace.iter().enumerate() {
        println!("DIAG_TRACE_RECEIVER {index:03} {line}");
    }

    let events = world.network.telemetry().events();
    let mut origin_by_sequence = BTreeMap::new();
    let mut sent_by_origin: BTreeMap<u64, usize> = BTreeMap::new();
    let mut delivered_by_destination: BTreeMap<u64, usize> = BTreeMap::new();
    for event in events {
        match event.kind {
            TelemetryKind::Sent => {
                origin_by_sequence.insert(event.sequence, event.from);
                *sent_by_origin.entry(event.from).or_default() += 1;
            },
            TelemetryKind::Delivered => {
                *delivered_by_destination.entry(event.to).or_default() += 1;
            },
            _ => {},
        }
    }
    let mut lost_by_origin: BTreeMap<u64, usize> = BTreeMap::new();
    for event in events {
        if matches!(event.kind, TelemetryKind::DroppedLoss) {
            let origin = origin_by_sequence
                .get(&event.sequence)
                .copied()
                .unwrap_or(u64::MAX);
            *lost_by_origin.entry(origin).or_default() += 1;
        }
    }
    println!(
        "DIAG_TELEMETRY events={} sent_by_origin={sent_by_origin:?} delivered_by_destination={delivered_by_destination:?}",
        events.len()
    );
    println!("DIAG_LOSS by_origin={lost_by_origin:?}");
    println!(
        "DIAG_LOSS sender_origin={} receiver_origin={} unknown_origin={}",
        lost_by_origin.get(&route.from).copied().unwrap_or_default(),
        lost_by_origin.get(&route.to).copied().unwrap_or_default(),
        lost_by_origin.get(&u64::MAX).copied().unwrap_or_default(),
    );
    for event in events {
        if !matches!(event.kind, TelemetryKind::Sent | TelemetryKind::Delivered)
            || event.from == route.from
            || event.to == route.to
            || event.from == route.to
            || event.to == route.from
        {
            println!(
                "DIAG_EVENT tick={} from={} to={} origin={:?} logical={} kind={:?} path_len={} seq={} ttl={:?}",
                event.tick,
                event.from,
                event.to,
                origin_by_sequence.get(&event.sequence),
                event.logical_destination,
                event.kind,
                event.path_len,
                event.sequence,
                event.ttl
            );
        }
    }
    println!(
        "DIAG_EXPECTED after data: one fback loss is survivable; close request should be acknowledged once and the final close should drain without 20 retries"
    );
    println!(
        "DIAG_ACTUAL receiver_fback_sends={} receiver_origin_losses={} sender_origin_losses={} total_losses={}",
        sent_by_origin.get(&route.to).copied().unwrap_or_default(),
        lost_by_origin.get(&route.to).copied().unwrap_or_default(),
        lost_by_origin.get(&route.from).copied().unwrap_or_default(),
        lost_by_origin.values().sum::<usize>(),
    );
}

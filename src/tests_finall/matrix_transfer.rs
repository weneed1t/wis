//! Transfer driver and report types for the final matrix.

#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::as_conversions)]
#![allow(clippy::float_cmp)]
#![allow(clippy::indexing_slicing)]
#![allow(clippy::integer_division)]
#![allow(clippy::too_many_arguments)]
#![allow(clippy::unwrap_used)]

use crate::t3files_m::WSFileSplitter;
use crate::w1types::{MyRole, PackScheme, Rcc};

use crate::tests::harness_test::{ConnectionSnapshot, NodeId};

use super::matrix_support::{ImpairmentProfile, LinkStats, MatrixNet, matrix_param};

#[derive(Clone, Debug)]
pub struct TransferSpec {
    pub sender_role: MyRole,
    pub scheme: PackScheme,
    pub intermediate: bool,
    pub profile: ImpairmentProfile,
    pub files: Vec<Vec<u8>>,
    pub max_ticks: u32,
    pub max_attempts: usize,
    pub instant_feedback: bool,
    pub seed: u64,
}

impl TransferSpec {
    pub fn receiver_node(&self) -> NodeId {
        if self.sender_role.is_initiator() {
            NodeId::B
        } else {
            NodeId::A
        }
    }

    pub fn sender_node(&self) -> NodeId {
        self.receiver_node().peer()
    }
}

#[derive(Clone, Debug)]
pub struct TransferReport {
    pub sender: NodeId,
    pub receiver: NodeId,
    pub ticks: u32,
    pub received: Vec<Vec<u8>>,
    pub stats: LinkStats,
    pub sender_snapshot: ConnectionSnapshot,
    pub receiver_snapshot: ConnectionSnapshot,
    pub sender_closed: bool,
    pub receiver_closed: bool,
    pub intermediate_active_after: bool,
}

pub fn run_matrix_transfer(spec: &TransferSpec) -> Result<TransferReport, String> {
    if spec.files.is_empty() {
        return Err("matrix transfer requires at least one file".to_string());
    }
    let param = matrix_param(
        &spec.scheme,
        spec.intermediate,
        spec.max_attempts,
        spec.instant_feedback,
    );
    let mut net = MatrixNet::new(spec.scheme.clone(), &param, spec.profile, spec.seed);
    let sender_node = spec.sender_node();
    let receiver_node = spec.receiver_node();
    let mut next_file = 0usize;
    let mut killed = false;
    let mut ticks = 0;

    for tick in 0..spec.max_ticks {
        ticks = tick;
        net.pump().map_err(|error| {
            format!(
                "{error}; tick={tick}; A={:?}; B={:?}",
                net.snapshot(NodeId::A),
                net.snapshot(NodeId::B)
            )
        })?;

        if next_file < spec.files.len()
            && net.a.handshake_is_end()
            && net.b.handshake_is_end()
            && net.conn_ref(sender_node).check_paste_file()
        {
            let file = spec.files[next_file].clone();
            net.conn_mut(sender_node)
                .paste_file(Rcc::new(file.into_boxed_slice()))
                .map_err(|error| {
                    format!("paste_file at tick {tick} on {sender_node:?}: {error:?}")
                })?;
            next_file += 1;
        }

        if next_file == spec.files.len()
            && !killed
            && net.ready_to_close(receiver_node, spec.files.len())
        {
            net.kill(sender_node)?;
            killed = true;
        }

        if killed && net.both_closed() {
            break;
        }

        net.advance();
    }

    if next_file < spec.files.len() {
        return Err(format!(
            "handshake or file queue did not finish within {} ticks ({} of {} files queued): {:?}",
            spec.max_ticks,
            next_file,
            spec.files.len(),
            net.stats
        ));
    }
    if !killed {
        return Err(format!(
            "transfer did not drain within {} ticks: {:?}; sender={:?}; receiver={:?}",
            spec.max_ticks,
            net.stats,
            net.snapshot(sender_node),
            net.snapshot(receiver_node)
        ));
    }
    if !net.both_closed() {
        return Err(format!(
            "close did not finish within {} ticks: {:?}; sender={:?}; receiver={:?}",
            spec.max_ticks,
            net.stats,
            net.snapshot(sender_node),
            net.snapshot(receiver_node)
        ));
    }

    let sender_snapshot = net.snapshot(sender_node);
    let receiver_snapshot = net.snapshot(receiver_node);
    let intermediate_active_after = net
        .conn_ref(receiver_node)
        .intermediate_questionable_packages_queue
        .is_some()
        || net
            .conn_ref(sender_node)
            .intermediate_questionable_packages_queue
            .is_some();
    let received = net.conn_mut(receiver_node).get_files();
    if received != spec.files {
        return Err(format!(
            "received files differ: expected {} files, got {} files; stats={:?}",
            spec.files.len(),
            received.len(),
            net.stats
        ));
    }

    Ok(TransferReport {
        sender: sender_node,
        receiver: receiver_node,
        ticks,
        received,
        stats: net.stats.clone(),
        sender_snapshot,
        receiver_snapshot,
        sender_closed: net.conn_ref(sender_node).is_closed(),
        receiver_closed: net.conn_ref(receiver_node).is_closed(),
        intermediate_active_after,
    })
}

pub fn matrix_file_stream(files: &[Vec<u8>]) -> Vec<u8> {
    // A splitter accepts one unprocessed file at a time. Serialize each file
    // independently and concatenate the resulting stream records.
    let mut payload = Vec::new();
    for file in files {
        let mut splitter =
            WSFileSplitter::new(Some(1024 * 1024)).expect("file splitter must build");
        splitter
            .write_new_rc_file(Rcc::new(file.clone().into_boxed_slice()))
            .expect("queued file must be accepted");
        let len = splitter
            .remaining_len_of_send_file()
            .expect("splitter state must be readable")
            .expect("queued file has a remaining length");
        let mut out = vec![0u8; len];
        splitter
            .file_to_slices(&mut out)
            .expect("queued file must serialize");
        payload.extend_from_slice(&out);
    }
    payload
}

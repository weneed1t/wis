//! Deterministic property/fuzz-style tests for the packet-facing parsers.
//!
//! They do not try to prove protocol correctness. Their only contract is:
//! arbitrary bytes must produce `Ok` or `Err`, never a panic, hang, or
//! unbounded allocation.

#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::as_conversions)]
#![allow(clippy::indexing_slicing)]
#![allow(clippy::unwrap_used)]

use std::panic::{AssertUnwindSafe, catch_unwind};

use crate::t0pology::{PackFields, PackTopology};
use crate::t1dumb_srct::DumpCrcser;
use crate::t1queues::{WSFbackQueue, WSTcpLike, WSWaitQueue};
use crate::t3files_m::WSFileSplitter;
use crate::w1types::PackScheme;

fn next_random(seed: &mut u64) -> u64 {
    *seed = seed
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    *seed
}

fn random_bytes(seed: &mut u64, max_len: usize) -> Vec<u8> {
    let len = usize::try_from(next_random(seed) % (max_len as u64 + 1)).unwrap();
    let mut data = Vec::new();
    data.try_reserve_exact(len).unwrap();
    for _ in 0..len {
        data.push(u8::try_from(next_random(seed) & 0xFF).unwrap());
    }
    data
}

fn small_topology() -> PackTopology {
    let fields = vec![
        PackFields::Len(1),
        PackFields::IdSender(1),
        PackFields::IdReceiver(1),
        PackFields::Counter(1),
        PackFields::HeadCRC(3),
    ];
    PackTopology::new(2, &fields, true, true).unwrap()
}

#[test]
fn fuzz_split_byte_stream_into_packages_does_not_panic() {
    let mut seed = 0x5EED_1234_5678_9ABC;
    for _ in 0..1_500 {
        let data = random_bytes(&mut seed, 256);
        let topology = small_topology();
        let mut splitter: WSTcpLike<DumpCrcser> =
            WSTcpLike::new(128, PackScheme::OnePack(topology), Some(&[0])).unwrap();

        let result = catch_unwind(AssertUnwindSafe(|| {
            let _ = splitter.split_byte_stream_into_packages(&data);
        }));
        assert!(result.is_ok(), "split parser panicked on {data:?}");
    }
}

#[test]
fn fuzz_slices_to_files_does_not_panic() {
    let mut seed = 0x0BAD_F00D_DEAD_BEEF;
    for _ in 0..1_500 {
        let data = random_bytes(&mut seed, 128);
        let splitter = WSFileSplitter::new(Some(1024)).unwrap();

        let result = catch_unwind(AssertUnwindSafe(|| {
            let _ = splitter.slices_to_files(&data);
        }));
        assert!(result.is_ok(), "file reassembly panicked on {data:?}");
    }
}

#[test]
fn fuzz_fback_parsing_does_not_panic() {
    let mut seed = 0x1234_5678_9ABC_DEF0;
    for _ in 0..1_500 {
        let data = random_bytes(&mut seed, 128);
        let mut fback = WSFbackQueue::<f32>::new(1, 16, 128).unwrap();
        let mut wait_queue = WSWaitQueue::<usize, f32>::new(16).unwrap();

        let result = catch_unwind(AssertUnwindSafe(|| {
            let _ = WSFbackQueue::<f32>::split_byte_ctrs_pack_to_slice(&data, 1, None);
            let _ = WSFbackQueue::delete_ctrs_in_byte_pack_from_ws_wait_queue(
                &data,
                1,
                &mut wait_queue,
                None,
                None,
                None,
                None,
            );
            let _ = fback.push(1, 0.0);
        }));
        assert!(result.is_ok(), "fback parser panicked on {data:?}");
    }
}

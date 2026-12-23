//! Tests for the real `send_any_pack` packet builder.

#![allow(clippy::indexing_slicing)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::as_conversions)]
#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::integer_division)]
#![allow(clippy::float_cmp)]
#![allow(clippy::unreachable)]
#![allow(clippy::todo)]

use crate::impl_ws_connection;
use crate::t0pology::{PackFields, PackTopology};
use crate::t1dumb_srct::{DumpEnc, DumpEndCrypt, DumpNonser};
use crate::t1fields::{crypt, get_counter, get_headbyte};
use crate::t4param::{self, WsConnectParam};
use crate::t5connecta::{PayloadErr, SendKind, WhatSend};
use crate::t5coon_d3_rand::{FakeMode, PayloadLengthPolicy};
use crate::t5validation::validated_for_tests;
use crate::tests::harness_test::{TestConn, test_seeds};
use crate::w1types::{
    Cryptlag, HeadByteStruct, Identified, MyRole, PackType, PackTypeGroup, Randomer, Ttl, WTypeErr,
};
use std::cell::Cell;

pub use crate::t5packets::SendOutcome;
#[allow(unused_imports)]
pub(crate) use crate::t5packets::build_head_byte;

use crate::t5conn_new::*;

use crate::w1types::{Crcser, EncWis, EndCryptStuctor, HandMaker, Noncer, Thrasher, TrickyBMaker};

#[cfg(test)]
impl_ws_connection! {
/// Build one outbound packet into `non_alloc_buf[..sent_len]`.
///
/// `fake_mode`: `Random` keeps the random fake decision, `Real` forces a real
/// packet, and `Fake` forces a fake packet. Fake packets get zero useful payload
/// and never call the payload callback.
/// A test-only `force_payload_len` maps to the explicit `Exact` policy and offer length;
/// otherwise Data uses `VaryUseful` and fixed-payload kinds use padding.
pub(crate) fn send_any_pack<F>(
    &mut self,
    what_should_send: WhatSend,
    fake_mode: FakeMode,
    force_payload_len: Option<usize>,
    real_payload_len: usize,
    pack_ctr: u64,
    get_payload: F,
) -> Result<SendOutcome, WTypeErr>
where
    F: FnMut(&mut [u8]) -> Result<(), PayloadErr>,
{
    let is_kill = self.outbound_kill_flag(what_should_send, pack_ctr);
    let is_last_before_close = self.outbound_last_flag(what_should_send, pack_ctr);
    let (payload_policy, offered_len) = if let Some(forced) = force_payload_len {
        (PayloadLengthPolicy::Exact, forced)
    } else if matches!(what_should_send, WhatSend::Data) {
        (PayloadLengthPolicy::VaryUseful, real_payload_len)
    } else {
        (
            PayloadLengthPolicy::FixedUsefulWithPadding,
            real_payload_len,
        )
    };
    self.send_any_pack_with_flags(
        what_should_send,
        fake_mode,
        payload_policy,
        offered_len,
        pack_ctr,
        is_kill,
        is_last_before_close,
        get_payload,
    )
}}

fn test_param(
    mtu: usize,
    percent_fake: Option<f32>,
    trimming_range: Option<usize>,
) -> WsConnectParam {
    let fields = vec![
        PackFields::Counter(7),
        PackFields::IdConnect(6),
        PackFields::UserField(10),
        PackFields::HeadCRC(4),
        PackFields::TTL(4),
    ];
    let topology = PackTopology::new(5, &fields, true, false).unwrap();
    let ttl = Ttl::new(100, -1, 20, false).unwrap();

    t4param::base_builder_pub(topology)
        .ttl_max_start_cost(ttl)
        .mtu(mtu)
        .percent_fake_any_packets(percent_fake)
        .length_trimming_range(trimming_range)
        .build()
        .unwrap()
}

fn new_conn(param: &WsConnectParam) -> TestConn {
    let seeds = test_seeds();
    let identified = Identified {
        my_metall_id: 1001,
        my_s_r_id: None,
        id_conn: Some((999, MyRole::Initiator)),
    };

    let validated = validated_for_tests(param, &[1, 1, 1, 1], &seeds);
    <TestConn>::new(&validated, MyRole::Initiator, &identified).unwrap()
}

fn decrypt(
    conn: &TestConn,
    kind: WhatSend,
    ctr: u64,
    sent_len: usize,
) -> (Vec<u8>, HeadByteStruct, PackTopology) {
    let cp = conn.connect_param();
    let tp = cp
        .sheme()
        .get_topol(0, kind.pack_type_group())
        .unwrap()
        .clone();
    let mut bytes = conn.non_alloc_buf[..sent_len].to_vec();
    let key = match kind {
        WhatSend::Fback => conn.encrypt.active_key().unwrap(),
        WhatSend::Data | WhatSend::DataResending => conn.encrypt.outgoing_data_key(ctr).unwrap(),
    };

    crypt::<DumpEnc, DumpNonser, DumpEndCrypt>(
        &mut bytes,
        &tp,
        Cryptlag::Decrypt,
        key,
        Some(&ctr),
        None,
    )
    .unwrap();
    let head = get_headbyte(&mut bytes, &tp).unwrap();
    (bytes, head, tp)
}

fn payload_range(topology: &PackTopology, plain: &[u8]) -> (usize, usize) {
    (
        topology.content_start_pos(),
        plain.len() - topology.tag_len(),
    )
}

#[test]
fn real_data_packet_contains_callback_bytes() {
    let param = test_param(1400, None, None);
    let mut conn = new_conn(&param);
    let data = [1u8, 2, 3, 4, 5, 6, 7];

    let outcome = conn
        .send_any_pack(
            WhatSend::Data,
            FakeMode::Real,
            None,
            data.len(),
            0,
            |gate| {
                assert_eq!(gate.len(), data.len());
                gate.copy_from_slice(&data);
                Ok(())
            },
        )
        .unwrap();

    let (plain, head, tp) = decrypt(&conn, WhatSend::Data, 0, outcome.sent_len);
    let (start, end) = payload_range(&tp, &plain);

    assert!(!outcome.is_fake);
    assert_eq!(outcome.sent_kind, SendKind::Data);
    assert_eq!(outcome.sent_len, tp.overhead_len() + data.len());
    assert_eq!(&plain[start..end], &data);
    assert!(!head.is_fake());
    assert!(!head.need_trim());
    assert!(!head.is_kill());

    let (ctr, pack_type) = get_counter(&plain, &tp, 1, 0).unwrap();
    assert_eq!(ctr, 0);
    assert_eq!(pack_type, PackType::Data);
}

#[test]
fn fake_data_packet_has_no_payload_and_skips_callback() {
    let param = test_param(1400, None, None);
    let mut conn = new_conn(&param);
    let called = Cell::new(false);

    let outcome = conn
        .send_any_pack(WhatSend::Data, FakeMode::Fake, Some(50), 50, 0, |_gate| {
            called.set(true);
            Ok(())
        })
        .unwrap();

    let (plain, head, tp) = decrypt(&conn, WhatSend::Data, 0, outcome.sent_len);
    let (start, end) = payload_range(&tp, &plain);

    assert!(!called.get());
    assert!(outcome.is_fake);
    assert_eq!(outcome.sent_len, tp.overhead_len());
    assert_eq!(start, end);
    assert!(head.is_fake());
    assert!(!head.need_trim());
    assert_eq!(get_counter(&plain, &tp, 1, 0).unwrap(), (0, PackType::Data));
}

#[test]
fn random_length_varies_useful_payload_without_padding() {
    let range = 50;
    let param = test_param(1400, None, Some(range));
    let mut conn = new_conn(&param);
    let data: Vec<u8> = (0..100).collect();
    let tp = param
        .sheme()
        .get_topol(0, PackTypeGroup::Data)
        .unwrap()
        .clone();
    let free = param.mtu() - tp.overhead_len();

    let mut rnd = conn.random_gener.clone().unwrap();
    let _ = rnd.gen_rand_u32();
    let rand_n = rnd.gen_rand_usize();
    let expected_len =
        crate::t5payload_len::calculate_varying_useful_len(data.len(), free, rand_n, range)
            .unwrap();
    assert!(expected_len > 0 && expected_len <= data.len());
    let mut callback_len = 0usize;

    let outcome = conn
        .send_any_pack(
            WhatSend::Data,
            FakeMode::Real,
            None,
            data.len(),
            0,
            |gate| {
                callback_len = gate.len();
                assert_eq!(gate.len(), expected_len);
                gate.copy_from_slice(&data[..expected_len]);
                Ok(())
            },
        )
        .unwrap();

    let (plain, head, tp) = decrypt(&conn, WhatSend::Data, 0, outcome.sent_len);
    let (start, end) = payload_range(&tp, &plain);
    let payload = &plain[start..end];

    assert_eq!(outcome.sent_kind, SendKind::Data);
    assert_eq!(callback_len, expected_len);
    assert_eq!(payload.len(), expected_len);
    assert_eq!(payload, &data[..expected_len]);
    assert!(!head.need_trim());
    assert!(!head.is_fake());
}

#[test]
fn forced_exact_length_bypasses_random_trimming() {
    let param = test_param(1400, None, Some(500));
    let mut conn = new_conn(&param);
    let data = [7u8; 20];

    let outcome = conn
        .send_any_pack(
            WhatSend::Data,
            FakeMode::Real,
            Some(data.len()),
            data.len(),
            0,
            |gate| {
                assert_eq!(gate.len(), data.len());
                gate.copy_from_slice(&data);
                Ok(())
            },
        )
        .unwrap();

    let (plain, head, tp) = decrypt(&conn, WhatSend::Data, 0, outcome.sent_len);
    let (start, end) = payload_range(&tp, &plain);

    assert_eq!(&plain[start..end], &data);
    assert!(!head.need_trim());
}

#[test]
fn shorter_packet_does_not_reuse_stale_buffer_bytes() {
    let param = test_param(1400, None, None);
    let first = [0xAAu8; 80];
    let second = [1u8, 2, 3, 4, 5];

    let mut dirty = new_conn(&param);
    dirty
        .send_any_pack(
            WhatSend::Data,
            FakeMode::Real,
            None,
            first.len(),
            0,
            |gate| {
                gate.copy_from_slice(&first);
                Ok(())
            },
        )
        .unwrap();
    let outcome = dirty
        .send_any_pack(
            WhatSend::Data,
            FakeMode::Real,
            None,
            second.len(),
            0,
            |gate| {
                gate.copy_from_slice(&second);
                Ok(())
            },
        )
        .unwrap();

    let mut clean = new_conn(&param);
    let clean_outcome = clean
        .send_any_pack(
            WhatSend::Data,
            FakeMode::Real,
            None,
            second.len(),
            0,
            |gate| {
                gate.copy_from_slice(&second);
                Ok(())
            },
        )
        .unwrap();

    assert_eq!(outcome.sent_len, clean_outcome.sent_len);
    assert_eq!(
        &dirty.non_alloc_buf[..outcome.sent_len],
        &clean.non_alloc_buf[..clean_outcome.sent_len]
    );
}

#[test]
fn forced_length_above_mtu_free_zone_is_rejected_without_callback() {
    let param = test_param(1400, None, None);
    let mut conn = new_conn(&param);
    let cp = conn.connect_param();
    let tp = cp
        .sheme()
        .get_topol(0, PackTypeGroup::Data)
        .unwrap()
        .clone();
    drop(cp);
    let free_zone = param.mtu() - tp.overhead_len();
    let called = Cell::new(false);

    let result = conn.send_any_pack(
        WhatSend::Data,
        FakeMode::Real,
        Some(free_zone + 1),
        1,
        0,
        |_gate| {
            called.set(true);
            Ok(())
        },
    );

    assert!(matches!(result, Err(WTypeErr::WorkTimeErr(_))));
    assert!(!called.get());
}

#[test]
fn kill_flag_is_propagated() {
    let param = test_param(1400, None, None);
    let mut conn = new_conn(&param);

    let outcome = conn
        .send_any_pack_with_flags(
            WhatSend::Data,
            FakeMode::Fake,
            PayloadLengthPolicy::Exact,
            0,
            0,
            true,
            false,
            |_gate| Ok(()),
        )
        .unwrap();
    let (_, head, _) = decrypt(&conn, WhatSend::Data, 0, outcome.sent_len);

    assert!(head.is_kill());
    assert!(!head.is_last_packet_before_close());
}

#[test]
fn fback_packet_uses_fback_counter_type() {
    let param = test_param(1400, None, None);
    let mut conn = new_conn(&param);
    let data = [9u8, 8, 7, 6];

    let outcome = conn
        .send_any_pack(
            WhatSend::Fback,
            FakeMode::Real,
            Some(data.len()),
            data.len(),
            1,
            |gate| {
                gate.copy_from_slice(&data);
                Ok(())
            },
        )
        .unwrap();

    let (plain, head, tp) = decrypt(&conn, WhatSend::Fback, 1, outcome.sent_len);
    let (start, end) = payload_range(&tp, &plain);

    assert_eq!(&plain[start..end], &data);
    assert!(!head.is_fake());
    assert_eq!(
        get_counter(&plain, &tp, 1, 0).unwrap(),
        (1, PackType::Fback)
    );
    assert_eq!(outcome.sent_kind, SendKind::Fback);
}

#[test]
fn file_callback_error_is_returned_and_packet_is_not_built() {
    let param = test_param(1400, None, None);
    let mut conn = new_conn(&param);

    let result = conn.send_any_pack(WhatSend::Data, FakeMode::Real, None, 4, 0, |_gate| {
        Err(PayloadErr::GateTooLong {
            requested: 4,
            available: 2,
        })
    });

    assert!(matches!(result, Err(WTypeErr::LenSizeErr(_))));
}

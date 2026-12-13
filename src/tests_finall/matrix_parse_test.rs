//! Public metadata parsing matrix.
//!
//! `get_all_pub_info_of_package` is a separate phase from `recv_data`. These
//! tests prove that malformed public headers fail there, that valid headers are
//! decoded exactly, and that a packet which parses successfully can still be
//! rejected later by authentication.

#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::as_conversions)]
#![allow(clippy::float_cmp)]
#![allow(clippy::indexing_slicing)]
#![allow(clippy::integer_division)]
#![allow(clippy::too_many_arguments)]
#![allow(clippy::unwrap_used)]

use std::borrow::Cow;

use crate::t0pology::{PackFields, PackTopology};
use crate::t1dumb_srct::{DumpCrcser, DumpEnc};
use crate::t1fields::{set_id_conn, set_id_sender_and_recv, set_len, set_tricky_byte};
use crate::t5connecta::build_head_byte;
use crate::t5pack_flds::{get_all_pub_info_of_package, init_all_pack_to_send};
use crate::t5recv::{PacketBytes, ParsedPacket};
use crate::w1types::{
    Crcser, EncWis, Identified, Ids, MyRole, PackScheme, PackType, Ttl, WTypeErr,
};

use super::matrix_support::{
    A_METAL_ID, B_METAL_ID, MATRIX_CONN_ID, OLD_KEY, SchemeSpec, matrix_connection,
    matrix_identity, matrix_one_topology, matrix_param, matrix_ttl, topology_for_packet,
};
use crate::tests::t5recv_helpers::{auth_error, fresh_fuck};

fn build_public_packet(
    topology: &PackTopology,
    ids: &Identified,
    counter: u64,
    ttl: Option<Ttl>,
    tricky_byte: Option<u8>,
    payload: &[u8],
) -> Vec<u8> {
    let mut bytes = vec![0u8; topology.overhead_len() + payload.len()];
    let start = topology.content_start_pos();
    bytes[start..start + payload.len()].copy_from_slice(payload);
    let mut fuck = fresh_fuck();
    let key = <DumpEnc as EncWis<crate::t1dumb_srct::DumpEndCrypt>>::new(&OLD_KEY, None)
        .expect("parse packet key must build");
    let mtu = bytes.len();
    init_all_pack_to_send(
        &mut bytes,
        topology,
        build_head_byte(false, false, false, false),
        &counter,
        PackType::Data,
        ids,
        tricky_byte,
        ttl.map(|ttl| (ttl, true)),
        &mtu,
        &key,
        &mut fuck,
    )
    .expect("public packet must build");
    bytes
}

fn parse_with_crc(
    bytes: &mut [u8],
    topology: &PackTopology,
    ttl: Option<(&Ttl, bool)>,
) -> Result<(Identified, usize, Option<u64>, Option<u8>), WTypeErr> {
    let seeds = crate::tests::harness_test::test_seeds();
    let mut crc = <DumpCrcser as Crcser>::new(seeds.crc.as_deref().unwrap())
        .expect("parse CRC generator must build");
    get_all_pub_info_of_package(A_METAL_ID, bytes, topology, Some(&mut crc), ttl)
        .map(|(identified, len, ttl, tricky, _pack)| (identified, len, ttl, tricky))
}

fn parse_without_crc(
    bytes: &mut [u8],
    topology: &PackTopology,
    ttl: Option<(&Ttl, bool)>,
) -> Result<(Identified, usize, Option<u64>, Option<u8>), WTypeErr> {
    get_all_pub_info_of_package::<DumpCrcser>(A_METAL_ID, bytes, topology, None, ttl)
        .map(|(identified, len, ttl, tricky, _pack)| (identified, len, ttl, tricky))
}

#[test]
fn public_parse_positive_round_trip_and_ttl_decrement() {
    let topology = matrix_one_topology();
    let ttl = matrix_ttl();
    let ids = matrix_identity(A_METAL_ID, B_METAL_ID, MyRole::Initiator, MATRIX_CONN_ID);
    let mut bytes = build_public_packet(
        &topology,
        &ids,
        0,
        Some(ttl),
        Some(7),
        b"public-parse-positive",
    );

    let (identified, len, parsed_ttl, tricky) =
        parse_with_crc(&mut bytes, &topology, Some((&ttl, true)))
            .expect("valid public header must parse");
    assert_eq!(len, bytes.len());
    assert_eq!(parsed_ttl, Some(19), "TTL must be decremented by edit=-1");
    assert_eq!(tricky, Some(7));
    assert_eq!(identified.my_metall_id, A_METAL_ID);
    assert_eq!(
        identified.my_s_r_id,
        Some(Ids {
            id_sender: A_METAL_ID,
            id_receiver: B_METAL_ID,
        })
    );
    assert_eq!(
        identified.id_conn,
        Some((MATRIX_CONN_ID, MyRole::Initiator))
    );
    let (ttl_start, ttl_end, _) = topology.ttl_slice().unwrap();
    assert_eq!(
        bytes[ttl_end - 1],
        19,
        "the parsed TTL must be written back to the wire field"
    );
    assert_eq!(bytes[ttl_start..ttl_end], [0, 0, 0, 19]);
}

#[test]
fn public_parse_crc_error_is_distinct_from_authentication() {
    let topology = matrix_one_topology();
    let ttl = matrix_ttl();
    let ids = matrix_identity(A_METAL_ID, B_METAL_ID, MyRole::Initiator, MATRIX_CONN_ID);
    let mut bytes = build_public_packet(&topology, &ids, 0, Some(ttl), Some(3), b"crc");

    let crc_position = topology.head_crc_slice().unwrap().0;
    bytes[crc_position] ^= 1;
    let error = parse_with_crc(&mut bytes, &topology, Some((&ttl, true)))
        .expect_err("a corrupted head CRC must fail at public parse");
    assert_eq!(
        error,
        WTypeErr::PackageDamaged("head crc is incorrect".to_string())
    );
}

#[test]
fn public_parse_ttl_matrix() {
    let topology = matrix_one_topology();
    let ttl = matrix_ttl();
    let ids = matrix_identity(A_METAL_ID, B_METAL_ID, MyRole::Initiator, MATRIX_CONN_ID);
    let (ttl_start, ttl_end, _) = topology.ttl_slice().unwrap();

    let mut zero = build_public_packet(&topology, &ids, 0, Some(ttl), Some(0), b"ttl-zero");
    zero[ttl_start..ttl_end].fill(0);
    let error = parse_without_crc(&mut zero, &topology, Some((&ttl, true)))
        .expect_err("TTL zero must be rejected");
    assert_eq!(error, WTypeErr::PackageDamaged("TTL pack is 0".to_string()));

    let mut too_large = build_public_packet(&topology, &ids, 0, Some(ttl), Some(0), b"ttl-large");
    too_large[ttl_start..ttl_end].fill(0);
    too_large[ttl_end - 1] = (ttl.max() + 1) as u8;
    let error = parse_without_crc(&mut too_large, &topology, Some((&ttl, true)))
        .expect_err("TTL above max must be rejected");
    assert_eq!(
        error,
        WTypeErr::PackageDamaged("TTL in pack largest of ttl.max()".to_string())
    );

    let mut missing = build_public_packet(&topology, &ids, 0, Some(ttl), Some(0), b"ttl-none");
    let error = parse_without_crc(&mut missing, &topology, None)
        .expect_err("a TTL field without a TTL policy must be a compile error");
    assert_eq!(
        error,
        WTypeErr::CompileFieldsErr("topology.ttl_slice().is_some() but ttl.is_none()".to_string())
    );
}

#[test]
fn public_parse_length_matrix() {
    let topology = PackTopology::new(
        5,
        &[PackFields::Len(4), PackFields::Counter(7)],
        true,
        false,
    )
    .expect("length topology must build");
    let ids = Identified {
        my_metall_id: A_METAL_ID,
        my_s_r_id: None,
        id_conn: None,
    };
    let mut bytes = build_public_packet(&topology, &ids, 0, None, None, b"length-ok");
    let (_, len, _, _) =
        parse_without_crc(&mut bytes, &topology, None).expect("valid length must parse");
    assert_eq!(len, bytes.len());

    let (start, end, _) = topology.len_slice().unwrap();
    bytes[start..end].fill(0xFF);
    let error = parse_without_crc(&mut bytes, &topology, None)
        .expect_err("a length larger than the packet must fail");
    assert_eq!(
        error,
        WTypeErr::PackageDamaged(
            "impossible state since here len_of_pack should indicate the length of the packet and should be checked before being used".to_string()
        )
    );
}

#[test]
fn public_parse_short_tricky_and_id_fields() {
    let tricky_topology = PackTopology::new(
        5,
        &[PackFields::Counter(7), PackFields::TrickyByte],
        true,
        false,
    )
    .expect("tricky topology must build");
    let mut short_tricky = vec![0u8; 7];
    let error = parse_without_crc(&mut short_tricky, &tricky_topology, None)
        .expect_err("short tricky field must fail");
    assert_eq!(
        error,
        WTypeErr::LenSizeErr("tricky_byte pack len so small".to_string())
    );

    let idconn_topology = PackTopology::new(
        5,
        &[PackFields::Counter(7), PackFields::IdConnect(6)],
        true,
        false,
    )
    .expect("idconn topology must build");
    let mut short_idconn = vec![0u8; 7];
    let error = parse_without_crc(&mut short_idconn, &idconn_topology, None)
        .expect_err("short idconn field must fail");
    assert_eq!(
        error,
        WTypeErr::LenSizeErr("pack len non correct".to_string())
    );

    let ids_topology = PackTopology::new(
        5,
        &[
            PackFields::Counter(7),
            PackFields::IdSender(6),
            PackFields::IdReceiver(6),
        ],
        true,
        false,
    )
    .expect("ids topology must build");
    let mut short_ids = vec![0u8; 7];
    let error = parse_without_crc(&mut short_ids, &ids_topology, None)
        .expect_err("short sender/receiver fields must fail");
    assert_eq!(
        error,
        WTypeErr::LenSizeErr("pack len non correct".to_string())
    );
}

#[test]
fn public_parse_group_selector_rejects_unpopulated_slot() {
    let scheme = SchemeSpec::group(255).build();
    let PackScheme::GroupPack(group) = &scheme else {
        panic!("expected group scheme");
    };
    let topology = group
        .get_from_u8(0, crate::w1types::PackTypeGroup::Any)
        .expect("slot zero must be populated");
    let ids = matrix_identity(A_METAL_ID, B_METAL_ID, MyRole::Initiator, MATRIX_CONN_ID);
    let mut bytes = build_public_packet(topology, &ids, 0, Some(matrix_ttl()), Some(0), b"group");
    let position = group.tricky_position().expect("group has tricky byte");
    bytes[position] = 255;
    let error = topology_for_packet(&scheme, &bytes)
        .expect_err("unpopulated selector slot must be rejected");
    assert!(error.contains("255"), "{error}");
}

#[test]
fn field_setters_cover_invalid_id_length_and_tricky_inputs() {
    let topology = matrix_one_topology();
    let ids = matrix_identity(A_METAL_ID, B_METAL_ID, MyRole::Initiator, MATRIX_CONN_ID);
    let mut bytes = build_public_packet(&topology, &ids, 0, Some(matrix_ttl()), Some(0), b"fields");

    let error = set_id_conn(&mut bytes, &topology, &u64::MAX, &MyRole::Initiator)
        .expect_err("oversized id_connect must fail");
    assert_eq!(
        error,
        WTypeErr::PackageDamaged(
            "id_conn > wutils::len_byte_maximal_capacity_cheak(x.2).0 >>1".to_string()
        )
    );

    let error = set_id_sender_and_recv(&mut bytes, &topology, &A_METAL_ID, &A_METAL_ID)
        .expect_err("equal sender and receiver ids must fail");
    assert_eq!(
        error,
        WTypeErr::WorkTimeErr("err id_recv ==  id_sender".to_string())
    );

    let no_tricky = PackTopology::new(5, &[PackFields::Counter(7)], true, false)
        .expect("no-tricky topology must build");
    let mut no_tricky_bytes = vec![0u8; no_tricky.overhead_len()];
    let error = set_tricky_byte(&mut no_tricky_bytes, &no_tricky, 1)
        .expect_err("tricky setter without field must fail");
    assert_eq!(
        error,
        WTypeErr::CompileFieldsErr("tricky_byte not in PackTopology".to_string())
    );

    let len_topology = PackTopology::new(
        5,
        &[PackFields::Len(4), PackFields::Counter(7)],
        true,
        false,
    )
    .expect("length topology must build");
    let mut too_long = vec![0u8; 100];
    let error = set_len(&mut too_long, &len_topology, &10).expect_err("packet above MTU must fail");
    assert_eq!(
        error,
        WTypeErr::LenSizeErr("pack len non correct".to_string())
    );
}

#[test]
fn valid_public_parse_can_still_fail_recv_authentication() {
    let topology = matrix_one_topology();
    let scheme = PackScheme::OnePack(topology.clone());
    let param = matrix_param(&scheme, false, 3, false);
    let mut conn = matrix_connection(&param, MyRole::Initiator, A_METAL_ID, B_METAL_ID);
    let ids = matrix_identity(A_METAL_ID, B_METAL_ID, MyRole::Initiator, MATRIX_CONN_ID);
    let ttl = matrix_ttl();
    let mut bytes = build_public_packet(&topology, &ids, 0, Some(ttl), Some(0), b"auth-after");

    let (identified, len, ttl_value, tricky_byte) =
        parse_with_crc(&mut bytes, &topology, Some((&ttl, true)))
            .expect("public parse must succeed before tag corruption");
    let last = bytes.len() - 1;
    bytes[last] ^= 1;

    let parsed = ParsedPacket {
        pack: PacketBytes::PackRef(&mut bytes),
        topology: Cow::Owned(topology),
        identified,
        len,
        ttl: ttl_value,
        tricky_byte,
        current_time: 10.0,
    };
    let error = conn
        .recv_data(parsed)
        .expect_err("tag corruption must fail at authentication");
    assert_eq!(error, auth_error());
}

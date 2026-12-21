use crate::t0grouper::GroupTopology;
use crate::t0pology::{PackFields, PackTopology};
use crate::t1dumb_srct::DumpCrcser;
use crate::t1fields::{set_get_head_crc, set_tricky_byte, set_ttl};
use crate::t5pack_flds::parse_packet_with_scheme;
use crate::w1types::{Crcser, PackScheme, PackTypeGroup, Ttl, WTypeErr};

fn topology_fields(
    variant: usize,
    with_tricky: bool,
    with_crc: bool,
    with_ttl: bool,
) -> Vec<PackFields> {
    let mut fields = Vec::new();
    if with_tricky {
        fields.push(PackFields::TrickyByte);
    }
    if variant == 0 {
        fields.push(PackFields::Counter(4));
        fields.push(PackFields::UserField(4));
    } else {
        fields.push(PackFields::UserField(4));
        fields.push(PackFields::Counter(4));
    }
    if with_crc {
        fields.push(PackFields::HeadCRC(4));
    }
    if with_ttl {
        fields.push(PackFields::TTL(4));
    }
    fields
}

fn one_pack_scheme(with_tricky: bool, with_crc: bool, with_ttl: bool) -> PackScheme {
    let fields = topology_fields(0, with_tricky, with_crc, with_ttl);
    PackScheme::OnePack(
        PackTopology::new(5, &fields, true, false).expect("one-pack test topology must build"),
    )
}

fn group_scheme(keys: &[u8], with_tricky: bool, with_crc: bool, with_ttl: bool) -> PackScheme {
    let input: Vec<_> = keys
        .iter()
        .enumerate()
        .map(|(variant, key)| {
            (
                topology_fields(variant, with_tricky, with_crc, with_ttl).into_boxed_slice(),
                PackTypeGroup::Any,
                *key,
            )
        })
        .collect();
    PackScheme::GroupPack(
        GroupTopology::new(&input, 5, true, false).expect("group test topology must build"),
    )
}

fn build_packet(topology: &PackTopology, tricky: u8, ttl: Option<&Ttl>) -> Vec<u8> {
    let mut bytes = vec![0u8; topology.overhead_len().saturating_add(32)];
    if topology.tricky_byte().is_some() {
        set_tricky_byte(&mut bytes, topology, tricky).expect("tricky byte must fit");
    }
    if let Some(ttl) = ttl {
        set_ttl(&mut bytes, topology, ttl, true).expect("TTL must fit");
    }
    if topology.head_crc_slice().is_some() {
        let mut crc = DumpCrcser::new(&[0]).expect("test CRC must build");
        set_get_head_crc(true, &mut bytes, topology, |data, out| {
            crc.gen_crc(data, out)
        })
        .expect("head CRC must build");
    }
    bytes
}

#[test]
fn one_pack_scheme_parses_public_fields_matrix() {
    let ttl = Ttl::new(100, -1, 20, false).expect("test TTL must build");
    for with_tricky in [false, true] {
        for with_crc in [false, true] {
            for with_ttl in [false, true] {
                for tricky in [0u8, 1, 255] {
                    for metal_id in [0u64, 42] {
                        let scheme = one_pack_scheme(with_tricky, with_crc, with_ttl);
                        let PackScheme::OnePack(topology) = &scheme else {
                            panic!("expected one-pack scheme");
                        };
                        let mut bytes = build_packet(topology, tricky, with_ttl.then_some(&ttl));
                        let expected_len = bytes.len();
                        let mut crc = DumpCrcser::new(&[0]).expect("test CRC must build");
                        let crc_arg = with_crc.then_some(&mut crc);
                        let parsed = parse_packet_with_scheme(
                            metal_id,
                            &mut bytes,
                            &scheme,
                            crc_arg,
                            with_ttl.then_some((&ttl, true)),
                            12.5,
                        )
                        .expect("valid one-pack packet must parse");

                        assert_eq!(parsed.identified.my_metall_id, metal_id);
                        assert_eq!(parsed.len, expected_len);
                        assert_eq!(parsed.pack.as_slice().len(), expected_len);
                        assert_eq!(parsed.current_time, 12.5);
                        assert_eq!(parsed.topology.as_ref(), topology);
                        assert_eq!(parsed.tricky_byte, with_tricky.then_some(tricky));
                        assert_eq!(parsed.ttl, with_ttl.then_some(19));
                    }
                }
            }
        }
    }
}

#[test]
fn group_scheme_selects_topology_matrix() {
    let ttl = Ttl::new(100, -1, 20, false).expect("test TTL must build");
    for with_crc in [false, true] {
        for with_ttl in [false, true] {
            for tricky in [0u8, 2] {
                let scheme = group_scheme(&[0, 2], true, with_crc, with_ttl);
                let PackScheme::GroupPack(group) = &scheme else {
                    panic!("expected group scheme");
                };
                let topology = group
                    .get_from_u8(tricky, PackTypeGroup::Any)
                    .expect("tricky byte must select a populated topology");
                let mut bytes = build_packet(topology, tricky, with_ttl.then_some(&ttl));
                let mut crc = DumpCrcser::new(&[0]).expect("test CRC must build");
                let crc_arg = with_crc.then_some(&mut crc);
                let parsed = parse_packet_with_scheme(
                    7,
                    &mut bytes,
                    &scheme,
                    crc_arg,
                    with_ttl.then_some((&ttl, true)),
                    1.0,
                )
                .expect("valid group packet must parse");

                assert_eq!(parsed.topology.as_ref(), topology);
                assert_eq!(parsed.tricky_byte, Some(tricky));
                assert_eq!(parsed.ttl, with_ttl.then_some(19));
            }
        }
    }
}

#[test]
fn single_variant_group_without_tricky_uses_its_topology() {
    let scheme = group_scheme(&[0], false, false, false);
    let PackScheme::GroupPack(group) = &scheme else {
        panic!("expected group scheme");
    };
    let topology = group
        .get_from_u8(0, PackTypeGroup::Any)
        .expect("single variant must exist");
    let mut bytes = build_packet(topology, 0, None);
    let parsed =
        parse_packet_with_scheme(3, &mut bytes, &scheme, None::<&mut DumpCrcser>, None, 0.0)
            .expect("single-variant group packet must parse");

    assert_eq!(parsed.topology.as_ref(), topology);
    assert_eq!(parsed.tricky_byte, None);
}

#[test]
fn scheme_selector_rejects_short_and_unpopulated_packets() {
    let scheme = group_scheme(&[0, 2], true, false, false);
    let mut empty = Vec::new();
    let short_error =
        parse_packet_with_scheme(1, &mut empty, &scheme, None::<&mut DumpCrcser>, None, 0.0)
            .expect_err("empty packet must fail before topology selection");
    assert!(matches!(short_error, WTypeErr::PackageDamaged(_)));

    let PackScheme::GroupPack(group) = &scheme else {
        panic!("expected group scheme");
    };
    let topology = group
        .get_from_u8(0, PackTypeGroup::Any)
        .expect("slot zero must exist");
    let mut bytes = build_packet(topology, 1, None);
    let selector_error =
        parse_packet_with_scheme(1, &mut bytes, &scheme, None::<&mut DumpCrcser>, None, 0.0)
            .expect_err("unpopulated selector slot must fail");
    let WTypeErr::PackageDamaged(message) = selector_error else {
        panic!("unpopulated slot must report PackageDamaged");
    };
    assert!(message.contains("selects no topology"), "{message}");
}

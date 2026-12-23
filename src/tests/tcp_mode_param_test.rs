//! Strict network-wide `WsConnectParam::tcp_mode` length-field validation.

#![allow(clippy::as_conversions)]
#![allow(clippy::indexing_slicing)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::float_cmp)]

use crate::t0config::parse_connection_config;
use crate::t0grouper::GroupTopology;
use crate::t0parsel::{Codec, Field, Value};
use crate::t0pology::{PackFields, PackTopology};
use crate::t4param::{
    WsConnectParam, base_builder_pub_with_scheme, get_max_len_ctr_len_ttl_len_opt,
};
use crate::w1types::{PackScheme, PackTypeGroup};

const TCP_MODE_ERROR: &str = "tcp_mode = true requires every topology variant to contain a \
    Len field; mixed or missing Len fields are rejected because packets in variants without \
    Len cannot be delimited in a TCP/stream transport. Add a Len field to every topology \
    variant or set tcp_mode(false) to accept this scheme.";

fn make_topo(fields: &[PackFields]) -> PackTopology {
    PackTopology::new(16, fields, true, false).unwrap()
}

fn make_group(variants: &[(Vec<PackFields>, PackTypeGroup, u8)]) -> GroupTopology {
    let input: Vec<_> = variants
        .iter()
        .map(|(fields, pack_type, key)| (fields.clone().into_boxed_slice(), *pack_type, *key))
        .collect();
    GroupTopology::new(&input, 16, true, false).unwrap()
}

fn one_scheme(include_len: bool) -> PackScheme {
    let mut fields = vec![PackFields::Counter(2)];
    if include_len {
        fields.push(PackFields::Len(2));
    }
    PackScheme::OnePack(make_topo(&fields))
}

fn group_scheme(len_flags: &[bool]) -> PackScheme {
    let variants: Vec<_> = len_flags
        .iter()
        .enumerate()
        .map(|(index, include_len)| {
            let mut fields = vec![PackFields::TrickyByte, PackFields::Counter(2)];
            if *include_len {
                fields.push(PackFields::Len(2));
            }
            (fields, PackTypeGroup::Any, u8::try_from(index).unwrap())
        })
        .collect();
    PackScheme::GroupPack(make_group(&variants))
}

fn scheme_cases() -> Vec<(&'static str, PackScheme, Option<(bool, usize)>)> {
    vec![
        ("one_with_len", one_scheme(true), Some((true, 2))),
        ("one_without_len", one_scheme(false), None),
        (
            "group_all_len",
            group_scheme(&[true, true]),
            Some((true, 2)),
        ),
        ("group_no_len", group_scheme(&[false, false]), None),
        (
            "group_mixed_len_10",
            group_scheme(&[true, false]),
            Some((false, 2)),
        ),
        (
            "group_mixed_len_01",
            group_scheme(&[false, true]),
            Some((false, 2)),
        ),
    ]
}

fn direct_new(scheme: PackScheme, tcp_mode: bool) -> Result<WsConnectParam, String> {
    WsConnectParam::new(
        scheme, 1400, false, 100, 20, 60, 3, 100.0, 10.0, 50.0, 0.5, 0.0, 0.0, None, None, None,
        None, false, false, tcp_mode,
    )
}

#[test]
fn pack_scheme_all_have_len_and_needy_param_matrix() {
    for (name, scheme, expected) in scheme_cases() {
        assert_eq!(scheme.all_have_len_field(), expected, "{name}");
        let needy = get_max_len_ctr_len_ttl_len_opt(scheme.clone()).unwrap();
        assert_eq!(
            needy.all_have_len,
            matches!(expected, Some((true, _))),
            "{name}"
        );
    }
}

#[test]
fn tcp_mode_matrix_builder_and_direct_new_parity() {
    for (name, scheme, expected_len) in scheme_cases() {
        let all_have_len = matches!(expected_len, Some((true, _)));
        for tcp_mode in [false, true] {
            let expect_ok = !tcp_mode || all_have_len;
            let builder_result = base_builder_pub_with_scheme(scheme.clone())
                .tcp_mode(tcp_mode)
                .build();
            let direct_result = direct_new(scheme.clone(), tcp_mode);

            assert_eq!(
                builder_result.is_ok(),
                expect_ok,
                "{name} tcp_mode={tcp_mode} builder outcome"
            );
            assert_eq!(
                direct_result.is_ok(),
                expect_ok,
                "{name} tcp_mode={tcp_mode} direct new outcome"
            );

            if expect_ok {
                let builder_param = builder_result.unwrap();
                let direct_param = direct_result.unwrap();
                assert_eq!(builder_param, direct_param, "{name} parity");
                assert_eq!(builder_param.tcp_mode(), tcp_mode, "{name} getter");
            } else {
                assert_eq!(
                    builder_result.unwrap_err(),
                    TCP_MODE_ERROR,
                    "{name} builder error"
                );
                assert_eq!(
                    direct_result.unwrap_err(),
                    TCP_MODE_ERROR,
                    "{name} direct error"
                );
            }
        }
    }
}

#[test]
fn tcp_mode_defaults_to_false_and_preserves_missing_or_mixed_len() {
    for (name, scheme, expected_len) in scheme_cases() {
        if matches!(expected_len, Some((true, _))) {
            continue;
        }
        let param = base_builder_pub_with_scheme(scheme).build().unwrap();
        assert!(!param.tcp_mode(), "{name}");
        assert_eq!(
            param.sheme().all_have_len_field(),
            expected_len,
            "{name} scheme"
        );
    }
}

#[derive(Clone, Copy)]
enum SchemeInput {
    One(&'static str),
    Group(&'static [&'static str]),
}

struct ConfigCase {
    name: &'static str,
    scheme: SchemeInput,
    scheme_tcp_mode: bool,
    param_tcp_mode: Option<bool>,
}

fn config_case(
    name: &'static str,
    scheme: SchemeInput,
    scheme_tcp_mode: bool,
    param_tcp_mode: Option<bool>,
) -> ConfigCase {
    ConfigCase {
        name,
        scheme,
        scheme_tcp_mode,
        param_tcp_mode,
    }
}

fn config_success_cases() -> Vec<ConfigCase> {
    let both_len =
        SchemeInput::Group(&["TrickyByte,Counter:2,Len:2", "TrickyByte,Counter:2,Len:2"]);
    let both_no_len = SchemeInput::Group(&["TrickyByte,Counter:2", "TrickyByte,Counter:2"]);
    let mixed_len = SchemeInput::Group(&["TrickyByte,Counter:2,Len:2", "TrickyByte,Counter:2"]);
    let one_len = SchemeInput::One("Counter:2,Len:2");
    let one_no_len = SchemeInput::One("Counter:2");
    vec![
        config_case("one_len_default_param", one_len, false, None),
        config_case("one_len_param_false", one_len, false, Some(false)),
        config_case("one_len_param_true_independent", one_len, false, Some(true)),
        config_case(
            "one_len_scheme_true_param_false",
            one_len,
            true,
            Some(false),
        ),
        config_case("one_len_scheme_true_param_true", one_len, true, Some(true)),
        config_case("one_no_len_param_false", one_no_len, false, Some(false)),
        config_case("one_no_len_default_param", one_no_len, false, None),
        config_case("group_all_len_param_true", both_len, false, Some(true)),
        config_case(
            "group_all_len_scheme_true_param_true",
            both_len,
            true,
            Some(true),
        ),
        config_case("group_no_len_param_false", both_no_len, false, Some(false)),
        config_case("group_no_len_default_param", both_no_len, false, None),
        config_case("group_mixed_len_param_false", mixed_len, false, Some(false)),
    ]
}

fn config_failure_cases() -> Vec<ConfigCase> {
    let mixed_len = SchemeInput::Group(&["TrickyByte,Counter:2,Len:2", "TrickyByte,Counter:2"]);
    let mixed_len_reversed =
        SchemeInput::Group(&["TrickyByte,Counter:2", "TrickyByte,Counter:2,Len:2"]);
    vec![
        config_case(
            "one_no_len_param_true",
            SchemeInput::One("Counter:2"),
            false,
            Some(true),
        ),
        config_case(
            "group_no_len_param_true",
            SchemeInput::Group(&["TrickyByte,Counter:2", "TrickyByte,Counter:2"]),
            false,
            Some(true),
        ),
        config_case(
            "group_mixed_len_10_param_true",
            mixed_len,
            false,
            Some(true),
        ),
        config_case(
            "group_mixed_len_01_param_true",
            mixed_len_reversed,
            false,
            Some(true),
        ),
    ]
}

fn field(name: &str, value: Value) -> Field {
    Field {
        name: name.to_string(),
        value,
    }
}

fn ss(name: &str, value: &str) -> Field {
    field(name, Value::String(value.to_string()))
}

fn uu(name: &str, value: u64) -> Field {
    field(name, Value::Unsigned(value))
}

fn bb(name: &str, value: &[u8]) -> Field {
    field(name, Value::Bytes(value.to_vec().into_boxed_slice()))
}

fn b(name: &str, value: u8) -> Field {
    field(name, Value::Byte(value))
}

fn t(name: &str, value: bool) -> Field {
    field(name, Value::Bool(value))
}

fn config_fields(case: &ConfigCase) -> Vec<Field> {
    let mut fields = match case.scheme {
        SchemeInput::One(spec) => vec![
            ss("scheme.mode", "one"),
            uu("scheme.tag_len", 16),
            t("scheme.data_save", true),
            t("scheme.tcp_mode", case.scheme_tcp_mode),
            ss("scheme.one.fields", spec),
        ],
        SchemeInput::Group(variants) => {
            let mut fields = vec![
                ss("scheme.mode", "group"),
                uu("scheme.tag_len", 16),
                t("scheme.data_save", true),
                t("scheme.tcp_mode", case.scheme_tcp_mode),
                uu("scheme.group.count", u64::try_from(variants.len()).unwrap()),
            ];
            for (index, spec) in variants.iter().enumerate() {
                fields.push(b(
                    &format!("scheme.group.{index}.key"),
                    u8::try_from(index).unwrap(),
                ));
                fields.push(ss(&format!("scheme.group.{index}.type"), "any"));
                fields.push(ss(&format!("scheme.group.{index}.fields"), spec));
            }
            fields
        },
    };
    fields.extend([
        uu("param.maximum_length_udp_queue_packages", 100),
        uu("param.maximum_length_fback_queue_packages", 20),
        uu("param.maximum_length_queue_unconfirmed_packages", 60),
        uu("param.max_num_attempts_resend_package", 3),
        bb("connection.default_enc_key", &[1, 2, 3]),
        bb("seeds.handmaker", &[4, 5, 6]),
    ]);
    if let Some(value) = case.param_tcp_mode {
        fields.push(t("param.tcp_mode", value));
    }
    fields
}

fn config_wire(case: &ConfigCase) -> String {
    Codec::serialize(&config_fields(case)).unwrap()
}

fn exported_tcp_mode(config: &crate::t0config::ConnectionConfig) -> Value {
    let exported = config.to_wis().unwrap();
    Codec::parse(&exported)
        .unwrap()
        .into_iter()
        .find(|item| item.name == "param.tcp_mode")
        .unwrap()
        .value
}

#[test]
fn tcp_mode_config_matrix_parses_serializes_and_roundtrips() {
    for case in config_success_cases() {
        let expected_tcp_mode = case.param_tcp_mode.unwrap_or(false);
        let config = parse_connection_config(&config_wire(&case)).unwrap();
        assert_eq!(
            config.connect_param.tcp_mode(),
            expected_tcp_mode,
            "{}",
            case.name
        );
        assert_eq!(
            config.scheme_layout.tcp_mode, case.scheme_tcp_mode,
            "{}",
            case.name
        );
        assert_eq!(
            exported_tcp_mode(&config),
            Value::Bool(expected_tcp_mode),
            "{}",
            case.name
        );

        let exported = config.to_wis().unwrap();
        let imported = parse_connection_config(&exported).unwrap();
        assert_eq!(config, imported, "{}", case.name);
        assert_eq!(exported, imported.to_wis().unwrap(), "{}", case.name);
    }
}

#[test]
fn tcp_mode_config_matrix_rejects_missing_or_mixed_len() {
    for case in config_failure_cases() {
        assert_eq!(
            parse_connection_config(&config_wire(&case)).unwrap_err(),
            TCP_MODE_ERROR,
            "{}",
            case.name
        );
    }
}

use crate::t0config::*;
use crate::t0parsel::*;
use crate::t0pology::PackFields;
use crate::w1types::{PackScheme, PackTypeGroup};

mod tests {
    #![allow(clippy::indexing_slicing)]
    #![allow(clippy::unwrap_used)]
    #![allow(clippy::float_cmp)]
    use std::collections::BTreeMap;

    use super::*;

    const KEY: &[u8] = &[0x10, 0x20, 0x30, 0x40];
    const HANDMAKER: &[u8] = &[0xaa, 0xbb, 0xcc, 0xdd];
    const BASE_FIELDS: &str = "Counter:7,TrickyByte,HeadCRC:4,Len:2,UserField:3";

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

    fn b(name: &str, value: u8) -> Field {
        field(name, Value::Byte(value))
    }

    fn t(name: &str, value: bool) -> Field {
        field(name, Value::Bool(value))
    }

    fn bb(name: &str, value: &[u8]) -> Field {
        field(name, Value::Bytes(value.to_vec().into_boxed_slice()))
    }

    fn wire(fields: Vec<Field>) -> String {
        Codec::serialize(&fields).unwrap()
    }

    fn codec_fields(text: &str) -> BTreeMap<String, Value> {
        Codec::parse(text)
            .unwrap()
            .into_iter()
            .map(|item| (item.name, item.value))
            .collect()
    }

    fn assert_string_field(values: &BTreeMap<String, Value>, name: &str, expected: &str) {
        assert_eq!(
            values.get(name),
            Some(&Value::String(expected.to_string())),
            "string field {name}"
        );
    }

    fn assert_unsigned_field(values: &BTreeMap<String, Value>, name: &str, expected: u64) {
        assert_eq!(
            values.get(name),
            Some(&Value::Unsigned(expected)),
            "unsigned field {name}"
        );
    }

    fn fields_as_spec(fields: &[PackFields]) -> String {
        fields
            .iter()
            .map(|item| match item {
                PackFields::TrickyByte => "TrickyByte".to_string(),
                PackFields::Counter(length) => format!("Counter:{length}"),
                PackFields::IdSender(length) => format!("IdSender:{length}"),
                PackFields::IdReceiver(length) => format!("IdReceiver:{length}"),
                PackFields::IdConnect(length) => format!("IdConnect:{length}"),
                PackFields::Len(length) => format!("Len:{length}"),
                PackFields::HeadCRC(length) => format!("HeadCRC:{length}"),
                PackFields::TTL(length) => format!("TTL:{length}"),
                PackFields::Nonce(length) => format!("Nonce:{length}"),
                PackFields::UserField(length) => format!("UserField:{length}"),
            })
            .collect::<Vec<_>>()
            .join(",")
    }

    fn assert_parse_error_contains(input: &str, expected: &str) {
        let error = parse_connection_config(input).unwrap_err();
        assert!(
            error.contains(expected),
            "expected parse error to contain {expected:?}, got {error:?}"
        );
    }

    fn replace_field(fields: &mut Vec<Field>, replacement: Field) {
        fields.retain(|item| item.name != replacement.name);
        fields.push(replacement);
    }

    fn one_fields_with_overrides(overrides: Vec<Field>) -> Vec<Field> {
        let mut fields = one_fields(BASE_FIELDS, 16, true, true);
        for replacement in overrides {
            replace_field(&mut fields, replacement);
        }
        fields
    }

    fn common_required_fields() -> Vec<Field> {
        vec![
            uu("param.maximum_length_udp_queue_packages", 100),
            uu("param.maximum_length_fback_queue_packages", 20),
            uu("param.maximum_length_queue_unconfirmed_packages", 60),
            uu("param.max_num_attempts_resend_package", 3),
            bb("connection.default_enc_key", KEY),
            bb("seeds.handmaker", HANDMAKER),
        ]
    }

    fn one_fields(fields_spec: &str, tag_len: u64, data_save: bool, tcp_mode: bool) -> Vec<Field> {
        let mut fields = vec![
            ss("scheme.mode", "one"),
            uu("scheme.tag_len", tag_len),
            t("scheme.data_save", data_save),
            t("scheme.tcp_mode", tcp_mode),
            ss("scheme.one.fields", fields_spec),
        ];
        fields.extend(common_required_fields());
        fields
    }

    fn one_wire(fields_spec: &str, tag_len: u64, data_save: bool, tcp_mode: bool) -> String {
        wire(one_fields(fields_spec, tag_len, data_save, tcp_mode))
    }

    fn pack_type_name(pack_type: PackTypeGroup) -> &'static str {
        match pack_type {
            PackTypeGroup::Data => "data",
            PackTypeGroup::Fback => "fback",
            PackTypeGroup::Any => "any",
        }
    }

    fn group_wire(
        variants: &[(u8, PackTypeGroup, String)],
        tag_len: u64,
        data_save: bool,
        tcp_mode: bool,
    ) -> String {
        let mut fields = vec![
            ss("scheme.mode", "group"),
            uu("scheme.tag_len", tag_len),
            t("scheme.data_save", data_save),
            t("scheme.tcp_mode", tcp_mode),
            uu("scheme.group.count", u64::try_from(variants.len()).unwrap()),
        ];
        for (index, (key, pack_type, fields_spec)) in variants.iter().enumerate() {
            fields.push(b(&format!("scheme.group.{index}.key"), *key));
            fields.push(ss(
                &format!("scheme.group.{index}.type"),
                pack_type_name(*pack_type),
            ));
            fields.push(ss(&format!("scheme.group.{index}.fields"), fields_spec));
        }
        fields.extend(common_required_fields());
        wire(fields)
    }

    fn permutations(items: &[String]) -> Vec<Vec<String>> {
        fn recurse(
            items: &[String],
            used: &mut [bool],
            current: &mut Vec<String>,
            result: &mut Vec<Vec<String>>,
        ) {
            if current.len() == items.len() {
                result.push(current.clone());
                return;
            }
            for index in 0..items.len() {
                if !used[index] {
                    used[index] = true;
                    current.push(items[index].clone());
                    recurse(items, used, current, result);
                    current.pop();
                    used[index] = false;
                }
            }
        }

        let mut result = Vec::new();
        let mut used = vec![false; items.len()];
        let mut current = Vec::new();
        recurse(items, &mut used, &mut current, &mut result);
        result
    }

    fn suffix_permutations() -> Vec<Vec<String>> {
        let suffix = vec![
            "HeadCRC:4".to_string(),
            "Len:2".to_string(),
            "UserField:3".to_string(),
            "Nonce:4".to_string(),
            "IdConnect:2".to_string(),
            "IdSender:4".to_string(),
            "IdReceiver:4".to_string(),
        ];
        permutations(&suffix)
    }

    fn fields_spec_from_permutation(permutation: &[String]) -> String {
        format!("Counter:7,TrickyByte,{}", permutation.join(","))
    }

    #[test]
    fn minimal_one_config_uses_documented_defaults() {
        let input = one_wire(BASE_FIELDS, 16, true, true);
        let config = parse_connection_config(&input).unwrap();

        assert_eq!(config.connect_param.mtu(), 1400);
        assert!(!config.connect_param.instant_feedback_on_packet_loss());
        assert_eq!(config.connect_param.max_ms_latency(), 500.0);
        assert_eq!(config.connect_param.min_ms_latency(), 2.0);
        assert_eq!(config.connect_param.start_ms_latency(), 50.0);
        assert_eq!(config.connect_param.latency_increase_coefficient(), 0.2);
        assert_eq!(config.connect_param.sleep_time_fback(), 20.0);
        assert_eq!(config.connect_param.rto_noise_filtering(), 0.0);
        assert_eq!(
            config.connect_param.maximum_length_udp_queue_packages(),
            100
        );
        assert_eq!(
            config.connect_param.maximum_length_fback_queue_packages(),
            20
        );
        assert_eq!(
            config
                .connect_param
                .maximum_length_queue_unconfirmed_packages(),
            60
        );
        assert_eq!(config.connect_param.max_num_attempts_resend_package(), 3);
        assert_eq!(config.connect_param.max_len_file(), Some(10 * 1024 * 1024));
        assert!(
            !config
                .connect_param
                .intermediate_questionable_packages_queue()
        );
        assert!(!config.connect_param.safe_mesh());
        assert!(!config.connect_param.tcp_mode());
        assert_eq!(config.connect_param.percent_fake_any_packets(), None);
        assert_eq!(config.connect_param.length_trimming_range(), None);
        assert_eq!(config.connect_param.ttl_max_start_cost(), None);
        assert_eq!(config.percent_fake_any_packets, None);
        assert_eq!(config.default_enc_key.as_ref(), KEY);
        assert_eq!(config.seeds.handmaker.as_ref(), HANDMAKER);
        assert_eq!(config.seeds.nonce, None);
        assert_eq!(config.seeds.random, None);
        assert_eq!(config.seeds.user_field, None);
        assert_eq!(config.seeds.crc, None);
        assert_eq!(config.seeds.tricky, None);

        assert_eq!(config.scheme_layout.tag_len, 16);
        assert!(config.scheme_layout.data_save);
        assert!(config.scheme_layout.tcp_mode);
        match &config.scheme_layout.mode {
            SchemeLayoutMode::One { fields } => {
                assert_eq!(fields_as_spec(fields), BASE_FIELDS);
            },
            SchemeLayoutMode::Group { .. } => panic!("expected one topology"),
        }

        match config.connect_param.sheme() {
            PackScheme::OnePack(topology) => {
                assert_eq!(topology.tag_len(), 16);
                assert_eq!(topology.counter_slice().map(|item| item.2), Some(7));
                assert_eq!(topology.head_crc_slice().map(|item| item.2), Some(4));
                assert_eq!(topology.len_slice().map(|item| item.2), Some(2));
                assert!(topology.trash_content_slice().is_some());
                assert!(topology.tricky_byte().is_some());
            },
            PackScheme::GroupPack(_) => panic!("expected OnePack"),
        }
    }

    #[test]
    fn matrix_one_topologies_import_export_and_fields() {
        let permutations = suffix_permutations();
        assert_eq!(permutations.len(), 5040);
        for tag_len in [1u64, 4, 16, 32] {
            for data_save in [true, false] {
                for tcp_mode in [true, false] {
                    if !data_save && tcp_mode {
                        continue;
                    }
                    let selected = if tag_len == 16 && data_save && tcp_mode {
                        permutations.as_slice()
                    } else {
                        &permutations[..5]
                    };
                    for permutation in selected {
                        let fields_spec = fields_spec_from_permutation(permutation);
                        let input = one_wire(&fields_spec, tag_len, data_save, tcp_mode);
                        let config = parse_connection_config(&input).unwrap();

                        assert_eq!(
                            config.scheme_layout.tag_len,
                            usize::try_from(tag_len).unwrap()
                        );
                        assert_eq!(config.scheme_layout.data_save, data_save);
                        assert_eq!(config.scheme_layout.tcp_mode, tcp_mode);
                        match &config.scheme_layout.mode {
                            SchemeLayoutMode::One { fields } => {
                                assert_eq!(fields_as_spec(fields), fields_spec);
                            },
                            SchemeLayoutMode::Group { .. } => panic!("expected one topology"),
                        }

                        let exported = config.to_wis().unwrap();
                        let imported = parse_connection_config(&exported).unwrap();
                        assert_eq!(config, imported);
                        assert_eq!(exported, imported.to_wis().unwrap());
                    }
                }
            }
        }
    }

    #[test]
    fn matrix_group_topologies_up_to_255_variants_roundtrip() {
        let permutations = suffix_permutations();
        assert_eq!(permutations.len(), 5040);
        for count in [1usize, 2, 3, 7, 31, 255] {
            for tag_len in [1u64, 16, 32] {
                for data_save in [true, false] {
                    for tcp_mode in [true, false] {
                        if !data_save && tcp_mode {
                            continue;
                        }
                        let mut variants = Vec::with_capacity(count);
                        let mut expected_types = Vec::with_capacity(count);
                        for index in 0..count {
                            let permutation = permutations
                                .get(index.checked_rem(permutations.len()).unwrap())
                                .unwrap();
                            let pack_type = match index.checked_rem(3).unwrap() {
                                0 => PackTypeGroup::Any,
                                1 => PackTypeGroup::Data,
                                _ => PackTypeGroup::Fback,
                            };
                            expected_types.push(pack_type);
                            variants.push((
                                u8::try_from(index).unwrap(),
                                pack_type,
                                fields_spec_from_permutation(permutation),
                            ));
                        }

                        let input = group_wire(&variants, tag_len, data_save, tcp_mode);
                        let config = parse_connection_config(&input).unwrap();
                        match &config.scheme_layout.mode {
                            SchemeLayoutMode::Group {
                                variants: layout_variants,
                            } => {
                                assert_eq!(layout_variants.len(), count);
                                for (index, variant) in layout_variants.iter().enumerate() {
                                    assert_eq!(variant.key, u8::try_from(index).unwrap());
                                    assert_eq!(variant.pack_type, expected_types[index]);
                                    assert_eq!(
                                        fields_as_spec(&variant.fields),
                                        fields_spec_from_permutation(
                                            permutations
                                                .get(index.checked_rem(permutations.len()).unwrap())
                                                .unwrap()
                                        )
                                    );
                                }
                            },
                            SchemeLayoutMode::One { .. } => panic!("expected group topology"),
                        }

                        match config.connect_param.sheme() {
                            PackScheme::GroupPack(group) => {
                                assert_eq!(group.how_elems_in_me(), count);
                                if count > 1 {
                                    assert_eq!(group.tricky_position(), Some(7));
                                } else {
                                    assert_eq!(group.tricky_position(), None);
                                }
                                for (index, pack_type) in expected_types.iter().copied().enumerate()
                                {
                                    let key = u8::try_from(index).unwrap();
                                    assert!(
                                        group.get_from_u8(key, PackTypeGroup::Any).is_some(),
                                        "missing group variant for key {key}"
                                    );
                                    assert_eq!(
                                        group.get_from_u8(key, PackTypeGroup::Data).is_some(),
                                        matches!(
                                            pack_type,
                                            PackTypeGroup::Data | PackTypeGroup::Any
                                        ),
                                        "data filter mismatch for key {key}"
                                    );
                                    assert_eq!(
                                        group.get_from_u8(key, PackTypeGroup::Fback).is_some(),
                                        matches!(
                                            pack_type,
                                            PackTypeGroup::Fback | PackTypeGroup::Any
                                        ),
                                        "fback filter mismatch for key {key}"
                                    );
                                }
                            },
                            PackScheme::OnePack(_) => panic!("expected GroupPack"),
                        }

                        let exported = config.to_wis().unwrap();
                        let imported = parse_connection_config(&exported).unwrap();
                        assert_eq!(config, imported);
                        assert_eq!(exported, imported.to_wis().unwrap());
                    }
                }
            }
        }
    }

    #[test]
    fn matrix_parameter_surface_and_roundtrip() {
        for mtu in [512u64, 1400] {
            for max_ms_latency in [100.0f32, 500.0] {
                for min_ms_latency in [1.0f32, 10.0] {
                    for latency_increase_coefficient in [0.5f32, 1.0] {
                        for max_len_file in [None, Some(None), Some(Some(1024usize))] {
                            for percent_fake_any_packets in [None, Some(0.1f32), Some(1.0)] {
                                for length_trimming_range in [None, Some(1usize), Some(10)] {
                                    for use_ttl in [false, true] {
                                        for intermediate_questionable_packages_queue in
                                            [false, true]
                                        {
                                            for use_optional_seeds in [false, true] {
                                                let fields_spec = if use_ttl {
                                                    "Counter:7,TrickyByte,HeadCRC:4,Len:2,TTL:2,UserField:3"
                                                } else {
                                                    BASE_FIELDS
                                                };
                                                let mut fields =
                                                    one_fields(fields_spec, 16, true, true);
                                                fields.push(uu("param.mtu", mtu));
                                                fields.push(ss(
                                                    "param.max_ms_latency",
                                                    &max_ms_latency.to_string(),
                                                ));
                                                fields.push(ss(
                                                    "param.min_ms_latency",
                                                    &min_ms_latency.to_string(),
                                                ));
                                                fields.push(ss(
                                                    "param.start_ms_latency",
                                                    &min_ms_latency.to_string(),
                                                ));
                                                fields.push(ss(
                                                    "param.latency_increase_coefficient",
                                                    &latency_increase_coefficient.to_string(),
                                                ));
                                                fields.push(ss("param.sleep_time_fback", "1.0"));
                                                fields.push(ss("param.rto_noise_filtering", "1.0"));
                                                fields.push(t(
                                                    "param.instant_feedback_on_packet_loss",
                                                    true,
                                                ));
                                                fields.push(t(
                                                    "param.intermediate_questionable_packages_queue",
                                                    intermediate_questionable_packages_queue,
                                                ));
                                                if let Some(value) = max_len_file {
                                                    match value {
                                                        None => fields
                                                            .push(ss("param.max_len_file", "none")),
                                                        Some(limit) => fields.push(ss(
                                                            "param.max_len_file",
                                                            &limit.to_string(),
                                                        )),
                                                    }
                                                }
                                                if let Some(value) = percent_fake_any_packets {
                                                    fields.push(ss(
                                                        "param.percent_fake_any_packets",
                                                        &value.to_string(),
                                                    ));
                                                }
                                                if let Some(value) = length_trimming_range {
                                                    fields.push(uu(
                                                        "param.length_trimming_range",
                                                        u64::try_from(value).unwrap(),
                                                    ));
                                                }
                                                if use_ttl {
                                                    fields.push(uu("param.ttl.max", 255));
                                                    fields.push(ss("param.ttl.edit", "-1"));
                                                    fields.push(uu("param.ttl.start", 128));
                                                    fields
                                                        .push(t("param.ttl.forced_pruning", true));
                                                }
                                                if use_optional_seeds {
                                                    fields.push(bb("seeds.nonce", &[1, 2, 3]));
                                                    fields.push(bb("seeds.random", &[4, 5, 6]));
                                                    fields.push(bb("seeds.user_field", &[7, 8, 9]));
                                                    fields.push(bb("seeds.crc", &[10, 11, 12]));
                                                    fields.push(bb("seeds.tricky", &[13, 14, 15]));
                                                }

                                                let input = wire(fields);
                                                let config =
                                                    parse_connection_config(&input).unwrap();
                                                assert_eq!(
                                                    config.connect_param.mtu(),
                                                    usize::try_from(mtu).unwrap()
                                                );
                                                assert_eq!(
                                                    config.connect_param.max_ms_latency(),
                                                    max_ms_latency
                                                );
                                                assert_eq!(
                                                    config.connect_param.min_ms_latency(),
                                                    min_ms_latency
                                                );
                                                assert_eq!(
                                                    config.connect_param.start_ms_latency(),
                                                    min_ms_latency
                                                );
                                                assert_eq!(
                                                    config
                                                        .connect_param
                                                        .latency_increase_coefficient(),
                                                    latency_increase_coefficient
                                                );
                                                assert!(
                                                    config
                                                        .connect_param
                                                        .instant_feedback_on_packet_loss()
                                                );
                                                assert_eq!(
                                                    config
                                                        .connect_param
                                                        .intermediate_questionable_packages_queue(),
                                                    intermediate_questionable_packages_queue
                                                );
                                                assert_eq!(
                                                    config.connect_param.percent_fake_any_packets(),
                                                    percent_fake_any_packets.map(|value| {
                                                        crate::w1utils::float_to_u32_scaled(value)
                                                            .unwrap()
                                                    })
                                                );
                                                assert_eq!(
                                                    config.percent_fake_any_packets,
                                                    percent_fake_any_packets
                                                );
                                                assert_eq!(
                                                    config.connect_param.length_trimming_range(),
                                                    length_trimming_range
                                                );
                                                assert_eq!(
                                                    config
                                                        .connect_param
                                                        .ttl_max_start_cost()
                                                        .is_some(),
                                                    use_ttl
                                                );
                                                if let Some(ttl) =
                                                    config.connect_param.ttl_max_start_cost()
                                                {
                                                    assert_eq!(ttl.max(), 255);
                                                    assert_eq!(ttl.edit(), -1);
                                                    assert_eq!(ttl.start(), 128);
                                                    assert!(ttl.forced_pruning());
                                                }
                                                assert_eq!(
                                                    config.seeds.nonce.is_some(),
                                                    use_optional_seeds
                                                );
                                                assert_eq!(
                                                    config.seeds.random.is_some(),
                                                    use_optional_seeds
                                                );
                                                assert_eq!(
                                                    config.seeds.user_field.is_some(),
                                                    use_optional_seeds
                                                );
                                                assert_eq!(
                                                    config.seeds.crc.is_some(),
                                                    use_optional_seeds
                                                );
                                                assert_eq!(
                                                    config.seeds.tricky.is_some(),
                                                    use_optional_seeds
                                                );

                                                let exported = config.to_wis().unwrap();
                                                let imported =
                                                    parse_connection_config(&exported).unwrap();
                                                assert_eq!(config, imported);
                                                assert_eq!(exported, imported.to_wis().unwrap());
                                                assert_eq!(
                                                    parse_connect_param(&input).unwrap(),
                                                    config.connect_param
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn explicit_max_len_file_states_are_preserved() {
        for (text, expected) in [
            ("none", None),
            ("NONE", None),
            ("1", Some(1usize)),
            ("1024", Some(1024usize)),
            ("default", Some(10 * 1024 * 1024)),
            ("DEFAULT", Some(10 * 1024 * 1024)),
        ] {
            let mut fields = one_fields(BASE_FIELDS, 16, true, true);
            fields.push(ss("param.max_len_file", text));
            let config = parse_connection_config(&wire(fields)).unwrap();
            assert_eq!(config.connect_param.max_len_file(), expected);
            let exported = config.to_wis().unwrap();
            let imported = parse_connection_config(&exported).unwrap();
            assert_eq!(config, imported);
            assert_eq!(exported, imported.to_wis().unwrap());
        }

        let mut fields = one_fields(BASE_FIELDS, 16, true, true);
        fields.push(ss("param.max_len_file", "default"));
        let config = parse_connection_config(&wire(fields)).unwrap();
        let exported = config.to_wis().unwrap();
        let values = codec_fields(&exported);
        assert_eq!(
            values.get("param.max_len_file"),
            Some(&Value::String((10 * 1024 * 1024).to_string()))
        );
    }

    #[test]
    fn safe_mesh_boolean_parses_serializes_and_roundtrips() {
        let ttl_fields = "Counter:7,TrickyByte,HeadCRC:4,Len:2,TTL:2,UserField:3";
        for (safe_mesh, wire_bool) in [(true, "t_true"), (false, "t_false")] {
            let mut fields = one_fields(ttl_fields, 16, true, true);
            fields.push(uu("param.ttl.max", 255));
            fields.push(ss("param.ttl.edit", "-1"));
            fields.push(uu("param.ttl.start", 128));
            fields.push(t("param.ttl.forced_pruning", true));
            fields.push(t("param.safe_mesh", safe_mesh));
            let input = wire(fields);
            assert!(
                input.contains(&format!("param.safe_mesh@{wire_bool}")),
                "input should encode param.safe_mesh as {wire_bool}: {input}"
            );
            let config = parse_connection_config(&input).unwrap();
            assert_eq!(config.connect_param.safe_mesh(), safe_mesh);

            let exported = config.to_wis().unwrap();
            let values = codec_fields(&exported);
            assert_eq!(
                values.get("param.safe_mesh"),
                Some(&Value::Bool(safe_mesh)),
                "exported safe_mesh for {wire_bool}"
            );
            let imported = parse_connection_config(&exported).unwrap();
            assert_eq!(config, imported);
            assert_eq!(exported, imported.to_wis().unwrap());
        }
    }

    #[test]
    fn safe_mesh_true_rejects_schemes_with_missing_or_mixed_ttl() {
        let expected = "safe_mesh = true requires every topology variant to contain a TTL field";

        let mut fields = one_fields(BASE_FIELDS, 16, true, true);
        fields.push(t("param.safe_mesh", true));
        assert_parse_error_contains(&wire(fields), expected);

        let variants = vec![
            (
                0,
                PackTypeGroup::Any,
                "Counter:7,TrickyByte,HeadCRC:4,Len:2,TTL:2,UserField:3".to_string(),
            ),
            (
                1,
                PackTypeGroup::Any,
                "Counter:7,TrickyByte,HeadCRC:4,Len:2,UserField:3".to_string(),
            ),
        ];
        let group_input = group_wire(&variants, 16, true, true);
        let mut group_fields = Codec::parse(&group_input).unwrap().to_vec();
        group_fields.push(uu("param.ttl.max", 255));
        group_fields.push(ss("param.ttl.edit", "-1"));
        group_fields.push(uu("param.ttl.start", 128));
        group_fields.push(t("param.ttl.forced_pruning", true));
        group_fields.push(t("param.safe_mesh", true));
        assert_parse_error_contains(&wire(group_fields), expected);

        let mut mixed_allowed = Codec::parse(&group_input).unwrap().to_vec();
        mixed_allowed.push(uu("param.ttl.max", 255));
        mixed_allowed.push(ss("param.ttl.edit", "-1"));
        mixed_allowed.push(uu("param.ttl.start", 128));
        mixed_allowed.push(t("param.ttl.forced_pruning", true));
        let config = parse_connection_config(&wire(mixed_allowed)).unwrap();
        assert!(!config.connect_param.safe_mesh());
        let exported = config.to_wis().unwrap();
        let imported = parse_connection_config(&exported).unwrap();
        assert_eq!(config, imported);
    }

    #[test]
    fn parsed_parts_can_be_exported_from_a_manually_built_config() {
        let input = one_wire(BASE_FIELDS, 16, true, true);
        let parsed = parse_connection_config(&input).unwrap();
        let manual = ConnectionConfig {
            connect_param: parsed.connect_param.clone(),
            default_enc_key: parsed.default_enc_key.clone(),
            seeds: parsed.seeds.clone(),
            scheme_layout: parsed.scheme_layout.clone(),
            percent_fake_any_packets: parsed.percent_fake_any_packets,
        };

        let exported = manual.to_wis().unwrap();
        let imported = parse_connection_config(&exported).unwrap();
        assert_eq!(manual, imported);
        assert_eq!(exported, imported.to_wis().unwrap());
    }

    #[test]
    fn parse_connect_param_accepts_connection_and_seed_keys_as_optional() {
        let input = one_wire(BASE_FIELDS, 16, true, true);
        let full = parse_connection_config(&input).unwrap();
        assert_eq!(parse_connect_param(&input).unwrap(), full.connect_param);

        let mut fields = one_fields(BASE_FIELDS, 16, true, true);
        fields.retain(|item| {
            item.name != "connection.default_enc_key" && item.name != "seeds.handmaker"
        });
        assert!(parse_connect_param(&wire(fields)).is_ok());
    }

    #[test]
    fn parser_errors_are_explicit_and_stable() {
        let mut fields = one_fields(BASE_FIELDS, 16, true, true);
        fields.retain(|item| item.name != "scheme.mode");
        assert_eq!(
            parse_connection_config(&wire(fields)).unwrap_err(),
            "missing required config field: scheme.mode"
        );

        let mut fields = one_fields(BASE_FIELDS, 16, true, true);
        fields.push(uu("unknown.field", 1));
        assert_eq!(
            parse_connection_config(&wire(fields)).unwrap_err(),
            "unknown config field: unknown.field"
        );

        let mut fields = one_fields(BASE_FIELDS, 16, true, true);
        fields.retain(|item| item.name != "scheme.mode");
        fields.push(ss("scheme.mode", "invalid"));
        assert_eq!(
            parse_connection_config(&wire(fields)).unwrap_err(),
            "config field 'scheme.mode' must be 'one' or 'group'"
        );

        let input = one_wire("Counter:7,Bogus", 16, true, true);
        assert_eq!(
            parse_connection_config(&input).unwrap_err(),
            "unknown packet field: Bogus"
        );

        let input = one_wire("Counter", 16, true, true);
        assert_eq!(
            parse_connection_config(&input).unwrap_err(),
            "packet field 'Counter' requires a decimal length"
        );

        let input = one_wire("Counter:7,TrickyByte:1", 16, true, true);
        assert_eq!(
            parse_connection_config(&input).unwrap_err(),
            "packet field 'TrickyByte' does not accept a length"
        );

        let mut fields = one_fields(BASE_FIELDS, 16, true, true);
        fields.retain(|item| item.name != "scheme.tag_len");
        fields.push(ss("scheme.tag_len", "16"));
        assert_eq!(
            parse_connection_config(&wire(fields)).unwrap_err(),
            "config field 'scheme.tag_len' must be an unsigned integer (uu)"
        );

        let mut fields = one_fields(BASE_FIELDS, 16, true, true);
        fields.retain(|item| item.name != "connection.default_enc_key");
        assert_eq!(
            parse_connection_config(&wire(fields)).unwrap_err(),
            "missing required config field: connection.default_enc_key"
        );

        let mut fields = one_fields(BASE_FIELDS, 16, true, true);
        fields.retain(|item| item.name != "seeds.handmaker");
        assert_eq!(
            parse_connection_config(&wire(fields)).unwrap_err(),
            "missing required config field: seeds.handmaker"
        );

        let mut fields = one_fields(BASE_FIELDS, 16, true, true);
        fields.push(uu("param.ttl.max", 255));
        assert_eq!(
            parse_connection_config(&wire(fields)).unwrap_err(),
            "missing required config field: param.ttl.edit"
        );

        let mut fields = vec![
            ss("scheme.mode", "group"),
            uu("scheme.tag_len", 16),
            t("scheme.data_save", true),
            t("scheme.tcp_mode", true),
            uu("scheme.group.count", 256),
        ];
        fields.extend(common_required_fields());
        assert_eq!(
            parse_connection_config(&wire(fields)).unwrap_err(),
            "scheme.group.count must be <= 255"
        );

        let mut fields = vec![
            ss("scheme.mode", "group"),
            uu("scheme.tag_len", 16),
            t("scheme.data_save", true),
            t("scheme.tcp_mode", true),
            uu("scheme.group.count", 1),
            ss("scheme.group.0.type", "data"),
            ss("scheme.group.0.fields", BASE_FIELDS),
        ];
        fields.extend(common_required_fields());
        assert_eq!(
            parse_connection_config(&wire(fields)).unwrap_err(),
            "missing required config field: scheme.group.0.key"
        );

        let mut fields = vec![
            ss("scheme.mode", "group"),
            uu("scheme.tag_len", 16),
            t("scheme.data_save", true),
            t("scheme.tcp_mode", true),
            uu("scheme.group.count", 1),
            b("scheme.group.0.key", 0),
            ss("scheme.group.0.type", "invalid"),
            ss("scheme.group.0.fields", BASE_FIELDS),
        ];
        fields.extend(common_required_fields());
        assert_eq!(
            parse_connection_config(&wire(fields)).unwrap_err(),
            "config field 'scheme.group.0.type' must be one of: data, fback, any"
        );

        let mut fields = one_fields(BASE_FIELDS, 16, true, true);
        fields.push(ss("param.max_len_file", "invalid"));
        assert_eq!(
            parse_connection_config(&wire(fields)).unwrap_err(),
            "config field 'param.max_len_file' must be 'default', 'none', or a decimal integer"
        );
    }

    #[test]
    fn production_validation_errors_are_preserved() {
        let input = one_wire("Counter:7,Len:2", 0, true, true);
        assert_eq!(
            parse_connection_config(&input).unwrap_err(),
            "!!tag_len ==0"
        );

        let input = one_wire("HeadCRC:4,Len:2", 16, true, true);
        assert_eq!(
            parse_connection_config(&input).unwrap_err(),
            "the structure must have either a Counter field"
        );

        let input = one_wire("Counter:7,Len:2,Len:2", 16, true, true);
        assert_eq!(
            parse_connection_config(&input).unwrap_err(),
            "duplicate len"
        );

        let input = one_wire("Counter:7,HeadCRC:4", 16, true, true);
        assert_parse_error_contains(&input, "should specify the Len(usize) field");

        let input = one_wire("Counter:7,Len:2", 16, false, false);
        assert_parse_error_contains(&input, "you should use HeadCRC(usize)");

        let input = one_wire("Counter:7,TrickyByte,HeadCRC:4,Len:2", 16, true, true);
        let mut fields = Codec::parse(&input).unwrap().to_vec();
        fields.push(uu("param.ttl.max", 255));
        fields.push(ss("param.ttl.edit", "-1"));
        fields.push(uu("param.ttl.start", 128));
        fields.push(t("param.ttl.forced_pruning", false));
        assert_parse_error_contains(&wire(fields), "ttl_len_slice or ttl_max_start_cost");

        let mut fields = one_fields("Counter:7,TrickyByte,HeadCRC:4,Len:2,TTL:2", 16, true, true);
        fields.push(uu("param.ttl.max", 10));
        fields.push(ss("param.ttl.edit", "-1"));
        fields.push(uu("param.ttl.start", 20));
        fields.push(t("param.ttl.forced_pruning", false));
        assert_eq!(
            parse_connection_config(&wire(fields)).unwrap_err(),
            "max <= start"
        );

        let mut fields = one_fields(BASE_FIELDS, 16, true, true);
        fields.retain(|item| item.name != "param.maximum_length_udp_queue_packages");
        assert_eq!(
            parse_connection_config(&wire(fields)).unwrap_err(),
            "maximum_length_udp_queue_packages must be set"
        );

        let mut fields = one_fields(BASE_FIELDS, 16, true, true);
        fields.retain(|item| item.name != "param.maximum_length_udp_queue_packages");
        fields.push(uu("param.maximum_length_udp_queue_packages", 1));
        fields.retain(|item| item.name != "param.maximum_length_queue_unconfirmed_packages");
        fields.push(uu("param.maximum_length_queue_unconfirmed_packages", 2));
        assert_parse_error_contains(
            &wire(fields),
            "maximum_length_udp_queue_packages must be greater than",
        );

        let mut fields = one_fields(BASE_FIELDS, 16, true, true);
        fields.push(ss("param.max_len_file", "0"));
        assert_eq!(
            parse_connection_config(&wire(fields)).unwrap_err(),
            "max_len_file must be greater than zero"
        );

        let mut fields = one_fields(BASE_FIELDS, 16, true, true);
        fields.push(ss("param.percent_fake_any_packets", "0"));
        assert_eq!(
            parse_connection_config(&wire(fields)).unwrap_err(),
            "percent_fake_any_packets must be in the range from (0.0 to 1.0]"
        );

        let mut fields = one_fields(BASE_FIELDS, 16, true, true);
        fields.push(uu("param.length_trimming_range", 0));
        assert_eq!(
            parse_connection_config(&wire(fields)).unwrap_err(),
            "length_trimming_range must be in the range from 1 to mtu"
        );
    }

    #[test]
    fn field_list_tokens_reject_empty_and_malformed_entries() {
        for fields_spec in [
            ",",
            ",Counter:7",
            "Counter:7,",
            "Counter:7,,Len:2",
            "Counter:7,   ,Len:2",
            "   ",
        ] {
            let input = one_wire(fields_spec, 16, true, true);
            assert_eq!(
                parse_connection_config(&input).unwrap_err(),
                "packet field list contains an empty token",
                "fields spec {fields_spec:?}"
            );
        }

        for (fields_spec, expected) in [
            (":7", "packet field name cannot be empty"),
            (
                "Counter:",
                "packet field 'Counter' has invalid decimal length",
            ),
            (
                "Counter:abc",
                "packet field 'Counter' has invalid decimal length",
            ),
            (
                "Counter:7:8",
                "packet field 'Counter' has invalid decimal length",
            ),
            (
                "Counter:-1",
                "packet field 'Counter' has invalid decimal length",
            ),
            (
                "TrickyByte:",
                "packet field 'TrickyByte' does not accept a length",
            ),
        ] {
            let input = one_wire(fields_spec, 16, true, true);
            assert_eq!(
                parse_connection_config(&input).unwrap_err(),
                expected,
                "fields spec {fields_spec:?}"
            );
        }
    }

    #[test]
    fn scheme_field_list_equality_is_length_and_order_aware() {
        let base = SchemeFieldList::from(vec![PackFields::Counter(7), PackFields::TrickyByte]);
        let same = SchemeFieldList::from(vec![PackFields::Counter(7), PackFields::TrickyByte]);
        let different_length =
            SchemeFieldList::from(vec![PackFields::Counter(8), PackFields::TrickyByte]);
        let different_order =
            SchemeFieldList::from(vec![PackFields::TrickyByte, PackFields::Counter(7)]);

        assert_eq!(base, same);
        assert_ne!(base, different_length);
        assert_ne!(base, different_order);
        assert_eq!(base.as_slice(), same.as_slice());
        assert_eq!(base.len(), 2);
    }

    #[test]
    fn group_validation_errors_are_preserved() {
        let variants = vec![
            (
                0,
                PackTypeGroup::Any,
                "Counter:7,TrickyByte,HeadCRC:4,Len:2".to_string(),
            ),
            (
                1,
                PackTypeGroup::Data,
                "Counter:7,HeadCRC:4,TrickyByte,Len:2".to_string(),
            ),
        ];
        assert_parse_error_contains(
            &group_wire(&variants, 16, true, true),
            "tricky_byte must occupy the same position",
        );

        let variants = vec![
            (
                0,
                PackTypeGroup::Any,
                "Counter:7,HeadCRC:4,Len:2".to_string(),
            ),
            (
                1,
                PackTypeGroup::Data,
                "Counter:7,HeadCRC:4,Len:2".to_string(),
            ),
        ];
        assert_parse_error_contains(
            &group_wire(&variants, 16, true, true),
            "all packet topology variants must have tricky_byte",
        );

        let variants = vec![
            (
                0,
                PackTypeGroup::Any,
                "Counter:7,TrickyByte,HeadCRC:4,Len:2".to_string(),
            ),
            (
                1,
                PackTypeGroup::Data,
                "Counter:7,TrickyByte,HeadCRC:4,Len:3".to_string(),
            ),
        ];
        assert_eq!(
            parse_connection_config(&group_wire(&variants, 16, true, true)).unwrap_err(),
            "len field length mismatch across topologies"
        );
    }

    #[test]
    fn repeated_user_fields_and_arbitrary_lengths_roundtrip() {
        let fields_spec = "UserField:9,TrickyByte,Counter:3,UserField:1,HeadCRC:8,Len:4,\
                           Nonce:16,IdConnect:5,IdSender:6,IdReceiver:6,TTL:3";
        let mut fields = one_fields(fields_spec, 16, true, true);
        fields.push(uu("param.ttl.max", 255));
        fields.push(ss("param.ttl.edit", "-1"));
        fields.push(uu("param.ttl.start", 100));
        fields.push(t("param.ttl.forced_pruning", true));
        let input = wire(fields);
        let config = parse_connection_config(&input).unwrap();

        match &config.scheme_layout.mode {
            SchemeLayoutMode::One { fields } => {
                assert_eq!(fields_as_spec(fields), fields_spec);
            },
            SchemeLayoutMode::Group { .. } => panic!("expected one topology"),
        }

        let exported = serialize_connection_config(&config).unwrap();
        let imported = parse_connection_config(&exported).unwrap();
        assert_eq!(config, imported);
        assert_eq!(exported, imported.to_wis().unwrap());
    }

    #[test]
    fn float_typed_parameter_values_are_accepted_and_canonicalized() {
        let mut fields = one_fields(BASE_FIELDS, 16, true, true);
        fields.retain(|item| item.name != "param.max_ms_latency");
        fields.push(field("param.max_ms_latency", Value::Float(500.0)));
        let config = parse_connection_config(&wire(fields)).unwrap();
        assert_eq!(config.connect_param.max_ms_latency(), 500.0);
        let exported = config.to_wis().unwrap();
        let imported = parse_connection_config(&exported).unwrap();
        assert_eq!(config, imported);
    }

    #[test]
    fn duplicate_wire_field_is_reported_by_codec() {
        let input = format!(
            "{};scheme.mode@ss_6f6e65",
            one_wire(BASE_FIELDS, 16, true, true)
        );
        assert_eq!(
            parse_connection_config(&input).unwrap_err(),
            "duplicate field name"
        );
    }

    #[test]
    fn canonical_export_contains_documented_defaults() {
        let input = one_wire(BASE_FIELDS, 16, true, true);
        let config = parse_connection_config(&input).unwrap();
        let exported = config.to_wis().unwrap();
        let values = codec_fields(&exported);

        assert_string_field(&values, "scheme.mode", "one");
        assert_unsigned_field(&values, "scheme.tag_len", 16);
        assert_eq!(values.get("scheme.data_save"), Some(&Value::Bool(true)));
        assert_eq!(values.get("scheme.tcp_mode"), Some(&Value::Bool(true)));
        assert_string_field(&values, "scheme.one.fields", BASE_FIELDS);

        assert_unsigned_field(&values, "param.mtu", 1400);
        assert_eq!(
            values.get("param.instant_feedback_on_packet_loss"),
            Some(&Value::Bool(false))
        );
        assert_string_field(&values, "param.max_ms_latency", "500");
        assert_string_field(&values, "param.min_ms_latency", "2");
        assert_string_field(&values, "param.start_ms_latency", "50");
        assert_string_field(&values, "param.latency_increase_coefficient", "0.2");
        assert_string_field(&values, "param.sleep_time_fback", "20");
        assert_string_field(&values, "param.rto_noise_filtering", "0");
        assert_unsigned_field(&values, "param.maximum_length_udp_queue_packages", 100);
        assert_unsigned_field(&values, "param.maximum_length_fback_queue_packages", 20);
        assert_unsigned_field(
            &values,
            "param.maximum_length_queue_unconfirmed_packages",
            60,
        );
        assert_unsigned_field(&values, "param.max_num_attempts_resend_package", 3);
        assert_string_field(&values, "param.max_len_file", "10485760");
        assert_eq!(
            values.get("param.intermediate_questionable_packages_queue"),
            Some(&Value::Bool(false))
        );
        assert_eq!(values.get("param.safe_mesh"), Some(&Value::Bool(false)));
        assert_eq!(values.get("param.tcp_mode"), Some(&Value::Bool(false)));
        assert_eq!(
            values.get("connection.default_enc_key"),
            Some(&Value::Bytes(KEY.to_vec().into_boxed_slice()))
        );
        assert_eq!(
            values.get("seeds.handmaker"),
            Some(&Value::Bytes(HANDMAKER.to_vec().into_boxed_slice()))
        );
        assert!(!values.contains_key("param.percent_fake_any_packets"));
        assert!(!values.contains_key("param.length_trimming_range"));
        assert!(!values.contains_key("param.ttl.max"));
        assert!(!values.contains_key("seeds.nonce"));
    }

    #[test]
    fn manually_built_config_rejects_inconsistent_state() {
        let parsed = parse_connection_config(&one_wire(BASE_FIELDS, 16, true, true)).unwrap();

        let mut mismatch_layout = parsed.clone();
        mismatch_layout.scheme_layout.tag_len = 8;
        let error = mismatch_layout.to_wis().unwrap_err();
        assert!(error.contains("scheme_layout does not match connect_param"));

        let mut invalid_layout = parsed.clone();
        invalid_layout.scheme_layout.tag_len = 0;
        let error = invalid_layout.to_wis().unwrap_err();
        assert!(error.contains("tag_len"));

        let mut mismatch_percent = parsed.clone();
        mismatch_percent.percent_fake_any_packets = Some(0.5);
        let error = mismatch_percent.to_wis().unwrap_err();
        assert!(error.contains("percent_fake_any_packets does not match"));

        let mut percent_fields = one_fields(BASE_FIELDS, 16, true, true);
        percent_fields.push(ss("param.percent_fake_any_packets", "0.5"));
        let mut parsed_with_percent = parse_connection_config(&wire(percent_fields)).unwrap();
        parsed_with_percent.percent_fake_any_packets = None;
        let error = parsed_with_percent.to_wis().unwrap_err();
        assert!(error.contains("percent_fake_any_packets does not match"));

        let mut empty_key = parsed.clone();
        empty_key.default_enc_key = Vec::new().into_boxed_slice();
        assert_eq!(
            empty_key.to_wis().unwrap_err(),
            "config field 'connection.default_enc_key' cannot be empty"
        );

        let mut empty_handmaker = parsed.clone();
        empty_handmaker.seeds.handmaker = Vec::new().into_boxed_slice();
        assert_eq!(
            empty_handmaker.to_wis().unwrap_err(),
            "config field 'seeds.handmaker' cannot be empty"
        );

        for name in [
            "seeds.nonce",
            "seeds.random",
            "seeds.user_field",
            "seeds.crc",
            "seeds.tricky",
        ] {
            let mut config = parsed.clone();
            match name {
                "seeds.nonce" => config.seeds.nonce = Some(Vec::new().into_boxed_slice()),
                "seeds.random" => config.seeds.random = Some(Vec::new().into_boxed_slice()),
                "seeds.user_field" => {
                    config.seeds.user_field = Some(Vec::new().into_boxed_slice());
                },
                "seeds.crc" => config.seeds.crc = Some(Vec::new().into_boxed_slice()),
                "seeds.tricky" => config.seeds.tricky = Some(Vec::new().into_boxed_slice()),
                _ => panic!("unexpected seed field"),
            }
            assert_eq!(
                config.to_wis().unwrap_err(),
                format!("config field '{name}' cannot be empty")
            );
        }
    }

    #[test]
    fn float_typed_values_convert_directly_and_handle_boundaries() {
        let fields = one_fields_with_overrides(vec![
            field("param.max_ms_latency", Value::Float(f64::from(f32::MAX))),
            field("param.min_ms_latency", Value::Float(f64::from(0.1f32))),
        ]);
        let config = parse_connection_config(&wire(fields)).unwrap();
        assert_eq!(config.connect_param.max_ms_latency(), f32::MAX);
        assert_eq!(config.connect_param.min_ms_latency(), 0.1f32);

        let canonical = one_fields_with_overrides(vec![
            field("param.max_ms_latency", Value::Float(500.0)),
            field("param.min_ms_latency", Value::Float(f64::from(0.1f32))),
        ]);
        let config = parse_connection_config(&wire(canonical)).unwrap();
        let exported = config.to_wis().unwrap();
        let values = codec_fields(&exported);
        assert_string_field(&values, "param.max_ms_latency", "500");
        assert_eq!(
            values.get("param.min_ms_latency"),
            Some(&Value::String("0.1".to_string()))
        );

        for value in [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            1.0e300,
            -1.0e300,
            1.0e-300,
        ] {
            let fields =
                one_fields_with_overrides(vec![field("param.max_ms_latency", Value::Float(value))]);
            assert_parse_error_contains(&wire(fields), "is_normal");
        }

        let min_subnormal = f32::from_bits(1);
        let max_subnormal = f32::from_bits(0x007f_ffff);
        for (value, expected_bits) in [
            (f64::from(min_subnormal), 1u32),
            (f64::from(max_subnormal), 0x007f_ffff),
            (f64::from(min_subnormal) * 0.5, 0u32),
            (f64::from(min_subnormal) * 0.75, 1u32),
        ] {
            let fields = one_fields_with_overrides(vec![field(
                "param.sleep_time_fback",
                Value::Float(value),
            )]);
            let config = parse_connection_config(&wire(fields)).unwrap();
            assert_eq!(
                config.connect_param.sleep_time_fback().to_bits(),
                expected_bits
            );
        }
    }

    #[test]
    fn group_mixed_optional_fields_and_filters_roundtrip() {
        let variants = vec![
            (
                0u8,
                PackTypeGroup::Any,
                "Counter:7,TrickyByte,HeadCRC:4,Len:2".to_string(),
            ),
            (
                1,
                PackTypeGroup::Data,
                "Counter:7,TrickyByte,HeadCRC:4,Len:2,Nonce:8".to_string(),
            ),
            (
                2,
                PackTypeGroup::Fback,
                "Counter:7,TrickyByte,HeadCRC:4,Len:2,Nonce:8,UserField:5".to_string(),
            ),
            (
                3,
                PackTypeGroup::Any,
                "Counter:7,TrickyByte,HeadCRC:4,Len:2,UserField:5".to_string(),
            ),
        ];
        let input = group_wire(&variants, 16, true, true);
        let config = parse_connection_config(&input).unwrap();
        match &config.scheme_layout.mode {
            SchemeLayoutMode::Group {
                variants: layout_variants,
            } => {
                assert_eq!(layout_variants.len(), variants.len());
                for (layout, (key, pack_type, fields_spec)) in
                    layout_variants.iter().zip(variants.iter())
                {
                    assert_eq!(layout.key, *key);
                    assert_eq!(layout.pack_type, *pack_type);
                    assert_eq!(fields_as_spec(&layout.fields), *fields_spec);
                }
            },
            SchemeLayoutMode::One { .. } => panic!("expected group topology"),
        }

        match config.connect_param.sheme() {
            PackScheme::GroupPack(group) => {
                assert_eq!(group.how_elems_in_me(), 4);
                assert_eq!(group.tricky_position(), Some(7));
                assert_eq!(group.all_have_nonce_field(), Some((false, 8)));
                assert_eq!(group.all_have_len_field(), Some((true, 2)));
                assert_eq!(group.all_have_crc_field(), Some((true, 4)));
                assert!(group.get_from_u8(0, PackTypeGroup::Data).is_some());
                assert!(group.get_from_u8(0, PackTypeGroup::Fback).is_some());
                assert!(group.get_from_u8(1, PackTypeGroup::Data).is_some());
                assert!(group.get_from_u8(1, PackTypeGroup::Fback).is_none());
                assert!(group.get_from_u8(2, PackTypeGroup::Data).is_none());
                assert!(group.get_from_u8(2, PackTypeGroup::Fback).is_some());
                assert!(group.get_from_u8(3, PackTypeGroup::Data).is_some());
                assert!(group.get_from_u8(3, PackTypeGroup::Fback).is_some());
            },
            PackScheme::OnePack(_) => panic!("expected GroupPack"),
        }

        let exported = config.to_wis().unwrap();
        let imported = parse_connection_config(&exported).unwrap();
        assert_eq!(config, imported);
        assert_eq!(exported, imported.to_wis().unwrap());
    }

    #[test]
    fn group_single_variant_without_tricky_and_key_255() {
        let variants = vec![(
            255u8,
            PackTypeGroup::Any,
            "Counter:7,HeadCRC:4,Len:2".to_string(),
        )];
        let input = group_wire(&variants, 16, true, true);
        let config = parse_connection_config(&input).unwrap();
        match &config.connect_param.sheme() {
            PackScheme::GroupPack(group) => {
                assert_eq!(group.how_elems_in_me(), 1);
                assert_eq!(group.tricky_position(), None);
                assert!(group.get_from_u8(255, PackTypeGroup::Any).is_some());
                assert!(group.get_from_u8(255, PackTypeGroup::Data).is_some());
                assert!(group.get_from_u8(255, PackTypeGroup::Fback).is_some());
            },
            PackScheme::OnePack(_) => panic!("expected GroupPack"),
        }
        let exported = config.to_wis().unwrap();
        let imported = parse_connection_config(&exported).unwrap();
        assert_eq!(config, imported);
        assert_eq!(exported, imported.to_wis().unwrap());
    }

    #[test]
    fn group_invalid_counts_keys_and_types_are_rejected() {
        let mut fields = vec![
            ss("scheme.mode", "group"),
            uu("scheme.tag_len", 16),
            t("scheme.data_save", true),
            t("scheme.tcp_mode", true),
            uu("scheme.group.count", 0),
        ];
        fields.extend(common_required_fields());
        assert_parse_error_contains(&wire(fields), "at least one topology required");

        let colliding = vec![
            (
                0u8,
                PackTypeGroup::Any,
                "Counter:7,TrickyByte,HeadCRC:4,Len:2".to_string(),
            ),
            (
                0u8,
                PackTypeGroup::Any,
                "Counter:7,TrickyByte,HeadCRC:4,Len:2".to_string(),
            ),
        ];
        assert_parse_error_contains(&group_wire(&colliding, 16, true, true), "collision");

        let all_data = vec![
            (
                0u8,
                PackTypeGroup::Data,
                "Counter:7,TrickyByte,HeadCRC:4,Len:2".to_string(),
            ),
            (
                1u8,
                PackTypeGroup::Data,
                "Counter:7,TrickyByte,HeadCRC:4,Len:2".to_string(),
            ),
        ];
        assert_parse_error_contains(
            &group_wire(&all_data, 16, true, true),
            "input_topoler must contain at least one Fback or Any topology",
        );

        let all_fback = vec![
            (
                0u8,
                PackTypeGroup::Fback,
                "Counter:7,TrickyByte,HeadCRC:4,Len:2".to_string(),
            ),
            (
                1u8,
                PackTypeGroup::Fback,
                "Counter:7,TrickyByte,HeadCRC:4,Len:2".to_string(),
            ),
        ];
        assert_parse_error_contains(
            &group_wire(&all_fback, 16, true, true),
            "input_topoler must contain at least one Data or Any topology",
        );

        let mut missing_type = vec![
            ss("scheme.mode", "group"),
            uu("scheme.tag_len", 16),
            t("scheme.data_save", true),
            t("scheme.tcp_mode", true),
            uu("scheme.group.count", 1),
            b("scheme.group.0.key", 0),
            ss("scheme.group.0.fields", BASE_FIELDS),
        ];
        missing_type.extend(common_required_fields());
        assert_eq!(
            parse_connection_config(&wire(missing_type)).unwrap_err(),
            "missing required config field: scheme.group.0.type"
        );

        let mut missing_fields = vec![
            ss("scheme.mode", "group"),
            uu("scheme.tag_len", 16),
            t("scheme.data_save", true),
            t("scheme.tcp_mode", true),
            uu("scheme.group.count", 1),
            b("scheme.group.0.key", 0),
            ss("scheme.group.0.type", "any"),
        ];
        missing_fields.extend(common_required_fields());
        assert_eq!(
            parse_connection_config(&wire(missing_fields)).unwrap_err(),
            "missing required config field: scheme.group.0.fields"
        );
    }

    #[test]
    fn group_combined_with_ttl_random_features_and_seeds() {
        let fields_spec = "Counter:7,TrickyByte,HeadCRC:4,Len:2,TTL:2,Nonce:8,UserField:5";
        let variants = vec![
            (10u8, PackTypeGroup::Any, fields_spec.to_string()),
            (20u8, PackTypeGroup::Data, fields_spec.to_string()),
            (30u8, PackTypeGroup::Fback, fields_spec.to_string()),
        ];
        let mut fields = Codec::parse(&group_wire(&variants, 16, true, true))
            .unwrap()
            .to_vec();
        fields.push(uu("param.ttl.max", 1000));
        fields.push(ss("param.ttl.edit", "-1"));
        fields.push(uu("param.ttl.start", 100));
        fields.push(t("param.ttl.forced_pruning", false));
        fields.push(ss("param.percent_fake_any_packets", "0.5"));
        fields.push(uu("param.length_trimming_range", 32));
        fields.push(bb("seeds.nonce", &[1, 2]));
        fields.push(bb("seeds.random", &[3, 4]));
        fields.push(bb("seeds.user_field", &[5, 6]));
        fields.push(bb("seeds.crc", &[7, 8]));
        fields.push(bb("seeds.tricky", &[9, 10]));

        let config = parse_connection_config(&wire(fields)).unwrap();
        let ttl = config.connect_param.ttl_max_start_cost().unwrap();
        assert_eq!(ttl.max(), 1000);
        assert_eq!(ttl.edit(), -1);
        assert_eq!(ttl.start(), 100);
        assert!(!ttl.forced_pruning());
        assert_eq!(
            config.connect_param.percent_fake_any_packets(),
            Some(crate::w1utils::float_to_u32_scaled(0.5).unwrap())
        );
        assert_eq!(config.connect_param.length_trimming_range(), Some(32));
        assert_eq!(config.seeds.nonce.as_deref(), Some(&[1, 2][..]));
        assert_eq!(config.seeds.random.as_deref(), Some(&[3, 4][..]));
        assert_eq!(config.seeds.user_field.as_deref(), Some(&[5, 6][..]));
        assert_eq!(config.seeds.crc.as_deref(), Some(&[7, 8][..]));
        assert_eq!(config.seeds.tricky.as_deref(), Some(&[9, 10][..]));

        match &config.connect_param.sheme() {
            PackScheme::GroupPack(group) => {
                assert_eq!(group.how_elems_in_me(), 3);
                assert!(group.get_from_u8(10, PackTypeGroup::Data).is_some());
                assert!(group.get_from_u8(20, PackTypeGroup::Fback).is_none());
                assert!(group.get_from_u8(30, PackTypeGroup::Fback).is_some());
            },
            PackScheme::OnePack(_) => panic!("expected GroupPack"),
        }

        let exported = config.to_wis().unwrap();
        let imported = parse_connection_config(&exported).unwrap();
        assert_eq!(config, imported);
        assert_eq!(exported, imported.to_wis().unwrap());
    }

    #[test]
    fn parser_type_errors_and_mode_leftovers_are_explicit() {
        let mut fields = one_fields(BASE_FIELDS, 16, true, true);
        replace_field(&mut fields, uu("scheme.data_save", 1));
        assert_eq!(
            parse_connection_config(&wire(fields)).unwrap_err(),
            "config field 'scheme.data_save' must be a boolean (t)"
        );

        let mut fields = one_fields(BASE_FIELDS, 16, true, true);
        replace_field(&mut fields, ss("scheme.tcp_mode", "true"));
        assert_eq!(
            parse_connection_config(&wire(fields)).unwrap_err(),
            "config field 'scheme.tcp_mode' must be a boolean (t)"
        );

        let mut fields = one_fields(BASE_FIELDS, 16, true, true);
        replace_field(&mut fields, uu("scheme.mode", 1));
        assert_eq!(
            parse_connection_config(&wire(fields)).unwrap_err(),
            "config field 'scheme.mode' must be a string (ss)"
        );

        let mut fields = one_fields(BASE_FIELDS, 16, true, true);
        replace_field(&mut fields, uu("scheme.one.fields", 1));
        assert_eq!(
            parse_connection_config(&wire(fields)).unwrap_err(),
            "config field 'scheme.one.fields' must be a string (ss)"
        );

        let mut fields = one_fields(BASE_FIELDS, 16, true, true);
        replace_field(&mut fields, ss("connection.default_enc_key", "not bytes"));
        assert_eq!(
            parse_connection_config(&wire(fields)).unwrap_err(),
            "config field 'connection.default_enc_key' must be bytes (bb)"
        );

        let mut fields = one_fields(BASE_FIELDS, 16, true, true);
        replace_field(&mut fields, uu("seeds.handmaker", 1));
        assert_eq!(
            parse_connection_config(&wire(fields)).unwrap_err(),
            "config field 'seeds.handmaker' must be bytes (bb)"
        );

        for name in [
            "seeds.nonce",
            "seeds.random",
            "seeds.user_field",
            "seeds.crc",
            "seeds.tricky",
        ] {
            let mut fields = one_fields(BASE_FIELDS, 16, true, true);
            replace_field(&mut fields, ss(name, "not bytes"));
            assert_eq!(
                parse_connection_config(&wire(fields)).unwrap_err(),
                format!("config field '{name}' must be bytes (bb)")
            );
        }

        let mut fields = one_fields(BASE_FIELDS, 16, true, true);
        replace_field(&mut fields, ss("param.mtu", "1400"));
        assert_eq!(
            parse_connection_config(&wire(fields)).unwrap_err(),
            "config field 'param.mtu' must be an unsigned integer (uu)"
        );

        let mut fields = one_fields(BASE_FIELDS, 16, true, true);
        replace_field(&mut fields, uu("param.instant_feedback_on_packet_loss", 1));
        assert_eq!(
            parse_connection_config(&wire(fields)).unwrap_err(),
            "config field 'param.instant_feedback_on_packet_loss' must be a boolean (t)"
        );

        let mut fields = one_fields(BASE_FIELDS, 16, true, true);
        replace_field(&mut fields, uu("param.max_ms_latency", 500));
        assert_eq!(
            parse_connection_config(&wire(fields)).unwrap_err(),
            "config field 'param.max_ms_latency' must be a decimal number (ss) or float (ff)"
        );

        let mut fields = one_fields("Counter:7,TrickyByte,HeadCRC:4,Len:2,TTL:2", 16, true, true);
        fields.push(uu("param.ttl.max", 10));
        fields.push(uu("param.ttl.edit", 1));
        fields.push(uu("param.ttl.start", 1));
        fields.push(t("param.ttl.forced_pruning", true));
        assert_eq!(
            parse_connection_config(&wire(fields)).unwrap_err(),
            "config field 'param.ttl.edit' must be a string (ss)"
        );

        let group_input = group_wire(
            &[(
                0u8,
                PackTypeGroup::Any,
                "Counter:7,TrickyByte,HeadCRC:4,Len:2".to_string(),
            )],
            16,
            true,
            true,
        );
        let mut fields = Codec::parse(&group_input).unwrap().to_vec();
        fields.push(ss("scheme.one.fields", BASE_FIELDS));
        assert_parse_error_contains(&wire(fields), "unknown config field: scheme.one.fields");

        let mut fields = one_fields(BASE_FIELDS, 16, true, true);
        fields.push(uu("scheme.group.count", 1));
        assert_parse_error_contains(&wire(fields), "unknown config field: scheme.group.count");

        let mut fields = vec![
            ss("scheme.mode", "group"),
            uu("scheme.tag_len", 16),
            t("scheme.data_save", true),
            t("scheme.tcp_mode", true),
            uu("scheme.group.count", 1),
            uu("scheme.group.0.key", 0),
            ss("scheme.group.0.type", "any"),
            ss("scheme.group.0.fields", BASE_FIELDS),
        ];
        fields.extend(common_required_fields());
        assert_eq!(
            parse_connection_config(&wire(fields)).unwrap_err(),
            "config field 'scheme.group.0.key' must be a single byte (b)"
        );
    }

    #[test]
    fn missing_required_parameters_and_ttl_errors_are_preserved() {
        for name in [
            "param.maximum_length_udp_queue_packages",
            "param.maximum_length_fback_queue_packages",
            "param.maximum_length_queue_unconfirmed_packages",
            "param.max_num_attempts_resend_package",
        ] {
            let mut fields = one_fields(BASE_FIELDS, 16, true, true);
            fields.retain(|item| item.name != name);
            let short_name = name.strip_prefix("param.").unwrap();
            assert_parse_error_contains(&wire(fields), &format!("{short_name} must be set"));
        }

        let ttl_cases = vec![
            (0u64, "-1", 1u64, "max == 0"),
            (10, "-1", 0, "start == 0"),
            (10, "0", 1, "ttl_edit == 0"),
            (10, "-1", 20, "max <= start"),
        ];
        for (max, edit, start, expected) in ttl_cases {
            let mut fields =
                one_fields("Counter:7,TrickyByte,HeadCRC:4,Len:2,TTL:2", 16, true, true);
            fields.push(uu("param.ttl.max", max));
            fields.push(ss("param.ttl.edit", edit));
            fields.push(uu("param.ttl.start", start));
            fields.push(t("param.ttl.forced_pruning", true));
            assert_parse_error_contains(&wire(fields), expected);
        }

        let mut fields = one_fields("Counter:7,TrickyByte,HeadCRC:4,Len:2,TTL:1", 16, true, true);
        fields.push(uu("param.ttl.max", 256));
        fields.push(ss("param.ttl.edit", "-1"));
        fields.push(uu("param.ttl.start", 100));
        fields.push(t("param.ttl.forced_pruning", true));
        assert_parse_error_contains(
            &wire(fields),
            "greater than the length that can be accommodated",
        );
    }

    #[test]
    fn ttl_parameter_matrix_roundtrip() {
        for ttl_len in [1usize, 2, 4, 8] {
            let fields_spec = format!("Counter:7,TrickyByte,HeadCRC:4,Len:2,TTL:{ttl_len}");
            for edit in [-7i64, -1, 1, 5] {
                for forced_pruning in [false, true] {
                    let mut fields = one_fields(&fields_spec, 16, true, true);
                    fields.push(uu("param.ttl.max", 200));
                    fields.push(ss("param.ttl.edit", &edit.to_string()));
                    fields.push(uu("param.ttl.start", 100));
                    fields.push(t("param.ttl.forced_pruning", forced_pruning));
                    let config = parse_connection_config(&wire(fields)).unwrap();
                    let ttl = config.connect_param.ttl_max_start_cost().unwrap();
                    assert_eq!(ttl.max(), 200);
                    assert_eq!(ttl.edit(), edit);
                    assert_eq!(ttl.start(), 100);
                    assert_eq!(ttl.forced_pruning(), forced_pruning);

                    let exported = config.to_wis().unwrap();
                    let imported = parse_connection_config(&exported).unwrap();
                    assert_eq!(config, imported);
                    assert_eq!(exported, imported.to_wis().unwrap());
                }
            }
        }
    }

    #[test]
    fn parameter_validation_boundaries_are_preserved() {
        let fields = one_fields_with_overrides(vec![ss("param.max_ms_latency", "1")]);
        assert_parse_error_contains(&wire(fields), "min_ms_latency > max_ms_latency");

        let fields = one_fields_with_overrides(vec![ss("param.start_ms_latency", "1")]);
        assert_parse_error_contains(&wire(fields), "start_ms_latency < min_ms_latency");

        let fields = one_fields_with_overrides(vec![ss("param.start_ms_latency", "600")]);
        assert_parse_error_contains(&wire(fields), "start_ms_latency > max_ms_latency");

        let fields =
            one_fields_with_overrides(vec![ss("param.latency_increase_coefficient", "1.5")]);
        assert_parse_error_contains(
            &wire(fields),
            "latency_increase_coefficient must be less than or equal to 1.0",
        );

        for (value, expected) in [
            ("-1", "sleep_time_fback must be non-negative"),
            (
                "600",
                "sleep_time_fback must be no greater than max_ms_latency",
            ),
            ("NaN", "sleep_time_fback must be finite"),
        ] {
            let fields = one_fields_with_overrides(vec![ss("param.sleep_time_fback", value)]);
            assert_parse_error_contains(&wire(fields), expected);
        }

        for (value, expected) in [
            ("-1", "rto_noise_filtering must be non-negative"),
            (
                "300",
                "rto_noise_filtering must be no greater than half of max_ms_latency",
            ),
            ("inf", "rto_noise_filtering must be finite"),
        ] {
            let fields = one_fields_with_overrides(vec![ss("param.rto_noise_filtering", value)]);
            assert_parse_error_contains(&wire(fields), expected);
        }

        for value in ["-0.1", "1.1", "NaN", "inf", "0"] {
            let fields =
                one_fields_with_overrides(vec![ss("param.percent_fake_any_packets", value)]);
            assert_parse_error_contains(
                &wire(fields),
                "percent_fake_any_packets must be in the range from (0.0 to 1.0]",
            );
        }

        let fields = one_fields_with_overrides(vec![uu("param.length_trimming_range", 1400)]);
        let config = parse_connection_config(&wire(fields)).unwrap();
        assert_eq!(config.connect_param.length_trimming_range(), Some(1400));

        let fields = one_fields_with_overrides(vec![uu("param.length_trimming_range", 1401)]);
        assert_parse_error_contains(
            &wire(fields),
            "length_trimming_range must be in the range from 1 to mtu",
        );

        let fields =
            one_fields_with_overrides(vec![uu("param.maximum_length_udp_queue_packages", 0)]);
        assert_parse_error_contains(
            &wire(fields),
            "all usize variables must be greater than zero",
        );
    }

    #[test]
    fn duplicate_non_user_fields_and_userfield_limit_are_enforced() {
        for (fields_spec, expected) in [
            ("Counter:7,Counter:7,HeadCRC:4,Len:2", "duplicate counter"),
            ("Counter:7,HeadCRC:4,HeadCRC:4,Len:2", "duplicate crc"),
            ("Counter:7,HeadCRC:4,Len:2,Len:2", "duplicate len"),
            (
                "Counter:7,TrickyByte,HeadCRC:4,Len:2,TrickyByte",
                "duplicate tricky_byte",
            ),
            (
                "Counter:7,TrickyByte,HeadCRC:4,Len:2,Nonce:4,Nonce:4",
                "duplicate nonce",
            ),
            (
                "Counter:7,TrickyByte,HeadCRC:4,Len:2,TTL:2,TTL:2",
                "duplicate ttl",
            ),
            (
                "Counter:7,HeadCRC:4,Len:2,IdConnect:2,IdConnect:2",
                "duplicate idconn",
            ),
            (
                "Counter:7,HeadCRC:4,Len:2,IdSender:4,IdSender:4,IdReceiver:4",
                "duplicate IdSender",
            ),
            (
                "Counter:7,HeadCRC:4,Len:2,IdReceiver:4,IdReceiver:4,IdSender:4",
                "duplicate idreceiver",
            ),
        ] {
            let input = one_wire(fields_spec, 16, true, true);
            assert_parse_error_contains(&input, expected);
        }

        let mut allowed_spec = String::from("Counter:7,HeadCRC:4,Len:2");
        for _ in 0..16 {
            allowed_spec.push_str(",UserField:1");
        }
        let config = parse_connection_config(&one_wire(&allowed_spec, 16, true, true)).unwrap();
        match &config.scheme_layout.mode {
            SchemeLayoutMode::One { fields } => {
                assert_eq!(fields.len(), 19);
            },
            SchemeLayoutMode::Group { .. } => panic!("expected one topology"),
        }

        let mut rejected_spec = allowed_spec;
        rejected_spec.push_str(",UserField:1");
        let input = one_wire(&rejected_spec, 16, true, true);
        assert_parse_error_contains(&input, "userfield nums > MAXIMAL_NUMS_USER_FIELDS");
    }

    #[test]
    fn id_pair_and_transport_combination_errors_are_preserved() {
        let input = one_wire("Counter:7,HeadCRC:4,Len:2,IdSender:4", 16, true, true);
        assert_parse_error_contains(&input, "sender and receiver IDs must both exist");
        let input = one_wire("Counter:7,HeadCRC:4,Len:2,IdReceiver:4", 16, true, true);
        assert_parse_error_contains(&input, "sender and receiver IDs must both exist");
        let input = one_wire(
            "Counter:7,HeadCRC:4,Len:2,IdSender:4,IdReceiver:5",
            16,
            true,
            true,
        );
        assert_parse_error_contains(&input, "must be the same length");
        let input = one_wire(BASE_FIELDS, 16, false, true);
        assert_parse_error_contains(&input, "channel cannot be both tcp_mode");
    }

    #[test]
    fn optional_seeds_individual_presence_and_wrong_types() {
        let seed_values: [(&str, &[u8]); 5] = [
            ("seeds.nonce", &[1, 2, 3]),
            ("seeds.random", &[4, 5, 6]),
            ("seeds.user_field", &[7, 8, 9]),
            ("seeds.crc", &[10, 11, 12]),
            ("seeds.tricky", &[13, 14, 15]),
        ];
        for (name, value) in seed_values {
            let mut fields = one_fields(BASE_FIELDS, 16, true, true);
            fields.push(bb(name, value));
            let config = parse_connection_config(&wire(fields)).unwrap();
            assert_eq!(config.seeds.nonce.is_some(), name == "seeds.nonce");
            assert_eq!(config.seeds.random.is_some(), name == "seeds.random");
            assert_eq!(
                config.seeds.user_field.is_some(),
                name == "seeds.user_field"
            );
            assert_eq!(config.seeds.crc.is_some(), name == "seeds.crc");
            assert_eq!(config.seeds.tricky.is_some(), name == "seeds.tricky");
            match name {
                "seeds.nonce" => assert_eq!(config.seeds.nonce.as_deref(), Some(value)),
                "seeds.random" => assert_eq!(config.seeds.random.as_deref(), Some(value)),
                "seeds.user_field" => {
                    assert_eq!(config.seeds.user_field.as_deref(), Some(value));
                },
                "seeds.crc" => assert_eq!(config.seeds.crc.as_deref(), Some(value)),
                "seeds.tricky" => assert_eq!(config.seeds.tricky.as_deref(), Some(value)),
                _ => panic!("unexpected seed field"),
            }
            let exported = config.to_wis().unwrap();
            let imported = parse_connection_config(&exported).unwrap();
            assert_eq!(config, imported);
            assert_eq!(exported, imported.to_wis().unwrap());

            let mut wrong = one_fields(BASE_FIELDS, 16, true, true);
            wrong.push(uu(name, 1));
            assert_parse_error_contains(
                &wire(wrong),
                &format!("config field '{name}' must be bytes (bb)"),
            );
        }
    }
}

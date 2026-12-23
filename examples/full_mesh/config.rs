//! Builds and parses the `wis:` configuration string through `t0config`.
//!
//! Every process parses its own `wis:` text with `parse_connection_config`. The
//! topology and transport parameters are identical; role-specific seed material is
//! embedded only to keep example sessions reproducible without sharing local nonce
//! streams across endpoints.

use crate::rng::seed32;
use wis::deep::t0parsel::{Codec, Field, Value};
use wis::{ConnectionConfig, parse_connection_config, serialize_connection_config};

const GROUP_COUNT: usize = 10;

const BASE_FIELDS: [&str; 9] = [
    "counter:4",
    "idsender:4",
    "idreceiver:4",
    "idconnect:4",
    "len:2",
    "headcrc:4",
    "ttl:2",
    "nonce:12",
    "userfield:8",
];

/// Parses the example configuration for the named process role.
pub fn load(role: &str) -> Result<ConnectionConfig, String> {
    let wis = build_wis(role)?;
    let config = parse_connection_config(&wis)?;
    // Round-trip through the canonical serializer/parser to prove the parsed
    // configuration itself remains valid when serialized again.
    let canonical = serialize_connection_config(&config)?;
    parse_connection_config(&canonical)?;
    Ok(config)
}

/// Builds the `wis:` configuration text for a process role.
pub fn build_wis(role: &str) -> Result<String, String> {
    let mut fields = Vec::new();
    push_scheme(&mut fields)?;
    push_params(&mut fields)?;
    let bootstrap_key = seed32("bootstrap-key", b"full-mesh");
    push_bytes(&mut fields, "connection.default_enc_key", bootstrap_key);
    push_bytes(&mut fields, "seeds.nonce", seed32("nonce", role.as_bytes()));
    push_bytes(
        &mut fields,
        "seeds.random",
        seed32("random", role.as_bytes()),
    );
    push_bytes(
        &mut fields,
        "seeds.user_field",
        seed32("user-field", role.as_bytes()),
    );
    push_bytes(&mut fields, "seeds.crc", seed32("crc", b"shared"));
    push_bytes(
        &mut fields,
        "seeds.handmaker",
        seed32("handmaker", role.as_bytes()),
    );
    push_bytes(
        &mut fields,
        "seeds.tricky",
        seed32("tricky", role.as_bytes()),
    );
    Codec::serialize(&fields)
}

fn push_scheme(fields: &mut Vec<Field>) -> Result<(), String> {
    push_s(fields, "scheme.mode", "group");
    push_u(fields, "scheme.tag_len", 16)?;
    push_bool(fields, "scheme.data_save", true);
    push_bool(fields, "scheme.tcp_mode", true);
    push_u(fields, "scheme.group.count", GROUP_COUNT)?;
    for rotation in 0..GROUP_COUNT {
        let index = format!("scheme.group.{rotation}");
        let key = u8::try_from(rotation).map_err(|_| "group key overflow".to_string())?;
        fields.push(Field {
            name: format!("{index}.key"),
            value: Value::Byte(key),
        });
        push_s(fields, &format!("{index}.type"), "any");
        let spec = rotated_fields_spec(rotation)?;
        push_s(fields, &format!("{index}.fields"), &spec);
    }
    Ok(())
}

fn rotated_fields_spec(rotation: usize) -> Result<String, String> {
    let count = BASE_FIELDS.len();
    let mut parts = Vec::with_capacity(count.saturating_add(1));
    parts.push("trickybyte".to_string());
    for offset in 0..count {
        let slot = if rotation >= count {
            count
                .checked_sub(1)
                .and_then(|last| last.checked_sub(offset))
        } else {
            rotation
                .checked_add(offset)
                .and_then(|value| value.checked_rem(count))
        }
        .ok_or_else(|| "field rotation overflow".to_string())?;
        let field = BASE_FIELDS
            .get(slot)
            .ok_or_else(|| "field rotation index out of range".to_string())?;
        parts.push((*field).to_string());
    }
    Ok(parts.join(","))
}

fn push_params(fields: &mut Vec<Field>) -> Result<(), String> {
    push_u(fields, "param.mtu", 1200)?;
    push_bool(fields, "param.instant_feedback_on_packet_loss", true);
    push_s(fields, "param.max_ms_latency", "0.1");
    push_s(fields, "param.min_ms_latency", "0.001");
    push_s(fields, "param.start_ms_latency", "0.02");
    push_s(fields, "param.latency_increase_coefficient", "0.2");
    push_s(fields, "param.sleep_time_fback", "0.01");
    push_s(fields, "param.rto_noise_filtering", "0.0");
    push_u(fields, "param.maximum_length_udp_queue_packages", 512)?;
    push_u(fields, "param.maximum_length_fback_queue_packages", 32)?;
    push_u(
        fields,
        "param.maximum_length_queue_unconfirmed_packages",
        512,
    )?;
    push_u(fields, "param.max_num_attempts_resend_package", 40)?;
    push_s(fields, "param.max_len_file", "10485760");
    push_bool(
        fields,
        "param.intermediate_questionable_packages_queue",
        true,
    );
    push_bool(fields, "param.safe_mesh", true);
    push_bool(fields, "param.tcp_mode", true);
    push_s(fields, "param.percent_fake_any_packets", "0.1");
    push_u(fields, "param.length_trimming_range", 64)?;
    push_u(fields, "param.ttl.max", 1024)?;
    push_s(fields, "param.ttl.edit", "-1");
    push_u(fields, "param.ttl.start", 128)?;
    push_bool(fields, "param.ttl.forced_pruning", false);
    Ok(())
}

fn push_u(fields: &mut Vec<Field>, name: &str, value: usize) -> Result<(), String> {
    let value = u64::try_from(value).map_err(|_| format!("{name} does not fit into u64"))?;
    fields.push(Field {
        name: name.to_string(),
        value: Value::Unsigned(value),
    });
    Ok(())
}

fn push_s(fields: &mut Vec<Field>, name: &str, value: &str) {
    fields.push(Field {
        name: name.to_string(),
        value: Value::String(value.to_string()),
    });
}

fn push_bool(fields: &mut Vec<Field>, name: &str, value: bool) {
    fields.push(Field {
        name: name.to_string(),
        value: Value::Bool(value),
    });
}

fn push_bytes(fields: &mut Vec<Field>, name: &str, value: [u8; 32]) {
    fields.push(Field {
        name: name.to_string(),
        value: Value::Bytes(value.to_vec().into_boxed_slice()),
    });
}

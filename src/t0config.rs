//! Configuration parser for [`crate::WsConnectParam`], connection keys, and [`crate::Seeds`].
//!
//! The parser accepts the generic `wis:` scalar format implemented by
//! [`crate::t0parsel::Codec`]. It only builds configuration objects; protocol
//! validation remains in the existing production constructors:
//!
//! - [`crate::t0pology::PackTopology::new`]
//! - [`crate::t0grouper::GroupTopology::new`]
//! - [`crate::w1types::Ttl::new`]
//! - [`crate::t4param::WsConnectParamBuilder::build`]
//!
//! # Namespaces
//!
//! Scheme keys:
//!
//! - `scheme.mode` — `one` or `group`;
//! - `scheme.tag_len`, `scheme.data_save`, `scheme.tcp_mode`;
//! - `scheme.one.fields` for a single topology;
//! - `scheme.group.count`, `scheme.group.<i>.key`, `scheme.group.<i>.type`,
//!   `scheme.group.<i>.fields` for grouped topologies.
//!
//! Parameter keys use the `param.` prefix. Required queue and resend values are
//! `param.maximum_length_udp_queue_packages`,
//! `param.maximum_length_fback_queue_packages`,
//! `param.maximum_length_queue_unconfirmed_packages`, and
//! `param.max_num_attempts_resend_package`. Other parameter keys are optional and
//! fall back to [`crate::t4param::WsConnectParamBuilder`] defaults. The optional
//! boolean `param.safe_mesh` (default `false`) requires every topology variant to
//! contain a TTL field; [`ConnectionConfig::to_wis`] always serializes it. The optional
//! boolean `param.tcp_mode` (default `false`) independently requires every topology
//! variant to contain a `Len` field; it is distinct from `scheme.tcp_mode` and
//! [`ConnectionConfig::to_wis`] always serializes it as well.
//!
//! Connection keys:
//!
//! - `connection.default_enc_key` (`bb`) is required by
//!   [`crate::parse_connection_config`];
//! - `seeds.handmaker` (`bb`) is required by [`crate::parse_connection_config`];
//! - `seeds.nonce`, `seeds.random`, `seeds.user_field`, `seeds.crc`, and
//!   `seeds.tricky` are optional `bb` values.
//!
//! Identity values (`my_metall_id`, `my_s_r_id`, `id_conn`) and `MyRole` are not
//! part of the `wis:` string. They are supplied separately to the connection layer.
//!
//! # Field lists
//!
//! A field list is a comma-separated string such as:
//!
//! ```text
//! Counter:7,TrickyByte,HeadCRC:4,Len:2,UserField:8
//! ```
//!
//! Supported tokens are `TrickyByte`, `Counter:<n>`, `IdSender:<n>`,
//! `IdReceiver:<n>`, `IdConnect:<n>`, `Len:<n>`, `HeadCRC:<n>`, `TTL:<n>`,
//! `Nonce:<n>`, and `UserField:<n>`. Field order is preserved, and repeated
//! `UserField` tokens are preserved. Empty tokens, including leading, trailing,
//! or consecutive commas, are rejected as syntax errors.
//!
//! # Example
//!
//! ```text
//! wis:scheme.mode@ss_6f6e65;scheme.tag_len@uu_10;scheme.data_save@t_true;\
//! scheme.tcp_mode@t_true;scheme.one.fields@ss_...;\
//! param.maximum_length_udp_queue_packages@uu_64;\
//! param.maximum_length_fback_queue_packages@uu_14;\
//! param.maximum_length_queue_unconfirmed_packages@uu_3c;\
//! param.max_num_attempts_resend_package@uu_03;\
//! connection.default_enc_key@bb_...;seeds.handmaker@bb_...
//! ```
#![forbid(clippy::indexing_slicing)]
#![forbid(clippy::unwrap_used)]
#![forbid(clippy::as_conversions)]
#![forbid(clippy::arithmetic_side_effects)]
#![forbid(clippy::integer_division)]
#![forbid(clippy::expect_used)]
#![forbid(clippy::unreachable)]
#![forbid(clippy::todo)]
#![forbid(clippy::float_cmp)]
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::ops::Deref;

use crate::t0grouper::GroupTopology;
use crate::t0parsel::{Codec, Field, Value};
use crate::t0pology::{PackFields, PackTopology};
use crate::t4param::{WsConnectParam, WsConnectParamBuilder};
use crate::t5conn_new::Seeds;
use crate::w1types::{PackScheme, PackTypeGroup, Ttl};
use crate::w1utils::float_to_u32_scaled;

/// The complete configuration produced by [`crate::parse_connection_config`].
///
/// `connect_param` is built through the production builder, so all protocol
/// constraints are enforced by the existing code. `default_enc_key` and `seeds`
/// are byte-oriented values. `scheme_layout` preserves the original topology field
/// order so [`ConnectionConfig::to_wis`] can reproduce the configuration.
///
/// When constructing this structure manually, `scheme_layout` and
/// `percent_fake_any_packets` must describe the same configuration as
/// `connect_param`; `to_wis` serializes the layout metadata from `scheme_layout`
/// and the effective parameter values from `connect_param`.
///
/// The application supplies `my_metall_id`, `my_s_r_id`, `id_conn`, and `MyRole`
/// separately when it creates a [`crate::t5conn_new::WsConnection`].
#[derive(Debug, Clone, PartialEq)]
pub struct ConnectionConfig {
    /// Fully validated production connection parameters.
    pub connect_param: WsConnectParam,
    /// Initial symmetric encryption key bytes.
    pub default_enc_key: Box<[u8]>,
    /// Initial generator seed bytes.
    pub seeds: Seeds,
    /// Original scheme layout, including field order and group keys.
    pub scheme_layout: SchemeLayout,
    /// Original fractional fake-packet probability, if one was supplied.
    ///
    /// This value is kept because [`WsConnectParam`] stores a scaled integer
    /// representation. It must agree with the value used to build `connect_param`.
    pub percent_fake_any_packets: Option<f32>,
}

/// A topology layout that preserves the user's original field order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemeLayout {
    /// Authentication tag length in bytes.
    pub tag_len: usize,
    /// Whether the transport guarantees data integrity.
    pub data_save: bool,
    /// Whether the transport is stream-oriented.
    pub tcp_mode: bool,
    /// Single-topology or grouped-topology layout.
    pub mode: SchemeLayoutMode,
}

/// Ordered packet fields with exact, length-aware equality.
///
/// [`PackFields`] equality compares only the field kind and ignores its byte length,
/// so layout metadata uses this wrapper when ordered fields and their exact lengths are
/// part of the configuration identity.
#[derive(Debug, Clone)]
pub struct SchemeFieldList(Box<[PackFields]>);

impl SchemeFieldList {
    /// Returns the ordered fields as a slice.
    pub fn as_slice(&self) -> &[PackFields] {
        &self.0
    }
}

impl From<Box<[PackFields]>> for SchemeFieldList {
    fn from(fields: Box<[PackFields]>) -> Self {
        Self(fields)
    }
}

impl From<Vec<PackFields>> for SchemeFieldList {
    fn from(fields: Vec<PackFields>) -> Self {
        Self(fields.into_boxed_slice())
    }
}

impl From<&[PackFields]> for SchemeFieldList {
    fn from(fields: &[PackFields]) -> Self {
        Self(fields.to_vec().into_boxed_slice())
    }
}

impl Deref for SchemeFieldList {
    type Target = [PackFields];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl PartialEq for SchemeFieldList {
    fn eq(&self, other: &Self) -> bool {
        fields_equal(self.as_slice(), other.as_slice())
    }
}

impl Eq for SchemeFieldList {}

/// The topology mode stored in a [`SchemeLayout`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemeLayoutMode {
    /// One topology used for every packet.
    One {
        /// Ordered packet fields.
        fields: SchemeFieldList,
    },
    /// Multiple topologies selected by a tricky byte.
    Group {
        /// Ordered group variants.
        variants: Box<[GroupVariantLayout]>,
    },
}

/// One variant in a grouped topology.
#[derive(Debug, Clone, PartialEq)]
pub struct GroupVariantLayout {
    /// Tricky-byte key used to select this variant.
    pub key: u8,
    /// Packet type supported by this variant.
    pub pack_type: PackTypeGroup,
    /// Ordered packet fields.
    pub fields: SchemeFieldList,
}

impl Eq for GroupVariantLayout {}

fn fields_equal(left: &[PackFields], right: &[PackFields]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right.iter())
            .all(|(left_field, right_field)| field_equal(left_field, right_field))
}

fn field_equal(left: &PackFields, right: &PackFields) -> bool {
    match left {
        PackFields::IdSender(left_len) => {
            matches!(right, PackFields::IdSender(right_len) if left_len == right_len)
        },
        PackFields::IdReceiver(left_len) => {
            matches!(right, PackFields::IdReceiver(right_len) if left_len == right_len)
        },
        PackFields::IdConnect(left_len) => {
            matches!(right, PackFields::IdConnect(right_len) if left_len == right_len)
        },
        PackFields::Len(left_len) => {
            matches!(right, PackFields::Len(right_len) if left_len == right_len)
        },
        PackFields::Counter(left_len) => {
            matches!(right, PackFields::Counter(right_len) if left_len == right_len)
        },
        PackFields::UserField(left_len) => {
            matches!(right, PackFields::UserField(right_len) if left_len == right_len)
        },
        PackFields::HeadCRC(left_len) => {
            matches!(right, PackFields::HeadCRC(right_len) if left_len == right_len)
        },
        PackFields::TTL(left_len) => {
            matches!(right, PackFields::TTL(right_len) if left_len == right_len)
        },
        PackFields::Nonce(left_len) => {
            matches!(right, PackFields::Nonce(right_len) if left_len == right_len)
        },
        PackFields::TrickyByte => matches!(right, PackFields::TrickyByte),
    }
}

impl ConnectionConfig {
    /// Serializes this configuration back into a canonical `wis:` string.
    ///
    /// The serializer emits every effective parameter value, including builder
    /// defaults, so importing the result recreates the same configuration. It returns
    /// an error if the manually constructed fields are inconsistent.
    pub fn to_wis(&self) -> Result<String, String> {
        self.validate_for_serialization()?;
        let mut fields = Vec::new();
        push_scheme_fields(&mut fields, &self.scheme_layout)?;
        push_param_fields(
            &mut fields,
            &self.connect_param,
            self.percent_fake_any_packets,
        )?;
        push_bytes(
            &mut fields,
            "connection.default_enc_key",
            &self.default_enc_key,
        );
        push_seed_field(&mut fields, "seeds.nonce", self.seeds.nonce.as_deref());
        push_seed_field(&mut fields, "seeds.random", self.seeds.random.as_deref());
        push_seed_field(
            &mut fields,
            "seeds.user_field",
            self.seeds.user_field.as_deref(),
        );
        push_seed_field(&mut fields, "seeds.crc", self.seeds.crc.as_deref());
        push_bytes(&mut fields, "seeds.handmaker", &self.seeds.handmaker);
        push_seed_field(&mut fields, "seeds.tricky", self.seeds.tricky.as_deref());
        Codec::serialize(&fields)
    }

    fn validate_for_serialization(&self) -> Result<(), String> {
        let layout_scheme = self.scheme_layout.build_scheme()?;
        if layout_scheme != *self.connect_param.sheme() {
            return Err(
                "connection configuration mismatch: scheme_layout does not match connect_param"
                    .to_string(),
            );
        }

        let scaled_percent = match self.percent_fake_any_packets {
            Some(value) => Some(float_to_u32_scaled(value)?),
            None => None,
        };
        if scaled_percent != self.connect_param.percent_fake_any_packets() {
            return Err(
                "connection configuration mismatch: percent_fake_any_packets does not match \
                 connect_param"
                    .to_string(),
            );
        }

        validate_nonempty_bytes("connection.default_enc_key", &self.default_enc_key)?;
        validate_nonempty_bytes("seeds.handmaker", &self.seeds.handmaker)?;
        validate_optional_nonempty_bytes("seeds.nonce", self.seeds.nonce.as_deref())?;
        validate_optional_nonempty_bytes("seeds.random", self.seeds.random.as_deref())?;
        validate_optional_nonempty_bytes("seeds.user_field", self.seeds.user_field.as_deref())?;
        validate_optional_nonempty_bytes("seeds.crc", self.seeds.crc.as_deref())?;
        validate_optional_nonempty_bytes("seeds.tricky", self.seeds.tricky.as_deref())?;
        Ok(())
    }
}

/// Parses a complete connection configuration.
///
/// This function requires `connection.default_enc_key` and `seeds.handmaker`.
/// It builds [`WsConnectParam`] through the production builder and leaves identity
/// values to the caller.
pub fn parse_connection_config(input: &str) -> Result<ConnectionConfig, String> {
    let mut spec = ConfigSpec::parse(input)?;
    let connect_param = spec.build_connect_param()?;
    let percent_fake_any_packets = spec.params.percent_fake_any_packets;
    let default_enc_key = spec
        .default_enc_key
        .take()
        .ok_or_else(|| missing("connection.default_enc_key"))?;
    let handmaker = spec
        .seeds
        .handmaker
        .take()
        .ok_or_else(|| missing("seeds.handmaker"))?;
    let seeds = Seeds {
        nonce: spec.seeds.nonce,
        random: spec.seeds.random,
        user_field: spec.seeds.user_field,
        crc: spec.seeds.crc,
        handmaker,
        tricky: spec.seeds.tricky,
    };
    Ok(ConnectionConfig {
        connect_param,
        default_enc_key,
        seeds,
        scheme_layout: spec.scheme,
        percent_fake_any_packets,
    })
}

/// Parses only the scheme and [`WsConnectParam`] portion of a configuration.
///
/// Connection-key and seed keys may be present, but they are not required. This is
/// useful when the application obtains keys and seeds from another source.
pub fn parse_connect_param(input: &str) -> Result<WsConnectParam, String> {
    ConfigSpec::parse(input)?.build_connect_param()
}

/// Serializes a [`ConnectionConfig`] into a canonical `wis:` string.
///
/// This is a free-function alias for [`ConnectionConfig::to_wis`].
pub fn serialize_connection_config(config: &ConnectionConfig) -> Result<String, String> {
    config.to_wis()
}

struct ConfigSpec {
    scheme: SchemeLayout,
    params: ParamSpec,
    default_enc_key: Option<Box<[u8]>>,
    seeds: SeedsSpec,
}

impl ConfigSpec {
    fn parse(input: &str) -> Result<Self, String> {
        let parsed_fields = Codec::parse(input)?;
        let mut values: BTreeMap<String, Value> = parsed_fields
            .into_iter()
            .map(|field| (field.name, field.value))
            .collect();

        let scheme = parse_scheme(&mut values)?;
        let params = parse_params(&mut values)?;
        let default_enc_key = take_optional_bytes(&mut values, "connection.default_enc_key")?;
        let seeds = SeedsSpec {
            nonce: take_optional_bytes(&mut values, "seeds.nonce")?,
            random: take_optional_bytes(&mut values, "seeds.random")?,
            user_field: take_optional_bytes(&mut values, "seeds.user_field")?,
            crc: take_optional_bytes(&mut values, "seeds.crc")?,
            handmaker: take_optional_bytes(&mut values, "seeds.handmaker")?,
            tricky: take_optional_bytes(&mut values, "seeds.tricky")?,
        };

        if let Some(name) = values.keys().next() {
            return Err(format!("unknown config field: {name}"));
        }

        Ok(Self {
            scheme,
            params,
            default_enc_key,
            seeds,
        })
    }

    fn build_connect_param(&self) -> Result<WsConnectParam, String> {
        let scheme = self.scheme.build_scheme()?;
        let mut builder = WsConnectParamBuilder::new(scheme);
        let ParamSpec {
            mtu,
            instant_feedback_on_packet_loss,
            max_ms_latency,
            min_ms_latency,
            start_ms_latency,
            latency_increase_coefficient,
            sleep_time_fback,
            rto_noise_filtering,
            maximum_length_udp_queue_packages,
            maximum_length_fback_queue_packages,
            maximum_length_queue_unconfirmed_packages,
            max_num_attempts_resend_package,
            max_len_file,
            intermediate_questionable_packages_queue,
            safe_mesh,
            tcp_mode,
            percent_fake_any_packets,
            length_trimming_range,
            ttl,
        } = self.params;

        macro_rules! apply_optional {
            ($builder:ident, $value:expr, $setter:ident) => {
                if let Some(value) = $value {
                    $builder = $builder.$setter(value);
                }
            };
        }

        apply_optional!(builder, mtu, mtu);
        apply_optional!(
            builder,
            instant_feedback_on_packet_loss,
            instant_feedback_on_packet_loss
        );
        apply_optional!(builder, max_ms_latency, max_ms_latency);
        apply_optional!(builder, min_ms_latency, min_ms_latency);
        apply_optional!(builder, start_ms_latency, start_ms_latency);
        apply_optional!(
            builder,
            latency_increase_coefficient,
            latency_increase_coefficient
        );
        apply_optional!(builder, sleep_time_fback, sleep_time_fback);
        apply_optional!(builder, rto_noise_filtering, rto_noise_filtering);
        apply_optional!(
            builder,
            maximum_length_udp_queue_packages,
            maximum_length_udp_queue_packages
        );
        apply_optional!(
            builder,
            maximum_length_fback_queue_packages,
            maximum_length_fback_queue_packages
        );
        apply_optional!(
            builder,
            maximum_length_queue_unconfirmed_packages,
            maximum_length_queue_unconfirmed_packages
        );
        apply_optional!(
            builder,
            max_num_attempts_resend_package,
            max_num_attempts_resend_package
        );

        if let Some(value) = max_len_file {
            match value {
                MaxLenFileSpec::Default => {},
                MaxLenFileSpec::None => {
                    builder = builder.max_len_file(None);
                },
                MaxLenFileSpec::Limit(limit) => {
                    builder = builder.max_len_file(Some(limit));
                },
            }
        }
        apply_optional!(
            builder,
            intermediate_questionable_packages_queue,
            intermediate_questionable_packages_queue
        );
        apply_optional!(builder, safe_mesh, safe_mesh);
        apply_optional!(builder, tcp_mode, tcp_mode);
        if let Some(value) = percent_fake_any_packets {
            builder = builder.percent_fake_any_packets(Some(value));
        }
        if let Some(value) = length_trimming_range {
            builder = builder.length_trimming_range(Some(value));
        }
        if let Some(value) = ttl {
            let ttl = Ttl::new(value.max, value.edit, value.start, value.forced_pruning)?;
            builder = builder.ttl_max_start_cost(ttl);
        }

        builder.build()
    }
}

impl SchemeLayout {
    fn build_scheme(&self) -> Result<PackScheme, String> {
        match &self.mode {
            SchemeLayoutMode::One { fields } => {
                let topology = PackTopology::new(
                    self.tag_len,
                    fields.as_slice(),
                    self.data_save,
                    self.tcp_mode,
                )?;
                Ok(PackScheme::OnePack(topology))
            },
            SchemeLayoutMode::Group { variants } => {
                let mut input = Vec::with_capacity(variants.len());
                for variant in variants.iter() {
                    input.push((
                        variant.fields.as_slice().to_vec().into_boxed_slice(),
                        variant.pack_type,
                        variant.key,
                    ));
                }
                let group =
                    GroupTopology::new(&input, self.tag_len, self.data_save, self.tcp_mode)?;
                Ok(PackScheme::GroupPack(group))
            },
        }
    }
}

struct SeedsSpec {
    nonce: Option<Box<[u8]>>,
    random: Option<Box<[u8]>>,
    user_field: Option<Box<[u8]>>,
    crc: Option<Box<[u8]>>,
    handmaker: Option<Box<[u8]>>,
    tricky: Option<Box<[u8]>>,
}

#[derive(Clone, Copy)]
struct ParamSpec {
    mtu: Option<usize>,
    instant_feedback_on_packet_loss: Option<bool>,
    max_ms_latency: Option<f32>,
    min_ms_latency: Option<f32>,
    start_ms_latency: Option<f32>,
    latency_increase_coefficient: Option<f32>,
    sleep_time_fback: Option<f32>,
    rto_noise_filtering: Option<f32>,
    maximum_length_udp_queue_packages: Option<usize>,
    maximum_length_fback_queue_packages: Option<usize>,
    maximum_length_queue_unconfirmed_packages: Option<usize>,
    max_num_attempts_resend_package: Option<usize>,
    max_len_file: Option<MaxLenFileSpec>,
    intermediate_questionable_packages_queue: Option<bool>,
    safe_mesh: Option<bool>,
    tcp_mode: Option<bool>,
    percent_fake_any_packets: Option<f32>,
    length_trimming_range: Option<usize>,
    ttl: Option<TtlSpec>,
}

#[derive(Clone, Copy)]
struct TtlSpec {
    max: u64,
    edit: i64,
    start: u64,
    forced_pruning: bool,
}

#[derive(Clone, Copy)]
enum MaxLenFileSpec {
    Default,
    None,
    Limit(usize),
}

fn parse_scheme(values: &mut BTreeMap<String, Value>) -> Result<SchemeLayout, String> {
    let mode = take_string(values, "scheme.mode")?;
    let tag_len = take_usize(values, "scheme.tag_len")?;
    let data_save = take_bool(values, "scheme.data_save")?;
    let tcp_mode = take_bool(values, "scheme.tcp_mode")?;

    let mode = if mode.eq_ignore_ascii_case("one") {
        let fields = take_fields(values, "scheme.one.fields")?;
        SchemeLayoutMode::One { fields }
    } else if mode.eq_ignore_ascii_case("group") {
        let count = take_usize(values, "scheme.group.count")?;
        if count > 255 {
            return Err("scheme.group.count must be <= 255".to_string());
        }
        let mut variants = Vec::with_capacity(count);
        for index in 0..count {
            let key_name = format!("scheme.group.{index}.key");
            let type_name = format!("scheme.group.{index}.type");
            let fields_name = format!("scheme.group.{index}.fields");
            let key = take_byte(values, &key_name)?;
            let pack_type = take_pack_type(values, &type_name)?;
            let fields = take_fields(values, &fields_name)?;
            variants.push(GroupVariantLayout {
                key,
                pack_type,
                fields,
            });
        }
        SchemeLayoutMode::Group {
            variants: variants.into_boxed_slice(),
        }
    } else {
        return Err("config field 'scheme.mode' must be 'one' or 'group'".to_string());
    };

    Ok(SchemeLayout {
        tag_len,
        data_save,
        tcp_mode,
        mode,
    })
}

fn parse_params(values: &mut BTreeMap<String, Value>) -> Result<ParamSpec, String> {
    let max_len_file = match values.remove("param.max_len_file") {
        Some(value) => Some(parse_max_len_file("param.max_len_file", value)?),
        None => None,
    };

    let ttl = if has_any_ttl_field(values) {
        Some(TtlSpec {
            max: take_u64(values, "param.ttl.max")?,
            edit: take_i64(values, "param.ttl.edit")?,
            start: take_u64(values, "param.ttl.start")?,
            forced_pruning: take_bool(values, "param.ttl.forced_pruning")?,
        })
    } else {
        None
    };

    Ok(ParamSpec {
        mtu: take_optional_usize(values, "param.mtu")?,
        instant_feedback_on_packet_loss: take_optional_bool(
            values,
            "param.instant_feedback_on_packet_loss",
        )?,
        max_ms_latency: take_optional_f32(values, "param.max_ms_latency")?,
        min_ms_latency: take_optional_f32(values, "param.min_ms_latency")?,
        start_ms_latency: take_optional_f32(values, "param.start_ms_latency")?,
        latency_increase_coefficient: take_optional_f32(
            values,
            "param.latency_increase_coefficient",
        )?,
        sleep_time_fback: take_optional_f32(values, "param.sleep_time_fback")?,
        rto_noise_filtering: take_optional_f32(values, "param.rto_noise_filtering")?,
        maximum_length_udp_queue_packages: take_optional_usize(
            values,
            "param.maximum_length_udp_queue_packages",
        )?,
        maximum_length_fback_queue_packages: take_optional_usize(
            values,
            "param.maximum_length_fback_queue_packages",
        )?,
        maximum_length_queue_unconfirmed_packages: take_optional_usize(
            values,
            "param.maximum_length_queue_unconfirmed_packages",
        )?,
        max_num_attempts_resend_package: take_optional_usize(
            values,
            "param.max_num_attempts_resend_package",
        )?,
        max_len_file,
        intermediate_questionable_packages_queue: take_optional_bool(
            values,
            "param.intermediate_questionable_packages_queue",
        )?,
        safe_mesh: take_optional_bool(values, "param.safe_mesh")?,
        tcp_mode: take_optional_bool(values, "param.tcp_mode")?,
        percent_fake_any_packets: take_optional_f32(values, "param.percent_fake_any_packets")?,
        length_trimming_range: take_optional_usize(values, "param.length_trimming_range")?,
        ttl,
    })
}

fn has_any_ttl_field(values: &BTreeMap<String, Value>) -> bool {
    values.contains_key("param.ttl.max")
        || values.contains_key("param.ttl.edit")
        || values.contains_key("param.ttl.start")
        || values.contains_key("param.ttl.forced_pruning")
}

fn parse_max_len_file(name: &str, value: Value) -> Result<MaxLenFileSpec, String> {
    let text = value_as_string(name, value)?;
    if text.eq_ignore_ascii_case("default") {
        return Ok(MaxLenFileSpec::Default);
    }
    if text.eq_ignore_ascii_case("none") {
        return Ok(MaxLenFileSpec::None);
    }
    text.parse::<usize>()
        .map(MaxLenFileSpec::Limit)
        .map_err(|_| {
            format!("config field '{name}' must be 'default', 'none', or a decimal integer")
        })
}

fn take_pack_type(
    values: &mut BTreeMap<String, Value>,
    name: &str,
) -> Result<PackTypeGroup, String> {
    let text = take_string(values, name)?;
    if text.eq_ignore_ascii_case("data") {
        Ok(PackTypeGroup::Data)
    } else if text.eq_ignore_ascii_case("fback") {
        Ok(PackTypeGroup::Fback)
    } else if text.eq_ignore_ascii_case("any") {
        Ok(PackTypeGroup::Any)
    } else {
        Err(format!(
            "config field '{name}' must be one of: data, fback, any"
        ))
    }
}

fn take_fields(
    values: &mut BTreeMap<String, Value>,
    name: &str,
) -> Result<SchemeFieldList, String> {
    let text = take_string(values, name)?;
    parse_fields_spec(&text)
}

const SIZED_FIELDS: [(&str, fn(usize) -> PackFields); 9] = [
    ("counter", PackFields::Counter),
    ("idsender", PackFields::IdSender),
    ("idreceiver", PackFields::IdReceiver),
    ("idconnect", PackFields::IdConnect),
    ("len", PackFields::Len),
    ("headcrc", PackFields::HeadCRC),
    ("ttl", PackFields::TTL),
    ("nonce", PackFields::Nonce),
    ("userfield", PackFields::UserField),
];

fn parse_fields_spec(input: &str) -> Result<SchemeFieldList, String> {
    let mut fields = Vec::new();
    for raw_token in input.split(',') {
        let token = raw_token.trim();
        if token.is_empty() {
            return Err("packet field list contains an empty token".to_string());
        }
        fields.push(parse_field_token(token)?);
    }
    Ok(fields.into())
}

fn parse_field_token(token: &str) -> Result<PackFields, String> {
    let (field_name, length) = match token.split_once(':') {
        Some((name, length)) => (name, Some(length)),
        None => (token, None),
    };
    if field_name.is_empty() {
        return Err("packet field name cannot be empty".to_string());
    }
    if field_name.eq_ignore_ascii_case("trickybyte") {
        if length.is_some() {
            return Err(format!(
                "packet field '{field_name}' does not accept a length"
            ));
        }
        return Ok(PackFields::TrickyByte);
    }
    for &(name, constructor) in &SIZED_FIELDS {
        if field_name.eq_ignore_ascii_case(name) {
            return Ok(constructor(parse_field_length(field_name, length)?));
        }
    }
    Err(format!("unknown packet field: {field_name}"))
}

fn parse_field_length(field_name: &str, length: Option<&str>) -> Result<usize, String> {
    let length = match length {
        Some(length) if !length.is_empty() => length,
        Some(_) => {
            return Err(format!(
                "packet field '{field_name}' has invalid decimal length"
            ));
        },
        None => {
            return Err(format!(
                "packet field '{field_name}' requires a decimal length"
            ));
        },
    };
    length
        .parse::<usize>()
        .map_err(|_| format!("packet field '{field_name}' has invalid decimal length"))
}

fn take_optional_bytes(
    values: &mut BTreeMap<String, Value>,
    name: &str,
) -> Result<Option<Box<[u8]>>, String> {
    match values.remove(name) {
        Some(Value::Bytes(bytes)) => Ok(Some(bytes)),
        Some(_) => Err(format!("config field '{name}' must be bytes (bb)")),
        None => Ok(None),
    }
}

fn take_string(values: &mut BTreeMap<String, Value>, name: &str) -> Result<String, String> {
    let value = values.remove(name).ok_or_else(|| missing(name))?;
    value_as_string(name, value)
}

fn value_as_string(name: &str, value: Value) -> Result<String, String> {
    match value {
        Value::String(text) => Ok(text),
        _ => Err(format!("config field '{name}' must be a string (ss)")),
    }
}

fn take_usize(values: &mut BTreeMap<String, Value>, name: &str) -> Result<usize, String> {
    let value = values.remove(name).ok_or_else(|| missing(name))?;
    value_as_usize(name, value)
}

fn value_as_usize(name: &str, value: Value) -> Result<usize, String> {
    match value {
        Value::Unsigned(number) => usize::try_from(number)
            .map_err(|_| format!("config field '{name}' does not fit in usize")),
        _ => Err(format!(
            "config field '{name}' must be an unsigned integer (uu)"
        )),
    }
}

fn take_optional_usize(
    values: &mut BTreeMap<String, Value>,
    name: &str,
) -> Result<Option<usize>, String> {
    match values.remove(name) {
        Some(value) => value_as_usize(name, value).map(Some),
        None => Ok(None),
    }
}

fn take_u64(values: &mut BTreeMap<String, Value>, name: &str) -> Result<u64, String> {
    let value = values.remove(name).ok_or_else(|| missing(name))?;
    match value {
        Value::Unsigned(number) => Ok(number),
        _ => Err(format!(
            "config field '{name}' must be an unsigned integer (uu)"
        )),
    }
}

fn take_i64(values: &mut BTreeMap<String, Value>, name: &str) -> Result<i64, String> {
    let text = take_string(values, name)?;
    text.parse::<i64>()
        .map_err(|err| format!("config field '{name}' must be a signed decimal integer: {err}"))
}

fn take_bool(values: &mut BTreeMap<String, Value>, name: &str) -> Result<bool, String> {
    let value = values.remove(name).ok_or_else(|| missing(name))?;
    value_as_bool(name, value)
}

fn value_as_bool(name: &str, value: Value) -> Result<bool, String> {
    match value {
        Value::Bool(flag) => Ok(flag),
        _ => Err(format!("config field '{name}' must be a boolean (t)")),
    }
}

fn take_optional_bool(
    values: &mut BTreeMap<String, Value>,
    name: &str,
) -> Result<Option<bool>, String> {
    match values.remove(name) {
        Some(value) => value_as_bool(name, value).map(Some),
        None => Ok(None),
    }
}

fn take_optional_f32(
    values: &mut BTreeMap<String, Value>,
    name: &str,
) -> Result<Option<f32>, String> {
    match values.remove(name) {
        Some(value) => value_as_f32(name, value).map(Some),
        None => Ok(None),
    }
}

fn value_as_f32(name: &str, value: Value) -> Result<f32, String> {
    match value {
        Value::String(text) => text
            .parse::<f32>()
            .map_err(|err| format!("config field '{name}' must be a decimal number: {err}")),
        Value::Float(number) => Ok(f64_to_f32::convert(number)),
        _ => Err(format!(
            "config field '{name}' must be a decimal number (ss) or float (ff)"
        )),
    }
}

mod f64_to_f32 {
    const F64_FRACTION_MASK: u64 = 0x000f_ffff_ffff_ffff;
    const F32_SIGN_MASK: u32 = 0x8000_0000;
    const F32_INFINITY_BITS: u32 = 0x7f80_0000;
    const F32_QUIET_NAN_BITS: u32 = 0x7fc0_0000;
    const F32_NORMAL_SHIFT: u32 = 29;
    const F32_NORMAL_REMAINDER_MASK: u64 = 0x1fff_ffff;
    const F32_NORMAL_HALFWAY: u64 = 1u64 << 28;
    const F32_NORMALIZED_LIMIT: u64 = 1u64 << 24;
    const F32_NORMAL_HIDDEN: u64 = 1u64 << 23;
    const F32_FRACTION_MASK_U64: u64 = 0x007f_ffff;

    pub(super) fn convert(value: f64) -> f32 {
        let bits = value.to_bits();
        let sign = if (bits >> 63) == 0 {
            0u32
        } else {
            F32_SIGN_MASK
        };
        let exponent_raw = low_u32((bits >> 52) & 0x7ff);
        let fraction = bits & F64_FRACTION_MASK;

        if exponent_raw == 0x7ff {
            let payload = if fraction == 0 {
                F32_INFINITY_BITS
            } else {
                F32_QUIET_NAN_BITS
            };
            return f32::from_bits(sign | payload);
        }
        if exponent_raw == 0 {
            return f32::from_bits(sign);
        }

        let significand = fraction | (1u64 << 52);
        let exponent_raw_i32 = i32::try_from(exponent_raw).unwrap_or_default();
        let unbiased = exponent_raw_i32.saturating_sub(1023);

        if unbiased < -150 {
            return f32::from_bits(sign);
        }
        if unbiased < -126 {
            let shift_i32 = unbiased
                .checked_neg()
                .and_then(|value| value.checked_sub(97))
                .unwrap_or_default();
            let shift = u32::try_from(shift_i32).unwrap_or_default();
            let quotient = significand >> shift;
            let mask = (1u64 << shift).saturating_sub(1);
            let remainder = significand & mask;
            let halfway_shift = shift.saturating_sub(1);
            let halfway = 1u64 << halfway_shift;
            let rounded = round_shifted(quotient, remainder, halfway);
            return f32::from_bits(sign | low_u32(rounded));
        }

        let remainder = significand & F32_NORMAL_REMAINDER_MASK;
        let mut normalized = round_shifted(
            significand >> F32_NORMAL_SHIFT,
            remainder,
            F32_NORMAL_HALFWAY,
        );
        let mut result_exponent = unbiased;
        if normalized == F32_NORMALIZED_LIMIT {
            normalized = F32_NORMAL_HIDDEN;
            result_exponent = result_exponent.checked_add(1).unwrap_or(result_exponent);
        }
        if result_exponent > 127 {
            return f32::from_bits(sign | F32_INFINITY_BITS);
        }
        let exponent_field_i32 = result_exponent.checked_add(127).unwrap_or_default();
        let exponent_field = u32::try_from(exponent_field_i32).unwrap_or_default();
        let fraction_u32 = low_u32(normalized & F32_FRACTION_MASK_U64);
        f32::from_bits(sign | (exponent_field << 23) | fraction_u32)
    }

    fn round_shifted(quotient: u64, remainder: u64, halfway: u64) -> u64 {
        let round_up = remainder > halfway || (remainder == halfway && (quotient & 1) == 1);
        if round_up {
            quotient.saturating_add(1)
        } else {
            quotient
        }
    }

    fn low_u32(value: u64) -> u32 {
        u32::try_from(value & u64::from(u32::MAX)).unwrap_or_default()
    }
}

fn take_byte(values: &mut BTreeMap<String, Value>, name: &str) -> Result<u8, String> {
    let value = values.remove(name).ok_or_else(|| missing(name))?;
    match value {
        Value::Byte(byte) => Ok(byte),
        _ => Err(format!("config field '{name}' must be a single byte (b)")),
    }
}

fn missing(name: &str) -> String {
    format!("missing required config field: {name}")
}

fn validate_nonempty_bytes(name: &str, value: &[u8]) -> Result<(), String> {
    if value.is_empty() {
        Err(format!("config field '{name}' cannot be empty"))
    } else {
        Ok(())
    }
}

fn validate_optional_nonempty_bytes(name: &str, value: Option<&[u8]>) -> Result<(), String> {
    match value {
        Some(bytes) => validate_nonempty_bytes(name, bytes),
        None => Ok(()),
    }
}

fn push_scheme_fields(fields: &mut Vec<Field>, layout: &SchemeLayout) -> Result<(), String> {
    match &layout.mode {
        SchemeLayoutMode::One {
            fields: topology_fields,
        } => {
            push_string(fields, "scheme.mode", "one");
            push_scheme_common(fields, layout)?;
            push_string(
                fields,
                "scheme.one.fields",
                format_fields(topology_fields.as_slice()),
            );
        },
        SchemeLayoutMode::Group { variants } => {
            push_string(fields, "scheme.mode", "group");
            push_scheme_common(fields, layout)?;
            push_usize(fields, "scheme.group.count", variants.len())?;
            for (index, variant) in variants.iter().enumerate() {
                let prefix = format!("scheme.group.{index}.");
                push_byte(fields, &format!("{prefix}key"), variant.key);
                push_string(
                    fields,
                    &format!("{prefix}type"),
                    pack_type_name(variant.pack_type),
                );
                push_string(
                    fields,
                    &format!("{prefix}fields"),
                    format_fields(variant.fields.as_slice()),
                );
            }
        },
    }
    Ok(())
}

fn push_scheme_common(fields: &mut Vec<Field>, layout: &SchemeLayout) -> Result<(), String> {
    push_usize(fields, "scheme.tag_len", layout.tag_len)?;
    push_bool(fields, "scheme.data_save", layout.data_save);
    push_bool(fields, "scheme.tcp_mode", layout.tcp_mode);
    Ok(())
}

fn push_param_fields(
    fields: &mut Vec<Field>,
    param: &WsConnectParam,
    percent_fake_any_packets: Option<f32>,
) -> Result<(), String> {
    push_usize(fields, "param.mtu", param.mtu())?;
    push_bool(
        fields,
        "param.instant_feedback_on_packet_loss",
        param.instant_feedback_on_packet_loss(),
    );
    push_f32(fields, "param.max_ms_latency", param.max_ms_latency());
    push_f32(fields, "param.min_ms_latency", param.min_ms_latency());
    push_f32(fields, "param.start_ms_latency", param.start_ms_latency());
    push_f32(
        fields,
        "param.latency_increase_coefficient",
        param.latency_increase_coefficient(),
    );
    push_f32(fields, "param.sleep_time_fback", param.sleep_time_fback());
    push_f32(
        fields,
        "param.rto_noise_filtering",
        param.rto_noise_filtering(),
    );
    push_usize(
        fields,
        "param.maximum_length_udp_queue_packages",
        param.maximum_length_udp_queue_packages(),
    )?;
    push_usize(
        fields,
        "param.maximum_length_fback_queue_packages",
        param.maximum_length_fback_queue_packages(),
    )?;
    push_usize(
        fields,
        "param.maximum_length_queue_unconfirmed_packages",
        param.maximum_length_queue_unconfirmed_packages(),
    )?;
    push_usize(
        fields,
        "param.max_num_attempts_resend_package",
        param.max_num_attempts_resend_package(),
    )?;
    match param.max_len_file() {
        Some(limit) => push_string(fields, "param.max_len_file", limit.to_string()),
        None => push_string(fields, "param.max_len_file", "none"),
    }
    push_bool(
        fields,
        "param.intermediate_questionable_packages_queue",
        param.intermediate_questionable_packages_queue(),
    );
    push_bool(fields, "param.safe_mesh", param.safe_mesh());
    push_bool(fields, "param.tcp_mode", param.tcp_mode());
    if let Some(value) = percent_fake_any_packets {
        push_f32(fields, "param.percent_fake_any_packets", value);
    }
    if let Some(value) = param.length_trimming_range() {
        push_usize(fields, "param.length_trimming_range", value)?;
    }
    if let Some(ttl) = param.ttl_max_start_cost() {
        push_unsigned(fields, "param.ttl.max", ttl.max());
        push_string(fields, "param.ttl.edit", ttl.edit().to_string());
        push_unsigned(fields, "param.ttl.start", ttl.start());
        push_bool(fields, "param.ttl.forced_pruning", ttl.forced_pruning());
    }
    Ok(())
}

fn push_seed_field(fields: &mut Vec<Field>, name: &str, value: Option<&[u8]>) {
    if let Some(bytes) = value {
        push_bytes(fields, name, bytes);
    }
}

fn push_bytes(fields: &mut Vec<Field>, name: &str, value: &[u8]) {
    fields.push(Field {
        name: name.to_string(),
        value: Value::Bytes(value.to_vec().into_boxed_slice()),
    });
}

fn push_string(fields: &mut Vec<Field>, name: &str, value: impl Into<String>) {
    fields.push(Field {
        name: name.to_string(),
        value: Value::String(value.into()),
    });
}

fn push_usize(fields: &mut Vec<Field>, name: &str, value: usize) -> Result<(), String> {
    let value =
        u64::try_from(value).map_err(|_| format!("config field '{name}' does not fit in u64"))?;
    push_unsigned(fields, name, value);
    Ok(())
}

fn push_unsigned(fields: &mut Vec<Field>, name: &str, value: u64) {
    fields.push(Field {
        name: name.to_string(),
        value: Value::Unsigned(value),
    });
}

fn push_byte(fields: &mut Vec<Field>, name: &str, value: u8) {
    fields.push(Field {
        name: name.to_string(),
        value: Value::Byte(value),
    });
}

fn push_bool(fields: &mut Vec<Field>, name: &str, value: bool) {
    fields.push(Field {
        name: name.to_string(),
        value: Value::Bool(value),
    });
}

fn push_f32(fields: &mut Vec<Field>, name: &str, value: f32) {
    push_string(fields, name, value.to_string());
}

fn format_fields(fields: &[PackFields]) -> String {
    let mut output = String::new();
    for (index, field) in fields.iter().enumerate() {
        if index != 0 {
            output.push(',');
        }
        push_field_text(&mut output, field);
    }
    output
}

fn push_field_text(output: &mut String, field: &PackFields) {
    match field {
        PackFields::TrickyByte => output.push_str("TrickyByte"),
        PackFields::Counter(length) => push_length_field(output, "Counter:", *length),
        PackFields::IdSender(length) => push_length_field(output, "IdSender:", *length),
        PackFields::IdReceiver(length) => push_length_field(output, "IdReceiver:", *length),
        PackFields::IdConnect(length) => push_length_field(output, "IdConnect:", *length),
        PackFields::Len(length) => push_length_field(output, "Len:", *length),
        PackFields::HeadCRC(length) => push_length_field(output, "HeadCRC:", *length),
        PackFields::TTL(length) => push_length_field(output, "TTL:", *length),
        PackFields::Nonce(length) => push_length_field(output, "Nonce:", *length),
        PackFields::UserField(length) => push_length_field(output, "UserField:", *length),
    }
}

fn push_length_field(output: &mut String, prefix: &str, length: usize) {
    output.push_str(prefix);
    let _ = write!(output, "{length}");
}

fn pack_type_name(pack_type: PackTypeGroup) -> &'static str {
    match pack_type {
        PackTypeGroup::Data => "data",
        PackTypeGroup::Fback => "fback",
        PackTypeGroup::Any => "any",
    }
}

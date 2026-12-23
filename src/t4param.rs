//Gaoo~~~ :3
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
use std::cmp;

use crate::t1queues::WSFbackQueue;
use crate::w1types::{PackScheme, Ttl};
use crate::w1utils::float_to_u32_scaled;

use crate::{checked_cast, w1utils};

/// Randomization configuration derived from a [`WsConnectParam`].
#[derive(Debug, PartialEq, Clone)]
pub struct RandConfig {
    /// Scaled fake-packet probability (`0..=u32::MAX`), if configured.
    pub percent_fake_any_packets: Option<u32>,
    /// Randomized payload-length and padding range parameter, if configured.
    pub length_trimming_range: Option<usize>,
}

impl RandConfig {
    /// Returns `true` when fake packets or randomized payload lengths need a random source.
    pub fn need_use_random(&self) -> bool {
        self.percent_fake_any_packets.is_some() || self.length_trimming_range.is_some()
    }
}

/// Scheme-derived limits used to validate [`WsConnectParam`].
#[derive(Debug, PartialEq, Clone)]
pub struct NeedyParam {
    /// Maximum packet overhead across data and fback topologies.
    pub absolute_maximal_overhead: usize,
    /// Maximum fback packet overhead.
    pub absolute_maximal_fback_overhead: usize,
    /// Size in bytes of the topology counter field.
    pub counter_slice_len: usize,
    /// Size in bytes of the TTL field, when the scheme has one.
    pub ttl_slice_len: Option<usize>,
    /// `true` only when every topology variant in the scheme has a TTL field.
    ///
    /// For a single topology this is `ttl_slice().is_some()`. For a group this is
    /// `true` only when `all_have_ttl_field()` returns `Some((true, _))`; mixed
    /// variants (`Some((false, _))`) and groups without TTL (`None`) are `false`.
    pub all_have_ttl: bool,
    /// `true` only when every topology variant in the scheme has a `Len` field.
    ///
    /// This is `matches!(scheme.all_have_len_field(), Some((true, _)))`: a single
    /// topology with `Len` is `true`, while mixed groups and schemes without `Len`
    /// are `false`.
    pub all_have_len: bool,
}

/// Build the scheme-derived limits used by [`WsConnectParam::new`].
///
/// `NeedyParam` contains:
/// - `absolute_maximal_overhead` — maximum packet overhead across the packet kinds
///   used by the scheme;
/// - `absolute_maximal_fback_overhead` — maximum fback packet overhead;
/// - `counter_slice_len` — size of the counter field;
/// - `ttl_slice_len` — optional size of the TTL field;
/// - `all_have_ttl` — whether every topology variant has a TTL field;
/// - `all_have_len` — whether every topology variant has a `Len` field.
pub fn get_max_len_ctr_len_ttl_len_opt(scheme: PackScheme) -> Result<NeedyParam, String> {
    let all_have_len = matches!(scheme.all_have_len_field(), Some((true, _)));
    Ok(match scheme {
        PackScheme::GroupPack(x) => {
            let counter_slice_len = x.all_have_counter_field().ok_or("PackScheme::GroupPack x.all_have_counter_field() == None; for this algorithm to work, all package topologies must have a counter field!")?;

            if !counter_slice_len.0 {
                return Err(
                    "PackScheme::GroupPack x.all_have_counter_field() == some(false, size), false ->; for this algorithm to work, all package topologies must have a counter field!".to_string(),
                );
            }

            let ttl_field = x.all_have_ttl_field();
            NeedyParam {
                absolute_maximal_overhead: cmp::max(
                    x.data_max_minimal_len(),
                    x.fback_max_minimal_len(),
                ),
                absolute_maximal_fback_overhead: x.fback_max_minimal_len(),
                counter_slice_len: counter_slice_len.1,
                ttl_slice_len: ttl_field.map(|(_, third)| third),
                all_have_ttl: matches!(ttl_field, Some((true, _))),
                all_have_len,
            }
        },
        PackScheme::OnePack(x) => {
            let ttl_slice = x.ttl_slice();
            NeedyParam {
                absolute_maximal_overhead: x.overhead_len(),
                // OnePack uses the same topology for data and fback, so both overheads match.
                absolute_maximal_fback_overhead: x.overhead_len(),
                counter_slice_len: x
                    .counter_slice()
                    .ok_or(
                        "The counter_slice() field in pack_topology is None, but it must be \
                             specified!",
                    )?
                    .2,
                ttl_slice_len: ttl_slice.map(|(_, _, third)| third),
                all_have_ttl: ttl_slice.is_some(),
                all_have_len,
            }
        },
    })
}

#[derive(Debug, PartialEq, Clone)]
///static algorithm settings that do not change—in other words, constants
///
/// All time values use caller-defined relative units. The same scale must be used for
/// `current_time` and every timing parameter; the library does not assume milliseconds.
pub struct WsConnectParam {
    scheme: PackScheme,
    mtu: usize,
    // The historical `_ms_` suffix does not imply milliseconds; these are relative units.
    min_ms_latency: f32,
    max_ms_latency: f32,
    start_ms_latency: f32,
    latency_increase_coefficient: f32,
    max_num_attempts_resend_package: usize,
    /// Fixed delay before a clean fback queue is serialized.
    ///
    /// Units match `current_time` and are caller-defined relative units, not necessarily
    /// milliseconds. The delay starts when the first packet enters an empty fback queue;
    /// later packets do not move it.
    sleep_time_fback: f32,
    /// Extra guard time added to the effective resend deadline.
    ///
    /// This value filters scheduling noise: it is not part of the raw RTO stored in
    /// `wait_queue.p_order`, and it is not added to the fback deadline. Units match
    /// `current_time` and are caller-defined relative units. Must be finite,
    /// non-negative, and no greater than half of `max_ms_latency`.
    rto_noise_filtering: f32,
    ttl: Option<Ttl>,
    maximum_length_udp_queue_packages: usize,
    maximum_length_fback_queue_packages: usize,
    maximum_length_queue_unconfirmed_packages: usize,
    instant_feedback_on_packet_loss: bool,
    ctr_max_capacity_real: u64,
    max_len_file: Option<usize>,
    intermediate_questionable_packages_queue: bool,
    safe_mesh: bool,
    tcp_mode: bool,
    pub(crate) need_use_random: RandConfig,
}

impl WsConnectParam {
    /// Creates and validates connection parameters.
    ///
    /// All timing values use caller-defined relative units and must use the same scale
    /// as the `now` argument passed to connection methods. Validation is structural
    /// and protocol-level only: queue sizes must be positive, satisfy
    /// `fback <= unconfirmed <= udp`, and fit the selected counter field's capacity.
    /// The fback queue must also fit its MTU-derived receive buffer. `max_len_file`
    /// rejects `Some(0)`; `None` makes the connection splitter use its 10 MiB fallback.
    ///
    /// Validation does not enforce a hard memory cap or reserve a memory budget.
    /// Choosing `mtu` and queue sizes for the target memory budget is the caller's
    /// responsibility: values that pass validation may still request huge allocations
    /// when a connection is constructed (such as `vec![0; mtu]` and queue arrays sized
    /// from the queue lengths), which can exhaust memory or abort the process.
    ///
    /// When `safe_mesh` is `true`, every topology variant in `scheme` must contain a
    /// `TTL` field; mixed groups (some variants with `TTL`, some without) and schemes
    /// without any `TTL` field are rejected. When `safe_mesh` is `false`, the existing
    /// mixed-TTL behavior is preserved: a `TTL` policy is required exactly when at
    /// least one variant has a `TTL` field, and variants without `TTL` receive no
    /// hop-lifetime protection. For mesh networks, ensure packets cannot live forever
    /// on those variants yourself, use only TTL-enabled variants, or set
    /// `safe_mesh(true)`.
    ///
    /// When `tcp_mode` is `true`, every topology variant in `scheme` must contain a
    /// `Len` field; mixed groups (some variants with `Len`, some without) and schemes
    /// without any `Len` field are rejected. This is a network-wide parameter
    /// independent of the topology constructor's `scheme.tcp_mode`; it exists because
    /// TCP/stream transports need a length field to delimit packet boundaries. When
    /// `tcp_mode` is `false`, `Len` is not required by this validation.
    ///
    /// # Errors
    ///
    /// Returns an error when structural/protocol parameters are invalid, including
    /// `safe_mesh = true` for a scheme where any topology variant lacks a TTL field,
    /// or `tcp_mode = true` for a scheme where any topology variant lacks a `Len`
    /// field. See [`WsConnectParamBuilder`] for the recommended owned builder.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        scheme: PackScheme,
        mtu: usize,
        instant_feedback_on_packet_loss: bool,
        /*
        // Queue size relationships:
        // - maximum_length_fback_queue_packages < maximum_length_queue_unconfirmed_packages <= maximum_length_udp_queue_packages
        // - All three are bounded by the counter capacity (ctr_max_capacity_real_usize) derived from the packet topology.
        // - maximum_length_fback_queue_packages is further limited by the Fback receive buffer size, which depends on MTU.
        // - intermediate_questionable_packages_queue, if provided, must be > 0 and also ≤ the counter capacity.
         */
        maximum_length_udp_queue_packages: usize,
        maximum_length_fback_queue_packages: usize,
        maximum_length_queue_unconfirmed_packages: usize,
        max_num_attempts_resend_package: usize,
        max_ms_latency: f32,   //>0
        min_ms_latency: f32,   //>0
        start_ms_latency: f32, //>0
        latency_increase_coefficient: f32,
        sleep_time_fback: f32,    //>=0 and <= max_ms_latency
        rto_noise_filtering: f32, //>=0 and <= max_ms_latency / 2
        ttl: Option<Ttl>,
        //rands
        percent_fake_any_packets: Option<f32>,
        length_trimming_range: Option<usize>,
        //rands
        max_len_file: Option<usize>,
        intermediate_questionable_packages_queue: bool,
        safe_mesh: bool,
        tcp_mode: bool,
    ) -> Result<Self, String> {
        let needy_param = get_max_len_ctr_len_ttl_len_opt(scheme.clone())?;

        if safe_mesh && !needy_param.all_have_ttl {
            return Err(
                "safe_mesh = true requires every topology variant to contain a TTL field; \
                 mixed or missing TTL fields are rejected because packets in variants without \
                 TTL have no hop-lifetime protection and may live forever. Add a TTL field to \
                 every topology variant or set safe_mesh(false) to accept this scheme."
                    .to_string(),
            );
        }

        if tcp_mode && !needy_param.all_have_len {
            return Err(
                "tcp_mode = true requires every topology variant to contain a Len field; \
                 mixed or missing Len fields are rejected because packets in variants without \
                 Len cannot be delimited in a TCP/stream transport. Add a Len field to every \
                 topology variant or set tcp_mode(false) to accept this scheme."
                    .to_string(),
            );
        }

        if needy_param.absolute_maximal_overhead >= mtu {
            return Err(
                "pack_topology.total_minimal_len() > mtu mtu must be significantly larger than \
                 pack_topology.total_minimal_len(). Since pack_topology.total_minimal_len() is \
                 the minimum packet length, such a packet contains only protocol service \
                 information, mtu must be large enough to accommodate the length of the packet's \
                 useful data and service data."
                    .to_string(),
            );
        }
        if !min_ms_latency.is_normal()
            || !max_ms_latency.is_normal()
            || !start_ms_latency.is_normal()
            || !latency_increase_coefficient.is_normal()
        {
            return Err("all f32 variables must be is_normal()".to_string());
        }
        if !sleep_time_fback.is_finite() {
            return Err("sleep_time_fback must be finite".to_string());
        }
        if (min_ms_latency <= 0.0)
            || (max_ms_latency <= 0.0)
            || (start_ms_latency <= 0.0)
            || (latency_increase_coefficient <= 0.0)
        {
            return Err("all f32 variables must be greater than zero".to_string());
        }
        if sleep_time_fback < 0.0 {
            return Err("sleep_time_fback must be non-negative".to_string());
        }
        if !rto_noise_filtering.is_finite() {
            return Err("rto_noise_filtering must be finite".to_string());
        }
        if rto_noise_filtering < 0.0 {
            return Err("rto_noise_filtering must be non-negative".to_string());
        }

        if (maximum_length_udp_queue_packages < 1)
            || (maximum_length_fback_queue_packages < 1)
            || (maximum_length_queue_unconfirmed_packages < 1)
            || (max_num_attempts_resend_package < 1)
        {
            return Err("all usize variables must be greater than zero".to_string());
        }

        if latency_increase_coefficient > 1.0 {
            return Err(
                "latency_increase_coefficient must be less than or equal to 1.0".to_string(),
            );
        }

        //latency check
        {
            if min_ms_latency > max_ms_latency {
                return Err(
                    "min_ms_latency > max_ms_latency The minimum start_ms_latency < \
                     min_ms_latency must be less than or equal to the maximum latency."
                        .to_string(),
                );
            }

            if start_ms_latency > max_ms_latency {
                return Err(
                    "start_ms_latency > max_ms_latency The start latency must be less than or \
                     equal to the maximum."
                        .to_string(),
                );
            }

            if start_ms_latency < min_ms_latency {
                return Err(
                    "start_ms_latency < min_ms_latency The start latency  must be greater than or \
                     equal to the minimum."
                        .to_string(),
                );
            }
        }

        let (ctr_max_capacity_real, _ctr_max_capacity_real_usize) = {
            let ctr_max_capacity =
                w1utils::len_byte_maximal_capacity_check(needy_param.counter_slice_len);
            //See the description of the pub fn set_counter function in the pub mod t1fields file
            // to understand why this logic for obtaining maximum capacity is used here.
            let ctr_max_capacity_real =
                (ctr_max_capacity.0 >> 1).checked_sub(1).ok_or_else(|| {
                    "(ctr_max_capacity.0 >> 1) - 1 < 0 error, impossible behavior, since the \
                     minimum length of counter_slice() is 1, 1 byte is 255 maximum value, \
                     255 >>1 - 127, 127 is greater than 1."
                        .to_string()
                })?;

            let ctr_max_capacity_real_usize = checked_cast!(ctr_max_capacity_real => usize, err "ctr_max_capacity_real conversion to usize failed")?;

            if maximum_length_udp_queue_packages > ctr_max_capacity_real_usize {
                return Err(
                    " maximum_length_udp_queue_packages must be less than the maximum capacity of \
                     the pack_topology.counter_slice() field. "
                        .to_string(),
                );
            }
            if maximum_length_udp_queue_packages < maximum_length_queue_unconfirmed_packages {
                return Err(" maximum_length_udp_queue_packages must be greater than \
                            maximum_length_queue_unconfirmed_packages so that all packets are \
                            confirmed. For more information, see the description of this \
                            variable at the beginning of the file."
                    .to_string());
            }

            if maximum_length_fback_queue_packages > ctr_max_capacity_real_usize {
                return Err(
                    "maximum_length_fback_queue_packages must not exceed the maximum capacity of \
                     the pack_topology.counter_slice() counter. "
                        .to_string(),
                );
            }

            let max_fback_for_recv_len_buff = WSFbackQueue::<f32>::max_len_from_mtu(
                //bool bool is a placeholder type in this situation and is not used to calculate maximum capacity.
                needy_param.counter_slice_len,
                mtu.checked_sub(needy_param.absolute_maximal_fback_overhead)
                    .ok_or("mtu - absolute_maximal_len_in_sheme_only_fback < 0!")?,
            )
            .map_err(|x| {
                format!(
                    "err: mtu - (absolute_maximal_fback_overhead + TIME_MARK_L) in 
             WSFbackQueue::<bool>::max_len_from_mtu :\n{}\n",
                    x
                )
            })?;

            if maximum_length_fback_queue_packages > max_fback_for_recv_len_buff {
                return Err(
                    "maximum_length_fback_queue_packages is greater than the Fback packet buffer can accommodate.".to_string(),
                );
            }

            if max_num_attempts_resend_package > ctr_max_capacity_real_usize {
                return Err(
                    "max_num_attempts_resend_package > ctr_max_capacity_real as usize.  \
                     max_num_attempts_resend_package must be less than the maximum possible \
                     capacity in pack_topology.counter_slice()."
                        .to_string(),
                );
            }
            (ctr_max_capacity_real, ctr_max_capacity_real_usize)
        };

        if sleep_time_fback > max_ms_latency {
            return Err("sleep_time_fback must be no greater than max_ms_latency".to_string());
        }
        if rto_noise_filtering > max_ms_latency / 2.0 {
            return Err(
                "rto_noise_filtering must be no greater than half of max_ms_latency".to_string(),
            );
        }

        //0 xor 0 == 0
        //1 xor 1 == 0
        //If something is certain and something is not certain, an error is thrown.
        if ttl.is_some() ^ needy_param.ttl_slice_len.is_some() {
            return Err(
                "ttl_len_slice or ttl_max_start_cost is none, and ttl_len_slice or ttl_max_start_cost is some, either remove the ttl field in the packets or define ttl values ttl_max_start_cost".to_string(),
            );
        }

        //ttl
        if let Some(ttl_me) = ttl {
            if let Some(ttl_in_topology) = needy_param.ttl_slice_len {
                let max_cap = w1utils::len_byte_maximal_capacity_check(ttl_in_topology);

                if ttl_me.max() > max_cap.0 {
                    return Err(
                        "ttl_max_start_cost.1 is greater than the length that can be accommodated \
                         in the pack_topology field."
                            .to_string(),
                    );
                }
            } else {
                return Err("The ttl_max_start_cost field is defined as Some(), but in \
                            pack_topology this field is None."
                    .to_string());
            }
        }

        if maximum_length_fback_queue_packages > maximum_length_queue_unconfirmed_packages {
            return Err("maximum_length_fback_queue_packages must be less than \
                        maximum_length_queue_unconfirmed_packages.For more information, see the \
                        description of this variable at the beginning of the file."
                .to_string());
        }
        //percent

        if let Some(x) = percent_fake_any_packets
            && (!x.is_normal() || x > 1.0 || x <= 0.0)
        {
            return Err(
                "percent_fake_any_packets must be in the range from (0.0 to 1.0]".to_string(),
            );
        }

        if let Some(x) = length_trimming_range
            && ((x > mtu) || (x < 1))
        {
            return Err("length_trimming_range must be in the range from 1 to mtu".to_string());
        }

        if max_len_file == Some(0) {
            return Err("max_len_file must be greater than zero".to_string());
        }

        fn none_or_some_f32_as_u32(num: Option<f32>) -> Result<Option<u32>, String> {
            num.map(float_to_u32_scaled).transpose()
        }

        debug_assert!(
            needy_param.absolute_maximal_overhead < mtu,
            "ABS_nedep: {:?} \nmtu{}",
            needy_param,
            mtu
        );

        debug_assert!(
            needy_param.absolute_maximal_fback_overhead < mtu,
            "F_nedep: {:?} \nmtu{}",
            needy_param,
            mtu
        );

        Ok(Self {
            scheme,
            /**/
            mtu,
            /**/                                                  //
            max_ms_latency,                  //
            min_ms_latency,                  //
            start_ms_latency,                //
            latency_increase_coefficient,    //
            max_num_attempts_resend_package, //
            /**/
            sleep_time_fback,
            rto_noise_filtering,
            /**/
            ttl, //
            /**/
            maximum_length_udp_queue_packages,         //
            maximum_length_fback_queue_packages,       //
            maximum_length_queue_unconfirmed_packages, //
            /**/
            ctr_max_capacity_real,
            instant_feedback_on_packet_loss,
            max_len_file,
            intermediate_questionable_packages_queue,
            safe_mesh,
            tcp_mode,
            need_use_random: RandConfig {
                percent_fake_any_packets: none_or_some_f32_as_u32(percent_fake_any_packets)?,
                length_trimming_range,
            },
        })
    }
}

///interface
impl WsConnectParam {
    ///returns the corresponding value
    pub fn sheme(&self) -> &PackScheme {
        &self.scheme
    }
    ///returns the corresponding value
    pub fn mtu(&self) -> usize {
        self.mtu
    }
    ///returns the corresponding value
    pub fn max_ms_latency(&self) -> f32 {
        self.max_ms_latency
    }
    ///returns the corresponding value
    pub fn intermediate_questionable_packages_queue(&self) -> bool {
        self.intermediate_questionable_packages_queue
    }
    /// Number of distinct counter values representable by the selected topology.
    ///
    /// This bounds the UDP, unconfirmed, and fback queue lengths, the resend-attempt
    /// limit, and the optional intermediate queue.
    pub fn ctr_max_capacity_real(&self) -> u64 {
        self.ctr_max_capacity_real
    }
    ///returns the corresponding value
    pub fn need_init_random(&self) -> bool {
        self.need_use_random.need_use_random()
    }
    ///returns the corresponding value
    pub fn min_ms_latency(&self) -> f32 {
        self.min_ms_latency
    }
    ///returns the corresponding value
    pub fn start_ms_latency(&self) -> f32 {
        self.start_ms_latency
    }
    ///returns the corresponding value
    pub fn latency_increase_coefficient(&self) -> f32 {
        self.latency_increase_coefficient
    }
    ///returns the corresponding value
    pub fn max_num_attempts_resend_package(&self) -> usize {
        self.max_num_attempts_resend_package
    }
    ///returns the fixed delay before a clean fback queue is serialized
    pub fn sleep_time_fback(&self) -> f32 {
        self.sleep_time_fback
    }
    ///returns the extra guard time added to the effective resend deadline
    pub fn rto_noise_filtering(&self) -> f32 {
        self.rto_noise_filtering
    }
    ///returns the corresponding value
    pub fn ttl_max_start_cost(&self) -> Option<Ttl> {
        self.ttl
    }
    ///returns the corresponding value
    pub fn maximum_length_udp_queue_packages(&self) -> usize {
        self.maximum_length_udp_queue_packages
    }
    ///returns the corresponding value
    pub fn maximum_length_fback_queue_packages(&self) -> usize {
        self.maximum_length_fback_queue_packages
    }
    ///returns the corresponding value
    pub fn maximum_length_queue_unconfirmed_packages(&self) -> usize {
        self.maximum_length_queue_unconfirmed_packages
    }
    ///returns the corresponding value
    //    pub fn percent_fake_any_packets(&self) -> Option<u32> {
    //        self.percent_fake_any_packets
    //    }
    ///returns the corresponding value
    pub fn percent_fake_any_packets(&self) -> Option<u32> {
        self.need_use_random.percent_fake_any_packets
    }
    ///returns the corresponding value
    pub fn length_trimming_range(&self) -> Option<usize> {
        self.need_use_random.length_trimming_range
    }
    ///returns the corresponding value
    pub fn instant_feedback_on_packet_loss(&self) -> bool {
        self.instant_feedback_on_packet_loss
    }
    ///returns the corresponding value
    pub fn max_len_file(&self) -> Option<usize> {
        self.max_len_file
    }
    /// Returns whether `safe_mesh` validation was enabled for this configuration.
    ///
    /// When `true`, construction rejected any scheme where not every topology variant
    /// had a TTL field. When `false`, mixed-TTL schemes remain valid and the caller is
    /// responsible for ensuring packets on variants without TTL cannot live forever.
    pub fn safe_mesh(&self) -> bool {
        self.safe_mesh
    }
    /// Returns whether the network-wide strict `Len` validation was enabled.
    ///
    /// When `true`, construction rejected any scheme where not every topology variant
    /// had a `Len` field. This setting is independent of `scheme.tcp_mode`.
    pub fn tcp_mode(&self) -> bool {
        self.tcp_mode
    }
}

/// A builder for `WsConnectParam` that follows the consuming (owned) pattern.
///
/// The builder performs the same structural/protocol validation as
/// [`WsConnectParam::new`]; it does not enforce a hard memory cap or reserve a
/// memory budget. Choose `mtu` and queue sizes for the target memory budget.

#[derive(Debug, Clone)]
pub struct WsConnectParamBuilder {
    // Required field (no default)
    scheme: PackScheme,

    // Fields with explicit defaults (from the problem statement)
    mtu: usize,
    instant_feedback_on_packet_loss: bool,
    max_ms_latency: f32,
    min_ms_latency: f32,
    start_ms_latency: f32,
    latency_increase_coefficient: f32,
    sleep_time_fback: f32,
    rto_noise_filtering: f32,

    // Fields with no defaults → must be set by the user
    maximum_length_udp_queue_packages: Option<usize>,
    maximum_length_fback_queue_packages: Option<usize>,
    maximum_length_queue_unconfirmed_packages: Option<usize>,
    max_num_attempts_resend_package: Option<usize>,

    // Optional fields (default = None)
    pub(crate) ttl_max_start_cost: Option<Ttl>, /* double Option trick to distinguish
                                                 * unset vs None */

    percent_fake_any_packets: Option<f32>,
    length_trimming_range: Option<usize>,
    intermediate_questionable_packages_queue: bool,
    safe_mesh: bool,
    tcp_mode: bool,
    max_len_file: Option<Option<usize>>, // default is Some(10*1024*1024)
}

impl WsConnectParamBuilder {
    /// Creates a new builder with the mandatory `pack_topology` and all defaults applied.
    pub fn new(scheme: PackScheme) -> Self {
        Self {
            scheme,
            // Default values from the problem statement
            mtu: 1400,
            instant_feedback_on_packet_loss: false,
            max_ms_latency: 500.0,
            min_ms_latency: 2.0,
            start_ms_latency: 50.0,
            latency_increase_coefficient: 0.2,
            sleep_time_fback: 20.0,
            rto_noise_filtering: 0.0,
            // Fields without defaults start as None
            maximum_length_udp_queue_packages: None,
            maximum_length_fback_queue_packages: None,
            maximum_length_queue_unconfirmed_packages: None,
            max_num_attempts_resend_package: None,
            // Optional fields: inner None = not set by user, outer Option = final value (default
            // None)
            ttl_max_start_cost: None,
            percent_fake_any_packets: None,
            length_trimming_range: None,
            max_len_file: Some(Some(10 * 1024 * 1024)), // default Some(...)
            intermediate_questionable_packages_queue: false,
            safe_mesh: false,
            tcp_mode: false,
        }
    }

    // --- Setters for fields with defaults ---
    /// Sets the maximum packet size in bytes on the network.
    ///
    /// Validation only checks that the topology's protocol overhead fits within `mtu`.
    /// It does not enforce a memory cap. `mtu` also sizes connection receive buffers
    /// (for example `vec![0; mtu]`), so choose it for the target memory budget.
    pub fn mtu(mut self, value: usize) -> Self {
        self.mtu = value;
        self
    }
    /// Enables immediate feedback when the receiver detects a gap in packet numbers.
    ///
    /// With `true`, a missing packet is reported as soon as a later packet arrives, so
    /// the sender can retransmit it without waiting for the normal resend timeout. With
    /// `false`, the sender waits for the confirmation timeout (see
    /// `latency_increase_coefficient` and `max_ms_latency`).
    pub fn instant_feedback_on_packet_loss(mut self, value: bool) -> Self {
        self.instant_feedback_on_packet_loss = value;
        self
    }

    //
    /// Sets the upper bound of the adaptive resend timeout.
    ///
    /// After sending a packet, the sender waits for an acknowledgement. If none arrives,
    /// the wait interval grows by `latency_increase_coefficient`; `min_ms_latency` and
    /// `max_ms_latency` bound that interval. Values use caller-defined relative units.
    pub fn max_ms_latency(mut self, value: f32) -> Self {
        self.max_ms_latency = value;
        self
    }
    //
    /// Sets the lower bound of the adaptive resend timeout.
    ///
    /// See [`Self::max_ms_latency`] for the timeout growth rule. Values use
    /// caller-defined relative units.
    pub fn min_ms_latency(mut self, value: f32) -> Self {
        self.min_ms_latency = value;
        self
    }
    /// Sets the initial resend timeout.
    ///
    /// Must lie between `min_ms_latency` and `max_ms_latency`. Values use
    /// caller-defined relative units.
    pub fn start_ms_latency(mut self, value: f32) -> Self {
        self.start_ms_latency = value;
        self
    }
    //
    /// Sets the resend-timeout growth multiplier.
    ///
    /// The next timeout is `current + current * coefficient`; valid values are in
    /// `(0.0, 1.0]`. See [`Self::max_ms_latency`].
    pub fn latency_increase_coefficient(mut self, value: f32) -> Self {
        self.latency_increase_coefficient = value;
        self
    }
    /// Fixed delay before a non-empty fback queue is serialized.
    ///
    /// The delay starts when the first packet enters a clean fback queue; later packets
    /// do not reset it. Values use the same caller-defined relative units as
    /// `current_time`. The value must be finite, non-negative, and no greater than
    /// `max_ms_latency`.
    pub fn sleep_time_fback(mut self, value: f32) -> Self {
        self.sleep_time_fback = value;
        self
    }
    /// Extra guard time added to the effective resend deadline.
    ///
    /// This filters scheduler/timer noise without changing the raw RTO stored in the
    /// wait queue and without delaying fback serialization. Values use the same
    /// caller-defined relative units as `current_time`. The value must be finite,
    /// non-negative, and no greater than half of `max_ms_latency`. The default is
    /// `0.0`; small values should be chosen relative to the caller's clock scale.
    pub fn rto_noise_filtering(mut self, value: f32) -> Self {
        self.rto_noise_filtering = value;
        self
    }

    // --- Setters for fields without defaults (must be called) ---

    /// Sets the capacity of the UDP-like reordering queue.
    ///
    /// `WSUdpLike` restores packet order, detects duplicates, and waits for missing
    /// packets. The value must be positive, at most the topology's counter capacity,
    /// and at least `maximum_length_queue_unconfirmed_packages`. A queue that is too
    /// small rejects valid packets and increases retransmissions.
    ///
    /// Validation does not enforce a memory cap; the connection allocates queue
    /// storage sized from this value, so choose it for the target memory budget.
    pub fn maximum_length_udp_queue_packages(mut self, value: usize) -> Self {
        self.maximum_length_udp_queue_packages = Some(value);
        self
    }
    //
    /// Sets the maximum number of counter values carried by one fback packet.
    ///
    /// The fback queue stores counters that must be acknowledged. Its length must be
    /// positive, at most the topology's counter capacity, and no greater than
    /// `maximum_length_queue_unconfirmed_packages`. It is also limited by the fback
    /// receive buffer that fits in `mtu`; `build` returns an error when the value is too
    /// large instead of silently reducing it.
    ///
    /// Validation does not enforce a memory cap; the connection allocates queue
    /// storage sized from this value, so choose it for the target memory budget.
    pub fn maximum_length_fback_queue_packages(mut self, value: usize) -> Self {
        self.maximum_length_fback_queue_packages = Some(value);
        self
    }
    /// Sets the capacity of the unconfirmed-sent-packet queue.
    ///
    /// `WSWaitQueue` holds packets awaiting acknowledgement and drives resends. The value
    /// must be positive, at most the topology's counter capacity, at least
    /// `maximum_length_fback_queue_packages`, and no greater than
    /// `maximum_length_udp_queue_packages`. Three times the fback capacity is a common
    /// starting point, not a hard requirement.
    ///
    /// Validation does not enforce a memory cap; the connection allocates queue
    /// storage sized from this value, so choose it for the target memory budget.
    pub fn maximum_length_queue_unconfirmed_packages(mut self, value: usize) -> Self {
        self.maximum_length_queue_unconfirmed_packages = Some(value);
        self
    }
    //
    /// Sets the maximum number of sends attempted for one packet.
    ///
    /// When the attempts limit is reached without acknowledgement, the connection is
    /// killed and the resend path returns an error. The value must be positive and no
    /// greater than the topology's counter capacity.
    pub fn max_num_attempts_resend_package(mut self, value: usize) -> Self {
        self.max_num_attempts_resend_package = Some(value);
        self
    }

    // --- Setters for optional fields (default = None) ---
    //
    /// Sets the TTL policy for topologies that contain a TTL field.
    ///
    /// [`Ttl::new`] defines the maximum accepted value, the starting value, the per-hop
    /// edit, and whether values above the maximum are pruned or rejected. TTL must be
    /// `Some` exactly when the selected topology has a TTL field. The maximum value must
    /// fit the topology's TTL field.
    pub fn ttl_max_start_cost(mut self, value: Ttl) -> Self {
        self.ttl_max_start_cost = Some(value);
        self
    }
    //
    /// Sets the probability of emitting a fake packet instead of a useful one.
    ///
    /// `None` disables fake packets. `Some(value)` requires `value` in `(0.0, 1.0]`;
    /// the value is stored internally as a scaled `u32`. Fake packets use the same
    /// topology and encryption path, but carry no file payload. This option also
    /// requires a random seed in `Seeds`.
    pub fn percent_fake_any_packets(mut self, value: Option<f32>) -> Self {
        self.percent_fake_any_packets = value;
        self
    }

    /// Sets the random payload-length and padding range.
    ///
    /// `None` disables randomization: padding and fake filler are zero, file Data uses
    /// the largest packet that fits, and resend/real-fback payloads are exact. This is
    /// true even when a `Randomer` is present for fake-packet probability.
    ///
    /// `Some(value)` requires `1 <= value <= mtu` and a random source. With a range:
    /// - file Data selects a useful length with the historical asymmetric formula
    ///   (`range / 2` shrink plus `rand % range` growth), capped to the available
    ///   file/free-zone maximum, and never appends padding or sets NEDT;
    /// - resend and real fback keep their useful bytes exact and may append a trailing
    ///   padding tail of length `rand % min(range, available_free)`; NEDT is set only
    ///   when that tail is non-empty;
    /// - fake Data, fake fback, and KILL/LAST close packets carry zero useful bytes and
    ///   may fill the whole payload area with unmarked random bytes of the same bounded
    ///   length; their NEDT bit stays clear.
    ///
    /// See [`crate::deep::t5coon_d3_rand::PayloadLengthPolicy`] and
    /// [`crate::deep::t5coon_d3_rand::get_pack_len_and_is_fake`] for the decision API.
    pub fn length_trimming_range(mut self, value: Option<usize>) -> Self {
        self.length_trimming_range = value;
        self
    }

    // Represents a queue for holding packets that cannot yet be decrypted due to key
    // rotation. This type enforces the invariant that if the queue exists, its internal
    // length must be greater than zero. The queue size is configured by the
    // udp queque.

    /// Handles network instability scenarios where packets may be duplicated, reordered,
    /// or lost. Specifically manages the transition between two encryption keys
    /// during the connection handshake.
    ///
    /// Connection Lifecycle:
    /// 1. Initial Connection: Established using the first symmetric key (Key #1).
    /// 2. Key Exchange: Immediately after connection, an asymmetric procedure generates
    ///    the second secret key (Key #2).
    /// 3. Rotation: All subsequent packets (counter > threshold, e.g., 20) are encrypted
    ///    with Key #2.
    ///
    /// Reordering Scenario:
    /// In unstable networks, packets encrypted with Key #2 (e.g., counters 30, 50) may
    /// arrive before the final batch of packets encrypted with Key #1 (e.g., counters
    /// 1-20).
    ///
    /// Queue Logic:
    /// - If this queue were empty (or null), late-arriving packets encrypted with Key #1
    ///   would be dropped because the system would have already switched to Key #2,
    ///   causing unnecessary retransmissions.
    /// - Instead, packets with counters exceeding the current key's range are stored here
    ///   temporarily.
    /// - Once Key #2 is fully generated and active, this queue is processed:
    ///   * Stored packets are decrypted using the appropriate key.
    ///   * The queue is completely cleared to free memory.
    pub fn intermediate_questionable_packages_queue(
        mut self,
        intermediate_questionable_packages_queue: bool,
    ) -> Self {
        self.intermediate_questionable_packages_queue = intermediate_questionable_packages_queue;
        self
    }
    /// Requires every topology variant in the scheme to contain a TTL field.
    ///
    /// The default is `false`. When `true`, `build` rejects any scheme where at least
    /// one topology variant lacks a TTL field, including groups mixing TTL and non-TTL
    /// variants and schemes with no TTL field at all. This prevents packets on
    /// variants without TTL from having no hop-lifetime protection and potentially
    /// living forever in a mesh network. Setting `false` preserves the existing
    /// mixed-TTL behavior and leaves that lifetime responsibility to the caller.
    pub fn safe_mesh(mut self, value: bool) -> Self {
        self.safe_mesh = value;
        self
    }
    /// Requires every topology variant in the scheme to contain a `Len` field.
    ///
    /// The default is `false`. When `true`, `build` rejects any scheme where at least
    /// one topology variant lacks a `Len` field, including groups mixing variants with
    /// and without `Len` and schemes without any `Len` field. This network-wide setting
    /// is independent of the topology constructor's `scheme.tcp_mode` and ensures
    /// packets can be delimited in a TCP/stream transport. Setting `false` imposes no
    /// `Len` requirement.
    pub fn tcp_mode(mut self, value: bool) -> Self {
        self.tcp_mode = value;
        self
    }
    /// Sets the maximum incoming and outgoing file size.
    ///
    /// The default is `Some(10 * 1024 * 1024)`. `Some(0)` is rejected by `build`.
    /// `None` stores no explicit parameter limit, but a live connection still applies
    /// [`crate::deep::t3files_m::WSFileSplitter::DEFAULT_MAX_RECV_FILE_SIZE`] (10 MiB)
    /// in its splitter, so `None` does not disable the limit for network traffic.
    pub fn max_len_file(mut self, value: Option<usize>) -> Self {
        self.max_len_file = Some(value);
        self
    }

    /// Consumes the builder and creates a `WsConnectParam` after validating that all
    /// required fields have been set and satisfy the structural/protocol constraints
    /// described by [`WsConnectParam::new`]. Validation does not enforce a hard memory
    /// cap or reserve a memory budget.
    pub fn build(self) -> Result<WsConnectParam, String> {
        // Check that fields without defaults have been provided
        let maximum_length_udp_queue_packages = self
            .maximum_length_udp_queue_packages
            .ok_or("maximum_length_udp_queue_packages must be set")?;
        let maximum_length_fback_queue_packages = self
            .maximum_length_fback_queue_packages
            .ok_or("maximum_length_fback_queue_packages must be set")?;
        let maximum_length_queue_unconfirmed_packages = self
            .maximum_length_queue_unconfirmed_packages
            .ok_or("maximum_length_queue_unconfirmed_packages must be set")?;
        let max_num_attempts_resend_package = self
            .max_num_attempts_resend_package
            .ok_or("max_num_attempts_resend_package must be set")?;

        // Unpack optional fields: if the user never called the setter, we keep the default (None
        // or Some(...))
        let ttl = self.ttl_max_start_cost;

        let max_len_file = self.max_len_file.unwrap_or(Some(10 * 1024 * 1024)); // final fallback
        if max_len_file == Some(0) {
            return Err("max_len_file must be greater than zero".to_string());
        }

        let intermediate_questionable_packages_queue =
            self.intermediate_questionable_packages_queue;

        // Now call the original constructor
        WsConnectParam::new(
            self.scheme,
            self.mtu,
            self.instant_feedback_on_packet_loss,
            maximum_length_udp_queue_packages,
            maximum_length_fback_queue_packages,
            maximum_length_queue_unconfirmed_packages,
            max_num_attempts_resend_package,
            self.max_ms_latency,
            self.min_ms_latency,
            self.start_ms_latency,
            self.latency_increase_coefficient,
            self.sleep_time_fback,
            self.rto_noise_filtering,
            ttl,
            self.percent_fake_any_packets,
            self.length_trimming_range,
            max_len_file,
            intermediate_questionable_packages_queue,
            self.safe_mesh,
            self.tcp_mode,
        )
    }
}

#[cfg(test)]
use crate::t0pology::PackTopology;
#[cfg(test)]
///for test
pub fn base_builder_pub(topo: PackTopology) -> WsConnectParamBuilder {
    base_builder_pub_with_scheme(PackScheme::OnePack(topo))
}

#[cfg(test)]
///for test
pub fn base_builder_pub_with_scheme(scheme: PackScheme) -> WsConnectParamBuilder {
    WsConnectParamBuilder::new(scheme)
        .max_ms_latency(100.0)
        .min_ms_latency(10.0)
        .start_ms_latency(50.0)
        .latency_increase_coefficient(0.5)
        .max_num_attempts_resend_package(3)
        // Legacy send/resend fixtures use an immediate fback deadline. Tests that
        // exercise batching override this with an explicit nonzero value.
        .sleep_time_fback(0.0)
        .maximum_length_udp_queue_packages(100)
        .maximum_length_fback_queue_packages(20)
        .maximum_length_queue_unconfirmed_packages(60)
        .max_len_file(None)
        .instant_feedback_on_packet_loss(false)
}

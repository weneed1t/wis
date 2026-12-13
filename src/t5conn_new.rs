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

use crate::impl_ws_connection;
use crate::t1queues::{WSFbackQueue, WSUdpLike, WSWaitQueue};
use crate::t3files_m::WSFileSplitter;
use crate::t4param::WsConnectParam;
use crate::t5close_state::CloseState;
use crate::t5pack_flds::MutCockSuck;
use crate::t5recv::ParsedPacket;
use crate::w1types::{
    Crcser, EncWis, EndCryptStuctor, HandMaker, Identified, IntermediatePackets, MyRole, Noncer,
    PackScheme, Randomer, Rcc, SymmetricKeys, Thrasher, TrickyBMaker, WisErr,
};
use crate::w1utils::Ema;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::marker::PhantomData;
use std::rc::Rc;

///no cm
pub const FBACK_START_CTR: u64 = 1;
///no cm
pub const DATA_START_CTR: u64 = 0;

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Countrs {
    pub my_data: u64,
    pub my_fback: u64,
    pub frend_data: u64,
    pub frend_fback: u64,
}

/// One data or fake-data packet awaiting acknowledgement.
///
/// The packet counter is stored as the `wait_queue` id, so this structure must
/// not duplicate it. `payload` contains the exact useful bytes to retransmit.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct UnconfirmedPacket {
    /// Number of completed retransmission attempts.
    pub(crate) attempts: usize,
    /// Useful payload bytes; empty for fake data.
    pub(crate) payload: Rc<[u8]>,
    /// Whether the packet was sent without useful payload.
    pub(crate) is_fake: bool,
}

#[derive(Debug, PartialEq, Clone)]
pub(crate) struct NeedyParam {
    pub(crate) idconn_slice_any: bool,
    pub(crate) id_of_sender_slice_any: bool,
    pub(crate) counter_slice_any: usize,
    pub(crate) head_crc_slice_any: bool,
    pub(crate) nonce_slice_any: bool,
    pub(crate) any_trash_content_slice: bool,
    pub(crate) need_tricky: bool,
}

#[derive(Debug, PartialEq, Clone)]
///init state for cips in Wsconnect
pub struct Seeds {
    /// Seed for the nonce generator. Required when the packet topology has a nonce field.
    pub nonce: Option<Box<[u8]>>,
    /// Seed for the random padding generator. Required when random initialization is enabled.
    pub random: Option<Box<[u8]>>,
    /// Seed for the user-field/trash-content generator. Required when that field is present.
    pub user_field: Option<Box<[u8]>>,
    /// Seed for the header CRC generator. Required when the topology has a head CRC field.
    pub crc: Option<Box<[u8]>>,
    /// Seed material used to build the handshake maker.
    pub handmaker: Box<[u8]>,
    /// Seed for the tricky-byte generator. Required when the topology needs tricky bytes.
    pub tricky: Option<Box<[u8]>>,
}

pub(crate) fn get_needy_pack_param(connect_param: &PackScheme) -> Result<NeedyParam, String> {
    Ok(match *connect_param {
        PackScheme::OnePack(ref x) => NeedyParam {
            idconn_slice_any: x.idconn_slice().is_some(),
            id_of_sender_slice_any: x.id_of_sender_slice().is_some(),
            counter_slice_any: x
                .counter_slice()
                .ok_or("impossible state, the counter must always be is some()")?
                .2,
            head_crc_slice_any: x.head_crc_slice().is_some(),
            nonce_slice_any: x.nonce_slice().is_some(),
            any_trash_content_slice: x.trash_content_slice().is_some(),
            need_tricky: x.tricky_byte().is_some(),
        },
        PackScheme::GroupPack(ref x) => NeedyParam {
            idconn_slice_any: x.all_have_idconn_field().is_some(),
            id_of_sender_slice_any: x.all_have_id_sender_receiver_fields().is_some(),
            counter_slice_any: x
                .all_have_counter_field()
                .ok_or("impossible state, the counter must always be is some()")?
                .1,
            head_crc_slice_any: x.all_have_crc_field().is_some(),
            nonce_slice_any: x.all_have_nonce_field().is_some(),
            any_trash_content_slice: x.any_have_trash_field(),
            need_tricky: true, //If there is a group, then tricky is definitely needed in it.
        },
    })
}
/// see method new
#[derive(Clone, Debug)]
pub struct WsConnection<
    Tnoncer: Noncer,
    Tthrasher: Thrasher<FuserLogicBuf>,
    Tenc: EncWis<EndCpt>,
    Trander: Randomer,
    Tcrcser: Crcser,
    Thmaker: HandMaker<EndCpt>,
    Ttricker: TrickyBMaker<FuserLogicBuf>,
    FuserLogicBuf: Clone,
    EndCpt: EndCryptStuctor + Clone,
> {
    pub(crate) connect_param: Rcc<WsConnectParam>,
    pub(crate) tricky_byter: Option<Ttricker>,
    pub(crate) file_splitter: WSFileSplitter,  //-
    pub(crate) udp_queue: WSUdpLike<Rc<[u8]>>, //-
    /// Pre-allocated buffer for draining `udp_queue` without heap allocations.
    ///
    /// `WSUdpLike::get_queue` either allocates a new `Vec` (when passed `None`) or fills a
    /// caller-provided one (when passed `Some(&mut vec)`). Always pass this buffer as
    /// `Some(&mut self.prealoc_buf_udp_queue)`: the queue clears it before filling and
    /// keeps its capacity, so repeated drains reuse the same allocation. Its capacity is
    /// initialized to `udp_queue.capacity()`
    /// (`connect_param.maximum_length_udp_queue_packages()`).
    pub(crate) prealoc_buf_udp_queue: Vec<(u64, Rc<[u8]>)>,
    /// Queue of sent but unacknowledged data packets.
    ///
    /// The queue id is the packet counter. The element stores only retransmission
    /// state; the old/new key is selected from the id by `SymmetricKeys`.
    pub(crate) wait_queue: WSWaitQueue<UnconfirmedPacket, f32>,
    /// Pre-allocated buffer for scanning `wait_queue` without heap allocations.
    ///
    /// `WSWaitQueue::get_elements_to` either allocates a new `Vec` (when passed `None`)
    /// or fills a caller-provided one (when passed `Some(&mut vec)`). Always pass this
    /// buffer as `Some(&mut self.prealoc_buf_wait_queue)`: the queue clears it before
    /// filling and keeps its capacity, so repeated scans reuse the same allocation. Its
    /// capacity is initialized to `wait_queue.capacity()`
    /// (`connect_param.maximum_length_queue_unconfirmed_packages()`), and its element
    /// type matches the elements stored in `wait_queue`.
    pub(crate) prealoc_buf_wait_queue: Vec<(u64, f32, UnconfirmedPacket)>,
    /// Feedback queue.
    ///
    /// The `Rc<RefCell<_>>` handle lets `build_fback_packet` keep a read-only queue
    /// handle across the mutable `send_any_pack` call without cloning the queue.
    /// Access it only through `try_borrow` / `try_borrow_mut`, and reset a consumed
    /// batch through `WSFbackQueue::clear()`.
    pub(crate) fback_queue: Rc<RefCell<WSFbackQueue<f32>>>,
    /// Whether the next fback batch must be sent without waiting for the normal hold
    /// time because a gap was detected with `instant_feedback_on_packet_loss`.
    ///
    /// Set by `recv_data`; cleared only after a real fback is accepted and the queue is
    /// cleared. It is an internal scheduling input for `next_wake_in`.
    pub(crate) fback_immediate: bool,
    /// Holds pre-authentication packets that failed decryption during an unfinished
    /// handshake, so they can be retried after the new key is installed.
    ///
    /// During a key handshake the sender may start sending payload encrypted with the
    /// freshly generated key immediately after the last handshake packet, without waiting
    /// for confirmation. The network may also reorder packets, so `5, 6, 7, 8, 9` can
    /// arrive as `8, 7, 5, 6, 9`. With the queue set to `None`, packets `8` and `7` fail
    /// decryption and are dropped; after packet `5` switches the key, `6` and `9` are
    /// accepted and the peer has to re-send `7` and `8`.
    ///
    /// A packet is stored here only when all of these are true:
    /// - public parsing accepted enough context to retain it;
    /// - decryption/authentication failed;
    /// - the handshake is not finished (`!handshake_is_end()`);
    /// - this field is `Some` and has free capacity.
    ///
    /// In every other case the packet is dropped with a recoverable damaged-packet
    /// warning. The queue stores the same [`ParsedPacket`] type used by `recv_data`,
    /// with owned packet bytes and an owned topology, but it deliberately stores no
    /// counter or packet kind. Storing a packet does not commit its counter or flags:
    /// it remains untrusted and is fully re-authenticated, with the counter and kind
    /// reconstructed again, when it is retried. As soon as the new key is installed,
    /// queued packets are taken out at once with [`IntermediatePackets::take_all`],
    /// retried, and the field is reset to `None` (it stays `None` afterwards).
    ///
    /// The queue capacity is `connect_param.maximum_length_udp_queue_packages()`.
    pub(crate) intermediate_questionable_packages_queue:
        Option<IntermediatePackets<ParsedPacket<'static, 'static>>>,

    /// Reusable single-packet build buffer.
    ///
    /// `send_any_pack` writes the header bytes, the useful payload at its topology
    /// offset, and the authentication tag at the end. `SendOutcome::sent_len` is the
    /// exact used length. `send_data`, `send_fback`, and `send_resending` pass exactly
    /// `non_alloc_buf[..sent_len]`, never the full MTU, to the caller's transport
    /// callback. The callback must copy or consume those bytes before returning; the
    /// next build overwrites the buffer.
    pub(crate) non_alloc_buf: Box<[u8]>,
    /// Fully reassembled user files waiting for the next `get_files` call.
    ///
    /// `recv_data` never returns files itself. A queued deferred packet can complete
    /// a file during key installation, and one data packet can complete several
    /// small files; all of them wait here in stream order until the caller drains
    /// the queue with `get_files`.
    pub(crate) completed_files: VecDeque<Vec<u8>>,
    pub(crate) ctrs: Countrs,
    /// Whether at least one incoming data packet has been accepted.
    ///
    /// It distinguishes “no incoming data yet” from the valid first data counter
    /// (`DATA_START_CTR = 0`) when the old-key boundary is installed.
    pub(crate) incoming_data_seen: bool,
    /// Whether at least one authenticated fback has been committed.
    ///
    /// The initial `frend_fback` is `FBACK_START_CTR`, which is also the first valid
    /// wire counter. Without this flag an idempotency check on `counter <= frend_fback`
    /// would discard the very first fback.
    pub(crate) incoming_fback_seen: bool,
    pub(crate) network_unstability: f32,
    pub(crate) network_latency: f32,
    /// EMA of resend/send events: `0.0` for a normal send, `1.0` for a resend.
    pub(crate) resend_share: Ema,
    /// Smoothed round-trip time used to adapt `network_latency`.
    pub(crate) srtt: f32,
    /// Smoothed RTT variance used as an RTO margin.
    pub(crate) jitter: f32,
    pub(crate) my_role: MyRole,
    pub(crate) identified: Identified,
    pub(crate) was_killed: bool,
    /// Close-protocol state: local request, peer KILL, final LAST, and bounded wait.
    ///
    /// All mutations go through `CloseState` transition methods.
    pub(crate) close: CloseState,
    /// Exact bytes of the final fback/fake-fback carrying `LAST_PACKET_BEFORE_CLOSE`.
    ///
    /// The terminal close receiver may resend this packet when the peer repeats its
    /// authenticated close request. The cache is populated only after the original
    /// final packet was accepted by transport, and its bytes are reused verbatim so the
    /// fback counter and authentication tag stay valid.
    pub(crate) final_fback_cache: Option<Box<[u8]>>,
    /// Whether an authenticated duplicate peer close request asked for a cached LAST.
    ///
    /// The terminal receive path may set this flag, but it must not change any other
    /// close, counter, queue, or file state.
    pub(crate) final_fback_retry_pending: bool,
    /// Number of cached-final resends already accepted by transport.
    pub(crate) final_fback_resend_attempts: usize,
    /// Whether the cached final fback was a fake packet.
    pub(crate) final_fback_is_fake: bool,
    pub(crate) fuck_mut_struct:
        RefCell<MutCockSuck<Tnoncer, Tcrcser, Tthrasher, FuserLogicBuf, EndCpt>>,
    pub(crate) encrypt: SymmetricKeys<Tenc>,
    pub(crate) random_gener: Option<Trander>, //+
    pub(crate) handshake: Thmaker,
    pub(crate) _end_cpt: PhantomData<EndCpt>,
}

impl_ws_connection! {
    ///Create a new connection. `default_enc_key` is the key that will be used at the
    /// start of the connection before the private key is initialized.
    ///`my_role` refers to the role of the user who initiated the connection or the user
    /// who accepted the connection. `handmaker/nonce/crc/random seed` are the initial
    /// values for the corresponding classes (`random` is used to generate a random
    /// packet length if this option is enabled). The `identified` field is not
    /// strictly necessary and should not (at least not yet—perhaps this will change?)
    /// be used to influence packet identification
    ///when a packet arrives at the input; however, when a packet is generated within
    /// this class (structure), the values from `identified` are automatically
    /// included in the packet if the corresponding fields are specified.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        connect_param: &WsConnectParam,
        default_enc_key: &[u8],
        my_role: MyRole,
        seeds: &Seeds,
        identified: &Identified,
    ) -> Result<Self, WisErr<String, String>> {
        let pack_sheme = get_needy_pack_param(connect_param.sheme()).map_err(WisErr::Critical)?;

        if pack_sheme.idconn_slice_any == identified.id_conn.is_none() {
            return Err(WisErr::Critical(
                "connect_param.pack_topology().idconn_slice().is_some() == identified.id_conn.is_none()\
                 you need to set a value".to_string(),
            ));
        }

        if let Some(xids) = &identified.my_s_r_id
            && xids.id_receiver == xids.id_sender
        {
            return Err(WisErr::Critical(
                "identified.id_receiver == identified.id_sender The sender and recipient IDs must \
                 be different!"
                    .to_string(),
            ));
        }

        if pack_sheme.id_of_sender_slice_any == identified.my_s_r_id.is_none() {
            return Err(WisErr::Critical(
                "connect_param.pack_topology().id_of_sender_slice().is_some()\
                != identified.my_s_r_id.is_some() you need to set a value for \
                 identified.my_s_r_id"
                    .to_string(),
            ));
        }

        let nonce_gener = if pack_sheme.nonce_slice_any {
            Some(
                Tnoncer::new(
                    seeds.nonce.as_deref().ok_or(WisErr::Critical(
                        "nonce_seed is none but \
                         connect_param.pack_topology().nonce_slice().is_some() == true"
                            .to_string(),
                    ))?,
                )
                .map_err(WisErr::Critical)?,
            )
        } else {
            None
        };

        let user_field_gener = if pack_sheme.any_trash_content_slice {
            Some(
                Tthrasher::new(
                    seeds.user_field.as_deref().ok_or(WisErr::Critical(
                        "user_field_seed is none but \
                         connect_param.pack_topology().trash_content_slice().is_some() == true, \
                         `trash_content_slice() is user_field` "
                            .to_string(),
                    ))?,
                )
                .map_err(WisErr::Critical)?,
            )
        } else {
            None
        };

        let random_gener = if connect_param.need_init_random() {
            Some(
                Trander::new(seeds.random.as_deref().ok_or(WisErr::Critical(
                    "random_seed is none but connect_param.need_init_random() == true".to_string(),
                ))?)
                .map_err(WisErr::Critical)?,
            )
        } else {
            None
        };

        let crc_gener = if pack_sheme.head_crc_slice_any {
            Some(
                Tcrcser::new(
                    seeds.crc.as_deref().ok_or(WisErr::Critical(
                        "crc_seed is none but \
                         connect_param.pack_topology().head_crc_slice().is_some() == true"
                            .to_string(),
                    ))?,
                )
                .map_err(WisErr::Critical)?,
            )
        } else {
            None
        };
        //
        let ctrs = Countrs {
            my_data: DATA_START_CTR,
            my_fback: FBACK_START_CTR,
            frend_data: DATA_START_CTR,
            frend_fback: FBACK_START_CTR,
        };

        let tricky_byter = if pack_sheme.need_tricky {
            Some(
                TrickyBMaker::new(
                    seeds.tricky.as_deref().ok_or(WisErr::Critical(
                        "tricky_seed is none but \
                    connect_param contains the packet schema that requires tricky_byte"
                            .to_string(),
                    ))?,
                    connect_param.sheme().clone(),
                )
                .map_err(WisErr::Critical)?,
            )
        } else {
            None
        };

        let fuck_mut_struct = MutCockSuck {
            nonce_gener,
            user_field_gener,
            user_buf: None,
            crc_gener,
            end_key: None,
        };

        let fback_queue = Rc::new(RefCell::new(
            WSFbackQueue::new(
                pack_sheme.counter_slice_any,
                connect_param.maximum_length_fback_queue_packages(),
                connect_param.mtu(),
            )
            .map_err(WisErr::Critical)?,
        ));

        let file_splitter = WSFileSplitter::new(connect_param.max_len_file())
            .map_err(WisErr::Critical)?;

        let intermediate_questionable_packages_queue =
            if connect_param.intermediate_questionable_packages_queue() {
                Some(
                    IntermediatePackets::new(
                        connect_param.maximum_length_udp_queue_packages(),
                    )
                    .map_err(WisErr::Critical)?,
                )
            } else {
                None
            };

        let tenk: Tencrer = Tencrer::new(default_enc_key, None).map_err(WisErr::Critical)?;
        let resend_share = Ema::new(
            fback_queue
                .try_borrow()
                .map_err(|_| {
                    WisErr::Critical(
                        "fback_queue borrow failed during connection construction".to_string(),
                    )
                })?
                .capacity(),
        );
        let mut connection = Self {
            tricky_byter,

            file_splitter,
            udp_queue: WSUdpLike::new(connect_param.maximum_length_udp_queue_packages())?,
            prealoc_buf_udp_queue: Vec::with_capacity(
                connect_param.maximum_length_udp_queue_packages(),
            ),
            wait_queue: WSWaitQueue::new(
                connect_param.maximum_length_queue_unconfirmed_packages(),
            )?,

            prealoc_buf_wait_queue: Vec::with_capacity(
                connect_param.maximum_length_queue_unconfirmed_packages(),
            ),
            fback_queue,
            fback_immediate: false,
            completed_files: VecDeque::new(),
            ctrs,
            incoming_data_seen: false,
            incoming_fback_seen: false,
            network_unstability: 0.0,
            network_latency: connect_param.start_ms_latency(),
            resend_share,
            srtt: connect_param.start_ms_latency(),
            jitter: 0.0,
            encrypt: SymmetricKeys::new(tenk),
            connect_param: Rcc::new(connect_param.clone()),
            handshake: Thmaker::new(my_role, &seeds.handmaker).map_err(WisErr::Critical)?, /* in progress */
            intermediate_questionable_packages_queue,
            random_gener,
            my_role,
            identified: *identified,
            non_alloc_buf: vec![0; connect_param.mtu()].into_boxed_slice(),
            was_killed: false,
            close: CloseState::default(),
            final_fback_cache: None,
            final_fback_retry_pending: false,
            final_fback_resend_attempts: 0,
            final_fback_is_fake: false,
            fuck_mut_struct: RefCell::new(fuck_mut_struct),
            _end_cpt: PhantomData,
        };

        connection
            .initialize_initiator_handshake_file()
            .map_err(|error| WisErr::Critical(error.err_to_str()))?;

        Ok(connection)
    }
}
///add 2 to the number
pub fn add_two(num: &mut u64) -> Result<(), String> {
    *num = num.checked_add(2).ok_or(
        "The capacity limit of the main counter u64 has been reached, so it is no longer \
             possible to send new messages over this connection. The connection must be closed!",
    )?;
    Ok(())
}

// getters for wsconnection - separate impl for clarity
impl_ws_connection! {
    ///Check whether the connection is active or has received a close signal;
    ///  if it is not active, no more data will be transmitted over this connection.
    pub fn handshake_is_end(&self) -> bool {
        self.encrypt.is_new_key_installed()
    }
    ///the person who initiated the connection or the person who responded to the
    /// connection
    pub fn my_role(&self) -> MyRole {
        self.my_role
    }
    ///get the corresponding value
    pub fn network_latency(&self) -> f32 {
        self.network_latency
    }
    ///get the smoothed RTT variance
    pub fn network_jitter(&self) -> f32 {
        self.jitter
    }
    ///get the corresponding value
    pub fn network_unstability(&self) -> f32 {
        self.network_unstability
    }
    /// Test-only access to the EMA span used for the resend/send proxy.
    #[cfg(test)]
    pub(crate) fn f_resend_share_alpha(&self) -> f32 {
        self.resend_share.f_alpha()
    }
    /// Test-only access to the smoothed RTT.
    #[cfg(test)]
    pub(crate) fn f_srtt(&self) -> f32 {
        self.srtt
    }
    ///get the corresponding value
    pub fn my_ctr_data(&self) -> u64 {
        self.ctrs.my_data
    }
    ///get the corresponding value
    pub fn my_ctr_fback(&self) -> u64 {
        self.ctrs.my_fback
    }
    ///get the corresponding value
    pub fn frend_ctr_data(&self) -> u64 {
        self.ctrs.frend_data
    }
    ///get the corresponding value
    pub fn frend_ctr_fback(&self) -> u64 {
        self.ctrs.frend_fback
    }

    ///get the corresponding value
    pub fn connect_param(&self) -> Rcc<WsConnectParam> {
        self.connect_param.clone()
    }
    ///get the corresponding value
    pub fn identified(&self) -> &Identified {
        &self.identified
    }

    /// Authenticated data counter of the peer close request, if one was received.
    pub fn close_request_counter(&self) -> Option<u64> {
        self.close.close_request_counter()
    }

    /// Whether the local caller requested a close.
    pub fn local_close_requested(&self) -> bool {
        self.close.local_close_requested()
    }

    /// Data counter of the reliable close-request packet, once it was sent.
    pub fn close_request_sent_counter(&self) -> Option<u64> {
        self.close.close_request_sent_ctr()
    }

    /// Whether an authenticated data/fake-data close request was received.
    pub fn peer_kill_received(&self) -> bool {
        self.close.peer_kill_received()
    }

    /// Whether a KILL fback response is still pending.
    pub fn close_ack_pending(&self) -> bool {
        self.close.close_ack_pending()
    }

    /// Whether an authenticated fback acknowledged our close request.
    pub fn close_request_acknowledged(&self) -> bool {
        self.close.close_request_acknowledged()
    }

    /// Whether the final fback/fake fback with LAST must be sent.
    pub fn final_close_pending(&self) -> bool {
        self.close.final_close_pending()
    }

    /// Whether the final fback/fake fback with LAST was accepted by the transport.
    pub fn final_close_sent(&self) -> bool {
        self.close.final_close_sent()
    }

    /// Whether the authenticated final close packet was received.
    pub fn final_close_received(&self) -> bool {
        self.close.final_close_received()
    }

    /// Whether the connection is closed.
    pub fn is_closed(&self) -> bool {
        self.close.is_closed()
    }
}

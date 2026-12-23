//! Shared fixtures for receive-path tests.
//!
//! The helpers build, parse, corrupt, and snapshot packets so the rejection and
//! commit suites exercise the same packet construction code.

#![allow(clippy::indexing_slicing)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::as_conversions)]
#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::integer_division)]
#![allow(clippy::float_cmp)]
#![allow(clippy::unreachable)]
#![allow(clippy::todo)]

pub(crate) use std::borrow::Cow;
pub(crate) use std::rc::Rc;

pub(crate) use crate::t0pology::PackTopology;
pub(crate) use crate::t1dumb_srct::{
    DumpCrcser, DumpEnc, DumpEndCrypt, DumpHandMaker, DumpNonser, DumpRandomer, DumpThrasher,
    DumpTricker,
};
pub(crate) use crate::t1fields;
pub(crate) use crate::t1queues::WSFbackQueue;
pub(crate) use crate::t3files_m::WSFileSplitter;
pub(crate) use crate::t5conn_new::{Seeds, UnconfirmedPacket, WsConnection};
pub(crate) use crate::t5connecta::build_head_byte;
pub(crate) use crate::t5pack_flds::{
    MutCockSuck, get_all_pub_info_of_package, init_all_pack_to_send,
};
pub(crate) use crate::t5recv::{PacketBytes, ParsedPacket};
pub(crate) use crate::t5validation::validated_for_tests;
pub(crate) use crate::tests::harness_test::{
    TestConn, dummy_deferred_packet, test_connection, test_connection_with_fresh_handshake,
    test_param, test_seeds,
};
pub(crate) use crate::w1types::{
    Crcser, Cryptlag, EncWis, Identified, IntermediatePackets, MyRole, PackScheme, PackType, Rcc,
    StatusDecrypt, Thrasher, WTypeErr,
};

pub(crate) const OLD_KEY: [u8; 4] = [1, 1, 1, 1];
pub(crate) const NEW_KEY: [u8; 8] = [0xAB; 8];
pub(crate) const WRONG_KEY: [u8; 8] = [0x5A; 8];
pub(crate) const NOW: f32 = 10.0;

pub(crate) type TestFuck =
    MutCockSuck<DumpNonser, DumpCrcser, DumpThrasher<String>, String, DumpEndCrypt>;

/// Test-only cipher whose tag and keystream depend on the key.
///
/// `DumpEnc` authenticates only the packet bytes, so it cannot model a wrong-key
/// authentication failure. This simple cipher exists solely to test that the receive
/// path never commits state when a real keyed AEAD would reject a packet.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct KeyedDumpEnc {
    key: Vec<u8>,
}

pub(crate) fn keyed_mix(mut state: u64, bytes: &[u8]) -> u64 {
    for byte in bytes {
        state ^= u64::from(*byte);
        state = state.wrapping_mul(0x0000_0100_0000_01b3);
    }
    state
}

impl KeyedDumpEnc {
    fn tag_value(
        &self,
        non_enc_head: &[u8],
        ciphertext: &[u8],
        counter: &u64,
        nonce: Option<&[u8]>,
    ) -> u64 {
        let mut state = 0xcbf2_9ce4_8422_2325;
        state = keyed_mix(state, &self.key);
        state = keyed_mix(state, non_enc_head);
        state = keyed_mix(state, ciphertext);
        state = keyed_mix(state, &counter.to_be_bytes());
        if let Some(nonce) = nonce {
            state = keyed_mix(state, nonce);
        }
        state
    }

    fn fill_tag(value: u64, auth_tag: &mut [u8]) {
        for (index, byte) in auth_tag.iter_mut().enumerate() {
            *byte = (value >> ((index % 8) * 8)) as u8;
        }
    }

    fn apply_stream(&self, payload: &mut [u8], counter: &u64, nonce: Option<&[u8]>) {
        let mut state = keyed_mix(0x9e37_79b9_7f4a_7c15, &self.key);
        state = keyed_mix(state, &counter.to_be_bytes());
        if let Some(nonce) = nonce {
            state = keyed_mix(state, nonce);
        }
        for byte in payload {
            state = state
                .rotate_left(13)
                .wrapping_add(0x9e37_79b9_7f4a_7c15)
                .wrapping_mul(0xbf58_476d_1ce4_e5b9);
            *byte ^= (state >> 24) as u8;
        }
    }
}

impl EncWis<DumpEndCrypt> for KeyedDumpEnc {
    fn new(key: &[u8], _handshake: Option<&DumpEndCrypt>) -> Result<Self, String> {
        Ok(Self { key: key.to_vec() })
    }

    fn encrypt(
        &self,
        non_enc_head: &[u8],
        enc_payload: &mut [u8],
        auth_tag: &mut [u8],
        nonce_countr: &u64,
        nonce: Option<&[u8]>,
    ) -> Result<(), String> {
        self.apply_stream(enc_payload, nonce_countr, nonce);
        let tag = self.tag_value(non_enc_head, enc_payload, nonce_countr, nonce);
        Self::fill_tag(tag, auth_tag);
        Ok(())
    }

    fn decrypt(
        &self,
        non_enc_head: &[u8],
        enc_payload: &mut [u8],
        auth_tag: &mut [u8],
        nonce_countr: &u64,
        nonce: Option<&[u8]>,
    ) -> Result<StatusDecrypt, String> {
        let expected = self.tag_value(non_enc_head, enc_payload, nonce_countr, nonce);
        let mut expected_tag = vec![0u8; auth_tag.len()];
        Self::fill_tag(expected, &mut expected_tag);
        if expected_tag.as_slice() != auth_tag {
            return Ok(StatusDecrypt::PackageDamaged);
        }
        self.apply_stream(enc_payload, nonce_countr, nonce);
        Ok(StatusDecrypt::DecodedCorrectly)
    }
}

pub(crate) type KeyedConn = WsConnection<
    DumpNonser,
    DumpThrasher<String>,
    KeyedDumpEnc,
    DumpRandomer,
    DumpCrcser,
    DumpHandMaker<DumpEndCrypt>,
    DumpTricker<String>,
    String,
    DumpEndCrypt,
>;

#[derive(Clone, Copy, Debug)]
pub(crate) enum PacketKind {
    DataReal,
    DataFake,
    FbackReal,
    FbackFake,
}

impl PacketKind {
    pub(crate) fn pack_type(self) -> PackType {
        match self {
            Self::DataReal | Self::DataFake => PackType::Data,
            Self::FbackReal | Self::FbackFake => PackType::Fback,
        }
    }

    pub(crate) fn is_fake(self) -> bool {
        matches!(self, Self::DataFake | Self::FbackFake)
    }

    pub(crate) fn is_fback(self) -> bool {
        self.pack_type().is_fback()
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Sequence {
    InOrder,
    Gap,
    Duplicate,
    Old,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum KeySide {
    Below,
    At,
    Above,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Corruption {
    Payload,
    Tag,
    Header,
    WrongKey,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum QueueScenario {
    UnfinishedEmpty,
    UnfinishedFull,
    FinishedEmpty,
    None,
}

#[derive(Debug, PartialEq)]
pub(crate) struct RecvState {
    frend_data: u64,
    frend_fback: u64,
    incoming_data_seen: bool,
    fback_immediate: bool,
    was_killed: bool,
    local_close_requested: bool,
    close_request_sent_ctr: Option<u64>,
    peer_kill_received: bool,
    close_request_counter: Option<u64>,
    close_ack_pending: bool,
    close_request_acknowledged: bool,
    kill_sent_frend_fback: Option<u64>,
    kill_ack_frend_fback: Option<u64>,
    last_frend_fback: Option<u64>,
    kill_ack_and_last_same_fback: bool,
    final_close_pending: bool,
    final_close_sent: bool,
    final_close_received: bool,
    linger_until: Option<f32>,
    closed: bool,
    wait_queue: Vec<(u64, f32, UnconfirmedPacket)>,
    udp_queue: Box<[Option<(u64, Rc<[u8]>)>]>,
    fback_queue: Box<[u64]>,
    file_splitter: WSFileSplitter,
    completed_files_len: usize,
    active_is_new: bool,
    incoming_boundary: Option<u64>,
    outgoing_boundary: Option<u64>,
    network_latency: f32,
    network_unstability: f32,
}

pub(crate) fn one_topology() -> PackTopology {
    match test_param().sheme() {
        PackScheme::OnePack(topology) => topology.clone(),
        PackScheme::GroupPack(_) => panic!("test parameters use one topology"),
    }
}

pub(crate) fn identity() -> Identified {
    Identified {
        my_metall_id: 1000,
        my_s_r_id: None,
        id_conn: Some((999, MyRole::Initiator)),
    }
}

pub(crate) fn fresh_fuck() -> TestFuck {
    let seeds = test_seeds();
    TestFuck {
        nonce_gener: None,
        user_field_gener: Some(
            <DumpThrasher<String> as Thrasher<String>>::new(seeds.user_field.as_deref().unwrap())
                .unwrap(),
        ),
        user_buf: None,
        crc_gener: Some(<DumpCrcser as Crcser>::new(seeds.crc.as_deref().unwrap()).unwrap()),
        end_key: None,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_packet_with<Tenc: EncWis<DumpEndCrypt>>(
    ctr: u64,
    pack_type: PackType,
    fake: bool,
    trim: bool,
    kill: bool,
    last: bool,
    key: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let topology = one_topology();
    let mut bytes = vec![0u8; topology.overhead_len() + payload.len()];
    let payload_start = topology.content_start_pos();
    if !payload.is_empty() {
        bytes[payload_start..payload_start + payload.len()].copy_from_slice(payload);
    }

    let mut fuck = fresh_fuck();
    let ttl = test_param().ttl_max_start_cost().unwrap();
    let key_obj = Tenc::new(key, None).unwrap();
    let head = build_head_byte(fake, trim, kill, last);
    let mtu = bytes.len();

    init_all_pack_to_send(
        &mut bytes,
        &topology,
        head,
        &ctr,
        pack_type,
        &identity(),
        None,
        Some((ttl, true)),
        &mtu,
        &key_obj,
        &mut fuck,
    )
    .unwrap();
    bytes
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_packet(
    ctr: u64,
    pack_type: PackType,
    fake: bool,
    trim: bool,
    kill: bool,
    last: bool,
    key: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    build_packet_with::<DumpEnc>(ctr, pack_type, fake, trim, kill, last, key, payload)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_keyed_packet(
    ctr: u64,
    pack_type: PackType,
    fake: bool,
    trim: bool,
    kill: bool,
    last: bool,
    key: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    build_packet_with::<KeyedDumpEnc>(ctr, pack_type, fake, trim, kill, last, key, payload)
}

pub(crate) struct ParsedInfo {
    pub(crate) identified: Identified,
    pub(crate) len: usize,
    pub(crate) ttl: Option<u64>,
    pub(crate) tricky_byte: Option<u8>,
}

pub(crate) fn parse_info(bytes: &mut [u8], topology: &PackTopology) -> ParsedInfo {
    let seeds = test_seeds();
    let mut crc = <DumpCrcser as Crcser>::new(seeds.crc.as_deref().unwrap()).unwrap();
    let ttl = test_param().ttl_max_start_cost().unwrap();
    let (identified, len, ttl_value, tricky_byte, _pack) =
        get_all_pub_info_of_package(1000, bytes, topology, Some(&mut crc), Some((&ttl, true)))
            .unwrap();
    ParsedInfo {
        identified,
        len,
        ttl: ttl_value,
        tricky_byte,
    }
}

pub(crate) fn parsed_from<'a>(
    bytes: &'a mut [u8],
    topology: &'a PackTopology,
    info: ParsedInfo,
) -> ParsedPacket<'a, 'a> {
    ParsedPacket {
        pack: PacketBytes::PackRef(bytes),
        topology: Cow::Borrowed(topology),
        identified: info.identified,
        len: info.len,
        ttl: info.ttl,
        tricky_byte: info.tricky_byte,
        current_time: NOW,
    }
}

pub(crate) fn install_new_key(conn: &mut TestConn, key: &[u8], incoming_boundary: Option<u64>) {
    let enc = <DumpEnc as EncWis<DumpEndCrypt>>::new(key, None).unwrap();
    conn.encrypt
        .install_new(enc, None, incoming_boundary)
        .unwrap();
}

pub(crate) fn keyed_connection(role: MyRole, metal_id: u64) -> KeyedConn {
    let connect_param = test_param();
    let seeds: Seeds = test_seeds();
    let identified = Identified {
        my_metall_id: metal_id,
        my_s_r_id: None,
        id_conn: Some((999, role)),
    };
    let validated = validated_for_tests(&connect_param, &OLD_KEY, &seeds);
    <KeyedConn>::new(&validated, role, &identified).unwrap()
}

pub(crate) fn keyed_install_new_key(
    conn: &mut KeyedConn,
    key: &[u8],
    incoming_boundary: Option<u64>,
) {
    let enc = <KeyedDumpEnc as EncWis<DumpEndCrypt>>::new(key, None).unwrap();
    conn.encrypt
        .install_new(enc, None, incoming_boundary)
        .unwrap();
}

pub(crate) fn file_stream(body: &[u8]) -> Vec<u8> {
    let mut splitter = WSFileSplitter::new(Some(1024 * 1024)).unwrap();
    splitter
        .write_new_rc_file(Rcc::new(body.to_vec().into_boxed_slice()))
        .unwrap();
    let len = splitter
        .remaining_len_of_send_file()
        .unwrap()
        .expect("queued file has a remaining length");
    let mut out = vec![0u8; len];
    splitter.file_to_slices(&mut out).unwrap();
    out
}

pub(crate) fn fback_payload(counters: &[u64]) -> Vec<u8> {
    let topology = one_topology();
    let counter_len = topology.counter_slice().unwrap().2;
    let mut queue =
        WSFbackQueue::<f32>::new(counter_len, counters.len().max(1), test_param().mtu()).unwrap();
    for counter in counters {
        queue.push(*counter, 0.0).unwrap();
    }
    let (payload, _) = queue.get_ctrs_as_byte_pack_vec(1.0).unwrap();
    payload.to_vec()
}

pub(crate) fn payload_for(kind: PacketKind) -> Vec<u8> {
    match kind {
        PacketKind::DataReal => file_stream(b"payload"),
        PacketKind::DataFake => Vec::new(),
        PacketKind::FbackReal => fback_payload(&[0, 2]),
        PacketKind::FbackFake => Vec::new(),
    }
}

pub(crate) fn sequence_base(pack_type: PackType) -> u64 {
    if pack_type.is_fback() { 1 } else { 0 }
}

pub(crate) fn counter_for(kind: PacketKind, sequence: Sequence) -> u64 {
    let base = sequence_base(kind.pack_type());
    match sequence {
        Sequence::InOrder => base,
        Sequence::Gap => base + 4,
        Sequence::Duplicate | Sequence::Old => base + 2,
    }
}

pub(crate) fn apply_sequence(conn: &mut TestConn, kind: PacketKind, sequence: Sequence) {
    let base = sequence_base(kind.pack_type());
    match sequence {
        Sequence::InOrder => {},
        Sequence::Gap => {
            if !kind.is_fback() {
                conn.udp_queue.last_give_ctr = Some(0);
                conn.udp_queue.largest_ctr = Some(0);
            }
        },
        Sequence::Duplicate => {
            if kind.is_fback() {
                conn.ctrs.frend_fback = base + 2;
            } else {
                let counter = base + 2;
                conn.ctrs.frend_data = counter;
                conn.incoming_data_seen = true;
                conn.udp_queue.last_give_ctr = Some(counter);
                conn.udp_queue.largest_ctr = Some(counter);
            }
        },
        Sequence::Old => {
            if kind.is_fback() {
                conn.ctrs.frend_fback = base + 4;
            } else {
                let counter = base + 4;
                conn.ctrs.frend_data = counter;
                conn.incoming_data_seen = true;
                conn.udp_queue.last_give_ctr = Some(counter);
                conn.udp_queue.largest_ctr = Some(counter);
            }
        },
    }
}

pub(crate) fn setup_queue(conn: &mut TestConn, scenario: QueueScenario) {
    match scenario {
        QueueScenario::UnfinishedEmpty => {
            conn.intermediate_questionable_packages_queue =
                Some(IntermediatePackets::new(4).unwrap());
        },
        QueueScenario::UnfinishedFull => {
            let mut queue = IntermediatePackets::new(4).unwrap();
            for index in 0u8..4 {
                queue.push(dummy_deferred_packet(conn, &[index])).unwrap();
            }
            conn.intermediate_questionable_packages_queue = Some(queue);
        },
        QueueScenario::FinishedEmpty => {
            conn.intermediate_questionable_packages_queue =
                Some(IntermediatePackets::new(4).unwrap());
            install_new_key(conn, &NEW_KEY, Some(4));
        },
        QueueScenario::None => {
            conn.intermediate_questionable_packages_queue = None;
        },
    }
}

pub(crate) fn expected_intermediate_len(scenario: QueueScenario) -> Option<usize> {
    match scenario {
        QueueScenario::UnfinishedEmpty => Some(1),
        QueueScenario::UnfinishedFull => Some(4),
        QueueScenario::FinishedEmpty => Some(0),
        QueueScenario::None => None,
    }
}

pub(crate) fn correct_key_for(
    scenario: QueueScenario,
    kind: PacketKind,
    counter: u64,
) -> &'static [u8] {
    if kind.is_fback() {
        return match scenario {
            QueueScenario::FinishedEmpty => &NEW_KEY,
            _ => &OLD_KEY,
        };
    }
    match scenario {
        QueueScenario::FinishedEmpty if counter <= 4 => &OLD_KEY,
        QueueScenario::FinishedEmpty => &NEW_KEY,
        _ => &OLD_KEY,
    }
}

pub(crate) fn key_for_side(kind: PacketKind, side: KeySide) -> (&'static [u8], u64) {
    let base = sequence_base(kind.pack_type());
    let (counter, key): (u64, &'static [u8]) = match side {
        KeySide::Below => (base, &OLD_KEY),
        KeySide::At => (base + 4, &OLD_KEY),
        KeySide::Above => (base + 6, &NEW_KEY),
    };
    let key = if kind.is_fback() { &NEW_KEY } else { key };
    (key, counter)
}

pub(crate) fn auth_error() -> WTypeErr {
    WTypeErr::PackageDamaged(
        "error return during decryption associated with packet corruption".to_string(),
    )
}

pub(crate) fn apply_corruption_with<Tenc: EncWis<DumpEndCrypt>>(
    bytes: &mut [u8],
    topology: &PackTopology,
    counter: u64,
    correct_key: &[u8],
    corruption: Corruption,
) {
    match corruption {
        Corruption::Payload => {
            let position = topology.encrypt_start_pos();
            bytes[position] ^= 1;
        },
        Corruption::Tag => {
            let last = bytes.len().checked_sub(1).unwrap();
            bytes[last] ^= 1;
        },
        Corruption::Header => {
            let position = topology.idconn_slice().unwrap().0;
            bytes[position] ^= 1;
        },
        Corruption::WrongKey => {
            let correct = Tenc::new(correct_key, None).unwrap();
            t1fields::crypt::<Tenc, DumpNonser, DumpEndCrypt>(
                bytes,
                topology,
                Cryptlag::Decrypt,
                &correct,
                Some(&counter),
                None,
            )
            .unwrap();
            let wrong = Tenc::new(&WRONG_KEY, None).unwrap();
            t1fields::crypt::<Tenc, DumpNonser, DumpEndCrypt>(
                bytes,
                topology,
                Cryptlag::Encrypt,
                &wrong,
                Some(&counter),
                None,
            )
            .unwrap();
        },
    }
}

pub(crate) fn apply_corruption(
    bytes: &mut [u8],
    topology: &PackTopology,
    counter: u64,
    correct_key: &[u8],
    corruption: Corruption,
) {
    apply_corruption_with::<DumpEnc>(bytes, topology, counter, correct_key, corruption);
}

pub(crate) fn apply_corruption_keyed(
    bytes: &mut [u8],
    topology: &PackTopology,
    counter: u64,
    correct_key: &[u8],
    corruption: Corruption,
) {
    apply_corruption_with::<KeyedDumpEnc>(bytes, topology, counter, correct_key, corruption);
}

macro_rules! recv_state_body {
    ($conn:ident) => {{
        let mut wait_queue = Vec::new();
        $conn
            .wait_queue
            .get_elements_to(f32::INFINITY, Some(&mut wait_queue))
            .unwrap();
        RecvState {
            frend_data: $conn.ctrs.frend_data,
            frend_fback: $conn.ctrs.frend_fback,
            incoming_data_seen: $conn.incoming_data_seen,
            fback_immediate: $conn.fback_immediate,
            was_killed: $conn.was_killed,
            local_close_requested: $conn.local_close_requested(),
            close_request_sent_ctr: $conn.close_request_sent_counter(),
            peer_kill_received: $conn.peer_kill_received(),
            close_request_counter: $conn.close_request_counter(),
            close_ack_pending: $conn.close_ack_pending(),
            close_request_acknowledged: $conn.close_request_acknowledged(),
            kill_sent_frend_fback: $conn.close.test_snapshot().local_kill_ctr,
            kill_ack_frend_fback: $conn.close.test_snapshot().local_kill_acked.then_some(0),
            last_frend_fback: $conn.close.test_snapshot().local_last_ctr,
            kill_ack_and_last_same_fback: $conn.close.test_snapshot().local_last_acked,
            final_close_pending: $conn.final_close_pending(),
            final_close_sent: $conn.final_close_sent(),
            final_close_received: $conn.final_close_received(),
            linger_until: $conn.close.test_snapshot().terminal_ack_until,
            closed: $conn.is_closed(),
            wait_queue,
            udp_queue: $conn.udp_queue.test_get_state(),
            fback_queue: $conn
                .fback_queue
                .try_borrow()
                .expect("fback_queue must not be mutably borrowed")
                .test_get_state(),
            file_splitter: $conn.file_splitter.clone(),
            completed_files_len: $conn.completed_files.len(),
            active_is_new: $conn.encrypt.active_is_new_key(),
            incoming_boundary: $conn.encrypt.incoming_boundary(),
            outgoing_boundary: $conn.encrypt.outgoing_boundary(),
            network_latency: $conn.network_latency,
            network_unstability: $conn.network_unstability,
        }
    }};
}

pub(crate) fn recv_state(conn: &mut TestConn) -> RecvState {
    recv_state_body!(conn)
}

pub(crate) fn recv_state_keyed(conn: &mut KeyedConn) -> RecvState {
    recv_state_body!(conn)
}

pub(crate) fn intermediate_len(conn: &TestConn) -> Option<usize> {
    conn.intermediate_questionable_packages_queue
        .as_ref()
        .map(IntermediatePackets::len)
}

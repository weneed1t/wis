//! Shared topology, connection types, and quiet handshake helpers for the mesh test.

#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::as_conversions)]
#![allow(clippy::indexing_slicing)]
#![allow(clippy::integer_division)]
#![allow(clippy::unwrap_used)]
#![allow(dead_code)]

use std::cell::Cell;

use crate::t0grouper::GroupTopology;
use crate::t0pology::{PackFields, PackTopology};
use crate::t1dumb_srct::{DumpCrcser, DumpEndCrypt, DumpNonser, DumpRandomer, DumpThrasher};
use crate::t1fields::set_get_head_crc;
use crate::t4param::{self, WsConnectParam};
use crate::t5conn_new::{Seeds, WsConnection};
use crate::t5pack_flds::get_all_pub_info_of_package;
use crate::tests::harness_test::test_seeds;
use crate::tests::t5recv_helpers::KeyedDumpEnc;
use crate::w1types::{
    AtomHandFile, Crcser, EndCryptStuctor, HandMaker, Identified, Ids, MyRole, PackScheme,
    PackType, PackTypeGroup, Rcc, TrickyBMaker, Ttl,
};

pub type MeshConn = WsConnection<
    DumpNonser,
    DumpThrasher<String>,
    KeyedDumpEnc,
    DumpRandomer,
    DumpCrcser,
    QuietHandMaker<DumpEndCrypt>,
    WindowTrickyBMaker,
    String,
    DumpEndCrypt,
>;

pub const MESH_MTU: usize = 1400;
pub const MESH_VARIANTS: usize = 255;
pub const MESH_TTL_START: u64 = 22;

pub fn mesh_fields() -> Vec<PackFields> {
    vec![
        PackFields::Counter(7),
        PackFields::TrickyByte,
        PackFields::IdConnect(6),
        PackFields::IdSender(6),
        PackFields::IdReceiver(6),
        PackFields::UserField(8),
        PackFields::HeadCRC(4),
        PackFields::TTL(4),
    ]
}

fn nth_permutation<T: Clone>(pool: &[T], mut index: usize) -> Vec<T> {
    let mut source = pool.to_vec();
    let mut out = Vec::with_capacity(source.len());
    let len = source.len();
    let mut factor = (1..=len).product::<usize>();
    for position in 0..len {
        factor /= len - position;
        let selected = index.checked_div(factor).unwrap_or(0);
        index = index.checked_rem(factor).unwrap_or(0);
        let selected = selected.min(source.len().saturating_sub(1));
        out.push(source.remove(selected));
    }
    out
}

pub fn build_mesh_group(variant_count: usize) -> GroupTopology {
    let suffix = [
        PackFields::IdConnect(6),
        PackFields::IdSender(6),
        PackFields::IdReceiver(6),
        PackFields::UserField(8),
        PackFields::HeadCRC(4),
        PackFields::TTL(4),
    ];
    let mut input = Vec::with_capacity(variant_count);
    for index in 0..variant_count {
        let mut fields = vec![PackFields::Counter(7), PackFields::TrickyByte];
        fields.extend(nth_permutation(&suffix, index));
        input.push((fields.into_boxed_slice(), PackTypeGroup::Any, index as u8));
    }
    GroupTopology::new(&input, 5, true, false).expect("mesh topology group must build")
}

pub fn mesh_scheme() -> PackScheme {
    PackScheme::GroupPack(build_mesh_group(MESH_VARIANTS))
}

pub fn mesh_ttl() -> Ttl {
    Ttl::new(255, -1, MESH_TTL_START, false).expect("mesh TTL must build")
}

pub fn mesh_param(scheme: PackScheme) -> WsConnectParam {
    t4param::base_builder_pub_with_scheme(scheme)
        .mtu(MESH_MTU)
        .max_ms_latency(500.0)
        .min_ms_latency(2.0)
        .start_ms_latency(20.0)
        .latency_increase_coefficient(0.5)
        .max_num_attempts_resend_package(20)
        .sleep_time_fback(5.0)
        .rto_noise_filtering(1.0)
        .maximum_length_udp_queue_packages(512)
        .maximum_length_fback_queue_packages(64)
        .maximum_length_queue_unconfirmed_packages(512)
        .max_len_file(Some(10 * 1024))
        .instant_feedback_on_packet_loss(true)
        .intermediate_questionable_packages_queue(true)
        .ttl_max_start_cost(mesh_ttl())
        .length_trimming_range(Some(64))
        .percent_fake_any_packets(None)
        .build()
        .expect("mesh parameters must build")
}

pub fn mesh_identity(
    my_node: u64,
    my_send_id: u64,
    peer_recv_id: u64,
    role: MyRole,
    id_connect: u64,
) -> Identified {
    Identified {
        my_metall_id: my_node,
        my_s_r_id: Some(Ids {
            id_sender: my_send_id,
            id_receiver: peer_recv_id,
        }),
        id_conn: Some((id_connect, role)),
    }
}

pub fn mesh_seeds(node: u64, handler: u64) -> Seeds {
    let mut mix = node
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        .wrapping_add(handler.wrapping_mul(0xD1B5_4A32_D192_ED03));
    let mut bytes = [0u8; 32];
    for byte in &mut bytes {
        mix ^= mix << 13;
        mix ^= mix >> 7;
        mix ^= mix << 17;
        *byte = mix as u8;
    }
    let base = test_seeds();
    Seeds {
        nonce: base.nonce,
        random: base.random,
        user_field: base.user_field,
        crc: base.crc,
        // The deterministic test handshake derives its final key only from the
        // handshake seed, so both endpoints of a pair must share it. The other
        // generators still use the common deterministic matrix seeds.
        handmaker: b"mesh-shared-handshake".to_vec().into_boxed_slice(),
        tricky: Some(bytes.to_vec().into_boxed_slice()),
    }
}

/// Deterministic selector that stays inside the populated 255-variant window.
#[derive(Debug, Clone, PartialEq)]
pub struct WindowTrickyBMaker {
    offset: u8,
}

impl TrickyBMaker<String> for WindowTrickyBMaker {
    fn new(seed: &[u8], _pack_sheme: PackScheme) -> Result<Self, String> {
        let offset = seed.iter().fold(0u8, |acc, byte| acc.wrapping_add(*byte));
        Ok(Self { offset })
    }

    fn get_tricky_byte(
        &self,
        pack_type: PackType,
        ctr: &u64,
        _user_logic_buffer: Option<&mut String>,
    ) -> u8 {
        let type_bit = u8::from(pack_type.is_fback());
        self.offset
            .wrapping_add(*ctr as u8)
            .wrapping_add(type_bit)
            .wrapping_add((*ctr >> 8) as u8)
            % MESH_VARIANTS as u8
    }
}

/// A quiet copy of the deterministic test handshake used by the ordinary matrix.
///
/// `DumpHandMaker` prints every handshake step, which is unusable for 1000 nodes.
#[derive(Debug, Clone, PartialEq)]
pub struct QuietHandMaker<T>
where
    T: EndCryptStuctor + Clone,
{
    steps: Box<[AtomHandFile<T>]>,
    ptr: Cell<usize>,
    role: MyRole,
    private_key: u64,
}

impl<T> HandMaker<T> for QuietHandMaker<T>
where
    T: EndCryptStuctor + Clone + std::fmt::Debug,
{
    fn new(my_role: MyRole, seed: &[u8]) -> Result<Self, String> {
        let mut private_key = 0u64;
        for byte in seed {
            private_key = private_key
                .rotate_left(27)
                .wrapping_add((*byte as u64).wrapping_mul(123345));
        }
        Ok(Self {
            steps: [
                AtomHandFile::InitiatorFileSize(2),
                AtomHandFile::PassiveFileSize(3),
                AtomHandFile::PassiveFileSize(2),
                AtomHandFile::InitiatorFileSize(3),
                AtomHandFile::PassiveFileSize(2),
                AtomHandFile::EndOfHandMake(T::new()),
            ]
            .to_vec()
            .into_boxed_slice(),
            ptr: Cell::new(0),
            role: my_role,
            private_key,
        })
    }

    fn send(&mut self) -> Result<Rcc<Box<[u8]>>, String> {
        let ptr = self.ptr.get();
        let current = self
            .steps
            .get(ptr)
            .cloned()
            .ok_or("too many handshake steps")?;
        if self.role.is_initiator() != current.is_initiator() {
            return Err("handshake send order error".to_string());
        }
        let t1 = ptr.wrapping_mul(17) as u8;
        let t2 = ptr.wrapping_add(2).wrapping_mul(17) as u8;
        let t3 = ptr as u8;
        self.private_key = self.private_key.rotate_left(t1 as u32);
        self.private_key = self.private_key.wrapping_mul(t2 as u64);
        self.ptr.set(ptr.wrapping_add(1));
        match current {
            AtomHandFile::InitiatorFileSize(size) | AtomHandFile::PassiveFileSize(size) => {
                match size {
                    2 => Ok(Rcc::new([t1, t2].to_vec().into_boxed_slice())),
                    3 => {
                        self.private_key = self.private_key.wrapping_add(t3 as u64);
                        Ok(Rcc::new([t1, t2, t3].to_vec().into_boxed_slice()))
                    },
                    _ => Err("unsupported test handshake size".to_string()),
                }
            },
            AtomHandFile::EndOfHandMake(_) => Err("handshake already ended".to_string()),
        }
    }

    fn recv(&mut self, file: &[u8]) -> Result<(), String> {
        let ptr = self.ptr.get();
        let current = self
            .steps
            .get(ptr)
            .cloned()
            .ok_or("too many handshake steps")?;
        if self.role.is_initiator() != current.is_passive() {
            return Err("handshake receive order error".to_string());
        }
        let byte0 = *file.first().ok_or("missing handshake byte 0")?;
        let byte1 = *file.get(1).ok_or("missing handshake byte 1")?;
        self.private_key = self.private_key.rotate_left(byte0 as u32);
        self.private_key = self.private_key.wrapping_mul(byte1 as u64);
        if file.len() == 3 {
            let byte2 = *file.get(2).ok_or("missing handshake byte 2")?;
            self.private_key = self.private_key.wrapping_add(byte2 as u64);
        }
        if file.len() != 2 && file.len() != 3 {
            return Err("unsupported handshake file length".to_string());
        }
        self.ptr.set(ptr.wrapping_add(1));
        Ok(())
    }

    fn next(&mut self) -> Option<AtomHandFile<T>> {
        let ptr = self.ptr.get();
        let current = self.steps.get(ptr).cloned()?;
        if !current.is_end() {
            return Some(current);
        }
        let mut terminal = T::new();
        terminal
            .set_symmetric_key_byte_vec(&self.private_key.to_be_bytes())
            .ok()?;
        self.ptr.set(ptr.checked_add(1)?);
        Some(AtomHandFile::EndOfHandMake(terminal))
    }
}

/// Select the topology carried by a packet's tricky byte.
pub fn topology_for_packet(scheme: &PackScheme, bytes: &[u8]) -> Result<PackTopology, String> {
    match scheme {
        PackScheme::OnePack(topology) => Ok(topology.clone()),
        PackScheme::GroupPack(group) => {
            let Some(position) = group.tricky_position() else {
                return group
                    .get_from_u8(0, PackTypeGroup::Any)
                    .cloned()
                    .ok_or_else(|| "mesh group has no topology".to_string());
            };
            let tbyte = *bytes
                .get(position)
                .ok_or_else(|| format!("packet shorter than tricky position {position}"))?;
            group
                .get_from_u8(tbyte, PackTypeGroup::Any)
                .cloned()
                .ok_or_else(|| format!("mesh selector rejected tricky byte {tbyte}"))
        },
    }
}

/// Validate, decrement TTL, and rebuild the head CRC for one network hop.
///
/// `get_all_pub_info_of_package` validates the CRC before it edits the TTL, so a
/// forwarding node must repair the head CRC afterwards. The final receiver does not
/// need this repair because it consumes the packet.
pub fn decrement_packet_ttl(
    bytes: &mut [u8],
    topology: &PackTopology,
    ttl: &Ttl,
) -> Result<u64, String> {
    let seeds = test_seeds();
    let mut crc = <DumpCrcser as crate::w1types::Crcser>::new(seeds.crc.as_deref().unwrap())
        .map_err(|_| "mesh CRC generator failed".to_string())?;
    let ttl_value = {
        let (_ids, _len, ttl_value, _tricky, _pack) =
            get_all_pub_info_of_package(0, bytes, topology, Some(&mut crc), Some((ttl, true)))
                .map_err(|error| format!("mesh ttl parse failed: {error:?}"))?;
        ttl_value.ok_or_else(|| "mesh topology has no TTL".to_string())?
    };
    let mut crc = <DumpCrcser as crate::w1types::Crcser>::new(seeds.crc.as_deref().unwrap())
        .map_err(|_| "mesh CRC generator failed".to_string())?;
    set_get_head_crc(true, bytes, topology, |data, out| crc.gen_crc(data, out))
        .map_err(|error| format!("mesh ttl CRC repair failed: {error:?}"))?;
    Ok(ttl_value)
}

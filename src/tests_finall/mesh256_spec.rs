//! Fixed world, topology group, identities, and deterministic helpers for mesh256.

#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::as_conversions)]
#![allow(clippy::float_cmp)]
#![allow(clippy::indexing_slicing)]
#![allow(clippy::integer_division)]
#![allow(clippy::too_many_arguments)]
#![allow(clippy::unwrap_used)]
#![allow(dead_code)]

use std::cell::Cell;
use std::rc::Rc;

use crate::t0grouper::GroupTopology;
use crate::t0pology::{PackFields, PackTopology};
use crate::t1dumb_srct::{DumpCrcser, DumpEndCrypt, DumpNonser, DumpRandomer, DumpThrasher};
use crate::t4param::{self, WsConnectParam};
use crate::t5conn_new::{Seeds, WsConnection};
use crate::tests::harness_test::test_seeds;
use crate::tests::t5recv_helpers::KeyedDumpEnc;
use crate::tests::tests_finall::matrix_support::TestRng;
use crate::w1types::{
    AtomHandFile, Crcser, EndCryptStuctor, HandMaker, Identified, Ids, MyRole, PackScheme,
    PackType, PackTypeGroup, Rcc, TrickyBMaker, Ttl,
};

pub const MESH256_NODE_COUNT: usize = 800;
pub const MESH256_RELAY_COUNT: usize = 100;
pub const MESH256_MULTI_COUNT: usize = 80;
pub const MESH256_PAIR_COUNT: usize = 800;
pub const MESH256_VARIANTS: usize = 255;
pub const MESH256_CRC_VARIANTS: usize = 32;
pub const MESH256_MTU: usize = 500;
pub const MESH256_TTL_START: u64 = 16;
pub const MESH256_TTL_MAX: u64 = 1024;
pub const MESH256_CRC_SEED: [u8; 4] = [6, 4, 4, 4];
pub const MESH256_MIN_FILE: usize = 200;
pub const MESH256_MAX_FILE: usize = 5000;
pub const MESH256_MIN_FILES_PER_HANDLER: usize = 2;
pub const MESH256_MAX_FILES_PER_HANDLER: usize = 10;
pub const MESH256_LONG_HOLD_MIN: u64 = 500;
pub const MESH256_LONG_HOLD_MAX: u64 = 5000;

pub type Mesh256Conn = WsConnection<
    DumpNonser,
    DumpThrasher<String>,
    KeyedDumpEnc,
    DumpRandomer,
    DumpCrcser,
    QuietHandMaker<DumpEndCrypt>,
    RandomTrickyBMaker,
    String,
    DumpEndCrypt,
>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathDirection {
    Forward,
    Reverse,
}

impl PathDirection {
    pub fn index(self) -> usize {
        match self {
            Self::Forward => 0,
            Self::Reverse => 1,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Mesh256Pair {
    pub id: usize,
    pub a: u64,
    pub b: u64,
    pub handlers_per_side: usize,
    pub forward: Rc<[u64]>,
    pub reverse: Rc<[u64]>,
}

impl Mesh256Pair {
    pub fn path_for(&self, direction: PathDirection) -> Rc<[u64]> {
        match direction {
            PathDirection::Forward => self.forward.clone(),
            PathDirection::Reverse => self.reverse.clone(),
        }
    }

    pub fn path_id(&self, direction: PathDirection) -> u32 {
        u32::try_from(self.id.saturating_mul(2).saturating_add(direction.index()))
            .unwrap_or(u32::MAX)
    }
}

#[derive(Clone, Debug)]
pub struct Mesh256NodeMeta {
    pub id: u64,
    pub send_id: u64,
    pub recv_id: u64,
    pub pairs: Vec<usize>,
}

#[derive(Clone, Debug)]
pub struct Mesh256Spec {
    pub node_count: usize,
    pub relay_count: usize,
    pub multi_count: usize,
    pub pairs: Vec<Mesh256Pair>,
    pub paths: Vec<Rc<[u64]>>,
    pub nodes: Vec<Mesh256NodeMeta>,
    pub scheme: PackScheme,
    pub ttl: Ttl,
    pub seed: u64,
}

impl Mesh256Spec {
    pub fn full(seed: u64) -> Result<Self, String> {
        Self::build(
            MESH256_NODE_COUNT,
            MESH256_RELAY_COUNT,
            MESH256_MULTI_COUNT,
            seed,
        )
    }

    /// Small but structurally identical world used by debug smoke tests.
    pub fn smoke(seed: u64) -> Result<Self, String> {
        Self::build(8, 4, 4, seed)
    }

    fn build(
        node_count: usize,
        relay_count: usize,
        multi_count: usize,
        seed: u64,
    ) -> Result<Self, String> {
        if node_count < 4 || relay_count < 2 || multi_count < 4 || multi_count >= node_count {
            return Err("invalid mesh256 dimensions".to_string());
        }
        let multi_start = node_count - multi_count;
        let mut multi_nodes: Vec<u64> = (multi_start..node_count).map(|x| x as u64).collect();
        let mut normal_nodes: Vec<u64> = (0..multi_start).map(|x| x as u64).collect();
        multi_nodes.sort_unstable();
        normal_nodes.sort_unstable();

        let mut pairs = Vec::with_capacity(node_count);
        let mut rng = TestRng::new(seed ^ 0x6D65_7368_3235_3601);
        let mut add_ring =
            |nodes: &[u64], handlers_per_side: usize, pairs: &mut Vec<Mesh256Pair>| {
                let len = nodes.len();
                for index in 0..len {
                    let a = *nodes.get(index).ok_or("missing ring node a")?;
                    let b = *nodes.get((index + 1) % len).ok_or("missing ring node b")?;
                    if a == b {
                        return Err("ring pair has identical endpoints".to_string());
                    }
                    let forward = make_path(&mut rng, a, b, relay_count)?;
                    let mut reverse = make_path(&mut rng, b, a, relay_count)?;
                    for _ in 0..64 {
                        if reverse.as_ref() != forward.as_ref() {
                            break;
                        }
                        reverse = make_path(&mut rng, b, a, relay_count)?;
                    }
                    if reverse.as_ref() == forward.as_ref() {
                        return Err("could not make distinct reverse path".to_string());
                    }
                    pairs.push(Mesh256Pair {
                        id: pairs.len(),
                        a,
                        b,
                        handlers_per_side,
                        forward,
                        reverse,
                    });
                }
                Ok(())
            };

        add_ring(&multi_nodes, 5, &mut pairs)?;
        add_ring(&normal_nodes, 1, &mut pairs)?;
        if pairs.len() != node_count {
            return Err(format!(
                "mesh256 pair count {} != node count {}",
                pairs.len(),
                node_count
            ));
        }

        let mut nodes: Vec<Mesh256NodeMeta> = (0..node_count)
            .map(|index| Mesh256NodeMeta {
                id: index as u64,
                send_id: 200_000u64.saturating_add(index as u64),
                recv_id: 100_000u64.saturating_add(index as u64),
                pairs: Vec::new(),
            })
            .collect();
        let mut paths = vec![Rc::from([0u64; 3].as_slice()); pairs.len().saturating_mul(2)];
        for pair in &pairs {
            let a = nodes
                .get_mut(pair.a as usize)
                .ok_or("missing pair endpoint a")?;
            a.pairs.push(pair.id);
            let b = nodes
                .get_mut(pair.b as usize)
                .ok_or("missing pair endpoint b")?;
            b.pairs.push(pair.id);
            let forward_id = pair.path_id(PathDirection::Forward) as usize;
            let reverse_id = pair.path_id(PathDirection::Reverse) as usize;
            if let Some(slot) = paths.get_mut(forward_id) {
                *slot = pair.forward.clone();
            }
            if let Some(slot) = paths.get_mut(reverse_id) {
                *slot = pair.reverse.clone();
            }
        }
        for node in &nodes {
            if node.pairs.len() != 2 {
                return Err(format!(
                    "node {} has {} pairs, expected 2",
                    node.id,
                    node.pairs.len()
                ));
            }
        }

        let scheme = mesh256_scheme();
        let ttl = mesh256_ttl();
        Ok(Self {
            node_count,
            relay_count,
            multi_count,
            pairs,
            paths,
            nodes,
            scheme,
            ttl,
            seed,
        })
    }

    pub fn pair(&self, id: usize) -> Result<&Mesh256Pair, String> {
        self.pairs
            .get(id)
            .ok_or_else(|| format!("missing pair {id}"))
    }

    pub fn path(&self, path_id: u32) -> Result<Rc<[u64]>, String> {
        self.paths
            .get(path_id as usize)
            .cloned()
            .ok_or_else(|| format!("missing path {path_id}"))
    }

    pub fn handler_count(&self) -> usize {
        self.pairs
            .iter()
            .map(|pair| pair.handlers_per_side.saturating_mul(2))
            .sum()
    }
}

fn make_path(
    rng: &mut TestRng,
    source: u64,
    destination: u64,
    relay_count: usize,
) -> Result<Rc<[u64]>, String> {
    if relay_count < 2 {
        return Err("mesh256 needs at least two relays".to_string());
    }
    let mut available: Vec<u64> = (0..relay_count as u64)
        .filter(|node| *node != source && *node != destination)
        .collect();
    if available.len() < 2 {
        return Err("not enough relays for a mesh256 path".to_string());
    }
    let hop_count = rng.range(1, available.len().min(10) as u64) as usize;
    let mut path = Vec::with_capacity(hop_count.saturating_add(2));
    path.push(source);
    for _ in 0..hop_count {
        let index = rng.range(0, available.len().saturating_sub(1) as u64) as usize;
        let node = available
            .get(index)
            .copied()
            .ok_or("relay selection failed")?;
        available.remove(index);
        path.push(node);
    }
    path.push(destination);
    if path.len() < 3 || path.len() > 12 {
        return Err(format!("mesh256 path length {} out of range", path.len()));
    }
    Ok(Rc::from(path.into_boxed_slice()))
}

pub fn mesh256_crc() -> Result<DumpCrcser, String> {
    <DumpCrcser as Crcser>::new(&MESH256_CRC_SEED)
        .map_err(|_| "mesh256 CRC generator failed".to_string())
}

pub fn mesh256_ttl() -> Ttl {
    Ttl::new(MESH256_TTL_MAX, -1, MESH256_TTL_START, false).expect("mesh256 TTL must build")
}

fn nth_permutation<T: Clone>(pool: &[T], mut index: usize) -> Vec<T> {
    let mut source = pool.to_vec();
    let mut out = Vec::with_capacity(source.len());
    let len = source.len();
    let mut factor = (1..=len).product::<usize>();
    for position in 0..len {
        factor = factor.checked_div(len - position).unwrap_or(1);
        let selected = index.checked_div(factor).unwrap_or(0);
        index = index.checked_rem(factor).unwrap_or(0);
        let selected = selected.min(source.len().saturating_sub(1));
        out.push(source.remove(selected));
    }
    out
}

fn mesh256_variant_fields(index: usize, with_crc: bool) -> Box<[PackFields]> {
    // TrickyByte is first in every variant, so the selector position is fixed.
    // The ordinary fields are permuted; 32 randomly chosen variants additionally
    // carry HeadCRC. Every variant therefore has Counter, IdConnect, IdSender,
    // IdReceiver and TTL.
    let ordinary = [
        PackFields::Counter(7),
        PackFields::IdConnect(6),
        PackFields::IdSender(6),
        PackFields::IdReceiver(6),
        PackFields::UserField(8),
        PackFields::TTL(4),
    ];
    let with_crc_fields = [
        PackFields::Counter(7),
        PackFields::IdConnect(6),
        PackFields::IdSender(6),
        PackFields::IdReceiver(6),
        PackFields::UserField(8),
        PackFields::HeadCRC(4),
        PackFields::TTL(4),
    ];
    let mut fields = vec![PackFields::TrickyByte];
    if with_crc {
        fields.extend(nth_permutation(&with_crc_fields, index));
    } else {
        fields.extend(nth_permutation(&ordinary, index));
    }
    fields.into_boxed_slice()
}

pub fn mesh256_scheme() -> PackScheme {
    let mut rng = TestRng::new(0x4352_4332_3535_0001);
    let mut crc_flags = vec![false; MESH256_VARIANTS];
    let mut selected = 0usize;
    while selected < MESH256_CRC_VARIANTS {
        let index = rng.range(0, (MESH256_VARIANTS - 1) as u64) as usize;
        if let Some(slot) = crc_flags.get_mut(index)
            && !*slot
        {
            *slot = true;
            selected = selected.saturating_add(1);
        }
    }

    let mut input = Vec::with_capacity(MESH256_VARIANTS);
    let mut plain_index = 0usize;
    let mut crc_index = 0usize;
    for index in 0..MESH256_VARIANTS {
        let with_crc = crc_flags.get(index).copied().unwrap_or(false);
        let fields = if with_crc {
            let fields = mesh256_variant_fields(crc_index, true);
            crc_index = crc_index.saturating_add(1);
            fields
        } else {
            let fields = mesh256_variant_fields(plain_index, false);
            plain_index = plain_index.saturating_add(1);
            fields
        };
        input.push((fields, PackTypeGroup::Any, u8::try_from(index).unwrap_or(0)));
    }
    let group =
        GroupTopology::new(&input, 5, true, false).expect("mesh256 topology group must build");
    PackScheme::GroupPack(group)
}

pub fn mesh256_param(scheme: PackScheme) -> WsConnectParam {
    t4param::base_builder_pub_with_scheme(scheme)
        .mtu(MESH256_MTU)
        .max_ms_latency(500.0)
        .min_ms_latency(2.0)
        .start_ms_latency(20.0)
        .latency_increase_coefficient(0.5)
        .max_num_attempts_resend_package(40)
        .sleep_time_fback(5.0)
        .rto_noise_filtering(2.0)
        .maximum_length_udp_queue_packages(512)
        .maximum_length_fback_queue_packages(32)
        .maximum_length_queue_unconfirmed_packages(512)
        .max_len_file(Some(MESH256_MAX_FILE))
        .instant_feedback_on_packet_loss(true)
        .intermediate_questionable_packages_queue(true)
        .ttl_max_start_cost(mesh256_ttl())
        .length_trimming_range(Some(64))
        .percent_fake_any_packets(None)
        .build()
        .expect("mesh256 parameters must build")
}

pub fn mesh256_identity(
    node: u64,
    send_id: u64,
    peer_recv_id: u64,
    role: MyRole,
    id_connect: u64,
) -> Identified {
    Identified {
        my_metall_id: node,
        my_s_r_id: Some(Ids {
            id_sender: send_id,
            id_receiver: peer_recv_id,
        }),
        id_conn: Some((id_connect, role)),
    }
}

pub fn mesh256_seeds(node: u64, handler: u64) -> Seeds {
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
        handmaker: b"mesh256-shared-handshake".to_vec().into_boxed_slice(),
        tricky: Some(bytes.to_vec().into_boxed_slice()),
    }
}

/// Pseudo-random topology selector: every outbound packet gets a variant in
/// `0..255`, so a connection naturally uses several topologies over its life.
#[derive(Debug, Clone, PartialEq)]
pub struct RandomTrickyBMaker {
    seed: u64,
}

impl TrickyBMaker<String> for RandomTrickyBMaker {
    fn new(seed: &[u8], _pack_sheme: PackScheme) -> Result<Self, String> {
        let mut state = 0u64;
        for byte in seed {
            state = state
                .rotate_left(13)
                .wrapping_add(u64::from(*byte).wrapping_mul(0x9E37_79B9));
        }
        Ok(Self { seed: state })
    }

    fn get_tricky_byte(
        &self,
        pack_type: PackType,
        ctr: &u64,
        _user_logic_buffer: Option<&mut String>,
    ) -> u8 {
        let mut value = self
            .seed
            .wrapping_add(ctr.wrapping_mul(0xD1B5_4A32_D192_ED03))
            .wrapping_add(u64::from(pack_type.sate_to_bit()));
        value ^= value << 13;
        value ^= value >> 7;
        value ^= value << 17;
        u8::try_from(value % MESH256_VARIANTS as u64).unwrap_or(0)
    }
}

/// A quiet copy of the deterministic test handshake used by the ordinary matrix.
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
                .wrapping_add(u64::from(*byte).wrapping_mul(123345));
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

pub fn mesh256_topology_for_packet(
    scheme: &PackScheme,
    bytes: &[u8],
) -> Result<PackTopology, String> {
    match scheme {
        PackScheme::OnePack(topology) => Ok(topology.clone()),
        PackScheme::GroupPack(group) => {
            let Some(position) = group.tricky_position() else {
                return group
                    .get_from_u8(0, PackTypeGroup::Any)
                    .cloned()
                    .ok_or_else(|| "mesh256 group has no topology".to_string());
            };
            let tbyte = *bytes
                .get(position)
                .ok_or_else(|| format!("packet shorter than tricky position {position}"))?;
            group
                .get_from_u8(tbyte, PackTypeGroup::Any)
                .cloned()
                .ok_or_else(|| format!("mesh256 selector rejected tricky byte {tbyte}"))
        },
    }
}

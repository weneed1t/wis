//! Core traits, errors, and wire types.

#![deny(clippy::indexing_slicing)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::as_conversions)]
#![deny(clippy::arithmetic_side_effects)]
#![deny(clippy::integer_division)]
//#![deny(clippy::expect_used)]
#![deny(clippy::unreachable)]
#![deny(clippy::todo)]
#![deny(clippy::float_cmp)]
#![forbid(unsafe_code)]

use crate::t0grouper::GroupTopology;
use crate::t0pology::PackTopology;
pub use crate::w1rcc::Rcc;

/// Public identity and connection-routing metadata carried in packet headers.
#[derive(Clone, Debug, PartialEq, Copy)]
pub struct Identified {
    /// Local application-selected metal identity (not transmitted automatically).
    pub my_metall_id: u64,
    /// Optional sender/receiver IDs. Must be `Some` exactly when the topology has them.
    pub my_s_r_id: Option<Ids>,
    /// Optional connection ID and local role. Must be `Some` exactly when the topology has
    /// an `IdConnect` field.
    pub id_conn: Option<(u64, MyRole)>,
}

/// Packet kind class used when selecting a variant from a grouped topology.
///
/// A group may use different layouts for data and feedback packets, or share one layout
/// for both.
#[derive(Debug, PartialEq, Clone, Copy)]
pub enum PackTypeGroup {
    /// Feedback (acknowledgement) packets only.
    Fback,
    /// Data packets only.
    Data,
    /// Both data and feedback packets.
    Any,
}

#[derive(Debug, PartialEq, Clone)]
///PackaddedStatus displays the status of adding a package to the queue.
pub enum PackAddedStatus {
    ///The package was added to both queues as expected, everything is fine.
    WasAdded,
    ///The packet wasn't added because WSFbackQueue is full.
    ///To clear it, an fback packet must be sent.
    FbackQueueIsfull,
    ///The package wasn't added because the package counter is too high to be added to WSUdpLike.
    UdpQueueCtrIsBig,
}

/// Result of inserting a packet into the reorder/deduplication queue.
///
/// "Logically added" means a duplicate or too-old packet that must not be inserted into
/// the physical queue. Checks use this status to decide whether to acknowledge a packet.
#[derive(Debug, Clone, PartialEq)]
pub enum WSQueueState {
    /// Counter is too far ahead for the current window; not added physically or logically.
    ElemIdIsBig,
    /// Counter is older than the window; considered a duplicate/logically added.
    ElemIdIsSmall,
    /// A packet with this counter is already stored; logically added but not reinserted.
    ElemIsAlreadyIn,
    /// Counter is new and within the window; inserted successfully.
    SuccessfulInsertion,
}

/// Selects either one topology for every packet or a tricky-byte-indexed group.
#[derive(Debug, PartialEq, Clone)]
pub enum PackScheme {
    /// One topology for every packet.
    OnePack(PackTopology),
    /// Multiple compatible topologies selected by a tricky byte.
    GroupPack(GroupTopology),
}

impl PackScheme {
    /// Resolves a topology for `tbyte` and packet kind.
    ///
    /// For [`PackScheme::OnePack`] the single topology is always returned, regardless of
    /// `tbyte`.
    pub fn get_topol(&self, tbyte: u8, group_pack_type: PackTypeGroup) -> Option<&PackTopology> {
        match self {
            Self::GroupPack(x) => x.get_from_u8(tbyte, group_pack_type),
            Self::OnePack(x) => Some(x),
        }
    }
    /// Returns `true` for [`PackScheme::GroupPack`].
    pub fn is_group(&self) -> bool {
        matches!(self, Self::GroupPack(_))
    }
    /// Returns `true` for [`PackScheme::OnePack`].
    pub fn is_one(&self) -> bool {
        matches!(self, Self::OnePack(_))
    }
    /// Reports whether every topology variant in this scheme has a `Len` field.
    ///
    /// For [`PackScheme::OnePack`] this returns `Some((true, len))` when the single
    /// topology has a `Len` field and `None` otherwise. For [`PackScheme::GroupPack`]
    /// this delegates to [`GroupTopology::all_have_len_field`]: all variants with `Len`
    /// yield `Some((true, len))`, mixed variants yield `Some((false, len))`, and a group
    /// without any `Len` field yields `None`.
    pub fn all_have_len_field(&self) -> Option<(bool, usize)> {
        match self {
            Self::OnePack(x) => x.len_slice().map(|(_, _, len)| (true, len)),
            Self::GroupPack(x) => x.all_have_len_field(),
        }
    }
    /// Maximum minimal packet length for data packets in this scheme.
    ///
    /// For [`PackScheme::OnePack`] the single topology is used for every packet, so
    /// this is its overhead. For [`PackScheme::GroupPack`] this is the maximum data
    /// overhead across the group.
    pub fn data_max_minimal_len(&self) -> usize {
        match self {
            Self::OnePack(x) => x.overhead_len(),
            Self::GroupPack(x) => x.data_max_minimal_len(),
        }
    }
    /// Maximum minimal packet length for fback packets in this scheme.
    ///
    /// For [`PackScheme::OnePack`] the single topology is used for every packet, so
    /// this is its overhead. For [`PackScheme::GroupPack`] this is the maximum fback
    /// overhead across the group.
    pub fn fback_max_minimal_len(&self) -> usize {
        match self {
            Self::OnePack(x) => x.overhead_len(),
            Self::GroupPack(x) => x.fback_max_minimal_len(),
        }
    }
}

/// Sender and receiver identifiers carried by a packet topology.
#[derive(Clone, Debug, PartialEq, Copy)]
pub struct Ids {
    /// Sender's identifier.
    pub id_sender: u64,
    /// Receiver's identifier; must differ from `id_sender`.
    pub id_receiver: u64,
}
/// Time-to-live policy: maximum, start, per-hop edit, and overflow handling.
#[derive(Clone, Debug, PartialEq, Copy)]
pub struct Ttl {
    /// Maximum accepted TTL value.
    max: u64,
    /// Per-hop additive edit (normally negative for decrement).
    edit: i64,
    /// Initial TTL written by the sender.
    start: u64,
    /// Whether values above `max` are pruned instead of returning an error.
    forced_pruning: bool,
}

impl Ttl {
    /// Creates and validates a TTL policy.
    ///
    /// Requires `max > start > 0` and `edit != 0`. Any nonzero `i64` edit is
    /// supported, including `i64::MIN`.
    pub fn new(max: u64, edit: i64, start: u64, forced_pruning: bool) -> Result<Self, String> {
        if max == 0 {
            return Err("max == 0".to_string());
        }

        if max <= start {
            return Err("max <= start".to_string());
        }
        if edit == 0 {
            return Err("ttl_edit == 0".to_string());
        }
        if start == 0 {
            return Err("start == 0".to_string());
        }

        Ok(Self {
            max,
            edit,
            start,
            forced_pruning,
        })
    }
    /// Maximum accepted TTL.
    pub fn max(&self) -> u64 {
        self.max
    }
    /// Per-hop additive TTL edit.
    pub fn edit(&self) -> i64 {
        self.edit
    }
    /// Initial TTL written by the sender.
    pub fn start(&self) -> u64 {
        self.start
    }
    /// Whether out-of-range TTL values are pruned instead of rejected.
    pub fn forced_pruning(&self) -> bool {
        self.forced_pruning
    }
}

/// One step of the user-defined handshake file exchange.
#[derive(Debug, Clone, PartialEq)]
pub enum AtomHandFile<T: EndCryptStuctor + Clone> {
    /// Size declared by the initiator for its next sent file.
    InitiatorFileSize(usize),
    /// Size declared by the passive side for its next sent file.
    PassiveFileSize(usize),
    /// Terminal handshake step carrying the final symmetric-key container.
    EndOfHandMake(T),
}

/// Container for the symmetric key produced at the end of a handshake.
pub trait EndCryptStuctor {
    /// Returns the key bytes used to construct the session cipher.
    fn get_symmetric_key_byte_vec(&self) -> Box<[u8]>;
    /// Creates an uninitialized key container.
    fn new() -> Self;
    /// Installs key bytes after validating them for the chosen cipher.
    fn set_symmetric_key_byte_vec(&mut self, data: &[u8]) -> Result<(), String>;
}

impl<T: EndCryptStuctor + Clone> AtomHandFile<T> {
    /// Returns `true` if the variant is `InitiatorFileSize`.
    pub fn is_initiator(&self) -> bool {
        matches!(self, Self::InitiatorFileSize(_))
    }

    /// Returns `true` if the variant is `PassiveFileSize`.
    pub fn is_passive(&self) -> bool {
        matches!(self, Self::PassiveFileSize(_))
    }

    /// Returns `true` if the variant is `EndOfHandMake`.
    pub fn is_end(&self) -> bool {
        matches!(self, Self::EndOfHandMake(_))
    }
    /// Returns the inner `usize` value for the size variants.
    ///

    pub fn size(&self) -> usize {
        match self {
            Self::InitiatorFileSize(s) | Self::PassiveFileSize(s) => *s,
            Self::EndOfHandMake(_) => 0,
        }
    }
}

/// A compact bit‑field structure that stores 8 boolean flags in a single byte.
///
/// Each flag occupies a fixed bit position:
/// - bit 0 → `is_fake`
/// - bit 1 → `need_trim` / NEDT padding marker (set on real fixed-useful packets
///   with a non-empty padding tail; clear on file Data and fake packets)
/// - bit 2 → `is_kill`
/// - bit 3 → `last_packet_before_close`
/// - bits 4..=7 → reserved fields `reserve_4` … `reserve_7`
///
/// This representation minimises memory footprint and enables fast bitwise operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HeadByteStruct {
    state: u8,
}

// Bit masks for each field (used internally)
impl HeadByteStruct {
    const MASK_FAKE: u8 = 0b0000_0001;
    const MASK_NEDT: u8 = 0b0000_0010; //need triim
    const MASK_KILL: u8 = 0b0000_0100;
    const MASK_LAST_PACKET_BEFORE_CLOSE: u8 = 0b0000_1000;
    const MASK_RES4: u8 = 0b0001_0000;
    const MASK_RES5: u8 = 0b0010_0000;
    const MASK_RES6: u8 = 0b0100_0000;
    const MASK_RES7: u8 = 0b1000_0000;

    /// Creates a new instance with all bits cleared to `false`.
    pub fn new() -> Self {
        Self { state: 0 }
    }

    /// Initialises the structure from a raw byte.
    pub fn from_byte(byte: u8) -> Self {
        Self { state: byte }
    }

    /// Returns the raw byte representation.
    pub fn to_byte(&self) -> u8 {
        self.state
    }

    // ─── Getters and setters ───

    /// Returns the `is_fake` flag (bit 0).
    pub fn is_fake(&self) -> bool {
        (self.state & Self::MASK_FAKE) != 0
    }

    /// Sets the `is_fake` flag (bit 0).
    pub fn set_is_fake(&mut self, value: bool) {
        if value {
            self.state |= Self::MASK_FAKE;
        } else {
            self.state &= !Self::MASK_FAKE;
        }
    }

    /// Returns the `is_kill` flag (bit 2).
    pub fn is_kill(&self) -> bool {
        (self.state & Self::MASK_KILL) != 0
    }

    /// Sets the `is_kill` flag (bit 2).
    pub fn set_is_kill(&mut self, value: bool) {
        if value {
            self.state |= Self::MASK_KILL;
        } else {
            self.state &= !Self::MASK_KILL;
        }
    }

    /// Returns the `need_trim` / NEDT padding marker (bit 1).
    ///
    /// The historical name is kept for compatibility. On receive, this flag makes real
    /// Data and Fback payloads strip trailing `pad_maker` padding before parsing.
    pub fn need_trim(&self) -> bool {
        (self.state & Self::MASK_NEDT) != 0
    }

    /// Sets the `need_trim` / NEDT padding marker (bit 1).
    ///
    /// Set it only for a real packet whose payload has a non-empty padding tail; fake
    /// filler and file Data never set NEDT.
    pub fn set_need_trim_is_pad(&mut self, value: bool) {
        if value {
            self.state |= Self::MASK_NEDT;
        } else {
            self.state &= !Self::MASK_NEDT;
        }
    }

    /// Returns the `last_packet_before_close` flag (bit 3).
    pub fn is_last_packet_before_close(&self) -> bool {
        (self.state & Self::MASK_LAST_PACKET_BEFORE_CLOSE) != 0
    }

    /// Sets the `last_packet_before_close` flag (bit 3).
    pub fn set_last_packet_before_close(&mut self, value: bool) {
        if value {
            self.state |= Self::MASK_LAST_PACKET_BEFORE_CLOSE;
        } else {
            self.state &= !Self::MASK_LAST_PACKET_BEFORE_CLOSE;
        }
    }

    /// Compatibility alias for `is_last_packet_before_close` (bit 3).
    pub fn reserve_3(&self) -> bool {
        self.is_last_packet_before_close()
    }

    /// Compatibility alias for `set_last_packet_before_close` (bit 3).
    pub fn set_reserve_3(&mut self, value: bool) {
        self.set_last_packet_before_close(value);
    }

    /// Returns the reserved bit 4.
    pub fn reserve_4(&self) -> bool {
        (self.state & Self::MASK_RES4) != 0
    }

    /// Sets the reserved bit 4.
    pub fn set_reserve_4(&mut self, value: bool) {
        if value {
            self.state |= Self::MASK_RES4;
        } else {
            self.state &= !Self::MASK_RES4;
        }
    }

    /// Returns the reserved bit 5.
    pub fn reserve_5(&self) -> bool {
        (self.state & Self::MASK_RES5) != 0
    }

    /// Sets the reserved bit 5.
    pub fn set_reserve_5(&mut self, value: bool) {
        if value {
            self.state |= Self::MASK_RES5;
        } else {
            self.state &= !Self::MASK_RES5;
        }
    }

    /// Returns the reserved bit 6.
    pub fn reserve_6(&self) -> bool {
        (self.state & Self::MASK_RES6) != 0
    }

    /// Sets the reserved bit 6.
    pub fn set_reserve_6(&mut self, value: bool) {
        if value {
            self.state |= Self::MASK_RES6;
        } else {
            self.state &= !Self::MASK_RES6;
        }
    }

    /// Returns the reserved bit 7.
    pub fn reserve_7(&self) -> bool {
        (self.state & Self::MASK_RES7) != 0
    }

    /// Sets the reserved bit 7.
    pub fn set_reserve_7(&mut self, value: bool) {
        if value {
            self.state |= Self::MASK_RES7;
        } else {
            self.state &= !Self::MASK_RES7;
        }
    }
}

///error type
#[derive(Debug, Clone, Eq)]
pub enum WTypeErr {
    ///A problem with the length—either an array index out of bounds or a length mismatch
    LenSizeErr(String),
    ///Inconsistency regarding the presence of fields:
    ///in one place it is stated that a field exists, while in another it is stated that it does not.
    CompileFieldsErr(String),
    ///The packet data is corrupted
    PackageDamaged(String),
    ///WorkTimeErr: various types of errors for which there is no solution
    WorkTimeErr(String),
}

/// Error wrapper distinguishing recoverable warnings from critical failures.
#[derive(Debug)]
pub enum WisErr<WarT, CritT> {
    /// Recoverable error; the operation was rejected but the caller may continue.
    Warning(WarT),
    /// Critical failure; the affected state is inconsistent and must be dropped.
    Critical(CritT),
}

impl<WarT, CritT> WisErr<WarT, CritT> {
    /// Returns `true` for [`WisErr::Critical`].
    pub fn is_critical(&self) -> bool {
        match self {
            Self::Critical(_) => true,
            Self::Warning(_) => false,
        }
    }
    /// Returns `true` for [`WisErr::Warning`].
    pub fn is_warning(&self) -> bool {
        !self.is_critical()
    }
}

impl WisErr<String, String> {
    /// A recoverable error: the operation was rejected, but the caller may continue.
    pub fn warning(message: impl Into<String>) -> Self {
        Self::Warning(message.into())
    }
    /// A critical error: the associated state is inconsistent and must be dropped.
    pub fn critical(message: impl Into<String>) -> Self {
        Self::Critical(message.into())
    }
    /// Message without the severity prefix.
    pub fn message(&self) -> &str {
        match self {
            Self::Warning(message) | Self::Critical(message) => message,
        }
    }
}

impl std::fmt::Display for WisErr<String, String> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Warning(message) => write!(f, "warning: {message}"),
            Self::Critical(message) => write!(f, "critical: {message}"),
        }
    }
}

impl std::error::Error for WisErr<String, String> {}
impl<WarT: PartialEq, CritT: PartialEq> PartialEq for WisErr<WarT, CritT> {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Warning(x), Self::Warning(y)) => x == y,
            (Self::Critical(x), Self::Critical(y)) => x == y,
            _ => false,
        }
    }
}

impl WTypeErr {
    /// Returns `true` for [`WTypeErr::LenSizeErr`].
    pub fn is_len_small_err(&self) -> bool {
        matches!(self, Self::LenSizeErr(_))
    }
    /// Returns `true` for [`WTypeErr::CompileFieldsErr`].
    pub fn is_none_field(&self) -> bool {
        matches!(self, Self::CompileFieldsErr(_))
    }
    /// Returns the message carried by this error variant.
    pub fn err_to_str(&self) -> String {
        match self {
            Self::LenSizeErr(x) => x,
            Self::CompileFieldsErr(x) => x,
            Self::PackageDamaged(x) => x,
            Self::WorkTimeErr(x) => x,
        }
        .clone()
    }
}

impl std::fmt::Display for WTypeErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LenSizeErr(message) => write!(f, "length/size error: {message}"),
            Self::CompileFieldsErr(message) => write!(f, "compile fields error: {message}"),
            Self::PackageDamaged(message) => write!(f, "package damaged: {message}"),
            Self::WorkTimeErr(message) => write!(f, "work time error: {message}"),
        }
    }
}

impl std::error::Error for WTypeErr {}

impl PartialEq for WTypeErr {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::LenSizeErr(x), Self::LenSizeErr(y)) => x == y,
            (Self::CompileFieldsErr(x), Self::CompileFieldsErr(y)) => x == y,
            (Self::PackageDamaged(x), Self::PackageDamaged(y)) => x == y,
            (Self::WorkTimeErr(x), Self::WorkTimeErr(y)) => x == y,
            _ => false,
        }
    }
}
/// Local role in the connection handshake/close protocol.
#[derive(Debug, Clone, PartialEq, Copy)]
pub enum MyRole {
    /// Side that starts the handshake and sends the first file size.
    Initiator,
    /// Side that responds to the initiator.
    Passive,
}
impl MyRole {
    /// Returns `true` for [`MyRole::Initiator`].
    pub fn is_initiator(&self) -> bool {
        matches!(self, Self::Initiator)
    }
    /// Returns `true` for [`MyRole::Passive`].
    pub fn is_passive(&self) -> bool {
        matches!(self, Self::Passive)
    }
    /// Encodes the role as one bit (initiator = 1, passive = 0).
    pub fn sate_to_bit(&self) -> u8 {
        match self {
            Self::Passive => 0,
            Self::Initiator => 1,
        }
    }
    /// Decodes the one-bit role encoding.
    pub fn bit_to_state(bit: u8) -> Self {
        match bit & 1 {
            1 => Self::Initiator,
            0 => Self::Passive,
            _ => Self::Initiator,
        }
    }
}

/// Logical packet kind stored in the compact header counter encoding.
#[derive(Debug, Clone, PartialEq, Copy)]
pub enum PackType {
    /// Feedback packet carrying acknowledged packet counters.
    Fback,
    /// Data packet; fake data packets are marked by the head-byte fake flag.
    Data,
}
impl PackType {
    /// Returns `true` for [`PackType::Data`].
    pub fn is_data(&self) -> bool {
        matches!(self, Self::Data)
    }
    /// Returns `true` for [`PackType::Fback`].
    pub fn is_fback(&self) -> bool {
        matches!(self, Self::Fback)
    }
    /// Encodes the packet kind as one bit (fback = 1, data = 0).
    pub fn sate_to_bit(&self) -> u8 {
        match self {
            Self::Fback => 1,
            Self::Data => 0,
        }
    }
    /// Decodes the one-bit packet-kind encoding.
    pub fn bit_to_state(bit: u8) -> Self {
        match bit & 1 {
            1 => Self::Fback,
            0 => Self::Data,
            _ => Self::Fback,
        }
    }
}

//======================================================================================================

/*type1 fn(&[u8], &mut [u8], &mut [u8],u64, Option<&[u8]>) -> Result<(), String>
where &[u8] is the head, the data that is not encrypted,
the first &mut [u8] is the body, the data that is encrypted
the second &mut [u8] is the place where the authentication tag from head + body should be placed
Option<&[u8]> is a Nonce if is a init in topology: &t2page::PackTopology,

type 2 fn(&mut[u8],usize,usize, u64, Option<&[u8]>) -> Result<(), String>
&mut[u8] is the full mutable packet
the first usize is the index of the start of the body, so [0..(first usize)] is the head
the second usize is the index of the start of tag, so [(first usize)..(second usize)] is the body
the tag field, it is [(second usize)..] is the place for the tag
Option<&[u8]> is a Nonce if is a init in topology: &t2page::PackTopology,

this enum is needed for maximum compatibility with the encryption libraries that are on the rust
they both return -> Result<(), String>
ok() means that the data was encrypted successfully
and there were no errors, &'static str reports some error,
 when it is called, the preparation of the packet for sending
 will be interrupted and it will not be sent

#[derive(Debug, Clone)]
pub enum TypeGetMode {
    /// (HEAD non enc), (PAYLOAD enc), (TAG) (countr(nonce)), (NONCE)
    Type1SplitMutSlices(
        fn(&[u8], &mut [u8], &mut [u8], u64, Option<&[u8]>) -> Result<(), String>,
    ),
    /// (FULLDATA),  (HEAD non enc)[0..usize1],(PAYLOAD
    /// enc)[usize1..usize2],(TAG)[usize2..],(countr(nonce)), (NONCE)[start..end]
    Type2FullArrAndIndexes(
        fn(&mut [u8], usize, usize, u64, Option<(usize, usize)>) -> Result<(), String>,
    ),
}
    */

/// Direction of a field-level crypto operation.
#[derive(Debug, Clone)]
pub enum Cryptlag {
    /// Encrypt and authenticate the payload.
    Encrypt,
    /// Authenticate and decrypt the payload.
    Decrypt,
}
/// Result of authenticating/decrypting a packet.
#[derive(Debug, Clone, PartialEq)]
pub enum StatusDecrypt {
    /// Authentication failed; the packet must be discarded.
    PackageDamaged,
    /// Authentication succeeded and the payload is valid.
    DecodedCorrectly,
}

impl StatusDecrypt {
    /// Returns `true` for [`StatusDecrypt::DecodedCorrectly`].
    pub fn is_correctly(&self) -> bool {
        matches!(self, Self::DecodedCorrectly)
    }

    /// Returns `true` for [`StatusDecrypt::PackageDamaged`].
    pub fn is_damaged(&self) -> bool {
        matches!(self, Self::PackageDamaged)
    }
}

//#############################################################3
///

/// Packet encryption/authentication backend.
///
/// # Authentication contract
///
/// Implementations MUST authenticate `non_enc_head` as AEAD associated data together
/// with `enc_payload`. The head byte is not in `non_enc_head`: `crypt_procress` places
/// it at the start of `enc_payload`, so it is encrypted and covered by the tag. Only
/// TTL and the header CRC are intentionally excluded from authentication.
pub trait EncWis<T: EndCryptStuctor>: Sized {
    /// Creates a cipher from key bytes; `handshake` is optional extra key material.
    fn new(key: &[u8], handshake: Option<&T>) -> Result<Self, String>;

    /// (HEAD non enc, authenticated), (PAYLOAD enc, including head byte), (TAG)
    /// (countr(nonce)), (NONCE)
    fn encrypt(
        &self,
        non_enc_head: &[u8],
        enc_payload: &mut [u8],
        auth_tag: &mut [u8],
        nonce_countr: &u64,
        nonce: Option<&[u8]>,
    ) -> Result<(), String>;
    /// (HEAD non enc, authenticated), (PAYLOAD enc, including head byte), (TAG)
    /// (countr(nonce)), (NONCE)
    fn decrypt(
        &self,
        non_enc_head: &[u8],
        enc_payload: &mut [u8],
        auth_tag: &mut [u8],
        nonce_countr: &u64,
        nonce: Option<&[u8]>,
    ) -> Result<StatusDecrypt, String>;
}
/// Generates the nonce field bytes for outbound packets.
pub trait Noncer: Sized {
    /// Creates a nonce generator from seed material.
    fn new(seed: &[u8]) -> Result<Self, String>;
    /// Fills `nonce_gener` with the next nonce; repeated calls must not repeat.
    fn set_nonce(&mut self, nonce_gener: &mut [u8]) -> Result<(), String>;
}
/// Generates user-field/trash bytes for obfuscation and traffic shaping.
pub trait Thrasher<FuserLogicBuf>: Sized {
    /// Creates a user-field generator from seed material.
    fn new(seed: &[u8]) -> Result<Self, String>;
    /// Fills one user field for the given packet counter and layout.
    fn set_user_field(
        &mut self,
        user_field: &mut [u8],
        counter_of_pack: &u64,
        len_of_pack: &usize,
        counter_field_in_pack: &usize,
        topoligy: &PackTopology,
        user_logic_buffer: Option<&mut FuserLogicBuf>,
    ) -> Result<(), String>;
}
/// Computes the header checksum field.
pub trait Crcser: Sized {
    /// Creates a CRC generator from seed material.
    fn new(seed: &[u8]) -> Result<Self, String>;
    /// Writes the CRC of `payload` into `crc_field`.
    fn gen_crc(&mut self, payload: &[u8], crc_field: &mut [u8]) -> Result<(), String>;
}
/// Supplies pseudo-random values for fake packets and payload length/padding choices.
pub trait Randomer: Sized {
    /// Creates a generator from seed material.
    fn new(seed: &[u8]) -> Result<Self, String>;
    /// Returns the next random `usize`.
    fn gen_rand_usize(&mut self) -> usize;
    /// Returns the next random `u32`.
    fn gen_rand_u32(&mut self) -> u32;
}
/// User-defined handshake state machine.
///
/// `next` peeks, `send`/`recv` consume one step, and both roles must terminate together
/// with equal final symmetric keys. See `docs/HANDSHAKE.md` for the full contract and
/// `crate::validation::validate_handshake` for executable checks.
pub trait HandMaker<T: Clone + EndCryptStuctor>: Sized {
    /// Creates a role-specific handshake state machine from seed material.
    fn new(my_role: MyRole, seed: &[u8]) -> Result<Self, String>;
    /// Peeks the current step; returns `None` after the terminal step.
    fn next(&mut self) -> Option<AtomHandFile<T>>;
    /// Consumes the current local step and returns its compact file bytes.
    fn send(&mut self) -> Result<Rcc<Box<[u8]>>, String>;
    /// Consumes the current peer step from the received file bytes.
    fn recv(&mut self, file: &[u8]) -> Result<(), String>;
}

/// Chooses tricky bytes when a grouped topology is used.
pub trait TrickyBMaker<FuserLogicBuf>: Sized {
    /// Creates a generator for the supplied packet scheme.
    fn new(seed: &[u8], pack_sheme: PackScheme) -> Result<Self, String>;
    /// Returns the tricky byte for the packet kind and counter.
    fn get_tricky_byte(
        &self,
        pack_type: PackType,
        ctr: &u64,
        user_logic_buffer: Option<&mut FuserLogicBuf>,
    ) -> u8;
}

use std::fmt::Debug;

/// Legacy smoke test for a user-provided `HandMaker<T>` implementation.
///
/// This function is meant to be invoked from the user's tests, not from the library's
/// internal tests. It drives both roles with identical seeds for several seed lengths
/// and byte values and checks the basic contract:
/// - the first step is `InitiatorFileSize(_)` on both sides;
/// - both sides expose matching size-step variants and terminate together;
/// - only the role named by a size step may `send()`; the peer's `recv()` accepts
///   the bytes returned by that `send()`;
/// - both sides reach `EndOfHandMake` exactly once, produce byte-for-byte equal final
///   keys, and those keys differ from `T::new().get_symmetric_key_byte_vec()`;
/// - every `next()` after the terminal step returns `None`.
///
/// It does not check declared-length versus actual-length agreement, repeated `next()`
/// purity, malformed/replayed files, independent role seeds, transcript binding, or
/// cryptographic security, and it panics if a step counter exceeds 100000.
///
/// This helper is re-exported as
/// [`crate::validation::validate_handshake_contract`]. Prefer
/// [`crate::validation::validate_handshake`], which checks independent
/// initiator/passive seeds, declared file lengths, malformed and replayed files,
/// wrong step-side calls, and returns a typed `ValidationError` instead of panicking
/// when a step counter exceeds 100000.
pub fn hand_maker_tester<Thm, T>() -> Result<(), String>
where
    Thm: HandMaker<T> + Clone,
    T: EndCryptStuctor + Clone + Debug,
{
    for k_len in [0usize, 17, 80] {
        for gamma in [0u8, 77, 255] {
            let mut intua = Thm::new(MyRole::Initiator, &vec![gamma; k_len])?;
            let mut passve = Thm::new(MyRole::Passive, &vec![gamma; k_len])?;

            let mut step_index: usize = 0;
            let mut end_seen: usize = 0;
            let mut perma_kill: u32 = 0;
            loop {
                perma_kill = perma_kill
                    .checked_add(1)
                    .ok_or("err perma_kill = perma_kill.checked_add(1")?;
                if perma_kill > 100_000 {
                    panic!(
                        "This error likely means that you forgot to increment the counter when calling a `next`, `send`, or `recv` method on the trait."
                    )
                }

                // ---- 1. peek step: both sides ask "what comes next?" ----
                let i_step = intua.next();
                let p_step = passve.next();

                // ---- 2. termination: both must exhaust simultaneously ----
                if i_step.is_none() && p_step.is_none() {
                    break;
                }
                if i_step.is_none() != p_step.is_none() {
                    #[cfg(test)]
                    {
                        println!("Initiator: {:?}", i_step);
                        println!("Passive:   {:?}", p_step);
                    }
                    return Err("The initiator and the passive disagree on the end of the \
                         handshake: one of them returned None from next(), while the \
                         other returned Some(_). Both must exhaust the sequence at \
                         the same iteration."
                        .to_string());
                }

                // ---- 3. the very first step must be InitiatorFileSize ----
                if step_index == 0 {
                    match (&i_step, &p_step) {
                        (
                            Some(AtomHandFile::InitiatorFileSize(_)),
                            Some(AtomHandFile::InitiatorFileSize(_)),
                        ) => {},
                        _ => {
                            #[cfg(test)]
                            {
                                println!("Initiator: {:?}", i_step);
                                println!("Passive:   {:?}", p_step);
                            }
                            return Err("Error in the first step of the handshake: the \
                                 initiator must always send data first, so the first \
                                 call to next() must return InitiatorFileSize(_) on \
                                 BOTH sides."
                                .to_string());
                        },
                    }
                }

                // ---- 4. dispatch on the current step ----
                match (i_step, p_step) {
                    (
                        Some(AtomHandFile::InitiatorFileSize(_)),
                        Some(AtomHandFile::InitiatorFileSize(_)),
                    ) => {
                        // Initiator sends, passive receives. Inverse check: the
                        // passive must NOT be allowed to send on this step. We
                        // clone the passive BEFORE recv(), so its pointer still
                        // points at the current step, and its send() must fail.
                        let mut temp_passive = passve.clone();
                        passve.recv(intua.send().as_ref()?)?;
                        if temp_passive.send().is_ok() {
                            return Err("Passive send() returned Ok while the Initiator's \
                                 send() was the one in queue at that moment. On an \
                                 InitiatorFileSize step only the initiator may send."
                                .to_string());
                        }
                    },
                    (
                        Some(AtomHandFile::PassiveFileSize(_)),
                        Some(AtomHandFile::PassiveFileSize(_)),
                    ) => {
                        // Passive sends, initiator receives. Inverse check:
                        // the initiator must NOT be allowed to send on this step.
                        let mut temp_init = intua.clone();
                        intua.recv(passve.send().as_ref()?)?;
                        if temp_init.send().is_ok() {
                            return Err("Initiator send() returned Ok while the Passive's \
                                 send() was the one in queue at that moment. On a \
                                 PassiveFileSize step only the passive may send."
                                .to_string());
                        }
                    },
                    (
                        Some(AtomHandFile::EndOfHandMake(t_i)),
                        Some(AtomHandFile::EndOfHandMake(t_p)),
                    ) => {
                        // End of handshake: compare the derived symmetric keys.
                        let k_i = t_i.get_symmetric_key_byte_vec();
                        let k_p = t_p.get_symmetric_key_byte_vec();
                        if k_i != k_p {
                            #[cfg(test)]
                            {
                                println!("Initiator: {:?}", k_i);
                                println!("Passive:   {:?}", k_p);
                            }
                            return Err("At the end of the exchange of all files, when \
                                 generating the final symmetric key, the \
                                 initiator's and the passive's keys do not match."
                                .to_string());
                        }
                        //do not remove duplicates!
                        if k_i == T::new().get_symmetric_key_byte_vec()
                            || k_p == T::new().get_symmetric_key_byte_vec()
                        {
                            return Err("The error is that, after initialization, 
                            the result of `.get_symmetric_key_byte_vec()`
                             is identical to that of `T::new().get_symmetric_key_byte_vec()`;
                              this means they are not actually
                               being set during the initialization process!"
                                .to_string());
                        }

                        // The next loop iteration will verify that both sides
                        // now return None from next().
                        end_seen = end_seen
                            .checked_add(1)
                            .ok_or("test err end_seen = end_seen.checked_add(1).ok_or")?;
                    },

                    (_i_step, _p_step) => {
                        #[cfg(test)]
                        {
                            println!("Initiator: {:?}", _i_step);
                            println!("Passive:   {:?}", _p_step);
                        }
                        return Err("The initiator and the passive disagree on the current \
                             step of the handshake. The only legal combinations \
                             are: (InitiatorFileSize, InitiatorFileSize) — \
                             initiator sends, passive receives; (PassiveFileSize, \
                             PassiveFileSize) — passive sends, initiator \
                             receives; (EndOfHandMake, EndOfHandMake) — both \
                             sides finish simultaneously."
                            .to_string());
                    },
                }

                step_index = step_index
                    .checked_add(1)
                    .ok_or("err step_index = step_index.checked_add(1)".to_string())?;
            }

            // The terminal step must have appeared exactly once on each side.
            if end_seen != 1 {
                return Err(format!(
                    "EndOfHandMake(_) must be returned exactly once by each side, but it \
         was observed {} time(s). The sequence must terminate with a single \
         EndOfHandMake(_), followed by None on every subsequent next() call.",
                    end_seen
                ));
            }

            // After the terminal step, every further next() must be None on both sides.
            for _extra_peek in 0..3 {
                let i_extra = intua.next();
                let p_extra = passve.next();
                if i_extra.is_some() || p_extra.is_some() {
                    #[cfg(test)]
                    {
                        println!("extra peek #{}: Initiator: {:?}", _extra_peek, i_extra);
                        println!("extra peek #{}: Passive:   {:?}", _extra_peek, p_extra);
                    }
                    return Err(
                        "After EndOfHandMake(_) every subsequent call to next() must \
             return None on both sides; at least one side returned Some(_)."
                            .to_string(),
                    );
                }
            }
        }
    }

    Ok(())
}

/// Write-once, bounded queue for packets that cannot be decrypted yet.
///
/// Packets are pushed one by one (a packet is a separate element, not one byte
/// buffer) until the queue is full. At any moment the whole content can be taken
/// out with [`IntermediatePackets::take_all`], which consumes the queue. After
/// that the queue cannot be refilled: this is intended to be used as
/// `Option<IntermediatePackets<T>>`, where `Option::take` leaves `None` and the
/// feature is never re-enabled for the same connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntermediatePackets<T> {
    packets: Vec<T>,
    capacity: usize,
}

impl<T> IntermediatePackets<T> {
    /// Creates a queue that can hold at most `capacity` packets.
    ///
    /// The internal vector is pre-allocated with room for at least `capacity` packets.
    ///
    /// # Errors
    /// Returns an error if `capacity` is zero.
    pub fn new(capacity: usize) -> Result<Self, String> {
        if capacity == 0 {
            return Err("IntermediatePackets capacity must be greater than zero".to_string());
        }

        Ok(Self {
            packets: Vec::with_capacity(capacity),
            capacity,
        })
    }

    /// Appends a packet to the queue.
    ///
    /// Returns the packet back if the queue is already full, so the caller decides
    /// whether to drop it or to retry later.
    pub fn push(&mut self, packet: T) -> Result<(), T> {
        if self.packets.len() >= self.capacity {
            return Err(packet);
        }

        self.packets.push(packet);
        Ok(())
    }

    /// Removes and returns all stored packets, consuming the queue.
    ///
    /// The insertion order is preserved.
    pub fn take_all(self) -> Vec<T> {
        self.packets
    }

    /// Number of packets currently stored.
    pub fn len(&self) -> usize {
        self.packets.len()
    }

    /// Returns `true` when no packets are stored.
    pub fn is_empty(&self) -> bool {
        self.packets.is_empty()
    }

    /// Maximum number of packets this queue can hold.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Number of packets that can still be added.
    pub fn free_space(&self) -> usize {
        self.capacity.saturating_sub(self.packets.len())
    }
}

/// Holds a single value that may be replaced exactly once.
///
/// This is used for the encryption object: `new` stores the initial (default) key,
/// and the handshake may swap it for the newly generated key once. Only a shared
/// reference to the stored value is exposed, so the "replace only once" rule
/// cannot be bypassed through mutable access.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplaceOnce<T> {
    value: T,
    replaced: bool,
}

impl<T> ReplaceOnce<T> {
    /// Creates the holder with `value` and marks it as not replaced yet.
    pub fn new(value: T) -> Self {
        Self {
            value,
            replaced: false,
        }
    }

    /// Returns a shared reference to the stored value.
    ///
    /// [`EncWis`] methods take `&self`, so this shared
    /// reference is enough for encryption and decryption.
    pub fn get(&self) -> &T {
        &self.value
    }

    /// Replaces the stored value, but only the first time.
    ///
    /// Returns `Err(new_value)` if the value has already been replaced; the
    /// current value and the "replaced" flag are left unchanged in that case.
    pub fn replace(&mut self, new_value: T) -> Result<(), T> {
        if self.replaced {
            return Err(new_value);
        }

        self.value = new_value;
        self.replaced = true;
        Ok(())
    }

    /// Returns `true` after a successful [`ReplaceOnce::replace`].
    pub fn is_replaced(&self) -> bool {
        self.replaced
    }
}

/// Error returned by [`SymmetricKeys`] state transitions and key selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SymmetricKeysErr {
    /// A new key was already installed.
    NewKeyAlreadyInstalled,
    /// Old-key retirement was requested before a new key was installed.
    #[cfg(test)]
    NewKeyNotInstalled,
    /// The stored key state violates its invariants.
    InvalidState(&'static str),
}

impl std::fmt::Display for SymmetricKeysErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NewKeyAlreadyInstalled => write!(f, "new key is already installed"),
            #[cfg(test)]
            Self::NewKeyNotInstalled => write!(f, "new key is not installed"),
            Self::InvalidState(reason) => write!(f, "invalid symmetric-keys state: {reason}"),
        }
    }
}

impl std::error::Error for SymmetricKeysErr {}

impl From<SymmetricKeysErr> for WTypeErr {
    fn from(value: SymmetricKeysErr) -> Self {
        Self::WorkTimeErr(format!("symmetric keys: {value}"))
    }
}

/// Holds the old/new encryption objects and their data-counter boundaries.
///
/// Data at or below a boundary uses the old key; data above it uses the new key.
/// Outgoing and incoming boundaries are independent because data counters are per
/// direction. Fback has no retransmission boundary and uses [`Self::active_key`].
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct SymmetricKeys<Tenc> {
    old: Tenc,
    new: Option<Tenc>,
    active_is_new: bool,
    outgoing_old_data_until: Option<u64>,
    incoming_old_data_until: Option<u64>,
    old_retired: bool,
}

impl<Tenc> SymmetricKeys<Tenc> {
    /// Creates a key holder that uses `old` until a new key is installed.
    pub(crate) fn new(old: Tenc) -> Self {
        Self {
            old,
            new: None,
            active_is_new: false,
            outgoing_old_data_until: None,
            incoming_old_data_until: None,
            old_retired: false,
        }
    }

    /// Installs the new key atomically with both inclusive old-data boundaries.
    ///
    /// The outgoing boundary is the last locally sent old-key data counter; the
    /// incoming boundary is the last peer data counter decrypted with the old key.
    /// A second install returns an error without changing any field.
    pub(crate) fn install_new(
        &mut self,
        new_key: Tenc,
        outgoing_old_data_until: Option<u64>,
        incoming_old_data_until: Option<u64>,
    ) -> Result<(), SymmetricKeysErr> {
        if self.new.is_some() {
            return Err(SymmetricKeysErr::NewKeyAlreadyInstalled);
        }
        if self.active_is_new || self.old_retired {
            return Err(SymmetricKeysErr::InvalidState(
                "new key is absent but active_is_new or old_retired is set",
            ));
        }

        self.new = Some(new_key);
        self.active_is_new = true;
        self.outgoing_old_data_until = outgoing_old_data_until;
        self.incoming_old_data_until = incoming_old_data_until;
        Ok(())
    }

    /// Selects the key for an outgoing data counter.
    ///
    /// Before install all data uses the old key. After install, a counter at or
    /// below the outgoing boundary uses the old key; a larger counter uses the new
    /// key. After retirement all data uses the new key.
    pub(crate) fn outgoing_data_key(&self, ctr: u64) -> Result<&Tenc, SymmetricKeysErr> {
        self.data_key_for(self.outgoing_old_data_until, ctr)
    }

    /// Selects the key for an incoming data counter.
    ///
    /// The rule is the same as [`Self::outgoing_data_key`], but uses the incoming
    /// boundary because data counters are independent per direction.
    pub(crate) fn incoming_data_key(&self, ctr: u64) -> Result<&Tenc, SymmetricKeysErr> {
        self.data_key_for(self.incoming_old_data_until, ctr)
    }

    /// Returns the key for fback and other packets without a retransmission boundary.
    ///
    /// Before install the old key is active; after install the new key is active.
    pub(crate) fn active_key(&self) -> Result<&Tenc, SymmetricKeysErr> {
        match (&self.new, self.active_is_new) {
            (Some(new_key), true) => Ok(new_key),
            (Some(_), false) => Err(SymmetricKeysErr::InvalidState(
                "new key is installed but active_is_new is false",
            )),
            (None, false) if !self.old_retired => Ok(&self.old),
            _ => Err(SymmetricKeysErr::InvalidState("no active key")),
        }
    }

    /// Returns `true` once a new key has been installed.
    pub(crate) fn is_new_key_installed(&self) -> bool {
        self.new.is_some()
    }

    /// Disables old-key selection and clears both data boundaries.
    ///
    /// Repeated calls are idempotent. The old key bytes remain stored but are no
    /// longer returned by any selection method.
    #[cfg(test)]
    pub(crate) fn retire_old(&mut self) -> Result<(), SymmetricKeysErr> {
        if self.new.is_none() {
            return Err(SymmetricKeysErr::NewKeyNotInstalled);
        }
        if self.old_retired {
            return Ok(());
        }

        self.old_retired = true;
        self.outgoing_old_data_until = None;
        self.incoming_old_data_until = None;
        Ok(())
    }

    fn data_key_for(&self, boundary: Option<u64>, ctr: u64) -> Result<&Tenc, SymmetricKeysErr> {
        if let Some(new_key) = &self.new {
            let use_old = !self.old_retired && boundary.is_some_and(|last_old| ctr <= last_old);
            return Ok(if use_old { &self.old } else { new_key });
        }

        if self.active_is_new || self.old_retired {
            return Err(SymmetricKeysErr::InvalidState(
                "new key is absent but active_is_new or old_retired is set",
            ));
        }
        Ok(&self.old)
    }

    /// Returns the outgoing old-data boundary for tests.
    #[cfg(test)]
    pub(crate) fn outgoing_boundary(&self) -> Option<u64> {
        self.outgoing_old_data_until
    }

    /// Returns the incoming old-data boundary for tests.
    #[cfg(test)]
    pub(crate) fn incoming_boundary(&self) -> Option<u64> {
        self.incoming_old_data_until
    }

    /// Returns whether old-key retirement was requested, for tests.
    #[cfg(test)]
    pub(crate) fn old_is_retired(&self) -> bool {
        self.old_retired
    }

    /// Returns whether the new key is the active key, for tests.
    #[cfg(test)]
    pub(crate) fn active_is_new_key(&self) -> bool {
        self.active_is_new
    }
}

//! Tests for mandatory one-time algorithm validation and the validation proof token.

#![allow(clippy::indexing_slicing)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::as_conversions)]
#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::integer_division)]
#![allow(clippy::float_cmp)]
#![allow(clippy::unreachable)]
#![allow(clippy::todo)]

use std::marker::PhantomData;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::t0grouper::GroupTopology;
use crate::t0pology::{PackFields, PackTopology};
use crate::t1dumb_srct::{
    DumpCrcser, DumpEnc, DumpEndCrypt, DumpHandMaker, DumpNonser, DumpRandomer, DumpThrasher,
    DumpTricker,
};
use crate::t4param::{self, WsConnectParam};
use crate::t5conn_new::{Seeds, WsConnection};
use crate::t5validation::ValidatedAlgorithms;
use crate::tests::t5recv_helpers::KeyedDumpEnc;
use crate::validation::{
    validate_crcser, validate_encryption, validate_end_crypt_stuctor, validate_handshake,
};
use crate::w1types::{
    AtomHandFile, Crcser, EncWis, EndCryptStuctor, HandMaker, Identified, MyRole, PackScheme,
    PackTypeGroup, Rcc, StatusDecrypt,
};

const EXPECTED_KEY: &[u8] = &[1, 2, 3, 4];
const EXPECTED_TAG_LEN: usize = 8;
const EXPECTED_NONCE: &[u8] = &[9, 8, 7, 6];

static ENC_NEW_CALLS: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone)]
struct GoodHandMaker<T: Clone + EndCryptStuctor> {
    role: MyRole,
    ptr: usize,
    steps: Vec<AtomHandFile<T>>,
}

fn step_file<T: Clone + EndCryptStuctor>(step: &AtomHandFile<T>) -> Option<Vec<u8>> {
    match step {
        AtomHandFile::InitiatorFileSize(len) => Some(vec![0x11; *len]),
        AtomHandFile::PassiveFileSize(len) => Some(vec![0x22; *len]),
        AtomHandFile::EndOfHandMake(_) => None,
    }
}

impl<T> HandMaker<T> for GoodHandMaker<T>
where
    T: EndCryptStuctor + Clone,
{
    fn new(my_role: MyRole, _seed: &[u8]) -> Result<Self, String> {
        let mut key = T::new();
        key.set_symmetric_key_byte_vec(&[0x5A; 8])?;
        Ok(Self {
            role: my_role,
            ptr: 0,
            steps: vec![
                AtomHandFile::InitiatorFileSize(2),
                AtomHandFile::PassiveFileSize(3),
                AtomHandFile::EndOfHandMake(key),
            ],
        })
    }

    fn next(&mut self) -> Option<AtomHandFile<T>> {
        let step = self.steps.get(self.ptr)?.clone();
        if matches!(step, AtomHandFile::EndOfHandMake(_)) {
            self.ptr = self.ptr.checked_add(1)?;
        }
        Some(step)
    }

    fn send(&mut self) -> Result<Rcc<Box<[u8]>>, String> {
        let step = self.steps.get(self.ptr).ok_or("no current step")?;
        let allowed = match step {
            AtomHandFile::InitiatorFileSize(_) => self.role.is_initiator(),
            AtomHandFile::PassiveFileSize(_) => self.role.is_passive(),
            AtomHandFile::EndOfHandMake(_) => false,
        };
        if !allowed {
            return Err("wrong side send".to_string());
        }
        let bytes = step_file(step).ok_or("terminal step has no file")?;
        self.ptr = self.ptr.checked_add(1).ok_or("pointer overflow")?;
        Ok(Rcc::new(bytes.into_boxed_slice()))
    }

    fn recv(&mut self, file: &[u8]) -> Result<(), String> {
        let step = self.steps.get(self.ptr).ok_or("no current step")?;
        let allowed = match step {
            AtomHandFile::InitiatorFileSize(_) => self.role.is_passive(),
            AtomHandFile::PassiveFileSize(_) => self.role.is_initiator(),
            AtomHandFile::EndOfHandMake(_) => false,
        };
        if !allowed {
            return Err("wrong side recv".to_string());
        }
        let expected = step_file(step).ok_or("terminal step has no file")?;
        if file != expected.as_slice() {
            return Err("unexpected handshake file".to_string());
        }
        self.ptr = self.ptr.checked_add(1).ok_or("pointer overflow")?;
        Ok(())
    }
}

#[derive(Clone)]
struct BadFirstHandMaker<T: Clone + EndCryptStuctor> {
    _marker: PhantomData<T>,
}

impl<T> HandMaker<T> for BadFirstHandMaker<T>
where
    T: EndCryptStuctor + Clone,
{
    fn new(_my_role: MyRole, _seed: &[u8]) -> Result<Self, String> {
        Ok(Self {
            _marker: PhantomData,
        })
    }

    fn next(&mut self) -> Option<AtomHandFile<T>> {
        Some(AtomHandFile::PassiveFileSize(2))
    }

    fn send(&mut self) -> Result<Rcc<Box<[u8]>>, String> {
        Err("bad first step must not send".to_string())
    }

    fn recv(&mut self, _file: &[u8]) -> Result<(), String> {
        Ok(())
    }
}

#[derive(Clone)]
struct RejectingCrc;

impl Crcser for RejectingCrc {
    fn new(_seed: &[u8]) -> Result<Self, String> {
        Err("CRC validator must not be called for a scheme without CRC".to_string())
    }

    fn gen_crc(&mut self, _payload: &[u8], _crc_field: &mut [u8]) -> Result<(), String> {
        Err("unreachable".to_string())
    }
}

#[derive(Clone)]
struct ConstantCrc;

impl Crcser for ConstantCrc {
    fn new(_seed: &[u8]) -> Result<Self, String> {
        Ok(Self)
    }

    fn gen_crc(&mut self, _payload: &[u8], crc_field: &mut [u8]) -> Result<(), String> {
        crc_field.fill(0);
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq)]
struct EqualDefaultEnd {
    data: Box<[u8]>,
}

impl EndCryptStuctor for EqualDefaultEnd {
    fn get_symmetric_key_byte_vec(&self) -> Box<[u8]> {
        self.data.clone()
    }

    fn new() -> Self {
        Self {
            data: Box::new([1, 2, 3, 4]),
        }
    }

    fn set_symmetric_key_byte_vec(&mut self, data: &[u8]) -> Result<(), String> {
        self.data = data.to_vec().into_boxed_slice();
        Ok(())
    }
}

struct CheckedEnc {
    inner: KeyedDumpEnc,
}

impl EncWis<DumpEndCrypt> for CheckedEnc {
    fn new(key: &[u8], handshake: Option<&DumpEndCrypt>) -> Result<Self, String> {
        ENC_NEW_CALLS.fetch_add(1, Ordering::SeqCst);
        if key != EXPECTED_KEY {
            return Err("unexpected cipher key".to_string());
        }
        let inner = <KeyedDumpEnc as EncWis<DumpEndCrypt>>::new(key, handshake)?;
        Ok(Self { inner })
    }

    fn encrypt(
        &self,
        non_enc_head: &[u8],
        enc_payload: &mut [u8],
        auth_tag: &mut [u8],
        nonce_countr: &u64,
        nonce: Option<&[u8]>,
    ) -> Result<(), String> {
        if auth_tag.len() != EXPECTED_TAG_LEN {
            return Err("unexpected tag length".to_string());
        }
        if nonce != Some(EXPECTED_NONCE) {
            return Err("unexpected nonce".to_string());
        }
        self.inner
            .encrypt(non_enc_head, enc_payload, auth_tag, nonce_countr, nonce)
    }

    fn decrypt(
        &self,
        non_enc_head: &[u8],
        enc_payload: &mut [u8],
        auth_tag: &mut [u8],
        nonce_countr: &u64,
        nonce: Option<&[u8]>,
    ) -> Result<StatusDecrypt, String> {
        self.inner
            .decrypt(non_enc_head, enc_payload, auth_tag, nonce_countr, nonce)
    }
}

type GoodConn = WsConnection<
    DumpNonser,
    DumpThrasher<String>,
    CheckedEnc,
    DumpRandomer,
    DumpCrcser,
    GoodHandMaker<DumpEndCrypt>,
    DumpTricker<String>,
    String,
    DumpEndCrypt,
>;

fn one_pack(fields: Vec<PackFields>) -> PackScheme {
    let topology = PackTopology::new(8, &fields, true, false).expect("test topology must build");
    PackScheme::OnePack(topology)
}

fn group_pack_with_mixed_crc_and_nonce() -> PackScheme {
    let crc_fields = vec![
        PackFields::Counter(4),
        PackFields::TrickyByte,
        PackFields::HeadCRC(2),
    ];
    let nonce_fields = vec![
        PackFields::Counter(4),
        PackFields::TrickyByte,
        PackFields::Nonce(4),
    ];
    let input = vec![
        (crc_fields.into_boxed_slice(), PackTypeGroup::Any, 0),
        (nonce_fields.into_boxed_slice(), PackTypeGroup::Any, 1),
    ];
    let group = GroupTopology::new(&input, 8, true, false).expect("group topology must build");
    PackScheme::GroupPack(group)
}

fn param_for_scheme(scheme: PackScheme) -> WsConnectParam {
    t4param::base_builder_pub_with_scheme(scheme)
        .mtu(256)
        .build()
        .expect("test parameters must build")
}

fn seeds_with(crc: Option<&[u8]>, nonce: Option<&[u8]>) -> Seeds {
    Seeds {
        nonce: nonce.map(|value| value.to_vec().into_boxed_slice()),
        random: None,
        user_field: None,
        crc: crc.map(|value| value.to_vec().into_boxed_slice()),
        handmaker: Box::new([9, 9, 9, 9]),
        tricky: None,
    }
}

fn assert_validation_error_contains<Thm, Tcrc, Tenc, End>(
    param: &WsConnectParam,
    seeds: &Seeds,
    expected: &str,
) where
    Thm: HandMaker<End> + Clone,
    Tcrc: Crcser,
    Tenc: EncWis<End>,
    End: EndCryptStuctor + Clone,
{
    let result = ValidatedAlgorithms::<Thm, Tcrc, Tenc, End>::validate(param, EXPECTED_KEY, seeds);
    match result {
        Err(error) => assert!(
            error.0.contains(expected),
            "expected error containing {expected:?}, got {error:?}"
        ),
        Ok(_) => panic!("validation unexpectedly succeeded"),
    }
}

#[test]
fn existing_validators_cover_contract_success_and_tamper_rejection() {
    validate_handshake::<GoodHandMaker<DumpEndCrypt>, DumpEndCrypt>()
        .expect("good test handshake must pass");
    validate_crcser::<DumpCrcser>(b"crc-seed", 4).expect("deterministic CRC fixture");
    validate_encryption::<KeyedDumpEnc, DumpEndCrypt>(EXPECTED_KEY, EXPECTED_TAG_LEN, None)
        .expect("keyed fixture without nonce");
    validate_encryption::<KeyedDumpEnc, DumpEndCrypt>(
        EXPECTED_KEY,
        EXPECTED_TAG_LEN,
        Some(EXPECTED_NONCE),
    )
    .expect("keyed fixture with nonce");
    validate_end_crypt_stuctor::<DumpEndCrypt>(EXPECTED_KEY).expect("key container fixture");
}

#[test]
fn handshake_validator_rejects_bad_first_step() {
    let result = validate_handshake::<BadFirstHandMaker<DumpEndCrypt>, DumpEndCrypt>();
    match result {
        Err(error) => assert!(
            error.0.contains("first step"),
            "expected first-step error, got {error:?}"
        ),
        Ok(()) => panic!("bad first handshake step was accepted"),
    }
}

#[test]
fn token_validation_rejects_bad_first_step_handmaker() {
    let param = param_for_scheme(one_pack(vec![PackFields::Counter(4), PackFields::Nonce(4)]));
    let seeds = seeds_with(None, Some(EXPECTED_NONCE));
    let result = ValidatedAlgorithms::<
        BadFirstHandMaker<DumpEndCrypt>,
        DumpCrcser,
        KeyedDumpEnc,
        DumpEndCrypt,
    >::validate(&param, EXPECTED_KEY, &seeds);
    assert!(
        result.is_err(),
        "handmaker starting with a passive step must not yield a token"
    );
}

#[test]
fn token_validation_rejects_insecure_handmaker() {
    let param = param_for_scheme(one_pack(vec![PackFields::Counter(4), PackFields::Nonce(4)]));
    let seeds = seeds_with(None, Some(EXPECTED_NONCE));
    let result = ValidatedAlgorithms::<
        DumpHandMaker<DumpEndCrypt>,
        DumpCrcser,
        DumpEnc,
        DumpEndCrypt,
    >::validate(&param, EXPECTED_KEY, &seeds);
    assert!(result.is_err(), "insecure handmaker must not yield a token");
}

#[test]
fn crc_is_optional_without_field_and_required_when_present() {
    let no_crc_param =
        param_for_scheme(one_pack(vec![PackFields::Counter(4), PackFields::Nonce(4)]));
    let nonce_seeds = seeds_with(None, Some(EXPECTED_NONCE));
    let no_crc = ValidatedAlgorithms::<
        GoodHandMaker<DumpEndCrypt>,
        RejectingCrc,
        KeyedDumpEnc,
        DumpEndCrypt,
    >::validate(&no_crc_param, EXPECTED_KEY, &nonce_seeds);
    assert!(
        no_crc.is_ok(),
        "CRC validator must be skipped when the scheme has no CRC field"
    );

    let crc_param = param_for_scheme(one_pack(vec![
        PackFields::Counter(4),
        PackFields::HeadCRC(2),
    ]));
    let missing_seed = seeds_with(None, None);
    assert_validation_error_contains::<
        GoodHandMaker<DumpEndCrypt>,
        RejectingCrc,
        KeyedDumpEnc,
        DumpEndCrypt,
    >(&crc_param, &missing_seed, "seeds.crc");

    let present_seed = seeds_with(Some(b"crc-seed"), None);
    let bad_crc = ValidatedAlgorithms::<
        GoodHandMaker<DumpEndCrypt>,
        ConstantCrc,
        KeyedDumpEnc,
        DumpEndCrypt,
    >::validate(&crc_param, EXPECTED_KEY, &present_seed);
    assert!(
        bad_crc.is_err(),
        "CRC validator must reject a non-sensitive checksum"
    );
}

#[test]
fn nonce_seed_is_required_for_nonce_scheme() {
    let param = param_for_scheme(one_pack(vec![PackFields::Counter(4), PackFields::Nonce(4)]));
    let seeds = seeds_with(None, None);
    assert_validation_error_contains::<
        GoodHandMaker<DumpEndCrypt>,
        DumpCrcser,
        KeyedDumpEnc,
        DumpEndCrypt,
    >(&param, &seeds, "seeds.nonce");
}

#[test]
fn token_uses_actual_key_tag_nonce_and_new_does_not_revalidate() {
    ENC_NEW_CALLS.store(0, Ordering::SeqCst);
    let param = param_for_scheme(one_pack(vec![PackFields::Counter(4), PackFields::Nonce(4)]));
    let seeds = seeds_with(None, Some(EXPECTED_NONCE));
    let validated = ValidatedAlgorithms::<
        GoodHandMaker<DumpEndCrypt>,
        DumpCrcser,
        CheckedEnc,
        DumpEndCrypt,
    >::validate(&param, EXPECTED_KEY, &seeds)
    .expect("validated algorithms must pass with actual parameters");
    let after_validation = ENC_NEW_CALLS.load(Ordering::SeqCst);
    assert!(after_validation > 0, "EncWis validator must be called");

    let identified = Identified {
        my_metall_id: 42,
        my_s_r_id: None,
        id_conn: None,
    };
    let initiator = <GoodConn>::new(&validated, MyRole::Initiator, &identified)
        .expect("initiator must construct");
    let after_initiator = ENC_NEW_CALLS.load(Ordering::SeqCst);
    assert_eq!(
        after_initiator.checked_sub(after_validation),
        Some(1),
        "construction must create one cipher without rerunning validation"
    );
    let passive =
        <GoodConn>::new(&validated, MyRole::Passive, &identified).expect("passive must construct");
    let after_passive = ENC_NEW_CALLS.load(Ordering::SeqCst);
    assert_eq!(
        after_passive.checked_sub(after_initiator),
        Some(1),
        "the same token must be reusable without rerunning validation"
    );
    assert!(!initiator.handshake_is_end());
    assert!(!passive.handshake_is_end());
}

#[test]
fn group_pack_validates_every_variant() {
    let param = param_for_scheme(group_pack_with_mixed_crc_and_nonce());
    let missing_crc = seeds_with(None, Some(EXPECTED_NONCE));
    assert_validation_error_contains::<
        GoodHandMaker<DumpEndCrypt>,
        DumpCrcser,
        KeyedDumpEnc,
        DumpEndCrypt,
    >(&param, &missing_crc, "seeds.crc");

    let missing_nonce = seeds_with(Some(b"crc-seed"), None);
    assert_validation_error_contains::<
        GoodHandMaker<DumpEndCrypt>,
        DumpCrcser,
        KeyedDumpEnc,
        DumpEndCrypt,
    >(&param, &missing_nonce, "seeds.nonce");

    let complete = seeds_with(Some(b"crc-seed"), Some(EXPECTED_NONCE));
    let result = ValidatedAlgorithms::<
        GoodHandMaker<DumpEndCrypt>,
        DumpCrcser,
        KeyedDumpEnc,
        DumpEndCrypt,
    >::validate(&param, EXPECTED_KEY, &complete);
    assert!(result.is_ok(), "all group variants must be validated");
}

#[test]
fn end_crypt_stuctor_validator_is_enforced() {
    let param = param_for_scheme(one_pack(vec![PackFields::Counter(4), PackFields::Nonce(4)]));
    let seeds = seeds_with(None, Some(EXPECTED_NONCE));
    let result = ValidatedAlgorithms::<
        GoodHandMaker<EqualDefaultEnd>,
        RejectingCrc,
        DumpEnc,
        EqualDefaultEnd,
    >::validate(&param, EXPECTED_KEY, &seeds);
    assert!(
        result.is_err(),
        "EndCryptStuctor with default equal to bootstrap key must be rejected"
    );
}

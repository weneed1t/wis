//! ML-KEM-1024 handshake with integrity-protected files and session key derivation.

use crate::algorithms::KeyMaterial;
use crate::rng::{make_rng, seed32};
use hkdf::Hkdf;
use ml_kem::ml_kem_1024::{DecapsulationKey, EncapsulationKey};
use ml_kem::{Decapsulate, Encapsulate, FromSeed, KeyExport, MlKem1024, Seed, TryKeyInit};
use sha2::{Digest, Sha256};
use wis::{AtomHandFile, HandMaker, MyRole, Rcc};

const MAGIC_EK: &[u8; 8] = b"WISHEK01";
const MAGIC_CT: &[u8; 8] = b"WISHCT01";
const MAGIC_LEN: usize = 8;
const MLKEM_EK_LEN: usize = 1568;
const MLKEM_CT_LEN: usize = 1568;
const TAG_LEN: usize = 32;
const EK_FILE_LEN: usize = MAGIC_LEN + MLKEM_EK_LEN + TAG_LEN;
const CT_FILE_LEN: usize = MAGIC_LEN + MLKEM_CT_LEN + TAG_LEN;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    InitEk,
    PassiveCt,
    Terminal,
    Done,
}

/// Handshake state machine implementing the `HandMaker` contract with ML-KEM-1024.
#[derive(Clone)]
pub struct MlKemHandshake {
    role: MyRole,
    dk: Option<DecapsulationKey>,
    local_ek: Option<Vec<u8>>,
    peer_ek: Option<Vec<u8>>,
    ct: Option<Vec<u8>>,
    shared: Option<[u8; 32]>,
    passive_master: [u8; 32],
    final_key: Option<[u8; 32]>,
    step: Step,
}

impl HandMaker<KeyMaterial> for MlKemHandshake {
    fn new(my_role: MyRole, seed: &[u8]) -> Result<Self, String> {
        match my_role {
            MyRole::Initiator => {
                let raw: [u8; 64] = crate::algorithms::handshake_seed64(seed);
                let kem_seed: Seed = raw.into();
                let (dk, ek) = MlKem1024::from_seed(&kem_seed);
                let ek_bytes = ek.to_bytes().as_slice().to_vec();
                if ek_bytes.len() != MLKEM_EK_LEN {
                    return Err("unexpected ML-KEM-1024 encapsulation key length".to_string());
                }
                Ok(Self {
                    role: my_role,
                    dk: Some(dk),
                    local_ek: Some(ek_bytes),
                    peer_ek: None,
                    ct: None,
                    shared: None,
                    passive_master: [0u8; 32],
                    final_key: None,
                    step: Step::InitEk,
                })
            },
            MyRole::Passive => Ok(Self {
                role: my_role,
                dk: None,
                local_ek: None,
                peer_ek: None,
                ct: None,
                shared: None,
                passive_master: seed32("handshake-passive-rng", seed),
                final_key: None,
                step: Step::InitEk,
            }),
        }
    }

    fn next(&mut self) -> Option<AtomHandFile<KeyMaterial>> {
        match self.step {
            Step::InitEk => Some(AtomHandFile::InitiatorFileSize(EK_FILE_LEN)),
            Step::PassiveCt => Some(AtomHandFile::PassiveFileSize(CT_FILE_LEN)),
            Step::Terminal => {
                let key = self.final_key?;
                self.step = Step::Done;
                Some(AtomHandFile::EndOfHandMake(KeyMaterial::from_key(key)))
            },
            Step::Done => None,
        }
    }

    fn send(&mut self) -> Result<Rcc<Box<[u8]>>, String> {
        match (self.role, self.step) {
            (MyRole::Initiator, Step::InitEk) => {
                let ek = self
                    .local_ek
                    .as_deref()
                    .ok_or_else(|| "initiator encapsulation key is missing".to_string())?;
                let file = encode_ek_file(ek)?;
                self.step = Step::PassiveCt;
                Ok(Rcc::new(file.into_boxed_slice()))
            },
            (MyRole::Passive, Step::PassiveCt) => {
                let ct = self
                    .ct
                    .as_deref()
                    .ok_or_else(|| "passive ciphertext is missing".to_string())?;
                let ek = self
                    .peer_ek
                    .as_deref()
                    .ok_or_else(|| "passive peer encapsulation key is missing".to_string())?;
                let shared = self
                    .shared
                    .ok_or_else(|| "passive shared secret is missing".to_string())?;
                let (key, confirmation) = derive_material(&shared, ek, ct)?;
                let file = encode_ct_file(ct, &confirmation)?;
                self.final_key = Some(key);
                self.step = Step::Terminal;
                Ok(Rcc::new(file.into_boxed_slice()))
            },
            _ => Err("send is not valid for the current handshake step".to_string()),
        }
    }

    fn recv(&mut self, file: &[u8]) -> Result<(), String> {
        match (self.role, self.step) {
            (MyRole::Passive, Step::InitEk) => self.recv_ek(file),
            (MyRole::Initiator, Step::PassiveCt) => self.recv_ct(file),
            _ => Err("recv is not valid for the current handshake step".to_string()),
        }
    }
}

impl MlKemHandshake {
    fn recv_ek(&mut self, file: &[u8]) -> Result<(), String> {
        let ek_bytes = decode_ek_file(file)?;
        let ek = EncapsulationKey::new_from_slice(&ek_bytes)
            .map_err(|_| "invalid ML-KEM-1024 encapsulation key".to_string())?;
        let mut input =
            Vec::with_capacity(self.passive_master.len().saturating_add(ek_bytes.len()));
        input.extend_from_slice(&self.passive_master);
        input.extend_from_slice(&ek_bytes);
        let rng_seed = seed32("handshake-encapsulate", &input);
        let mut rng = make_rng("handshake-encapsulate-stream", &rng_seed);
        let (ct, shared) = ek.encapsulate_with_rng(&mut rng);
        let ct_vec = ct.as_slice().to_vec();
        if ct_vec.len() != MLKEM_CT_LEN {
            return Err("unexpected ML-KEM-1024 ciphertext length".to_string());
        }
        let shared_key: [u8; 32] = shared.into();
        self.peer_ek = Some(ek_bytes);
        self.ct = Some(ct_vec);
        self.shared = Some(shared_key);
        self.step = Step::PassiveCt;
        Ok(())
    }

    fn recv_ct(&mut self, file: &[u8]) -> Result<(), String> {
        let (ct, received_tag) = decode_ct_file(file)?;
        let dk = self
            .dk
            .as_ref()
            .ok_or_else(|| "initiator decapsulation key is missing".to_string())?;
        let shared = dk
            .decapsulate_slice(&ct)
            .map_err(|_| "ML-KEM-1024 ciphertext length is invalid".to_string())?;
        let shared_key: [u8; 32] = shared.into();
        let ek = self
            .local_ek
            .as_deref()
            .ok_or_else(|| "initiator encapsulation key is missing".to_string())?;
        let (key, expected_tag) = derive_material(&shared_key, ek, &ct)?;
        if !constant_time_eq(&expected_tag, &received_tag) {
            return Err("handshake key confirmation tag mismatch".to_string());
        }
        self.final_key = Some(key);
        self.step = Step::Terminal;
        Ok(())
    }
}

fn derive_material(
    shared: &[u8; 32],
    ek: &[u8],
    ct: &[u8],
) -> Result<([u8; 32], [u8; 32]), String> {
    let transcript = transcript_hash(ek, ct)?;
    let hkdf = Hkdf::<Sha256>::new(Some(&transcript), shared);
    let mut key = [0u8; 32];
    hkdf.expand(b"wis/full_mesh/v1/session-key", &mut key)
        .map_err(|_| "HKDF session key expansion failed".to_string())?;
    let mut confirmation = [0u8; 32];
    hkdf.expand(b"wis/full_mesh/v1/confirm", &mut confirmation)
        .map_err(|_| "HKDF confirmation expansion failed".to_string())?;
    Ok((key, confirmation))
}

fn transcript_hash(ek: &[u8], ct: &[u8]) -> Result<[u8; 32], String> {
    let mut hasher = Sha256::new();
    hasher.update(b"wis/full_mesh/v1/handshake-transcript");
    hasher.update(u64::try_from(ek.len()).unwrap_or(u64::MAX).to_be_bytes());
    hasher.update(ek);
    hasher.update(u64::try_from(ct.len()).unwrap_or(u64::MAX).to_be_bytes());
    hasher.update(ct);
    digest_to_array(hasher.finalize().as_slice())
}

fn encode_ek_file(ek: &[u8]) -> Result<Vec<u8>, String> {
    if ek.len() != MLKEM_EK_LEN {
        return Err("encapsulation key file has an invalid key length".to_string());
    }
    let checksum = checksum_ek(ek)?;
    let mut out = Vec::with_capacity(EK_FILE_LEN);
    out.extend_from_slice(MAGIC_EK);
    out.extend_from_slice(ek);
    out.extend_from_slice(&checksum);
    Ok(out)
}

fn decode_ek_file(file: &[u8]) -> Result<Vec<u8>, String> {
    if file.len() != EK_FILE_LEN {
        return Err(format!(
            "initiator handshake file must be exactly {EK_FILE_LEN} bytes"
        ));
    }
    let magic = file
        .get(..MAGIC_LEN)
        .ok_or_else(|| "missing EK magic".to_string())?;
    if !constant_time_eq(magic, MAGIC_EK) {
        return Err("invalid initiator handshake magic".to_string());
    }
    let ek_end = MAGIC_LEN.saturating_add(MLKEM_EK_LEN);
    let ek = file
        .get(MAGIC_LEN..ek_end)
        .ok_or_else(|| "missing EK body".to_string())?;
    let stored = file
        .get(ek_end..)
        .ok_or_else(|| "missing EK checksum".to_string())?;
    let computed = checksum_ek(ek)?;
    if !constant_time_eq(stored, &computed) {
        return Err("initiator handshake checksum mismatch".to_string());
    }
    Ok(ek.to_vec())
}

fn checksum_ek(ek: &[u8]) -> Result<[u8; 32], String> {
    let mut hasher = Sha256::new();
    hasher.update(b"wis/full_mesh/v1/ek-checksum");
    hasher.update(ek);
    digest_to_array(hasher.finalize().as_slice())
}

fn encode_ct_file(ct: &[u8], confirmation: &[u8; 32]) -> Result<Vec<u8>, String> {
    if ct.len() != MLKEM_CT_LEN {
        return Err("ciphertext file has an invalid ciphertext length".to_string());
    }
    let mut out = Vec::with_capacity(CT_FILE_LEN);
    out.extend_from_slice(MAGIC_CT);
    out.extend_from_slice(ct);
    out.extend_from_slice(confirmation);
    Ok(out)
}

fn decode_ct_file(file: &[u8]) -> Result<(Vec<u8>, [u8; 32]), String> {
    if file.len() != CT_FILE_LEN {
        return Err(format!(
            "passive handshake file must be exactly {CT_FILE_LEN} bytes"
        ));
    }
    let magic = file
        .get(..MAGIC_LEN)
        .ok_or_else(|| "missing CT magic".to_string())?;
    if !constant_time_eq(magic, MAGIC_CT) {
        return Err("invalid passive handshake magic".to_string());
    }
    let ct_end = MAGIC_LEN.saturating_add(MLKEM_CT_LEN);
    let ct = file
        .get(MAGIC_LEN..ct_end)
        .ok_or_else(|| "missing CT body".to_string())?;
    let tag_bytes = file
        .get(ct_end..)
        .ok_or_else(|| "missing CT confirmation tag".to_string())?;
    let tag: [u8; 32] = tag_bytes
        .try_into()
        .map_err(|_| "invalid CT confirmation tag length".to_string())?;
    Ok((ct.to_vec(), tag))
}

fn digest_to_array(bytes: &[u8]) -> Result<[u8; 32], String> {
    bytes
        .try_into()
        .map_err(|_| "SHA-256 digest length mismatch".to_string())
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        difference |= a ^ b;
    }
    difference == 0
}

//! # Wis – Secure P2P Mesh Networking Toolkit
//!
//! Wis is a synchronous, transport-agnostic protocol engine for building secure P2P
//! mesh and direct connections. The crate does not open sockets, spawn threads, or run
//! timers. Callers provide the byte transport and the cryptographic/handshake algorithm
//! implementations.
//!
//! ## API layers
//!
//! - The crate root and [`prelude`] expose the high-level, ready-to-use API for normal
//!   applications: [`WsConnection`], connection parameters and configuration parsing,
//!   packet schemes/topologies, queues, send/receive outcomes, errors, and validation
//!   helpers.
//! - [`deep`] exposes public low-level modules for advanced users and custom algorithm
//!   implementers. Low-level modules live only there (for example
//!   [`deep::t0config`], [`deep::t0parsel`], [`deep::t1fields`], [`deep::t1queues`],
//!   [`deep::t3files_m`], [`deep::w1rcc`], [`deep::w1types`], and [`deep::w1utils`]);
//!   they are not re-exported as top-level modules.
//! - [`validation`] contains self-tests for user-provided algorithm traits and the
//!   [`ValidatedAlgorithms`] proof token required by [`WsConnection::new`]. Passing the
//!   checks is necessary but not sufficient for cryptographic strength.
//! - [`deep::t1dumb_srct`] contains deterministic test doubles. They are not production
//!   cryptography, and most trait methods panic when compiled outside `cfg(test)`.
//!
//! ## Compile-time ownership selection
//!
//! `Rcc` is `WsArc` by default or with `--features arc`. Enable `--features rc` to
//! make `Rcc` use `WsRc`, which is required on targets without atomic pointer support.
//! Raw pointer types are confined to [`deep::w1rcc`] and tests; see `deep::w1rcc` for
//! the aliases.
//!
//! See `README.md`, `docs/USAGE.md`, `docs/ARCHITECTURE.md`, and `docs/API.md` in the
//! repository for guides and the complete public API inventory.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![allow(clippy::empty_docs)]
#![allow(clippy::type_complexity)]
#![allow(clippy::doc_lazy_continuation)]
#![allow(clippy::empty_line_after_doc_comments)]

/// Deep API: low-level modules and structures for advanced users and custom algorithms.
pub mod deep;

// Crate-internal aliases keep absolute `crate::...` paths working without exposing
// legacy module paths in the public API.
#[cfg(test)]
pub(crate) use deep::{murmur3, t1dumb_srct};
pub(crate) use deep::{
    t0config, t0grouper, t0parsel, t0pology, t1fields, t1queues, t3files_m, t4param, t5conn_new,
    t5connecta, t5coon_d3_rand, t5pack_flds, t5recv, w1rcc, w1types, w1utils,
};
pub(crate) mod t3files_recv;
pub(crate) mod t5close_state;
pub(crate) mod t5packets;
pub(crate) mod t5payload_len;
pub(crate) mod t5validation;

// High-level, ready-to-use API.
pub use crate::t0config::{
    ConnectionConfig, GroupVariantLayout, SchemeFieldList, SchemeLayout, SchemeLayoutMode,
    parse_connect_param, parse_connection_config, serialize_connection_config,
};
pub use crate::t0grouper::GroupTopology;
pub use crate::t0pology::{PackFields, PackTopology};
pub use crate::t1queues::{WSFbackQueue, WSTcpLike, WSUdpLike, WSWaitQueue};
pub use crate::t4param::{RandConfig, WsConnectParam, WsConnectParamBuilder};
pub use crate::t5conn_new::{DATA_START_CTR, FBACK_START_CTR, Seeds, WsConnection};
pub use crate::t5connecta::{
    PayloadErr, RecvOutcome, SendKind, SendOutcome, SendResult, WakeDeadline, WakeState,
};
pub use crate::t5coon_d3_rand::FakeMode;
pub use crate::t5pack_flds::parse_packet_with_scheme;
pub use crate::t5recv::{PacketBytes, ParsedPacket};
pub use crate::validation::*;
#[cfg(target_has_atomic = "ptr")]
pub use crate::w1rcc::WsArc;
pub use crate::w1rcc::{Rcc, WsRc};
pub use crate::w1types::{
    AtomHandFile, Crcser, Cryptlag, EncWis, EndCryptStuctor, HandMaker, HeadByteStruct, Identified,
    Ids, IntermediatePackets, MyRole, Noncer, PackAddedStatus, PackScheme, PackType, PackTypeGroup,
    Randomer, ReplaceOnce, StatusDecrypt, Thrasher, TrickyBMaker, Ttl, WSQueueState, WTypeErr,
    WisErr,
};

/// Re-exports the complete high-level API for normal application code.
pub mod prelude {
    #[cfg(target_has_atomic = "ptr")]
    pub use crate::WsArc;
    pub use crate::validation::*;
    pub use crate::{
        AtomHandFile, ConnectionConfig, Crcser, Cryptlag, DATA_START_CTR, EncWis, EndCryptStuctor,
        FBACK_START_CTR, FakeMode, GroupTopology, GroupVariantLayout, HandMaker, HeadByteStruct,
        Identified, Ids, IntermediatePackets, MyRole, Noncer, PackAddedStatus, PackFields,
        PackScheme, PackTopology, PackType, PackTypeGroup, PacketBytes, ParsedPacket, PayloadErr,
        RandConfig, Randomer, Rcc, RecvOutcome, ReplaceOnce, SchemeFieldList, SchemeLayout,
        SchemeLayoutMode, Seeds, SendKind, SendOutcome, SendResult, StatusDecrypt, Thrasher,
        TrickyBMaker, Ttl, WSFbackQueue, WSTcpLike, WSUdpLike, WSWaitQueue, WTypeErr, WakeDeadline,
        WakeState, WisErr, WsConnectParam, WsConnectParamBuilder, WsConnection, WsRc,
        parse_connect_param, parse_connection_config, parse_packet_with_scheme,
        serialize_connection_config,
    };
}

/// Self-tests for user-provided algorithm implementations.
///
/// Call these from your own test suite. They exercise protocol contracts and common
/// security failures; passing is necessary but not sufficient for cryptographic strength.
pub mod validation {
    use crate::t0pology::{PackFields, PackTopology};
    use crate::w1types::{
        AtomHandFile, Crcser, EncWis, EndCryptStuctor, HandMaker, MyRole, Noncer, PackScheme,
        PackType, PackTypeGroup, Randomer, StatusDecrypt, Thrasher, TrickyBMaker,
    };

    pub use crate::t5validation::ValidatedAlgorithms;

    /// Human-readable failure description with the algorithm context.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ValidationError(
        /// Description of the failed algorithm contract or security check.
        pub String,
    );

    fn fail(message: impl Into<String>) -> ValidationError {
        ValidationError(message.into())
    }

    fn wrap(context: &str, detail: impl std::fmt::Display) -> ValidationError {
        fail(format!("{context}: {detail}"))
    }

    fn flip_first_byte(bytes: &mut [u8]) -> bool {
        match bytes.first_mut() {
            Some(byte) => {
                *byte ^= 0x01;
                true
            },
            None => false,
        }
    }

    /// Legacy smoke helper re-exported from `w1types::hand_maker_tester`.
    ///
    /// It checks the basic handshake step sequence and key agreement using identical
    /// seeds. Prefer [`validate_handshake`], which adds independent role seeds, file
    /// length checks, malformed/replayed file rejection, wrong-side checks, and typed
    /// errors.
    pub use crate::w1types::hand_maker_tester as validate_handshake_contract;

    /// Validates the basic `EndCryptStuctor` default-key and set/get contract.
    /// # Errors
    /// Returns an error for an empty key, failed install, byte mismatch, or default equal to real.
    pub fn validate_end_crypt_stuctor<TEnd>(key: &[u8]) -> Result<(), ValidationError>
    where
        TEnd: EndCryptStuctor,
    {
        if key.is_empty() {
            return Err(fail("EndCryptStuctor: test key must not be empty"));
        }
        let mut holder = TEnd::new();
        let default_key = holder.get_symmetric_key_byte_vec();
        holder
            .set_symmetric_key_byte_vec(key)
            .map_err(|error| wrap("EndCryptStuctor set key", error))?;
        let installed = holder.get_symmetric_key_byte_vec();
        if installed.as_ref() != key {
            return Err(fail("EndCryptStuctor: key mismatch"));
        }
        if default_key.as_ref() == key {
            return Err(fail("EndCryptStuctor: default key equals installed"));
        }
        Ok(())
    }

    /// Validates that a nonce generator advances and does not repeat consecutive nonces.
    /// # Errors
    /// Returns an error for zero length, construction/write failure, or identical output.
    pub fn validate_noncer<TNoncer>(seed: &[u8], nonce_len: usize) -> Result<(), ValidationError>
    where
        TNoncer: Noncer,
    {
        if nonce_len == 0 {
            return Err(fail("Noncer: nonce length must not be zero"));
        }
        let mut generator = TNoncer::new(seed).map_err(|error| wrap("Noncer new", error))?;
        let mut first = vec![0xA5u8; nonce_len];
        let mut second = vec![0xA5u8; nonce_len];
        generator
            .set_nonce(&mut first)
            .map_err(|error| wrap("Noncer first set_nonce", error))?;
        generator
            .set_nonce(&mut second)
            .map_err(|error| wrap("Noncer second set_nonce", error))?;
        if first == second {
            return Err(fail("Noncer: consecutive nonces are equal"));
        }
        Ok(())
    }

    /// Validates checksum determinism and sensitivity to payload changes.
    /// # Errors
    /// Returns an error for zero length, calculation failure, non-determinism, or equal output.
    pub fn validate_crcser<Tcrcser>(seed: &[u8], crc_len: usize) -> Result<(), ValidationError>
    where
        Tcrcser: Crcser,
    {
        if crc_len == 0 {
            return Err(fail("Crcser: checksum length must not be zero"));
        }
        let mut generator = Tcrcser::new(seed).map_err(|error| wrap("Crcser new", error))?;
        let payload_a: &[u8] = b"wis-validation-checksum-payload-a";
        let payload_b: &[u8] = b"wis-validation-checksum-payload-b";
        let mut first = vec![0u8; crc_len];
        let mut second = vec![0u8; crc_len];
        let mut other = vec![0u8; crc_len];
        generator
            .gen_crc(payload_a, &mut first)
            .map_err(|error| wrap("Crcser first gen_crc", error))?;
        generator
            .gen_crc(payload_a, &mut second)
            .map_err(|error| wrap("Crcser second gen_crc", error))?;
        generator
            .gen_crc(payload_b, &mut other)
            .map_err(|error| wrap("Crcser third gen_crc", error))?;
        if first != second {
            return Err(fail("Crcser: checksum is not deterministic"));
        }
        if first == other {
            return Err(fail("Crcser: different payloads share a checksum"));
        }
        Ok(())
    }

    /// Validates that both random methods produce more than one value in a short sample.
    /// # Errors
    /// Returns an error when construction fails or either method is constant.
    pub fn validate_randomer<Trander>(seed: &[u8]) -> Result<(), ValidationError>
    where
        Trander: Randomer,
    {
        let mut generator = Trander::new(seed).map_err(|error| wrap("Randomer new", error))?;
        let first_u32 = generator.gen_rand_u32();
        let first_usize = generator.gen_rand_usize();
        let mut u32_varied = false;
        let mut usize_varied = false;
        for _ in 0..8 {
            u32_varied |= generator.gen_rand_u32() != first_u32;
            usize_varied |= generator.gen_rand_usize() != first_usize;
        }
        if !u32_varied || !usize_varied {
            return Err(fail("Randomer: a generator function is constant"));
        }
        Ok(())
    }

    /// Validates a user-field generator against a normal topology.
    /// # Errors
    /// Returns an error for construction/write failures or equal output for different counters.
    pub fn validate_thrasher<TThrasher, FuserLogicBuf>(seed: &[u8]) -> Result<(), ValidationError>
    where
        TThrasher: Thrasher<FuserLogicBuf>,
    {
        let topology = PackTopology::new(
            16,
            &[PackFields::Counter(4), PackFields::UserField(8)],
            true,
            false,
        )
        .map_err(|error| wrap("Thrasher test topology", error))?;
        let mut generator = TThrasher::new(seed).map_err(|error| wrap("Thrasher new", error))?;
        let mut first = [0u8; 8];
        let mut second = [0u8; 8];
        generator
            .set_user_field(&mut first, &0, &64, &0, &topology, None)
            .map_err(|error| wrap("Thrasher first write", error))?;
        generator
            .set_user_field(&mut second, &1, &64, &0, &topology, None)
            .map_err(|error| wrap("Thrasher second write", error))?;
        if first == second {
            return Err(fail("Thrasher: counters share the same user field"));
        }
        Ok(())
    }

    /// Validates that every generated tricky byte selects a compatible packet topology.
    /// # Errors
    /// Returns an error when construction fails or a byte selects no compatible topology.
    pub fn validate_tricky_byte<TTricky, FuserLogicBuf>(
        seed: &[u8],
        scheme: PackScheme,
    ) -> Result<(), ValidationError>
    where
        TTricky: TrickyBMaker<FuserLogicBuf>,
    {
        let generator =
            TTricky::new(seed, scheme.clone()).map_err(|error| wrap("TrickyBMaker new", error))?;
        let cases = [
            (PackType::Data, 0u64),
            (PackType::Data, 2u64),
            (PackType::Data, 4u64),
            (PackType::Fback, 1u64),
            (PackType::Fback, 3u64),
            (PackType::Fback, 5u64),
        ];
        for &(pack_type, counter) in &cases {
            let tricky = generator.get_tricky_byte(pack_type, &counter, None);
            let group = if pack_type.is_data() {
                PackTypeGroup::Data
            } else {
                PackTypeGroup::Fback
            };
            if scheme.get_topol(tricky, group).is_none() {
                return Err(fail("TrickyBMaker: generated byte selects no topology"));
            }
        }
        Ok(())
    }

    /// Validates authenticated encryption roundtrip and tamper rejection.
    /// # Errors
    /// Returns an error for invalid parameters, cipher failure, roundtrip mismatch, or accepted tamper.
    pub fn validate_encryption<Tenc, TEnd>(
        key: &[u8],
        tag_len: usize,
        nonce: Option<&[u8]>,
    ) -> Result<(), ValidationError>
    where
        Tenc: EncWis<TEnd>,
        TEnd: EndCryptStuctor,
    {
        const HEADER: &[u8] = b"wis-validation-header";
        const PLAINTEXT: &[u8] = b"wis-validation-payload";
        if key.is_empty() || tag_len == 0 {
            return Err(fail("EncWis: key and tag length must not be empty"));
        }
        if matches!(nonce, Some(value) if value.is_empty()) {
            return Err(fail("EncWis: explicit nonce must not be empty"));
        }
        let sender = Tenc::new(key, None).map_err(|error| wrap("EncWis sender new", error))?;
        let receiver = Tenc::new(key, None).map_err(|error| wrap("EncWis receiver new", error))?;
        let mut ciphertext = PLAINTEXT.to_vec();
        let mut tag = vec![0u8; tag_len];
        sender
            .encrypt(HEADER, &mut ciphertext, &mut tag, &0, nonce)
            .map_err(|error| wrap("EncWis encrypt", error))?;
        if ciphertext == PLAINTEXT {
            return Err(fail("EncWis: encryption did not change the payload"));
        }
        let mut decrypted = ciphertext.clone();
        let mut received_tag = tag.clone();
        let status = receiver
            .decrypt(HEADER, &mut decrypted, &mut received_tag, &0, nonce)
            .map_err(|error| wrap("EncWis decrypt", error))?;
        if !status.is_correctly() || decrypted != PLAINTEXT {
            return Err(fail("EncWis: valid ciphertext did not roundtrip"));
        }
        validate_encryption_tamper::<Tenc, TEnd>(key, HEADER, &ciphertext, &tag, nonce)
    }

    fn validate_encryption_tamper<Tenc, TEnd>(
        key: &[u8],
        header: &[u8],
        ciphertext: &[u8],
        tag: &[u8],
        nonce: Option<&[u8]>,
    ) -> Result<(), ValidationError>
    where
        Tenc: EncWis<TEnd>,
        TEnd: EndCryptStuctor,
    {
        let mut bad_h = header.to_vec();
        let _ = flip_first_byte(&mut bad_h);
        let mut bad_p = ciphertext.to_vec();
        let _ = flip_first_byte(&mut bad_p);
        let mut bad_t = tag.to_vec();
        let _ = flip_first_byte(&mut bad_t);
        let mut bad_n = nonce.map(|value| value.to_vec());
        if let Some(value) = &mut bad_n {
            let _ = flip_first_byte(value);
        }
        reject_with_fresh_cipher::<Tenc, TEnd>(
            key,
            (&bad_h, ciphertext, tag),
            (0, nonce),
            "modified header",
        )?;
        reject_with_fresh_cipher::<Tenc, TEnd>(
            key,
            (header, &bad_p, tag),
            (0, nonce),
            "modified payload",
        )?;
        reject_with_fresh_cipher::<Tenc, TEnd>(
            key,
            (header, ciphertext, &bad_t),
            (0, nonce),
            "modified tag",
        )?;
        match nonce {
            Some(_) => reject_with_fresh_cipher::<Tenc, TEnd>(
                key,
                (header, ciphertext, tag),
                (0, bad_n.as_deref()),
                "modified nonce",
            )?,
            None => reject_with_fresh_cipher::<Tenc, TEnd>(
                key,
                (header, ciphertext, tag),
                (1, None),
                "modified counter",
            )?,
        }
        let mut wrong_key = key.to_vec();
        let _ = flip_first_byte(&mut wrong_key);
        if let Ok(wrong_cipher) = Tenc::new(&wrong_key, None) {
            reject_decrypt(
                &wrong_cipher,
                (header, ciphertext, tag),
                (0, nonce),
                "different key",
            )?;
        }
        Ok(())
    }

    fn reject_with_fresh_cipher<Tenc, TEnd>(
        key: &[u8],
        damaged: (&[u8], &[u8], &[u8]),
        nonce_counter: (u64, Option<&[u8]>),
        description: &str,
    ) -> Result<(), ValidationError>
    where
        Tenc: EncWis<TEnd>,
        TEnd: EndCryptStuctor,
    {
        let cipher = Tenc::new(key, None)
            .map_err(|error| wrap(&format!("EncWis receiver new for {description}"), error))?;
        reject_decrypt(&cipher, damaged, nonce_counter, description)
    }

    fn reject_decrypt<Tenc, TEnd>(
        cipher: &Tenc,
        (header, payload, tag): (&[u8], &[u8], &[u8]),
        (counter, nonce): (u64, Option<&[u8]>),
        description: &str,
    ) -> Result<(), ValidationError>
    where
        Tenc: EncWis<TEnd>,
        TEnd: EndCryptStuctor,
    {
        let mut damaged_payload = payload.to_vec();
        let mut damaged_tag = tag.to_vec();
        let status = cipher
            .decrypt(
                header,
                &mut damaged_payload,
                &mut damaged_tag,
                &counter,
                nonce,
            )
            .map_err(|error| wrap(&format!("EncWis decrypt with {description}"), error))?;
        if status != StatusDecrypt::PackageDamaged {
            return Err(fail(format!("EncWis: decrypt accepted {description}")));
        }
        Ok(())
    }

    /// Validates a user handshake state machine and key exchange with independent seeds.
    /// # Errors
    /// Returns an error for contract/security failure or after 100,000 steps.
    pub fn validate_handshake<Thm, TEnd>() -> Result<(), ValidationError>
    where
        Thm: HandMaker<TEnd> + Clone,
        TEnd: EndCryptStuctor + Clone,
    {
        for seed_len in [0usize, 17, 80] {
            let initiator_seed = vec![0x31u8; seed_len];
            let passive_seed = vec![0x92u8; seed_len];
            let mut initiator = Thm::new(MyRole::Initiator, &initiator_seed)
                .map_err(|error| wrap("HandMaker initiator new", error))?;
            let mut passive = Thm::new(MyRole::Passive, &passive_seed)
                .map_err(|error| wrap("HandMaker passive new", error))?;
            let final_key = run_handshake(&mut initiator, &mut passive)?;
            let default_key = TEnd::new().get_symmetric_key_byte_vec();
            if final_key.is_empty() {
                return Err(fail("HandMaker: final session key is empty"));
            }
            if final_key.as_ref() == default_key.as_ref() {
                return Err(fail("HandMaker: key equals default key"));
            }
        }
        Ok(())
    }

    fn validate_first_handshake_step<TEnd: EndCryptStuctor + Clone>(
        initiator_step: &Option<AtomHandFile<TEnd>>,
        passive_step: &Option<AtomHandFile<TEnd>>,
    ) -> Result<(), ValidationError> {
        match (initiator_step, passive_step) {
            (
                Some(AtomHandFile::InitiatorFileSize(initiator_len)),
                Some(AtomHandFile::InitiatorFileSize(passive_len)),
            ) if initiator_len == passive_len && *initiator_len != 0 => Ok(()),
            _ => Err(fail(
                "HandMaker: first step must be InitiatorFileSize with equal non-zero sizes",
            )),
        }
    }

    fn run_handshake<Thm, TEnd>(
        initiator: &mut Thm,
        passive: &mut Thm,
    ) -> Result<Box<[u8]>, ValidationError>
    where
        Thm: HandMaker<TEnd> + Clone,
        TEnd: EndCryptStuctor + Clone,
    {
        let mut steps = 0usize;
        loop {
            if steps >= 100_000 {
                return Err(fail("HandMaker: handshake exceeded 100000 steps"));
            }
            let is_first_step = steps == 0;
            steps = steps
                .checked_add(1)
                .ok_or_else(|| fail("HandMaker: step counter overflow"))?;
            let initiator_step = initiator.next();
            let passive_step = passive.next();
            if is_first_step {
                validate_first_handshake_step(&initiator_step, &passive_step)?;
            }
            match (initiator_step, passive_step) {
                (None, None) => {
                    return Err(fail("HandMaker: ended without EndOfHandMake"));
                },
                (None, Some(_)) | (Some(_), None) => {
                    return Err(fail("HandMaker: sides ended at different steps"));
                },
                (
                    Some(AtomHandFile::EndOfHandMake(initiator_key)),
                    Some(AtomHandFile::EndOfHandMake(passive_key)),
                ) => {
                    let initiator_bytes = initiator_key.get_symmetric_key_byte_vec();
                    let passive_bytes = passive_key.get_symmetric_key_byte_vec();
                    if initiator_bytes.as_ref() != passive_bytes.as_ref() {
                        return Err(fail("HandMaker: final session keys differ"));
                    }
                    for _ in 0..3 {
                        if initiator.next().is_some() || passive.next().is_some() {
                            return Err(fail("HandMaker: steps after EndOfHandMake"));
                        }
                    }
                    return Ok(initiator_bytes);
                },
                (
                    Some(AtomHandFile::InitiatorFileSize(initiator_len)),
                    Some(AtomHandFile::InitiatorFileSize(passive_len)),
                ) => {
                    if initiator_len != passive_len || initiator_len == 0 {
                        return Err(fail("HandMaker: initiator file sizes differ or are zero"));
                    }
                    validate_handshake_step(initiator, passive, true, initiator_len)?;
                },
                (
                    Some(AtomHandFile::PassiveFileSize(initiator_len)),
                    Some(AtomHandFile::PassiveFileSize(passive_len)),
                ) => {
                    if initiator_len != passive_len || initiator_len == 0 {
                        return Err(fail("HandMaker: passive file sizes differ or are zero"));
                    }
                    validate_handshake_step(initiator, passive, false, initiator_len)?;
                },
                _ => return Err(fail("HandMaker: sides disagree on step kind")),
            }
        }
    }

    fn matches_size_step<T: EndCryptStuctor + Clone>(
        step: &Option<AtomHandFile<T>>,
        initiator_owns: bool,
        expected_len: usize,
    ) -> bool {
        match step {
            Some(AtomHandFile::InitiatorFileSize(len)) => initiator_owns && *len == expected_len,
            Some(AtomHandFile::PassiveFileSize(len)) => !initiator_owns && *len == expected_len,
            _ => false,
        }
    }

    fn validate_handshake_step<Thm, TEnd>(
        initiator: &mut Thm,
        passive: &mut Thm,
        initiator_owns: bool,
        expected_len: usize,
    ) -> Result<(), ValidationError>
    where
        Thm: HandMaker<TEnd> + Clone,
        TEnd: EndCryptStuctor + Clone,
    {
        let initiator_peek = initiator.next();
        let passive_peek = passive.next();
        if !matches_size_step(&initiator_peek, initiator_owns, expected_len)
            || !matches_size_step(&passive_peek, initiator_owns, expected_len)
        {
            return Err(fail("HandMaker: next() advanced state or changed its size"));
        }
        let mut wrong_sender = if initiator_owns {
            passive.clone()
        } else {
            initiator.clone()
        };
        if wrong_sender.send().is_ok() {
            return Err(fail("HandMaker: wrong side sent on a size step"));
        }
        let file = if initiator_owns {
            initiator.send()
        } else {
            passive.send()
        }
        .map_err(|error| wrap("HandMaker send", error))?;
        let bytes: &[u8] = file.as_ref();
        if bytes.len() != expected_len {
            return Err(fail(format!(
                "HandMaker: send returned {} bytes but declared {expected_len}",
                bytes.len()
            )));
        }
        let short_len = bytes
            .len()
            .checked_sub(1)
            .ok_or_else(|| fail("HandMaker: empty handshake file"))?;
        let short = bytes
            .get(..short_len)
            .ok_or_else(|| fail("HandMaker: truncated slice failed"))?;
        let mut truncated_peer = if initiator_owns {
            passive.clone()
        } else {
            initiator.clone()
        };
        if truncated_peer.recv(short).is_ok() {
            return Err(fail("HandMaker: truncated file was accepted"));
        }
        let mut flipped = bytes.to_vec();
        let mut flipped_peer = if initiator_owns {
            passive.clone()
        } else {
            initiator.clone()
        };
        if !flip_first_byte(&mut flipped) || flipped_peer.recv(&flipped).is_ok() {
            return Err(fail("HandMaker: modified or empty file was accepted"));
        }
        let receiver = if initiator_owns { passive } else { initiator };
        receiver
            .recv(bytes)
            .map_err(|error| wrap("HandMaker valid recv", error))?;
        let mut replay_peer = receiver.clone();
        if replay_peer.recv(bytes).is_ok() {
            return Err(fail("HandMaker: replayed file was accepted"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod api_layer_tests {
    use super::validation::{
        validate_crcser, validate_end_crypt_stuctor, validate_handshake, validate_noncer,
        validate_randomer,
    };
    use crate::t1dumb_srct::{DumpCrcser, DumpEndCrypt, DumpHandMaker, DumpNonser, DumpRandomer};

    #[test]
    fn validation_helpers_accept_deterministic_test_doubles() {
        validate_end_crypt_stuctor::<DumpEndCrypt>(b"validation-key").expect("key container");
        validate_noncer::<DumpNonser>(b"nonce-seed", 12).expect("nonce generator");
        validate_crcser::<DumpCrcser>(b"crc-seed", 8).expect("checksum generator");
        validate_randomer::<DumpRandomer>(b"random-seed").expect("random generator");
    }

    #[test]
    fn handshake_validator_rejects_insecure_test_double() {
        assert!(validate_handshake::<DumpHandMaker<DumpEndCrypt>, DumpEndCrypt>().is_err());
    }
}

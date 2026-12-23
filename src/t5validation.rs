//! Mandatory, one-time validation proof for user-provided algorithms.
//!
//! [`ValidatedAlgorithms`] binds the contract self-tests in [`crate::validation`] to
//! the exact connection configuration, seed material, bootstrap key, and algorithm
//! implementation types. Construction of a connection takes this value, making a
//! successful validation mandatory without repeating expensive self-tests per
//! connection.

use crate::t0pology::PackTopology;
use crate::t4param::WsConnectParam;
use crate::t5conn_new::Seeds;
use crate::validation::{
    ValidationError, validate_crcser, validate_encryption, validate_end_crypt_stuctor,
    validate_handshake,
};
use crate::w1types::{Crcser, EncWis, EndCryptStuctor, HandMaker, PackScheme};
use std::marker::PhantomData;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EncryptionVariant {
    tag_len: usize,
    has_nonce: bool,
}

/// Proof that the algorithm contracts were validated for one configuration.
///
/// The value stores references to the validated configuration, key, and seeds, and
/// uses its generic parameters to bind the implementation types. Its fields are private
/// and the only production constructor is [`ValidatedAlgorithms::validate`].
pub struct ValidatedAlgorithms<'a, Thm, Tcrc, Tenc, End>
where
    Thm: HandMaker<End> + Clone,
    Tcrc: Crcser,
    Tenc: EncWis<End>,
    End: EndCryptStuctor + Clone,
{
    connect_param: &'a WsConnectParam,
    default_enc_key: &'a [u8],
    seeds: &'a Seeds,
    _marker: PhantomData<fn() -> (Thm, Tcrc, Tenc, End)>,
}

impl<'a, Thm, Tcrc, Tenc, End> ValidatedAlgorithms<'a, Thm, Tcrc, Tenc, End>
where
    Thm: HandMaker<End> + Clone,
    Tcrc: Crcser,
    Tenc: EncWis<End>,
    End: EndCryptStuctor + Clone,
{
    /// Runs all applicable contract checks once and returns a proof token.
    ///
    /// Checks `HandMaker`, every CRC length present in the scheme, every encryption
    /// variant present in the scheme, and the `EndCryptStuctor` key container. Checks
    /// that do not apply to the scheme are skipped; missing seeds for checks that do
    /// apply are reported as errors.
    ///
    /// Passing these self-tests checks documented contracts and common failures but
    /// does not prove cryptographic strength.
    ///
    /// # Errors
    /// Returns a [`ValidationError`] when any applicable contract check fails or a
    /// required seed (CRC or nonce) is missing.
    pub fn validate(
        connect_param: &'a WsConnectParam,
        default_enc_key: &'a [u8],
        seeds: &'a Seeds,
    ) -> Result<Self, ValidationError> {
        let topologies = collect_topologies(connect_param.sheme());
        validate_handshake::<Thm, End>()?;
        validate_crc_algorithms::<Tcrc>(&topologies, seeds)?;
        validate_encryption_algorithms::<Tenc, End>(&topologies, default_enc_key, seeds)?;
        validate_end_crypt_stuctor::<End>(default_enc_key)?;
        Ok(Self {
            connect_param,
            default_enc_key,
            seeds,
            _marker: PhantomData,
        })
    }

    pub(crate) fn connect_param(&self) -> &WsConnectParam {
        self.connect_param
    }

    pub(crate) fn default_enc_key(&self) -> &[u8] {
        self.default_enc_key
    }

    pub(crate) fn seeds(&self) -> &Seeds {
        self.seeds
    }

    /// Builds a token without running validation; available only in test builds.
    #[cfg(test)]
    pub(crate) fn for_tests(
        connect_param: &'a WsConnectParam,
        default_enc_key: &'a [u8],
        seeds: &'a Seeds,
    ) -> Self {
        Self {
            connect_param,
            default_enc_key,
            seeds,
            _marker: PhantomData,
        }
    }
}

/// Test-only helper for protocol tests that use intentionally insecure fixtures.
#[cfg(test)]
pub(crate) fn validated_for_tests<'a, Thm, Tcrc, Tenc, End>(
    connect_param: &'a WsConnectParam,
    default_enc_key: &'a [u8],
    seeds: &'a Seeds,
) -> ValidatedAlgorithms<'a, Thm, Tcrc, Tenc, End>
where
    Thm: HandMaker<End> + Clone,
    Tcrc: Crcser,
    Tenc: EncWis<End>,
    End: EndCryptStuctor + Clone,
{
    ValidatedAlgorithms::for_tests(connect_param, default_enc_key, seeds)
}

fn collect_topologies(scheme: &PackScheme) -> Vec<&PackTopology> {
    let mut topologies = Vec::new();
    match scheme {
        PackScheme::OnePack(topology) => topologies.push(topology),
        PackScheme::GroupPack(group) => {
            for slot in group.topologs.iter() {
                if let Some((topology, _)) = slot.as_ref() {
                    topologies.push(topology);
                }
            }
        },
    }
    topologies
}

fn collect_crc_lengths(topologies: &[&PackTopology]) -> Vec<usize> {
    let mut lengths = Vec::new();
    for topology in topologies {
        if let Some((_, _, length)) = topology.head_crc_slice()
            && !lengths.contains(&length)
        {
            lengths.push(length);
        }
    }
    lengths
}

fn collect_encryption_variants(topologies: &[&PackTopology]) -> Vec<EncryptionVariant> {
    let mut variants = Vec::new();
    for topology in topologies {
        let variant = EncryptionVariant {
            tag_len: topology.tag_len(),
            has_nonce: topology.nonce_slice().is_some(),
        };
        if !variants.contains(&variant) {
            variants.push(variant);
        }
    }
    variants
}

fn validate_crc_algorithms<Tcrc>(
    topologies: &[&PackTopology],
    seeds: &Seeds,
) -> Result<(), ValidationError>
where
    Tcrc: Crcser,
{
    let lengths = collect_crc_lengths(topologies);
    if lengths.is_empty() {
        return Ok(());
    }
    let seed = seeds.crc.as_deref().ok_or_else(|| {
        ValidationError(
            "ValidatedAlgorithms: seeds.crc is required because the scheme has HeadCRC".to_string(),
        )
    })?;
    for length in lengths {
        validate_crcser::<Tcrc>(seed, length)?;
    }
    Ok(())
}

fn validate_encryption_algorithms<Tenc, End>(
    topologies: &[&PackTopology],
    default_enc_key: &[u8],
    seeds: &Seeds,
) -> Result<(), ValidationError>
where
    Tenc: EncWis<End>,
    End: EndCryptStuctor,
{
    let variants = collect_encryption_variants(topologies);
    for variant in variants {
        let nonce = if variant.has_nonce {
            Some(seeds.nonce.as_deref().ok_or_else(|| {
                ValidationError(
                    "ValidatedAlgorithms: seeds.nonce is required because the scheme has a nonce field"
                        .to_string(),
                )
            })?)
        } else {
            None
        };
        validate_encryption::<Tenc, End>(default_enc_key, variant.tag_len, nonce)?;
    }
    Ok(())
}

//! Signing custody boundary. This API deliberately has no private-key export operation.
pub mod artifact_signing;
pub mod attestation;
pub mod audit;
pub mod certificates;
pub mod cms;
pub mod csc_mock;
pub mod pkcs11;
pub mod private_ca;
pub mod rotating;
pub mod software;
pub mod timestamp;
pub use brigalow_core::keys::{Algorithm, DigestAlgorithm, Key};
use brigalow_core::Purpose;
use der::{
    asn1::{Any, OctetString},
    Encode, Sequence,
};
use spki::AlgorithmIdentifierOwned;
use uuid::Uuid;
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("key backend operation failed")]
    Backend,
    #[error("key not found or disabled")]
    Unavailable,
    #[error("algorithm or digest not allowed")]
    Algorithm,
    #[error("software keys are restricted to lab mode and test purpose")]
    LabOnly,
    #[error("invalid certificate or CSR")]
    Certificate,
}
pub type Result<T> = std::result::Result<T, Error>;
pub trait KeyBackend: Send + Sync {
    /// Readiness is explicit for production backends; no signature or key mutation.
    fn healthy(&self) -> bool {
        false
    }

    /// Explicit pre-provisioned remote reference, scoped by operator configuration.
    fn remote_key(&self, _id: Uuid, _org: Uuid, _project: Uuid) -> Result<Key> {
        Err(Error::Unavailable)
    }
    fn generate(&self, algorithm: Algorithm, purpose: Purpose) -> Result<Key>;
    fn public_key(&self, key: &Key) -> Result<Vec<u8>>;
    fn sign_digest(&self, key: &Key, algorithm: DigestAlgorithm, digest: &[u8]) -> Result<Vec<u8>>;
    /// Message signing for PKCS#10 and other ASN.1 protocols. Ed25519 must override this.
    fn sign_message(&self, key: &Key, message: &[u8]) -> Result<Vec<u8>> {
        use sha2::Digest;
        if key.algorithm == Algorithm::Ed25519 {
            return Err(Error::Algorithm);
        }
        self.sign_digest(key, DigestAlgorithm::Sha256, &sha2::Sha256::digest(message))
    }
    fn disable(&self, key: &Key) -> Result<()>;
    fn is_lab(&self) -> bool;
    /// True for backends whose key and certificate rotate, so no public key can be pinned.
    /// PKCS#11, software and CSC mock backends keep the pinned-public-key contract (false).
    fn rotates(&self) -> bool {
        false
    }
    /// Operator-pinned identity every rotating result must prove.
    fn rotating(&self, _key: &Key) -> Result<rotating::Expectation> {
        Err(Error::Unavailable)
    }
    /// One untrusted remote attempt for a rotating key. Callers must use [`rotating::sign`],
    /// which validates the returned chain and signature before anything is output.
    /// `accepted` is called with the remote operation ID as soon as the service accepts the
    /// request, before polling, so the caller can record it durably even if this attempt is
    /// later abandoned. If it returns an error the attempt stops without polling.
    fn sign_rotating(
        &self,
        _key: &Key,
        _digest: &[u8],
        _accepted: &dyn Fn(&str) -> Result<()>,
    ) -> rotating::Attempt {
        rotating::Attempt::failed(None, Error::Unavailable)
    }
}
/// Parse an operator-supplied dotted OID, accepting only its canonical spelling.
///
/// The `const-oid` parser used by `der` 0.7 does unchecked `u32` arithmetic: an arc above
/// `u32::MAX` panics in debug builds and silently wraps in release builds, so a certificate
/// would carry a different OID than the one configured. Every arc is therefore bounds-checked
/// here first, and leading zeros (two spellings of one OID) are refused.
pub fn canonical_oid(text: &str) -> Result<der::asn1::ObjectIdentifier> {
    if text.is_empty() || text.len() > 128 {
        return Err(Error::Certificate);
    }
    for arc in text.split('.') {
        let canonical = arc == "0" || (!arc.starts_with('0') && !arc.is_empty());
        if !canonical || !arc.bytes().all(|b| b.is_ascii_digit()) || arc.parse::<u32>().is_err() {
            return Err(Error::Certificate);
        }
    }
    let oid: der::asn1::ObjectIdentifier = text.parse().map_err(|_| Error::Certificate)?;
    if oid.to_string() != text {
        return Err(Error::Certificate);
    }
    Ok(oid)
}
pub fn check_digest(digest: &[u8]) -> Result<()> {
    if digest.len() != 32 {
        Err(Error::Algorithm)
    } else {
        Ok(())
    }
}
pub fn signature_algorithm(algorithm: Algorithm) -> AlgorithmIdentifierOwned {
    let (oid, parameters) = match algorithm {
        Algorithm::Rsa3072 => ("1.2.840.113549.1.1.11", Some(Any::null())),
        Algorithm::P256 => ("1.2.840.10045.4.3.2", None),
        Algorithm::Ed25519 => ("1.3.101.112", None),
    };
    AlgorithmIdentifierOwned {
        oid: oid.parse().expect("fixed OID"),
        parameters,
    }
}
// ASN.1 encoding only; PKCS#1 padding and signing are performed by the HSM.
#[derive(Sequence)]
struct DigestInfo {
    algorithm: AlgorithmIdentifierOwned,
    digest: OctetString,
}
pub(crate) fn digest_info(digest: &[u8]) -> Result<Vec<u8>> {
    check_digest(digest)?;
    DigestInfo {
        algorithm: AlgorithmIdentifierOwned {
            oid: "2.16.840.1.101.3.4.2.1".parse().unwrap(),
            parameters: Some(Any::null()),
        },
        digest: OctetString::new(digest).map_err(|_| Error::Algorithm)?,
    }
    .to_der()
    .map_err(|_| Error::Algorithm)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_oid_accepts_exact_spellings_only() {
        for good in [
            "1.3.6.1.4.1.32473.1",
            "1.3.6.1.4.1.311.97.1.0",
            "2.16.840.1.101.3.4.2.1",
        ] {
            assert_eq!(canonical_oid(good).unwrap().to_string(), good);
        }
        for bad in [
            "",
            ".",
            "1",
            "1..2",
            "1.3.6.",
            ".1.3.6",
            "1.3.6.1.4.1.032473.1",
            "1.3.6.1.4.1.32473.01",
            "1.3.6.1.4.1.+1",
            "1.3.6.1.4.1.-1",
            "1.3.6.1.4.1. 1",
            "1.3.6.1.4.1.x",
            // Would overflow const-oid's unchecked u32 arc arithmetic.
            "1.3.6.1.4.1.32473.4294967296",
            "1.3.6.1.4.1.32473.99999999999999999999999",
        ] {
            assert!(canonical_oid(bad).is_err(), "{bad:?} accepted");
        }
        assert!(canonical_oid(&format!("1.3.{}", "1.".repeat(70))).is_err());
    }

    #[test]
    fn private_ca_profile_refuses_overflowing_and_non_canonical_oids() {
        let profile = |oid: &str| private_ca::Profile {
            id: Uuid::from_u128(1),
            oid: oid.into(),
            subject: "CN=Test".into(),
        };
        assert!(profile("1.3.6.1.4.1.32473.1").validate().is_ok());
        for bad in [
            "1.3.6.1.4.1.32473.4294967296",
            "1.3.6.1.4.1.032473.1",
            "1.3.6.1.4.1.32473.01",
        ] {
            assert!(profile(bad).validate().is_err(), "{bad:?} accepted");
        }
    }
}

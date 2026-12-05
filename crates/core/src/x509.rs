//! Offline X.509 certificate-chain verification for EK certificates.
//!
//! Trust model: the caller supplies a set of CA certificates (e.g. a
//! directory prepared outside the offline site). Self-signed certificates in
//! that set are the trust anchors; the others are intermediates. Nothing is
//! fetched and no CA is built in, so the operator decides what is trusted.
//!
//! Supported signatures: RSA PKCS#1 v1.5 with SHA-256/384/512, ECDSA with
//! SHA-256/384 on P-256 / P-384.

use crate::tpm::{der, der_name, der_seq, der_time};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};

const OID_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
/// sha1WithRSAEncryption: accepted (older TPM CAs) but always reported as a
/// warning by [`verify_chain`].
const OID_RSA_SHA1: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05];
const OID_RSA_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
const OID_RSA_SHA384: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C];
const OID_RSA_SHA512: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D];
const OID_RSA_PSS: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A];
const OID_EC: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
const OID_ECDSA_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
const OID_ECDSA_SHA384: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03];
const OID_ECDSA_SHA512: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04];
const OID_P256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22];
const OID_P521: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x23];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];

/// The parts of a certificate needed for chain building.
pub struct Cert<'a> {
    pub der: &'a [u8],
    tbs: &'a [u8],
    sig_alg: &'a [u8],
    signature: &'a [u8],
    issuer_raw: &'a [u8],
    subject_raw: &'a [u8],
    key_alg: &'a [u8],
    key_param: Option<&'a [u8]>,
    key: &'a [u8],
    pub subject: String,
    pub issuer: String,
    pub not_before: Option<String>,
    pub not_after: Option<String>,
    /// basicConstraints cA (None when the extension is absent).
    pub is_ca: Option<bool>,
}

pub fn parse(bytes: &[u8]) -> Option<Cert<'_>> {
    let cert = der(bytes)?;
    if cert.tag != 0x30 {
        return None;
    }
    let der_bytes = &bytes[..cert.len];
    let parts = der_seq(cert.content);
    let tbs_tlv = parts.first()?;
    let tbs = &cert.content[..tbs_tlv.len];
    let sig_alg = der_seq(parts.get(1)?.content).first()?.content;
    let sigbits = parts.get(2)?;
    if sigbits.tag != 0x03 || sigbits.content.first() != Some(&0) {
        return None;
    }
    let f = der_seq(tbs_tlv.content);
    let i = if f.first()?.tag == 0xA0 { 1 } else { 0 };
    let issuer = f.get(i + 2)?;
    let validity = der_seq(f.get(i + 3)?.content);
    let subject = f.get(i + 4)?;
    let spki = der_seq(f.get(i + 5)?.content);
    let alg = der_seq(spki.first()?.content);
    let keybits = spki.get(1)?;
    if keybits.tag != 0x03 || keybits.content.first() != Some(&0) {
        return None;
    }
    let mut is_ca = None;
    if let Some(ext) = f.iter().find(|t| t.tag == 0xA3) {
        for e in der_seq(der(ext.content)?.content) {
            let ep = der_seq(e.content);
            if ep.first().map(|o| o.content) == Some(OID_BASIC_CONSTRAINTS) {
                let val = ep.last()?; // OCTET STRING
                let bc = der_seq(der(val.content)?.content);
                is_ca = Some(matches!(bc.first(), Some(t) if t.tag == 0x01 && t.content.first().map(|&b| b != 0) == Some(true)));
            }
        }
    }
    Some(Cert {
        der: der_bytes,
        tbs,
        sig_alg,
        signature: &sigbits.content[1..],
        issuer_raw: issuer.content,
        subject_raw: subject.content,
        key_alg: alg.first()?.content,
        key_param: alg.get(1).filter(|t| t.tag == 0x06).map(|t| t.content),
        key: &keybits.content[1..],
        subject: der_name(subject.content),
        issuer: der_name(issuer.content),
        not_before: validity.first().and_then(der_time),
        not_after: validity.get(1).and_then(der_time),
        is_ca,
    })
}

impl Cert<'_> {
    pub fn is_self_issued(&self) -> bool {
        self.issuer_raw == self.subject_raw
    }
}

/// Verify that `child` is signed by the key of `issuer`.
pub fn verify_signature(child: &Cert<'_>, issuer: &Cert<'_>) -> Result<(), String> {
    let alg = child.sig_alg;
    let hash: Vec<u8> = if alg == OID_RSA_SHA256 || alg == OID_ECDSA_SHA256 {
        Sha256::digest(child.tbs).to_vec()
    } else if alg == OID_RSA_SHA384 || alg == OID_ECDSA_SHA384 {
        Sha384::digest(child.tbs).to_vec()
    } else if alg == OID_RSA_SHA512 || alg == OID_ECDSA_SHA512 {
        Sha512::digest(child.tbs).to_vec()
    } else if alg == OID_RSA_SHA1 {
        Sha1::digest(child.tbs).to_vec()
    } else if alg == OID_RSA_PSS {
        return Err("RSASSA-PSS signatures are not supported yet".into());
    } else {
        return Err(format!("unsupported signature algorithm {}", crate::normalize::hex(alg)));
    };
    let is_rsa_sig = alg == OID_RSA_SHA256 || alg == OID_RSA_SHA384 || alg == OID_RSA_SHA512 || alg == OID_RSA_SHA1;
    if is_rsa_sig {
        if issuer.key_alg != OID_RSA {
            return Err("RSA signature but the issuer key is not RSA".into());
        }
        use rsa::{BigUint, Pkcs1v15Sign, RsaPublicKey};
        let seq = der(issuer.key).ok_or("malformed RSA public key")?;
        let ints = der_seq(seq.content);
        let (n, e) = match (ints.first(), ints.get(1)) {
            (Some(n), Some(e)) => (n.content, e.content),
            _ => return Err("malformed RSA public key".into()),
        };
        let key = RsaPublicKey::new(BigUint::from_bytes_be(n), BigUint::from_bytes_be(e))
            .map_err(|e| format!("issuer RSA key rejected: {e}"))?;
        let scheme = if alg == OID_RSA_SHA256 {
            Pkcs1v15Sign::new::<Sha256>()
        } else if alg == OID_RSA_SHA384 {
            Pkcs1v15Sign::new::<Sha384>()
        } else if alg == OID_RSA_SHA512 {
            Pkcs1v15Sign::new::<Sha512>()
        } else {
            Pkcs1v15Sign::new::<Sha1>()
        };
        return key.verify(scheme, &hash, child.signature).map_err(|_| "RSA signature does not verify".into());
    }
    if issuer.key_alg != OID_EC {
        return Err("ECDSA signature but the issuer key is not EC".into());
    }
    match issuer.key_param {
        Some(OID_P256) => {
            use p256::ecdsa::signature::hazmat::PrehashVerifier;
            use p256::ecdsa::{Signature, VerifyingKey};
            let vk = VerifyingKey::from_sec1_bytes(issuer.key).map_err(|_| "malformed P-256 key")?;
            let sig = Signature::from_der(child.signature).map_err(|_| "malformed ECDSA signature")?;
            vk.verify_prehash(&hash, &sig).map_err(|_| "ECDSA signature does not verify".into())
        }
        Some(OID_P384) => {
            use p384::ecdsa::signature::hazmat::PrehashVerifier;
            use p384::ecdsa::{Signature, VerifyingKey};
            let vk = VerifyingKey::from_sec1_bytes(issuer.key).map_err(|_| "malformed P-384 key")?;
            let sig = Signature::from_der(child.signature).map_err(|_| "malformed ECDSA signature")?;
            vk.verify_prehash(&hash, &sig).map_err(|_| "ECDSA signature does not verify".into())
        }
        Some(OID_P521) => {
            use p521::ecdsa::signature::hazmat::PrehashVerifier;
            use p521::ecdsa::{Signature, VerifyingKey};
            let vk = VerifyingKey::from_sec1_bytes(issuer.key).map_err(|_| "malformed P-521 key")?;
            let sig = Signature::from_der(child.signature).map_err(|_| "malformed ECDSA signature")?;
            vk.verify_prehash(&hash, &sig).map_err(|_| "ECDSA signature does not verify".into())
        }
        _ => Err("unsupported EC curve".into()),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainStatus {
    /// Every signature verifies up to a self-signed anchor in the CA set.
    Trusted,
    /// The chain cannot be completed: an issuer is missing from the CA set.
    Incomplete,
    /// A signature, CA flag or certificate is invalid.
    Invalid,
}

impl ChainStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            ChainStatus::Trusted => "trusted",
            ChainStatus::Incomplete => "incomplete",
            ChainStatus::Invalid => "invalid",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainReport {
    pub status: ChainStatus,
    /// Subjects from the leaf to the last certificate reached.
    pub path: Vec<String>,
    pub detail: String,
    /// Validity-period findings at the evaluation time (not fatal: the
    /// policy on expired EK / CA certificates is left to the caller).
    pub warnings: Vec<String>,
}

fn check_time(c: &Cert<'_>, at: Option<&str>, warnings: &mut Vec<String>) {
    let Some(at) = at else { return };
    // Both sides are "YYYY-MM-DDTHH:MM:SSZ", so string order is time order.
    let at = at.get(..19).unwrap_or(at);
    if let Some(nb) = &c.not_before {
        if at < nb.get(..19).unwrap_or(nb) {
            warnings.push(format!("'{}' not yet valid at {at}Z (notBefore {nb})", c.subject));
        }
    }
    if let Some(na) = &c.not_after {
        if at > na.get(..19).unwrap_or(na) {
            warnings.push(format!("'{}' expired at {at}Z (notAfter {na})", c.subject));
        }
    }
}

/// Build and verify the chain of `leaf` using the CA certificates in `store`.
/// `at` (RFC 3339) is the time to check validity periods against.
pub fn verify_chain(leaf: &[u8], store: &[Vec<u8>], at: Option<&str>) -> ChainReport {
    let mut warnings = Vec::new();
    let Some(leaf) = parse(leaf) else {
        return ChainReport { status: ChainStatus::Invalid, path: Vec::new(), detail: "leaf is not a parsable certificate".into(), warnings };
    };
    let cas: Vec<Cert<'_>> = store.iter().filter_map(|b| parse(b)).collect();
    if cas.len() < store.len() {
        warnings.push(format!("{} CA file(s) could not be parsed and were ignored", store.len() - cas.len()));
    }
    let mut path = Vec::from([leaf.subject.clone()]);
    if path[0].is_empty() {
        path[0] = String::from("(empty subject: EK certificate)");
    }
    check_time(&leaf, at, &mut warnings);
    let mut current = &leaf;
    let mut used: Vec<usize> = Vec::new();
    for _ in 0..8 {
        let candidates: Vec<usize> = (0..cas.len())
            .filter(|&k| cas[k].subject_raw == current.issuer_raw && !used.contains(&k))
            .collect();
        if candidates.is_empty() {
            return ChainReport {
                status: ChainStatus::Incomplete,
                path,
                detail: format!("issuer '{}' is not in the CA set", current.issuer),
                warnings,
            };
        }
        let mut last_err = String::new();
        let mut found = None;
        for k in candidates {
            match verify_signature(current, &cas[k]) {
                Ok(()) => {
                    found = Some(k);
                    break;
                }
                Err(e) => last_err = e,
            }
        }
        let Some(k) = found else {
            let detail = format!("signature of '{}' by '{}': {last_err}", path.last().unwrap(), current.issuer);
            return ChainReport { status: ChainStatus::Invalid, path, detail, warnings };
        };
        if current.sig_alg == OID_RSA_SHA1 {
            warnings.push(format!(
                "'{}' is signed with SHA-1 (sha1WithRSAEncryption): accepted, but SHA-1 is no longer collision resistant",
                path.last().unwrap()
            ));
        }
        let ca = &cas[k];
        used.push(k);
        path.push(ca.subject.clone());
        check_time(ca, at, &mut warnings);
        if ca.is_ca == Some(false) || (ca.is_ca.is_none() && !ca.is_self_issued()) {
            return ChainReport {
                status: ChainStatus::Invalid,
                path,
                detail: format!("'{}' is not a CA certificate (basicConstraints)", ca.subject),
                warnings,
            };
        }
        if ca.is_self_issued() {
            return match verify_signature(ca, ca) {
                Ok(()) => ChainReport { status: ChainStatus::Trusted, path, detail: format!("anchored at '{}'", ca.subject), warnings },
                Err(e) => ChainReport { status: ChainStatus::Invalid, path, detail: format!("root self-signature: {e}"), warnings },
            };
        }
        current = ca;
    }
    ChainReport { status: ChainStatus::Invalid, path, detail: "chain too long".into(), warnings }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    // Public Infineon OPTIGA(TM) CA certificates (pki.infineon.com).
    const ROOT: &[u8] = include_bytes!("../testdata/OptigaRsaRootCA.crt");
    const INTER: &[u8] = include_bytes!("../testdata/OptigaRsaMfrCA042.crt");

    #[test]
    fn real_rsa_chain() {
        let inter = parse(INTER).unwrap();
        let root = parse(ROOT).unwrap();
        assert_eq!(inter.is_ca, Some(true));
        assert!(root.is_self_issued());
        assert!(verify_signature(&inter, &root).is_ok());
        assert!(verify_signature(&root, &root).is_ok());

        let r = verify_chain(INTER, &[ROOT.to_vec()], Some("2026-12-05T00:00:00Z"));
        assert_eq!(r.status, ChainStatus::Trusted, "{r:?}");
        assert_eq!(r.path.len(), 2);
        assert!(r.warnings.is_empty());

        // Expiry is reported as a warning, not a failure.
        let r = verify_chain(INTER, &[ROOT.to_vec()], Some("2099-01-01T00:00:00Z"));
        assert_eq!(r.status, ChainStatus::Trusted);
        assert!(!r.warnings.is_empty());
    }

    #[test]
    fn missing_or_tampered() {
        let r = verify_chain(INTER, &[], None);
        assert_eq!(r.status, ChainStatus::Incomplete);
        assert!(r.detail.contains("RSA Root CA"));

        let mut bad = INTER.to_vec();
        let n = bad.len();
        bad[n - 5] ^= 0x01; // inside the signature
        let r = verify_chain(&bad, &[ROOT.to_vec()], None);
        assert_eq!(r.status, ChainStatus::Invalid, "{r:?}");

        // The intermediate is not a trust anchor on its own.
        let r = verify_chain(INTER, &vec![INTER.to_vec()], None);
        assert_eq!(r.status, ChainStatus::Incomplete);
    }

    const ECC_ROOT: &[u8] = include_bytes!("../testdata/OptigaEccRootCA.crt");
    const ECC_INTER: &[u8] = include_bytes!("../testdata/OptigaEccMfrCA042.crt");

    /// ECDSA: the ECC CA 042 (P-256 key) is signed by the ECC Root CA
    /// (P-384 key) with ecdsa-with-SHA384. An EK certificate issued by CA 042
    /// (P-256, ecdsa-with-SHA256) was verified on real hardware with
    /// `hwpassport verify-cert` (not included: it identifies a device).
    #[test]
    fn real_ecdsa_chain() {
        let inter = parse(ECC_INTER).unwrap();
        let root = parse(ECC_ROOT).unwrap();
        assert_eq!(inter.is_ca, Some(true));
        assert!(root.is_self_issued());
        assert!(verify_signature(&inter, &root).is_ok());
        assert!(verify_signature(&root, &root).is_ok());
        let r = verify_chain(ECC_INTER, &[ECC_ROOT.to_vec()], Some("2026-12-06T00:00:00Z"));
        assert_eq!(r.status, ChainStatus::Trusted, "{r:?}");

        // RSA and ECC hierarchies side by side: each chain finds its own root.
        let store = vec![ROOT.to_vec(), INTER.to_vec(), ECC_ROOT.to_vec(), ECC_INTER.to_vec()];
        assert_eq!(verify_chain(ECC_INTER, &store, None).status, ChainStatus::Trusted);
        assert_eq!(verify_chain(INTER, &store, None).status, ChainStatus::Trusted);

        // Wrong hierarchy / tampered signature.
        assert_eq!(verify_chain(ECC_INTER, &[ROOT.to_vec()], None).status, ChainStatus::Incomplete);
        let mut bad = ECC_INTER.to_vec();
        let n = bad.len();
        bad[n - 5] ^= 0x01;
        assert_eq!(verify_chain(&bad, &[ECC_ROOT.to_vec()], None).status, ChainStatus::Invalid);
    }
}

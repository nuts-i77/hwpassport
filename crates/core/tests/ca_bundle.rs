//! Verify every certificate of a CA bundle (e.g. Microsoft's TrustedTpm.cab,
//! extracted) against the bundle itself, and tally the results.
//!
//!   HWP_CA_DIR=path\to\TrustedTpm cargo test -p hwpassport-core --test ca_bundle -- --ignored --nocapture
//!
//! Ignored by default: the bundle is not part of the repository.

use hwpassport_core::x509::{self, ChainStatus};
use std::collections::BTreeMap;
use std::path::Path;

fn load(dir: &Path, out: &mut Vec<(String, Vec<u8>)>) {
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            load(&p, out);
            continue;
        }
        let ext = p.extension().map(|x| x.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
        if matches!(ext.as_str(), "cer" | "crt" | "der") {
            let b = std::fs::read(&p).unwrap();
            let name = p.display().to_string();
            match pem_blocks(&b) {
                Some(blocks) => out.extend(blocks.into_iter().map(|d| (name.clone(), d))),
                None => out.push((name, b)),
            }
        }
    }
}

/// DER of every PEM CERTIFICATE block, or None if the file is not PEM.
fn pem_blocks(b: &[u8]) -> Option<Vec<Vec<u8>>> {
    let t = std::str::from_utf8(b).ok()?;
    if !t.contains("-----BEGIN CERTIFICATE-----") {
        return None;
    }
    let mut out = Vec::new();
    for part in t.split("-----BEGIN CERTIFICATE-----").skip(1) {
        let body = part.split("-----END CERTIFICATE-----").next()?;
        out.push(b64(body)?);
    }
    Some(out)
}

fn b64(s: &str) -> Option<Vec<u8>> {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes().filter(|c| !c.is_ascii_whitespace() && *c != b'=') {
        acc = acc << 6 | T.iter().position(|&x| x == c)? as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

#[test]
#[ignore]
fn every_certificate_of_the_bundle() {
    let Ok(dir) = std::env::var("HWP_CA_DIR") else {
        eprintln!("HWP_CA_DIR not set; skipped");
        return;
    };
    let mut certs = Vec::new();
    load(Path::new(&dir), &mut certs);
    let store: Vec<Vec<u8>> = certs.iter().map(|(_, b)| b.clone()).collect();
    let mut tally: BTreeMap<String, usize> = BTreeMap::new();
    let mut examples: BTreeMap<String, String> = BTreeMap::new();
    for (name, der) in &certs {
        let r = x509::verify_chain(der, &store, None);
        let key = match r.status {
            ChainStatus::Trusted => {
                if r.warnings.iter().any(|w| w.contains("SHA-1")) {
                    "trusted (with SHA-1 warning)".to_string()
                } else {
                    "trusted".to_string()
                }
            }
            ChainStatus::Incomplete => "incomplete".to_string(),
            ChainStatus::Invalid => {
                // Group by reason, without the certificate-specific names.
                let d = r.detail.rsplit(": ").next().unwrap_or(&r.detail).to_string();
                format!("invalid: {d}")
            }
        };
        examples.entry(key.clone()).or_insert_with(|| format!("{name}: {}", r.detail));
        *tally.entry(key).or_default() += 1;
    }
    eprintln!("{} certificates", certs.len());
    for (k, n) in &tally {
        eprintln!("{n:6}  {k}");
        eprintln!("        e.g. {}", examples[k]);
    }
}

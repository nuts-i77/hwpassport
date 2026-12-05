//! TPM 2.0: fixed properties, Endorsement Key public area and EK certificate.
//!
//! The OS layer only provides a byte transport (Windows TBS, Linux
//! `/dev/tpmrm0`, later UEFI `EFI_TCG2_PROTOCOL.SubmitCommand`). Every TPM
//! command is built and every response is parsed here, so all front-ends
//! issue exactly the same commands and interpret the bytes the same way.
//!
//! Only read-only, unauthenticated commands are used:
//! `GetCapability`, `ReadPublic`, `NV_ReadPublic` and `NV_Read` (with an
//! empty password session). Nothing is created, written or evicted.

use crate::model::{Attribute, Category, Component, Report, State, Value};
use crate::normalize::hex;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use sha2::{Digest, Sha256};

const ST_NO_SESSIONS: u16 = 0x8001;
const ST_SESSIONS: u16 = 0x8002;
const CC_NV_READ: u32 = 0x0000_014E;
const CC_NV_READ_PUBLIC: u32 = 0x0000_0169;
const CC_READ_PUBLIC: u32 = 0x0000_0173;
const CC_GET_CAPABILITY: u32 = 0x0000_017A;
const CAP_TPM_PROPERTIES: u32 = 6;
const PT_FIXED: u32 = 0x100;
const RS_PW: u32 = 0x4000_0009;
const RH_OWNER: u32 = 0x4000_0001;
const ALG_RSA: u16 = 0x0001;
const ALG_NULL: u16 = 0x0010;
const ALG_RSAES: u16 = 0x0015;
const ALG_ECDAA: u16 = 0x001A;
const ALG_ECC: u16 = 0x0023;

pub const PT_FAMILY_INDICATOR: u32 = 0x100;
pub const PT_LEVEL: u32 = 0x101;
pub const PT_REVISION: u32 = 0x102;
pub const PT_DAY_OF_YEAR: u32 = 0x103;
pub const PT_YEAR: u32 = 0x104;
pub const PT_MANUFACTURER: u32 = 0x105;
pub const PT_VENDOR_STRING_1: u32 = 0x106;
pub const PT_VENDOR_TPM_TYPE: u32 = 0x10A;
pub const PT_FIRMWARE_VERSION_1: u32 = 0x10B;
pub const PT_FIRMWARE_VERSION_2: u32 = 0x10C;
pub const PT_NV_BUFFER_MAX: u32 = 0x12C;

/// Well-known EK locations (TCG EK Credential Profile / Provisioning Guidance).
pub const EK_SLOTS: &[(&str, u32, u32)] = &[
    // (label, persistent EK handle, EK certificate NV index)
    ("rsa", 0x8101_0001, 0x01C0_0002),
    ("ecc", 0x8101_0002, 0x01C0_000A),
];

/// Byte transport to the TPM: send a command, return the full response.
pub type Transport<'a> = &'a mut dyn FnMut(&[u8]) -> Result<Vec<u8>, String>;

// ---------------------------------------------------------------------------
// Command builders
// ---------------------------------------------------------------------------

fn command(tag: u16, cc: u32, body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(10 + body.len());
    v.extend_from_slice(&tag.to_be_bytes());
    v.extend_from_slice(&((10 + body.len()) as u32).to_be_bytes());
    v.extend_from_slice(&cc.to_be_bytes());
    v.extend_from_slice(body);
    v
}

pub fn cmd_get_capability(cap: u32, property: u32, count: u32) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&cap.to_be_bytes());
    b.extend_from_slice(&property.to_be_bytes());
    b.extend_from_slice(&count.to_be_bytes());
    command(ST_NO_SESSIONS, CC_GET_CAPABILITY, &b)
}

pub fn cmd_read_public(handle: u32) -> Vec<u8> {
    command(ST_NO_SESSIONS, CC_READ_PUBLIC, &handle.to_be_bytes())
}

pub fn cmd_nv_read_public(index: u32) -> Vec<u8> {
    command(ST_NO_SESSIONS, CC_NV_READ_PUBLIC, &index.to_be_bytes())
}

/// `TPM2_NV_Read` with an empty-password session on `auth_handle`.
pub fn cmd_nv_read(auth_handle: u32, index: u32, size: u16, offset: u16) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&auth_handle.to_be_bytes());
    b.extend_from_slice(&index.to_be_bytes());
    b.extend_from_slice(&9u32.to_be_bytes()); // authorizationSize
    b.extend_from_slice(&RS_PW.to_be_bytes());
    b.extend_from_slice(&[0, 0]); // nonce
    b.push(0); // session attributes
    b.extend_from_slice(&[0, 0]); // hmac (empty password)
    b.extend_from_slice(&size.to_be_bytes());
    b.extend_from_slice(&offset.to_be_bytes());
    command(ST_SESSIONS, CC_NV_READ, &b)
}

// ---------------------------------------------------------------------------
// Response parsing
// ---------------------------------------------------------------------------

/// Result of one TPM command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RespError {
    /// The TPM returned a non-zero response code.
    Rc(u32),
    /// Transport failure or malformed response.
    Other(String),
}

impl RespError {
    /// TPM_RC_HANDLE (format 1): the object / NV index does not exist.
    pub fn is_missing_handle(&self) -> bool {
        matches!(self, RespError::Rc(rc) if rc & 0x80 != 0 && rc & 0x3F == 0x0B)
    }
    pub fn describe(&self) -> String {
        match self {
            RespError::Rc(rc) => format!("TPM response code {rc:#x}"),
            RespError::Other(s) => s.clone(),
        }
    }
}

/// Run a command and return the response parameter area.
pub fn exec(t: Transport<'_>, cmd: &[u8]) -> Result<Vec<u8>, RespError> {
    let r = t(cmd).map_err(RespError::Other)?;
    if r.len() < 10 {
        return Err(RespError::Other(format!("short response ({} bytes)", r.len())));
    }
    let tag = u16::from_be_bytes([r[0], r[1]]);
    let size = u32::from_be_bytes([r[2], r[3], r[4], r[5]]) as usize;
    let rc = u32::from_be_bytes([r[6], r[7], r[8], r[9]]);
    if rc != 0 {
        return Err(RespError::Rc(rc));
    }
    if size > r.len() || size < 10 {
        return Err(RespError::Other(format!("response size {size} vs {} received", r.len())));
    }
    let body = &r[10..size];
    if tag == ST_SESSIONS {
        // parameterSize precedes the parameters; the auth area follows them.
        let mut rd = Reader::new(body);
        let n = rd.u32().ok_or_else(|| RespError::Other("missing parameterSize".into()))? as usize;
        return rd.take(n).map(|p| p.to_vec()).ok_or_else(|| RespError::Other("truncated parameters".into()));
    }
    Ok(body.to_vec())
}

struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Reader { b, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.b.get(self.pos..self.pos.checked_add(n)?)?;
        self.pos += n;
        Some(s)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|s| s[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|s| u16::from_be_bytes([s[0], s[1]]))
    }
    fn u32(&mut self) -> Option<u32> {
        self.take(4).map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }
    fn tpm2b(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()? as usize;
        self.take(n)
    }
}

/// `(property, value)` pairs from a TPM_CAP_TPM_PROPERTIES response.
pub fn parse_properties(body: &[u8]) -> Option<(bool, Vec<(u32, u32)>)> {
    let mut r = Reader::new(body);
    let more = r.u8()? != 0;
    if r.u32()? != CAP_TPM_PROPERTIES {
        return None;
    }
    let n = r.u32()?;
    let mut v = Vec::new();
    for _ in 0..n {
        v.push((r.u32()?, r.u32()?));
    }
    Some((more, v))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyParams {
    Rsa { bits: u16, exponent: u32, modulus: Vec<u8> },
    Ecc { curve: u16, x: Vec<u8>, y: Vec<u8> },
    Other(u16),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicArea {
    /// Marshaled TPMT_PUBLIC.
    pub raw: Vec<u8>,
    /// TPM name (nameAlg || H(TPMT_PUBLIC)) as returned by the TPM.
    pub name: Vec<u8>,
    pub name_alg: u16,
    pub object_attributes: u32,
    pub key: KeyParams,
}

fn skip_scheme(r: &mut Reader<'_>, with_count: u16) -> Option<()> {
    let scheme = r.u16()?;
    if scheme != ALG_NULL && scheme != ALG_RSAES {
        r.u16()?; // hashAlg
        if scheme == with_count {
            r.u16()?; // ECDAA count
        }
    }
    Some(())
}

pub fn parse_tpmt_public(raw: &[u8]) -> Option<(u16, u32, KeyParams)> {
    let mut r = Reader::new(raw);
    let ty = r.u16()?;
    let name_alg = r.u16()?;
    let attrs = r.u32()?;
    r.tpm2b()?; // authPolicy
    let key = match ty {
        ALG_RSA | ALG_ECC => {
            // symmetric: TPMT_SYM_DEF_OBJECT
            if r.u16()? != ALG_NULL {
                r.u16()?; // keyBits
                r.u16()?; // mode
            }
            if ty == ALG_RSA {
                skip_scheme(&mut r, 0)?;
                let bits = r.u16()?;
                let exponent = r.u32()?;
                let modulus = r.tpm2b()?.to_vec();
                KeyParams::Rsa { bits, exponent, modulus }
            } else {
                skip_scheme(&mut r, ALG_ECDAA)?;
                let curve = r.u16()?;
                skip_scheme(&mut r, 0)?; // kdf
                let x = r.tpm2b()?.to_vec();
                let y = r.tpm2b()?.to_vec();
                KeyParams::Ecc { curve, x, y }
            }
        }
        other => KeyParams::Other(other),
    };
    Some((name_alg, attrs, key))
}

/// Parse a `TPM2_ReadPublic` response body.
pub fn parse_read_public(body: &[u8]) -> Option<PublicArea> {
    let mut r = Reader::new(body);
    let raw = r.tpm2b()?.to_vec();
    let name = r.tpm2b()?.to_vec();
    let (name_alg, object_attributes, key) = parse_tpmt_public(&raw)?;
    Some(PublicArea { raw, name, name_alg, object_attributes, key })
}

/// `(attributes, dataSize)` from a `TPM2_NV_ReadPublic` response body.
pub fn parse_nv_public(body: &[u8]) -> Option<(u32, u16)> {
    let mut r = Reader::new(body);
    let mut p = Reader::new(r.tpm2b()?);
    p.u32()?; // nvIndex
    p.u16()?; // nameAlg
    let attrs = p.u32()?;
    p.tpm2b()?; // authPolicy
    Some((attrs, p.u16()?))
}

// ---------------------------------------------------------------------------
// Probe (shared acquisition logic)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Probe<T> {
    Present(T),
    /// The TPM reports that the handle / index does not exist.
    Absent,
    /// Could not be read (error text).
    Error(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EkSlot {
    pub label: &'static str,
    pub handle: u32,
    pub public: Probe<PublicArea>,
    pub cert_index: u32,
    /// Raw NV contents (may include padding after the DER certificate).
    pub cert: Probe<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmData {
    pub properties: Result<Vec<(u32, u32)>, String>,
    pub slots: Vec<EkSlot>,
}

const TPMA_NV_OWNERREAD: u32 = 1 << 17;
const TPMA_NV_AUTHREAD: u32 = 1 << 18;

fn read_properties(t: Transport<'_>) -> Result<Vec<(u32, u32)>, String> {
    let mut out = Vec::new();
    let mut next = PT_FIXED;
    // Fixed properties are 0x100..0x1FF; loop while the TPM reports moreData.
    for _ in 0..8 {
        let body = exec(t, &cmd_get_capability(CAP_TPM_PROPERTIES, next, 64)).map_err(|e| e.describe())?;
        let (more, props) = parse_properties(&body).ok_or("malformed GetCapability response")?;
        let last = props.last().map(|p| p.0);
        out.extend(props.into_iter().filter(|p| p.0 < 0x200));
        match last {
            Some(l) if more && l < 0x1FF => next = l + 1,
            _ => break,
        }
    }
    Ok(out)
}

fn read_nv(t: Transport<'_>, index: u32, chunk: u16) -> Probe<Vec<u8>> {
    let (attrs, size) = match exec(t, &cmd_nv_read_public(index)) {
        Ok(b) => match parse_nv_public(&b) {
            Some(v) => v,
            None => return Probe::Error("malformed NV_ReadPublic response".into()),
        },
        Err(e) if e.is_missing_handle() => return Probe::Absent,
        Err(e) => return Probe::Error(format!("NV_ReadPublic: {}", e.describe())),
    };
    let auth = if attrs & TPMA_NV_AUTHREAD != 0 {
        index
    } else if attrs & TPMA_NV_OWNERREAD != 0 {
        RH_OWNER
    } else {
        return Probe::Error(format!("NV index not readable without platform auth (attributes {attrs:#010x})"));
    };
    let mut data = Vec::with_capacity(size as usize);
    while data.len() < size as usize {
        let off = data.len() as u16;
        let n = chunk.min(size - off);
        match exec(t, &cmd_nv_read(auth, index, n, off)) {
            Ok(b) => match Reader::new(&b).tpm2b() {
                Some(d) if !d.is_empty() => data.extend_from_slice(d),
                _ => return Probe::Error(format!("NV_Read returned no data at offset {off}")),
            },
            Err(e) => return Probe::Error(format!("NV_Read at offset {off}: {}", e.describe())),
        }
    }
    Probe::Present(data)
}

/// Query everything Phase 3 needs through `t`.
pub fn probe(t: Transport<'_>) -> TpmData {
    let properties = read_properties(t);
    let chunk = properties
        .as_ref()
        .ok()
        .and_then(|p| p.iter().find(|(k, _)| *k == PT_NV_BUFFER_MAX).map(|(_, v)| *v))
        .map(|v| v.clamp(64, 1024) as u16)
        .unwrap_or(512);
    let slots = EK_SLOTS
        .iter()
        .map(|&(label, handle, cert_index)| {
            let public = match exec(t, &cmd_read_public(handle)) {
                Ok(b) => match parse_read_public(&b) {
                    Some(p) => Probe::Present(p),
                    None => Probe::Error("malformed ReadPublic response".into()),
                },
                Err(e) if e.is_missing_handle() => Probe::Absent,
                Err(e) => Probe::Error(format!("ReadPublic: {}", e.describe())),
            };
            let cert = read_nv(t, cert_index, chunk);
            EkSlot { label, handle, public, cert_index, cert }
        })
        .collect();
    TpmData { properties, slots }
}

// ---------------------------------------------------------------------------
// Minimal X.509 (DER) reader: serial, issuer, validity
// ---------------------------------------------------------------------------

pub(crate) struct Tlv<'a> {
    pub(crate) tag: u8,
    pub(crate) content: &'a [u8],
    /// Total encoded length (header + content).
    pub(crate) len: usize,
}

pub(crate) fn der(b: &[u8]) -> Option<Tlv<'_>> {
    let tag = *b.first()?;
    let l0 = *b.get(1)? as usize;
    let (len, hdr) = if l0 < 0x80 {
        (l0, 2)
    } else {
        let n = l0 & 0x7F;
        if n == 0 || n > 4 {
            return None;
        }
        let mut l = 0usize;
        for i in 0..n {
            l = (l << 8) | *b.get(2 + i)? as usize;
        }
        (l, 2 + n)
    };
    let content = b.get(hdr..hdr.checked_add(len)?)?;
    Some(Tlv { tag, content, len: hdr + len })
}

pub(crate) fn der_seq(b: &[u8]) -> Vec<Tlv<'_>> {
    let mut v = Vec::new();
    let mut rest = b;
    while let Some(t) = der(rest) {
        rest = &rest[t.len..];
        v.push(t);
    }
    v
}

fn oid_string(b: &[u8]) -> String {
    let short = match b {
        [0x55, 0x04, 0x03] => "CN",
        [0x55, 0x04, 0x05] => "serialNumber",
        [0x55, 0x04, 0x06] => "C",
        [0x55, 0x04, 0x07] => "L",
        [0x55, 0x04, 0x08] => "ST",
        [0x55, 0x04, 0x0A] => "O",
        [0x55, 0x04, 0x0B] => "OU",
        _ => "",
    };
    if !short.is_empty() {
        return short.to_string();
    }
    let mut parts: Vec<String> = Vec::new();
    if let Some(&f) = b.first() {
        parts.push(format!("{}", f / 40));
        parts.push(format!("{}", f % 40));
    }
    let mut acc: u64 = 0;
    for &x in b.iter().skip(1) {
        acc = (acc << 7) | u64::from(x & 0x7F);
        if x & 0x80 == 0 {
            parts.push(format!("{acc}"));
            acc = 0;
        }
    }
    parts.join(".")
}

fn der_string(t: &Tlv<'_>) -> String {
    if t.tag == 0x1E {
        // BMPString (UTF-16BE)
        let u: Vec<u16> = t.content.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
        return String::from_utf16_lossy(&u);
    }
    String::from_utf8_lossy(t.content).to_string()
}

/// RFC 4514-like string, most significant RDN last as in the certificate.
pub(crate) fn der_name(b: &[u8]) -> String {
    let mut out = Vec::new();
    for set in der_seq(b) {
        for atv in der_seq(set.content) {
            let parts = der_seq(atv.content);
            if let (Some(oid), Some(val)) = (parts.first(), parts.get(1)) {
                out.push(format!("{}={}", oid_string(oid.content), der_string(val)));
            }
        }
    }
    out.join(", ")
}

pub(crate) fn der_time(t: &Tlv<'_>) -> Option<String> {
    let s = core::str::from_utf8(t.content).ok()?;
    let full = match t.tag {
        0x17 if s.len() >= 12 => {
            let yy: u32 = s[0..2].parse().ok()?;
            format!("{}{}", if yy < 50 { 2000 + yy } else { 1900 + yy }, &s[2..])
        }
        0x18 => s.to_string(),
        _ => return None,
    };
    let d = full.as_bytes();
    if d.len() < 14 {
        return None;
    }
    Some(format!(
        "{}-{}-{}T{}:{}:{}Z",
        &full[0..4], &full[4..6], &full[6..8], &full[8..10], &full[10..12], &full[12..14]
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertInfo {
    /// The DER certificate without any NV padding.
    pub der_len: usize,
    pub serial: String,
    pub issuer: String,
    pub subject: String,
    pub not_before: Option<String>,
    pub not_after: Option<String>,
    /// Certified public key in [`key_hex`] form (RSA modulus / EC point).
    pub public_key: Option<String>,
}

/// RSA modulus or EC point from a SubjectPublicKeyInfo.
pub(crate) fn spki_key(spki: &[u8]) -> Option<String> {
    let parts = der_seq(spki);
    let alg = der_seq(parts.first()?.content);
    let oid = alg.first()?.content;
    let bits = parts.get(1)?;
    if bits.tag != 0x03 || bits.content.first() != Some(&0) {
        return None;
    }
    let key = &bits.content[1..];
    match oid {
        // rsaEncryption 1.2.840.113549.1.1.1
        [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01] => {
            let seq = der(key)?;
            let n = der(seq.content)?;
            let mut m = n.content;
            while m.len() > 1 && m[0] == 0 {
                m = &m[1..];
            }
            Some(hex(m))
        }
        // id-ecPublicKey 1.2.840.10045.2.1
        [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01] => Some(hex(key)),
        _ => None,
    }
}

pub fn parse_certificate(nv: &[u8]) -> Option<CertInfo> {
    let cert = der(nv)?;
    if cert.tag != 0x30 {
        return None;
    }
    let tbs = der(cert.content)?;
    let f = der_seq(tbs.content);
    let mut i = 0;
    if f.first()?.tag == 0xA0 {
        i = 1; // [0] version
    }
    let serial = f.get(i)?;
    let issuer = f.get(i + 2)?;
    let validity = der_seq(f.get(i + 3)?.content);
    let subject = f.get(i + 4)?;
    let mut sn = serial.content;
    while sn.len() > 1 && sn[0] == 0 {
        sn = &sn[1..];
    }
    Some(CertInfo {
        der_len: cert.len,
        serial: hex(sn),
        issuer: der_name(issuer.content),
        subject: der_name(subject.content),
        not_before: validity.first().and_then(der_time),
        not_after: validity.get(1).and_then(der_time),
        public_key: f.get(i + 5).and_then(|k| spki_key(k.content)),
    })
}

// ---------------------------------------------------------------------------
// Extraction into the common attribute model
// ---------------------------------------------------------------------------

fn ascii4(v: u32) -> String {
    let b = v.to_be_bytes();
    let s: String = b.iter().filter(|&&c| c != 0).map(|&c| c as char).collect();
    s.trim().to_string()
}

fn curve_name(c: u16) -> String {
    match c {
        0x0003 => "nist-p256".into(),
        0x0004 => "nist-p384".into(),
        0x0005 => "nist-p521".into(),
        0x0010 => "bn-p256".into(),
        0x0020 => "sm2-p256".into(),
        x => format!("curve-{x:#06x}"),
    }
}

fn sha256_hex(b: &[u8]) -> String {
    hex(&Sha256::digest(b))
}

fn properties_component(props: &Result<Vec<(u32, u32)>, String>, source: &str) -> Component {
    use Category::*;
    let mut c = Component::new("tpm2".into(), "tpm2");
    let src = |pt: u32| format!("{source}:GetCapability(TPM_PROPERTIES)#{pt:#x}");
    let props = match props {
        Ok(p) => p,
        Err(e) => {
            for (n, cat, pt) in [
                ("manufacturer", Product, PT_MANUFACTURER),
                ("vendor_string", Product, PT_VENDOR_STRING_1),
                ("firmware_version", Mutable, PT_FIRMWARE_VERSION_1),
            ] {
                c.attributes.push(Attribute::unavailable(n, cat, src(pt), e));
            }
            return c;
        }
    };
    let get = |pt: u32| props.iter().find(|(k, _)| *k == pt).map(|(_, v)| *v);
    let mut push = |name: &str, cat: Category, pt: u32, v: Option<Value>| {
        c.attributes.push(match v {
            Some(v) => Attribute::present(name, cat, src(pt), v),
            None => Attribute::unavailable(name, cat, src(pt), "property not reported by the TPM"),
        });
    };
    push("family", Product, PT_FAMILY_INDICATOR, get(PT_FAMILY_INDICATOR).map(|v| Value::Text(ascii4(v))));
    push("manufacturer", Product, PT_MANUFACTURER, get(PT_MANUFACTURER).map(|v| Value::Text(ascii4(v))));
    let vendor = (0..4)
        .map(|i| get(PT_VENDOR_STRING_1 + i))
        .collect::<Option<Vec<u32>>>()
        .map(|vs| vs.iter().map(|&v| ascii4(v)).collect::<String>());
    // Vendor strings 3/4 are optional: fall back to whatever was reported.
    let vendor = vendor.or_else(|| {
        let s: String = (0..4).filter_map(|i| get(PT_VENDOR_STRING_1 + i)).map(ascii4).collect();
        (!s.is_empty()).then_some(s)
    });
    push("vendor_string", Product, PT_VENDOR_STRING_1, vendor.map(Value::Text));
    push("vendor_tpm_type", Product, PT_VENDOR_TPM_TYPE, get(PT_VENDOR_TPM_TYPE).map(|v| Value::Integer(v.into())));
    push(
        "spec_revision",
        Mutable,
        PT_REVISION,
        match (get(PT_LEVEL), get(PT_REVISION)) {
            (Some(l), Some(r)) => Some(Value::Text(format!("{}.{:02} (level {l})", r / 100, r % 100))),
            _ => None,
        },
    );
    push(
        "spec_date",
        Mutable,
        PT_YEAR,
        match (get(PT_YEAR), get(PT_DAY_OF_YEAR)) {
            (Some(y), Some(d)) => Some(Value::Text(format!("{y}-{d:03}"))),
            _ => None,
        },
    );
    push(
        "firmware_version",
        Mutable,
        PT_FIRMWARE_VERSION_1,
        match (get(PT_FIRMWARE_VERSION_1), get(PT_FIRMWARE_VERSION_2)) {
            (Some(a), Some(b)) => Some(Value::Text(format!("{}.{}.{}.{}", a >> 16, a & 0xFFFF, b >> 16, b & 0xFFFF))),
            _ => None,
        },
    );
    c
}

/// Public key in the form used for comparison: RSA modulus, or the
/// uncompressed EC point `04 || x || y`.
fn key_hex(k: &KeyParams) -> Option<String> {
    match k {
        KeyParams::Rsa { modulus, .. } => Some(hex(modulus)),
        KeyParams::Ecc { x, y, .. } => Some(format!("04{}{}", hex(x), hex(y))),
        KeyParams::Other(_) => None,
    }
}

fn ek_component(s: &EkSlot, source: &str) -> Component {
    use Category::*;
    let mut c = Component::new(format!("tpm2.ek[{}]", s.label), "tpm_ek");
    let src = |f: &str| format!("{source}:ReadPublic({:#010x})#{f}", s.handle);
    match &s.public {
        Probe::Present(p) => {
            let alg = match &p.key {
                KeyParams::Rsa { bits, exponent, .. } => {
                    let e = if *exponent == 0 { 65537 } else { *exponent };
                    format!("rsa{bits} e={e}")
                }
                KeyParams::Ecc { curve, .. } => format!("ecc-{}", curve_name(*curve)),
                KeyParams::Other(t) => format!("alg-{t:#06x}"),
            };
            let key = key_hex(&p.key).unwrap_or_default();
            c.attributes.push(Attribute::present("algorithm", Product, src("parameters"), Value::Text(alg)));
            c.attributes.push(if key.is_empty() {
                Attribute::unavailable("public_key", Identity, src("unique"), "unsupported key type")
            } else {
                Attribute::present("public_key", Identity, src("unique"), Value::Text(key))
            });
            c.attributes.push(Attribute::present("name", Identity, src("name"), Value::Text(hex(&p.name))));
            c.attributes.push(Attribute::present(
                "object_attributes",
                Configuration,
                src("objectAttributes"),
                Value::Text(format!("{:#010x}", p.object_attributes)),
            ));
        }
        Probe::Absent => c.attributes.push(Attribute::absent(
            "public_key",
            Identity,
            src("unique"),
            "no persistent EK at this handle",
        )),
        Probe::Error(e) => c.attributes.push(Attribute::unavailable("public_key", Identity, src("unique"), e)),
    }
    c
}

/// Attributes describing an EK certificate. `bytes` may carry padding after
/// the DER encoding; `ek` is the EK public key to check it against.
fn cert_attributes(
    bytes: &[u8],
    info: &CertInfo,
    ek: Option<&str>,
    src: &dyn Fn(&str) -> String,
    ek_src: &str,
) -> Vec<Attribute> {
    use Category::*;
    let mut v = Vec::new();
    let der = &bytes[..info.der_len];
    let mut a = Attribute::present("sha256", Identity, src("der"), Value::Text(sha256_hex(der)));
    a.raw = Some(hex(der));
    if info.der_len < bytes.len() {
        a.note = Some(format!("{} byte(s) of padding after the certificate ignored", bytes.len() - info.der_len));
    }
    v.push(a);
    v.push(Attribute::present("serial_number", Identity, src("serialNumber"), Value::Text(info.serial.clone())));
    v.push(Attribute::present("issuer", Product, src("issuer"), Value::Text(info.issuer.clone())));
    v.push(if info.subject.is_empty() {
        Attribute::absent("subject", Identity, src("subject"), "empty subject (normal for EK certificates)")
    } else {
        Attribute::present("subject", Identity, src("subject"), Value::Text(info.subject.clone()))
    });
    for (n, t) in [("not_before", &info.not_before), ("not_after", &info.not_after)] {
        v.push(match t {
            Some(t) => Attribute::present(n, Identity, src("validity"), Value::Text(t.clone())),
            None => Attribute::unavailable(n, Identity, src("validity"), "unparsable time"),
        });
    }
    // Does the certificate certify the EK actually present in this TPM?
    let name = "matches_ek_public_key";
    v.push(match (ek, &info.public_key) {
        (Some(ek), Some(ck)) => Attribute::present(
            name,
            Configuration,
            format!("{}+{ek_src}", src("subjectPublicKeyInfo")),
            Value::Bool(ek == ck),
        ),
        (None, _) => Attribute::unavailable(name, Configuration, src("subjectPublicKeyInfo"), "no persistent EK to compare with"),
        (_, None) => Attribute::unavailable(name, Configuration, src("subjectPublicKeyInfo"), "unsupported certificate key type"),
    });
    v
}

fn cert_component(s: &EkSlot, source: &str) -> Component {
    use Category::*;
    let mut c = Component::new(format!("tpm2.ek_cert[{}]", s.label), "tpm_ek_cert");
    let src = |f: &str| format!("{source}:NV_Read({:#010x})#{f}", s.cert_index);
    match &s.cert {
        Probe::Present(nv) => match parse_certificate(nv) {
            Some(info) => {
                let ek = match &s.public {
                    Probe::Present(p) => key_hex(&p.key),
                    _ => None,
                };
                let ek_src = format!("ReadPublic({:#010x})", s.handle);
                c.attributes = cert_attributes(nv, &info, ek.as_deref(), &src, &ek_src);
            }
            None => {
                let mut a = Attribute::present("sha256", Identity, src("raw"), Value::Text(sha256_hex(nv)));
                a.raw = Some(hex(nv));
                a.note = Some("NV contents are not a DER certificate; hashed as-is".into());
                c.attributes.push(a);
            }
        },
        Probe::Absent => c.attributes.push(Attribute::absent(
            "sha256",
            Identity,
            src("der"),
            "no EK certificate in TPM NV (some firmware TPMs provide it online only)",
        )),
        Probe::Error(e) => c.attributes.push(Attribute::unavailable("sha256", Identity, src("der"), e)),
    }
    c
}

/// Convert probed data into components. `source` names the transport
/// (`tbs`, `tpmrm0`, ...).
pub fn extract(d: &TpmData, source: &str) -> Vec<Component> {
    let mut v = Vec::new();
    v.push(properties_component(&d.properties, source));
    for s in &d.slots {
        v.push(ek_component(s, source));
        v.push(cert_component(s, source));
    }
    v
}

/// Short human summary for the source record.
pub fn summary(d: &TpmData) -> String {
    let mut parts = Vec::new();
    if let Ok(p) = &d.properties {
        let get = |pt: u32| p.iter().find(|(k, _)| *k == pt).map(|(_, v)| *v);
        if let Some(m) = get(PT_MANUFACTURER) {
            parts.push(format!("manufacturer {}", ascii4(m)));
        }
    }
    for s in &d.slots {
        let k = match &s.public {
            Probe::Present(_) => "present",
            Probe::Absent => "absent",
            Probe::Error(_) => "error",
        };
        let c = match &s.cert {
            Probe::Present(_) => "present",
            Probe::Absent => "absent",
            Probe::Error(_) => "error",
        };
        parts.push(format!("EK {} {k} / cert {c}", s.label));
    }
    parts.join(", ")
}

/// Whether any EK slot yielded a public key.
pub fn has_ek(c: &[Component]) -> bool {
    c.iter()
        .filter(|c| c.class == "tpm_ek")
        .any(|c| c.attr("public_key").map(|a| a.state == State::Present).unwrap_or(false))
}

// ---------------------------------------------------------------------------
// Offline EK certificate handling
// ---------------------------------------------------------------------------

/// Attach an EK certificate supplied from outside (e.g. a file brought in on
/// removable media) to `report.attachments`. Works offline: the certificate
/// is accepted only if its public key equals an EK public key observed in
/// the report. Returns the EK slot label (`rsa` / `ecc`).
pub fn attach_ek_cert(report: &mut Report, bytes: &[u8], origin: &str) -> Result<String, String> {
    let info = parse_certificate(bytes).ok_or("not a DER-encoded X.509 certificate")?;
    let ck = info.public_key.clone().ok_or("unsupported certificate public key type")?;
    let (ek_id, ek_src) = report
        .components
        .iter()
        .filter(|c| c.class == "tpm_ek")
        .find_map(|c| {
            let a = c.attr("public_key")?;
            match (&a.state, &a.value) {
                (State::Present, Some(Value::Text(k))) if *k == ck => Some((c.id.clone(), a.source.clone())),
                _ => None,
            }
        })
        .ok_or("the certificate's public key does not match any EK public key in the report")?;
    let label = ek_id.trim_start_matches("tpm2.ek[").trim_end_matches(']').to_string();
    let src = |f: &str| format!("attached:{origin}#{f}");
    let mut c = Component::new(format!("tpm2.ek_cert[{label}]"), "tpm_ek_cert");
    c.attributes = cert_attributes(bytes, &info, Some(&ck), &src, &format!("report:{ek_src}"));
    report.attachments.retain(|x| x.id != c.id);
    report.attachments.push(c);
    Ok(label)
}

/// Whether the report can bind a Platform Certificate to its TPM
/// (an EK and an EK certificate for that EK are both available).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Binding {
    /// EK and a matching EK certificate are available.
    Ready,
    /// An EK exists but no certificate for it is available.
    CertMissing,
    /// A certificate exists but does not certify the EK in this TPM.
    CertMismatch,
    /// The TPM has no persistent EK.
    NoEk,
    /// No TPM 2.0 was readable.
    NoTpm,
}

impl Binding {
    pub fn as_str(self) -> &'static str {
        match self {
            Binding::Ready => "ready",
            Binding::CertMissing => "ek_certificate_missing",
            Binding::CertMismatch => "ek_certificate_mismatch",
            Binding::NoEk => "no_ek",
            Binding::NoTpm => "no_tpm",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindingCheck {
    pub status: Binding,
    /// EK slot used (`rsa` / `ecc`) when ready.
    pub slot: Option<String>,
    /// `tpm_nv` (read from the TPM) or `attached` (supplied from outside).
    pub cert_origin: Option<&'static str>,
    /// DER of the certificate used for the binding (for chain verification).
    pub cert_der: Option<Vec<u8>>,
    pub detail: String,
}

fn text_attr<'a>(c: &'a Component, name: &str) -> Option<&'a str> {
    match c.attr(name) {
        Some(Attribute { state: State::Present, value: Some(Value::Text(s)), .. }) => Some(s),
        _ => None,
    }
}

fn cert_matches(c: &Component) -> Option<bool> {
    c.attr("sha256").filter(|a| a.state == State::Present)?;
    match c.attr("matches_ek_public_key") {
        Some(Attribute { value: Some(Value::Bool(b)), .. }) => Some(*b),
        _ => None,
    }
}

pub fn ek_binding(report: &Report) -> BindingCheck {
    let check = |status, detail: String| BindingCheck { status, slot: None, cert_origin: None, cert_der: None, detail };
    let Some(tpm) = report.component("tpm2") else {
        let why = report
            .sources
            .iter()
            .find(|s| s.name == "tpm")
            .map(|s| format!("tpm source {}: {}", s.status.as_str(), s.detail.as_deref().unwrap_or("")))
            .unwrap_or_else(|| "report contains no TPM data".into());
        return check(Binding::NoTpm, why);
    };
    let eks: Vec<&Component> = report
        .components
        .iter()
        .filter(|c| c.class == "tpm_ek" && text_attr(c, "public_key").is_some())
        .collect();
    if eks.is_empty() {
        return check(
            Binding::NoEk,
            "no persistent EK (0x81010001 / 0x81010002); this tool does not create one (CreatePrimary)".into(),
        );
    }
    let mut mismatch = false;
    for ek in &eks {
        let label = ek.id.trim_start_matches("tpm2.ek[").trim_end_matches(']');
        let id = format!("tpm2.ek_cert[{label}]");
        for (origin, list) in [("tpm_nv", &report.components), ("attached", &report.attachments)] {
            if let Some(c) = list.iter().find(|c| c.id == id) {
                match cert_matches(c) {
                    Some(true) => {
                        return BindingCheck {
                            status: Binding::Ready,
                            slot: Some(label.into()),
                            cert_origin: Some(origin),
                            cert_der: c.attr("sha256").and_then(|a| a.raw.as_deref()).and_then(crate::normalize::unhex),
                            detail: format!(
                                "EK {label} with certificate (issuer: {}, serial: {})",
                                text_attr(c, "issuer").unwrap_or("?"),
                                text_attr(c, "serial_number").unwrap_or("?")
                            ),
                        }
                    }
                    Some(false) => mismatch = true,
                    None => {}
                }
            }
        }
    }
    if mismatch {
        return check(Binding::CertMismatch, "an EK certificate is present but certifies a different key".into());
    }
    let hint = match text_attr(tpm, "manufacturer") {
        Some("INTC") => "Intel PTT (firmware TPM) does not store the EK certificate in the TPM; it is distributed online by Intel. Obtain it outside the offline site and add it with `attach-ek-cert`.",
        Some("AMD") => "AMD fTPM does not store the EK certificate in the TPM; it is distributed online by AMD. Obtain it outside the offline site and add it with `attach-ek-cert`.",
        _ => "no EK certificate in TPM NV. Supply one with `attach-ek-cert`.",
    };
    check(Binding::CertMissing, hint.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn resp(tag: u16, rc: u32, body: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&tag.to_be_bytes());
        v.extend_from_slice(&((10 + body.len()) as u32).to_be_bytes());
        v.extend_from_slice(&rc.to_be_bytes());
        v.extend_from_slice(body);
        v
    }

    fn tpm2b(b: &[u8]) -> Vec<u8> {
        let mut v = (b.len() as u16).to_be_bytes().to_vec();
        v.extend_from_slice(b);
        v
    }

    fn rsa_ek_public() -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&ALG_RSA.to_be_bytes());
        p.extend_from_slice(&0x000Bu16.to_be_bytes()); // sha256
        p.extend_from_slice(&0x0003_00B2u32.to_be_bytes());
        p.extend(tpm2b(&[0xAA; 32]));
        p.extend_from_slice(&0x0006u16.to_be_bytes()); // AES
        p.extend_from_slice(&128u16.to_be_bytes());
        p.extend_from_slice(&0x0043u16.to_be_bytes()); // CFB
        p.extend_from_slice(&ALG_NULL.to_be_bytes()); // scheme
        p.extend_from_slice(&2048u16.to_be_bytes());
        p.extend_from_slice(&0u32.to_be_bytes());
        p.extend(tpm2b(&[0x5A; 256]));
        p
    }

    fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        if content.len() < 0x80 {
            v.push(content.len() as u8);
        } else {
            v.push(0x82);
            v.extend_from_slice(&(content.len() as u16).to_be_bytes());
        }
        v.extend_from_slice(content);
        v
    }

    fn test_cert() -> Vec<u8> {
        let cn = der_tlv(0x30, &[der_tlv(0x06, &[0x55, 0x04, 0x03]), der_tlv(0x0C, b"Test EK CA")].concat());
        let o = der_tlv(0x30, &[der_tlv(0x06, &[0x55, 0x04, 0x0A]), der_tlv(0x13, b"Example")].concat());
        let issuer = der_tlv(0x30, &[der_tlv(0x31, &o), der_tlv(0x31, &cn)].concat());
        let validity = der_tlv(0x30, &[der_tlv(0x17, b"200101000000Z"), der_tlv(0x18, b"20491231235959Z")].concat());
        let tbs = der_tlv(
            0x30,
            &[
                der_tlv(0xA0, &der_tlv(0x02, &[2])),
                der_tlv(0x02, &[0x00, 0x9F, 0x01]),
                der_tlv(0x30, &der_tlv(0x06, &[0x2A, 0x86, 0x48])),
                issuer,
                validity,
                der_tlv(0x30, &[]),
                {
                    let alg = der_tlv(
                        0x30,
                        &[der_tlv(0x06, &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01]), der_tlv(0x05, &[])].concat(),
                    );
                    let mut n = vec![0u8];
                    n.extend_from_slice(&[0x5A; 256]);
                    let rsa = der_tlv(0x30, &[der_tlv(0x02, &n), der_tlv(0x02, &[1, 0, 1])].concat());
                    let mut bits = vec![0u8];
                    bits.extend(rsa);
                    der_tlv(0x30, &[alg, der_tlv(0x03, &bits)].concat())
                },
            ]
            .concat(),
        );
        der_tlv(0x30, &[tbs, der_tlv(0x30, &[]), der_tlv(0x03, &[0])].concat())
    }

    /// A fake TPM that has an RSA EK and an RSA EK certificate.
    fn fake_tpm(cmd: &[u8]) -> Result<Vec<u8>, String> {
        let cc = u32::from_be_bytes([cmd[6], cmd[7], cmd[8], cmd[9]]);
        let h = u32::from_be_bytes([cmd[10], cmd[11], cmd[12], cmd[13]]);
        let cert = {
            let mut c = test_cert();
            c.extend_from_slice(&[0xFF; 7]); // NV padding
            c
        };
        Ok(match cc {
            CC_GET_CAPABILITY => {
                let props: &[(u32, u32)] = &[
                    (PT_FAMILY_INDICATOR, 0x322E_3000),
                    (PT_LEVEL, 0),
                    (PT_REVISION, 138),
                    (PT_DAY_OF_YEAR, 8),
                    (PT_YEAR, 2018),
                    (PT_MANUFACTURER, 0x494E_5443),
                    (PT_VENDOR_STRING_1, 0x496E_7465),
                    (PT_VENDOR_STRING_1 + 1, 0x6C00_0000),
                    (PT_VENDOR_TPM_TYPE, 0),
                    (PT_FIRMWARE_VERSION_1, 0x000B_0008),
                    (PT_FIRMWARE_VERSION_2, 0x0025_0000),
                    (PT_NV_BUFFER_MAX, 16),
                ];
                let mut b = vec![0u8];
                b.extend_from_slice(&CAP_TPM_PROPERTIES.to_be_bytes());
                b.extend_from_slice(&(props.len() as u32).to_be_bytes());
                for (k, v) in props {
                    b.extend_from_slice(&k.to_be_bytes());
                    b.extend_from_slice(&v.to_be_bytes());
                }
                resp(ST_NO_SESSIONS, 0, &b)
            }
            CC_READ_PUBLIC if h == 0x8101_0001 => {
                let mut b = tpm2b(&rsa_ek_public());
                b.extend(tpm2b(&[0x00, 0x0B, 0x11, 0x22]));
                b.extend(tpm2b(&[0x00, 0x0B, 0x33]));
                resp(ST_NO_SESSIONS, 0, &b)
            }
            CC_NV_READ_PUBLIC if h == 0x01C0_0002 => {
                let mut p = Vec::new();
                p.extend_from_slice(&h.to_be_bytes());
                p.extend_from_slice(&0x000Bu16.to_be_bytes());
                p.extend_from_slice(&(TPMA_NV_AUTHREAD | TPMA_NV_OWNERREAD).to_be_bytes());
                p.extend(tpm2b(&[]));
                p.extend_from_slice(&(cert.len() as u16).to_be_bytes());
                let mut b = tpm2b(&p);
                b.extend(tpm2b(&[0x00, 0x0B]));
                resp(ST_NO_SESSIONS, 0, &b)
            }
            CC_NV_READ => {
                let n = u16::from_be_bytes([cmd[31], cmd[32]]) as usize;
                let off = u16::from_be_bytes([cmd[33], cmd[34]]) as usize;
                let data = tpm2b(&cert[off..off + n]);
                let mut b = (data.len() as u32).to_be_bytes().to_vec();
                b.extend(data);
                b.extend_from_slice(&[0, 0, 0x01, 0, 0]); // auth response
                resp(ST_SESSIONS, 0, &b)
            }
            _ => resp(ST_NO_SESSIONS, 0x18B, &[]),
        })
    }

    #[test]
    fn nv_read_command_layout() {
        let c = cmd_nv_read(0x01C0_0002, 0x01C0_0002, 512, 0);
        assert_eq!(c.len(), 35);
        assert_eq!(&c[0..2], &[0x80, 0x02]);
        assert_eq!(u32::from_be_bytes([c[2], c[3], c[4], c[5]]), 35);
    }

    #[test]
    fn missing_handle_detection() {
        assert!(RespError::Rc(0x18B).is_missing_handle());
        assert!(RespError::Rc(0x28B).is_missing_handle());
        assert!(!RespError::Rc(0x101).is_missing_handle());
    }

    #[test]
    fn probe_fake_tpm() {
        let mut t = fake_tpm;
        let d = probe(&mut t);
        let comps = extract(&d, "test");
        let tpm = comps.iter().find(|c| c.id == "tpm2").unwrap();
        assert_eq!(tpm.attr("manufacturer").unwrap().value, Some(Value::Text("INTC".into())));
        assert_eq!(tpm.attr("vendor_string").unwrap().value, Some(Value::Text("Intel".into())));
        assert_eq!(tpm.attr("firmware_version").unwrap().value, Some(Value::Text("11.8.37.0".into())));
        assert_eq!(tpm.attr("spec_revision").unwrap().value, Some(Value::Text("1.38 (level 0)".into())));

        let ek = comps.iter().find(|c| c.id == "tpm2.ek[rsa]").unwrap();
        assert_eq!(ek.attr("algorithm").unwrap().value, Some(Value::Text("rsa2048 e=65537".into())));
        assert_eq!(ek.attr("name").unwrap().value, Some(Value::Text("000b1122".into())));
        assert!(has_ek(&comps));

        let ecc = comps.iter().find(|c| c.id == "tpm2.ek[ecc]").unwrap();
        assert_eq!(ecc.attr("public_key").unwrap().state, State::Absent);

        let cert = comps.iter().find(|c| c.id == "tpm2.ek_cert[rsa]").unwrap();
        // PT_NV_BUFFER_MAX 16 is clamped to 64, so the certificate takes several reads; padding stripped.
        let sha = cert.attr("sha256").unwrap();
        assert_eq!(sha.value, Some(Value::Text(sha256_hex(&test_cert()))));
        assert!(sha.note.as_ref().unwrap().contains("7 byte"));
        assert_eq!(cert.attr("serial_number").unwrap().value, Some(Value::Text("9f01".into())));
        assert_eq!(cert.attr("issuer").unwrap().value, Some(Value::Text("O=Example, CN=Test EK CA".into())));
        assert_eq!(cert.attr("not_before").unwrap().value, Some(Value::Text("2020-01-01T00:00:00Z".into())));
        assert_eq!(cert.attr("not_after").unwrap().value, Some(Value::Text("2049-12-31T23:59:59Z".into())));
        assert_eq!(cert.attr("subject").unwrap().state, State::Absent);
        assert_eq!(cert.attr("matches_ek_public_key").unwrap().value, Some(Value::Bool(true)));

        let ecc_cert = comps.iter().find(|c| c.id == "tpm2.ek_cert[ecc]").unwrap();
        assert_eq!(ecc_cert.attr("sha256").unwrap().state, State::Absent);
    }

    fn report_from(d: &TpmData) -> Report {
        use crate::model::{Environment, ToolInfo};
        Report {
            schema: crate::SCHEMA.into(),
            tool: ToolInfo { name: "t".into(), version: "0".into() },
            collected_at: "".into(),
            environment: Environment { os: "test".into(), os_detail: None, arch: "x".into(), elevated: None },
            sources: vec![],
            components: extract(d, "test"),
            raw_smbios: vec![],
            attachments: vec![],
        }
    }

    #[test]
    fn offline_attach_flow() {
        let mut t = fake_tpm;
        let mut d = probe(&mut t);
        assert_eq!(ek_binding(&report_from(&d)).status, Binding::Ready);

        // Firmware TPM: EK present, certificate not in NV.
        d.slots[0].cert = Probe::Absent;
        let mut r = report_from(&d);
        let b = ek_binding(&r);
        assert_eq!(b.status, Binding::CertMissing);
        assert!(b.detail.contains("Intel PTT"));

        // A certificate for some other key is rejected.
        let mut other = test_cert();
        let pos = other.windows(4).position(|w| w == [0x5A; 4]).unwrap();
        other[pos] = 0x5B;
        assert!(attach_ek_cert(&mut r, &other, "other.der").is_err());
        assert!(r.attachments.is_empty());

        // The right certificate (with trailing padding) is accepted offline.
        let mut good = test_cert();
        good.extend_from_slice(&[0; 3]);
        assert_eq!(attach_ek_cert(&mut r, &good, "ek.der").unwrap(), "rsa");
        let b = ek_binding(&r);
        assert_eq!(b.status, Binding::Ready);
        assert_eq!(b.cert_origin, Some("attached"));
        assert!(r.attachments[0].attr("sha256").unwrap().source.starts_with("attached:ek.der#"));
        // Observed components are untouched.
        assert_eq!(r.component("tpm2.ek_cert[rsa]").unwrap().attr("sha256").unwrap().state, State::Absent);
    }

    #[test]
    fn ecc_public_area() {
        let mut p = Vec::new();
        p.extend_from_slice(&ALG_ECC.to_be_bytes());
        p.extend_from_slice(&0x000Bu16.to_be_bytes());
        p.extend_from_slice(&0u32.to_be_bytes());
        p.extend(tpm2b(&[]));
        p.extend_from_slice(&ALG_NULL.to_be_bytes()); // symmetric
        p.extend_from_slice(&ALG_NULL.to_be_bytes()); // scheme
        p.extend_from_slice(&0x0003u16.to_be_bytes()); // P-256
        p.extend_from_slice(&ALG_NULL.to_be_bytes()); // kdf
        p.extend(tpm2b(&[1, 2]));
        p.extend(tpm2b(&[3, 4]));
        let (_, _, k) = parse_tpmt_public(&p).unwrap();
        assert_eq!(k, KeyParams::Ecc { curve: 3, x: vec![1, 2], y: vec![3, 4] });
    }
}

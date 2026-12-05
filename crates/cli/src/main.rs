//! hwpassport CLI
//!
//! Exit codes: 0 = ok / consistent, 1 = differences found, 2 = usage or I/O error.

use hwpassport_collect::{self as collect, CollectOptions};
use hwpassport_core::compare::{self, Outcome, Recommendation};
use hwpassport_core::model::{Report, State};
use hwpassport_core::{paccor, tpm, x509};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "\
hwpassport - OS-independent hardware identity collection and cross-OS verification

USAGE:
  hwpassport collect [--output FILE] [--smbios-dump FILE] [--compact] [--no-raw]
      Collect hardware information from raw sources into a JSON report.
      Raw SMBIOS structures are embedded for byte-level diffing unless --no-raw.
  hwpassport diff LEFT.json RIGHT.json [--json] [--all]
      Compare two reports (e.g. Windows vs Linux on the same machine).
  hwpassport profile --portable REPORT.json [REPORT.json ...] [--json]
      Decide which attributes are portable across all reports and therefore
      suitable for a Platform Certificate (certify / track / exclude).
  hwpassport capabilities
      Show which sources can be read in this environment.
  hwpassport dump-smbios --output FILE
      Save the raw SMBIOS table (for offline analysis or bug reports).
  hwpassport pf-check REPORT.json [--ca-dir DIR]
      Check whether the report can bind a Platform Certificate to its TPM
      (EK + EK certificate for that EK). With --ca-dir, also verify the EK
      certificate chain offline against the CA certificates in DIR
      (self-signed ones are the trust anchors). Exit 0 = ready, 1 = not ready.
  hwpassport attach-ek-cert REPORT.json CERT.(der|cer|pem) [--ca-dir DIR] [--output FILE]
      Offline: add an EK certificate obtained elsewhere (for TPMs that do not
      store it, e.g. Intel PTT). Accepted only if its public key equals an EK
      observed in the report (and, with --ca-dir, its chain is trusted).
      Stored under \"attachments\", never mixed with observed data.
      Without --output the updated report goes to stdout.
  hwpassport verify-cert CERT.(der|cer|pem) --ca-dir DIR [--at YYYY-MM-DDTHH:MM:SSZ]
      Offline: verify any certificate (e.g. an EK certificate not bound to
      the report, such as the ECC one) against the CA certificates in DIR.
      Supports RSA PKCS#1 v1.5 (SHA-256/384/512; SHA-1 accepted with a
      warning) and ECDSA P-256/P-384/P-521 (SHA-256/384/512).
      Exit 0 = trusted, 1 = not trusted.
  hwpassport export-paccor REPORT.json [--paccor-os linux|windows] [--output FILE] [--holder-cert-out FILE.pem]
      Convert a report to a PACCOR hardware-manifest (componentlist) JSON for
      `paccor certgen --components-json`, using the same strings as PACCOR's
      own SMBIOS / PCIe / storage collectors. Anything that cannot be
      reproduced exactly is listed as a warning. --paccor-os selects which
      PACCOR collector to match (default linux; they differ for PCI bridges).
      --holder-cert-out writes the binding EK certificate (for `--holder-cert`).
  hwpassport help | --version
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.first().map(String::as_str) {
        Some("collect") => cmd_collect(&args[1..]),
        Some("diff") => cmd_diff(&args[1..]),
        Some("profile") => cmd_profile(&args[1..]),
        Some("capabilities") => cmd_capabilities(),
        Some("dump-smbios") => cmd_dump(&args[1..]),
        Some("pf-check") => cmd_pf_check(&args[1..]),
        Some("attach-ek-cert") => cmd_attach(&args[1..]),
        Some("export-paccor") => cmd_export_paccor(&args[1..]),
        Some("verify-cert") => cmd_verify_cert(&args[1..]),
        Some("--version" | "-V" | "version") => {
            println!("hwpassport {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        Some("help" | "--help" | "-h") | None => {
            print!("{USAGE}");
            Ok(0)
        }
        Some(other) => Err(format!("unknown command '{other}'\n\n{USAGE}")),
    };
    match r {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}

/// Minimal argument parser: flags, `--key value` options and positionals.
struct Args {
    flags: Vec<String>,
    opts: Vec<(String, String)>,
    pos: Vec<String>,
}

fn parse_args(a: &[String], with_value: &[&str], flags: &[&str]) -> Result<Args, String> {
    let mut out = Args { flags: vec![], opts: vec![], pos: vec![] };
    let mut i = 0;
    while i < a.len() {
        let s = &a[i];
        if with_value.contains(&s.as_str()) {
            let v = a.get(i + 1).ok_or_else(|| format!("{s} requires a value"))?;
            out.opts.push((s.clone(), v.clone()));
            i += 2;
        } else if flags.contains(&s.as_str()) {
            out.flags.push(s.clone());
            i += 1;
        } else if s.starts_with('-') {
            return Err(format!("unknown option '{s}'"));
        } else {
            out.pos.push(s.clone());
            i += 1;
        }
    }
    Ok(out)
}

impl Args {
    fn flag(&self, f: &str) -> bool {
        self.flags.iter().any(|x| x == f)
    }
    fn opt(&self, k: &str) -> Option<&str> {
        self.opts.iter().find(|(x, _)| x == k).map(|(_, v)| v.as_str())
    }
}

fn load(path: &str) -> Result<Report, String> {
    let s = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let s = s.trim_start_matches('\u{feff}');
    serde_json::from_str(s).map_err(|e| format!("{path}: invalid report: {e}"))
}

fn write_out(path: Option<&str>, s: &str) -> Result<(), String> {
    match path {
        Some(p) => std::fs::write(p, s).map_err(|e| format!("{p}: {e}")),
        None => {
            println!("{s}");
            Ok(())
        }
    }
}

// --------------------------------------------------------------------------- collect

fn cmd_collect(a: &[String]) -> Result<u8, String> {
    let a = parse_args(a, &["--output", "-o", "--smbios-dump"], &["--compact", "--no-raw"])?;
    let opts = CollectOptions { smbios_dump: a.opt("--smbios-dump").map(PathBuf::from) };
    let mut report = collect::collect(&opts);
    if a.flag("--no-raw") {
        report.raw_smbios.clear();
    }
    for s in &report.sources {
        use hwpassport_core::model::SourceStatus::*;
        match s.status {
            Ok | NotImplemented => {}
            _ => eprintln!(
                "warning: source '{}' {}: {}",
                s.name,
                s.status.as_str(),
                s.detail.as_deref().unwrap_or("")
            ),
        }
        for w in &s.warnings {
            eprintln!("warning: {}: {w}", s.name);
        }
    }
    let json = if a.flag("--compact") {
        serde_json::to_string(&report)
    } else {
        serde_json::to_string_pretty(&report)
    }
    .map_err(|e| e.to_string())?;
    let out = a.opt("--output").or(a.opt("-o"));
    write_out(out, &json)?;
    if let Some(p) = out {
        let n: usize = report.components.iter().map(|c| c.attributes.len()).sum();
        eprintln!("wrote {p}: {} components, {n} attributes", report.components.len());
    }
    let b = tpm::ek_binding(&report);
    eprintln!("PF binding: {} - {}", b.status.as_str(), b.detail);
    Ok(0)
}

// --------------------------------------------------------------------------- PF binding

fn print_binding(b: &tpm::BindingCheck) {
    println!("PF binding : {}", b.status.as_str());
    if let Some(s) = &b.slot {
        println!("EK         : {s}");
    }
    if let Some(o) = b.cert_origin {
        println!("certificate: {o}");
    }
    println!("detail     : {}", b.detail);
}

fn cmd_pf_check(a: &[String]) -> Result<u8, String> {
    let a = parse_args(a, &["--ca-dir"], &[])?;
    let [path] = a.pos.as_slice() else {
        return Err("usage: hwpassport pf-check REPORT.json [--ca-dir DIR]".into());
    };
    let report = load(path)?;
    let b = tpm::ek_binding(&report);
    print_binding(&b);
    if b.status != tpm::Binding::Ready {
        return Ok(1);
    }
    let Some(dir) = a.opt("--ca-dir") else {
        println!("chain      : not verified (pass --ca-dir DIR with the trusted TPM manufacturer CAs)");
        return Ok(0);
    };
    let der = b.cert_der.as_deref().ok_or("binding certificate bytes are missing from the report")?;
    let r = verify_chain_with_dir(der, dir, &report.collected_at)?;
    Ok(if r.status == x509::ChainStatus::Trusted { 0 } else { 1 })
}

fn cmd_verify_cert(a: &[String]) -> Result<u8, String> {
    let a = parse_args(a, &["--ca-dir", "--at"], &[])?;
    let ([path], Some(dir)) = (a.pos.as_slice(), a.opt("--ca-dir")) else {
        return Err("usage: hwpassport verify-cert CERT.(der|cer|pem) --ca-dir DIR [--at TIME]".into());
    };
    let der = read_cert(path)?;
    let c = x509::parse(&der).ok_or_else(|| format!("{path}: not an X.509 certificate"))?;
    println!("subject    : {}", if c.subject.is_empty() { "(empty)" } else { &c.subject });
    println!("issuer     : {}", c.issuer);
    println!("validity   : {} .. {}", c.not_before.as_deref().unwrap_or("?"), c.not_after.as_deref().unwrap_or("?"));
    let at = a.opt("--at").map(String::from).unwrap_or_else(collect::time::now_rfc3339);
    let r = verify_chain_with_dir(&der, dir, &at)?;
    Ok(if r.status == x509::ChainStatus::Trusted { 0 } else { 1 })
}

/// Verify `der` against the CA certificates under `dir` and print the result.
fn verify_chain_with_dir(der: &[u8], dir: &str, at: &str) -> Result<x509::ChainReport, String> {
    let mut store = Vec::new();
    collect_ca_files(Path::new(dir), &mut store)?;
    let r = x509::verify_chain(der, &store, Some(at));
    println!("chain      : {} ({} CA certificate(s) loaded from {dir})", r.status.as_str(), store.len());
    for (i, s) in r.path.iter().enumerate() {
        println!("  {}{s}", if i == 0 { "" } else { "<- " });
    }
    println!("  {}", r.detail);
    for w in &r.warnings {
        println!("  warning: {w}");
    }
    Ok(r)
}

fn collect_ca_files(dir: &Path, out: &mut Vec<Vec<u8>>) -> Result<(), String> {
    let es = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for e in es.flatten() {
        let p = e.path();
        if p.is_dir() {
            collect_ca_files(&p, out)?;
            continue;
        }
        let ext = p.extension().map(|x| x.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
        if matches!(ext.as_str(), "crt" | "cer" | "der" | "pem") {
            out.extend(read_certs(&p.to_string_lossy())?);
        }
    }
    Ok(())
}

/// Every PEM CERTIFICATE block in the file, or the file itself as DER.
fn read_certs(path: &str) -> Result<Vec<Vec<u8>>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let text = String::from_utf8_lossy(&bytes);
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    if !text.contains(BEGIN) {
        return Ok(vec![bytes]);
    }
    let mut out = Vec::new();
    let mut rest: &str = &text;
    while let Some(s) = rest.find(BEGIN) {
        let body = &rest[s + BEGIN.len()..];
        let e = body.find(END).ok_or_else(|| format!("{path}: unterminated PEM block"))?;
        out.push(base64_decode(&body[..e]).ok_or_else(|| format!("{path}: invalid base64 in PEM block"))?);
        rest = &body[e + END.len()..];
    }
    Ok(out)
}

/// DER as-is, or the first PEM CERTIFICATE block.
fn read_cert(path: &str) -> Result<Vec<u8>, String> {
    read_certs(path)?.into_iter().next().ok_or_else(|| format!("{path}: no certificate"))
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut acc: u32 = 0;
    let mut n = 0;
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            c if c.is_ascii_whitespace() => continue,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push((acc >> n) as u8);
        }
    }
    Some(out)
}

fn cmd_attach(a: &[String]) -> Result<u8, String> {
    let a = parse_args(a, &["--output", "-o", "--ca-dir"], &[])?;
    let [report_path, cert_path] = a.pos.as_slice() else {
        return Err("usage: hwpassport attach-ek-cert REPORT.json CERT.(der|cer|pem) [--ca-dir DIR] [--output FILE]".into());
    };
    let mut report = load(report_path)?;
    let cert = read_cert(cert_path)?;
    if let Some(dir) = a.opt("--ca-dir") {
        // Diagnostics go to stderr so that stdout stays a clean report.
        let mut store = Vec::new();
        collect_ca_files(Path::new(dir), &mut store)?;
        let r = x509::verify_chain(&cert, &store, Some(&report.collected_at));
        for w in &r.warnings {
            eprintln!("warning: {w}");
        }
        if r.status != x509::ChainStatus::Trusted {
            return Err(format!("{cert_path}: chain {}: {} (not attached)", r.status.as_str(), r.detail));
        }
        eprintln!("chain trusted: {}", r.path.join(" <- "));
    }
    let origin = Path::new(cert_path).file_name().map(|f| f.to_string_lossy().to_string()).unwrap_or_default();
    let slot = tpm::attach_ek_cert(&mut report, &cert, &origin).map_err(|e| format!("{cert_path}: {e}"))?;
    let json = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
    let out = a.opt("--output").or(a.opt("-o"));
    write_out(out, &json)?;
    eprintln!("attached {origin} as the certificate of EK {slot} (public key verified against the report)");
    let b = tpm::ek_binding(&report);
    eprintln!("PF binding: {} - {}", b.status.as_str(), b.detail);
    Ok(0)
}

// --------------------------------------------------------------------------- PACCOR

fn cmd_export_paccor(a: &[String]) -> Result<u8, String> {
    let a = parse_args(a, &["--output", "-o", "--holder-cert-out", "--paccor-os"], &[])?;
    let [path] = a.pos.as_slice() else {
        return Err("usage: hwpassport export-paccor REPORT.json [--paccor-os linux|windows] [--output FILE] [--holder-cert-out FILE.pem]".into());
    };
    let report = load(path)?;
    let flavor = match a.opt("--paccor-os") {
        None => paccor::Flavor::Linux,
        Some(s) => paccor::Flavor::parse(s).ok_or_else(|| format!("--paccor-os: expected linux or windows, got '{s}'"))?,
    };
    let (manifest, warnings) = paccor::export(&report, flavor);
    let json = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?;
    let out = a.opt("--output").or(a.opt("-o"));
    write_out(out, &json)?;
    for w in &warnings {
        eprintln!("warning: {w}");
    }
    if let Some(p) = out {
        eprintln!("wrote {p}: {} component(s)", manifest.components.len());
    }
    if let Some(p) = a.opt("--holder-cert-out") {
        let der = paccor::holder_cert(&report).ok_or_else(|| {
            let b = tpm::ek_binding(&report);
            format!("no EK certificate to write ({}: {})", b.status.as_str(), b.detail)
        })?;
        let b64 = base64_encode(&der);
        let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
        for line in b64.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(line).unwrap());
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
        std::fs::write(p, pem).map_err(|e| format!("{p}: {e}"))?;
        eprintln!("wrote {p}: EK certificate for --holder-cert");
    }
    Ok(0)
}

fn base64_encode(b: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for ch in b.chunks(3) {
        let n = (u32::from(ch[0]) << 16) | (u32::from(*ch.get(1).unwrap_or(&0)) << 8) | u32::from(*ch.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= ch.len() {
                s.push(T[(n >> (18 - 6 * i)) as usize & 63] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}

// --------------------------------------------------------------------------- diff

fn show(o: &Option<compare::Observed>) -> String {
    match o {
        None => "(missing)".into(),
        Some(o) => match (&o.state, &o.value) {
            (State::Present, Some(v)) => v.to_string(),
            (State::Placeholder, Some(v)) => format!("{v} [placeholder]"),
            (s, _) => format!("<{}>", s.as_str()),
        },
    }
}

fn mark(o: Outcome) -> &'static str {
    match o {
        Outcome::Match => "  OK  ",
        Outcome::Mismatch => " DIFF ",
        Outcome::PlaceholderMatch => " PH=  ",
        Outcome::NoValue => " none ",
        Outcome::Unverifiable => "  ??  ",
        Outcome::OnlyLeft => " L-ONLY",
        Outcome::OnlyRight => " R-ONLY",
    }
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let t: String = s.chars().take(n.saturating_sub(1)).collect();
        format!("{t}…")
    }
}

fn cmd_diff(a: &[String]) -> Result<u8, String> {
    let a = parse_args(a, &[], &["--json", "--all"])?;
    let [l, r] = a.pos.as_slice() else {
        return Err("diff needs exactly two report files".into());
    };
    let (left, right) = (load(l)?, load(r)?);
    let cmp = compare::compare(&left, &right);
    let code = if matches!(cmp.verdict, compare::Verdict::Consistent) { 0 } else { 1 };

    if a.flag("--json") {
        println!("{}", serde_json::to_string_pretty(&cmp).map_err(|e| e.to_string())?);
        return Ok(code);
    }

    let lname = format!("{} ({})", left.environment.os, Path::new(l).file_name().unwrap_or_default().to_string_lossy());
    let rname = format!("{} ({})", right.environment.os, Path::new(r).file_name().unwrap_or_default().to_string_lossy());
    println!("LEFT : {lname}  collected {}", left.collected_at);
    println!("RIGHT: {rname}  collected {}", right.collected_at);
    print_raw(&left, &right, cmp.raw_smbios.as_ref());
    println!();
    println!("{:<7} {:<34} {:<13} {:<28} {:<28}", "RESULT", "ATTRIBUTE", "CATEGORY", "LEFT", "RIGHT");
    let mut hidden = 0;
    // Components one side did not try to collect (source not_implemented,
    // e.g. PCI in the UEFI front-end): summarized instead of listed.
    let mut not_collected: std::collections::BTreeMap<(&str, String), std::collections::BTreeSet<&str>> = Default::default();
    for x in &cmp.results {
        let side = match (&x.left, &x.right) {
            (None, Some(_)) => Some("LEFT"),
            (Some(_), None) => Some("RIGHT"),
            _ => None,
        };
        if let (Outcome::Unverifiable, Some(side)) = (x.outcome, side) {
            if !a.flag("--all") {
                let class = x.component.split('[').next().unwrap_or("").to_string();
                not_collected.entry((side, class)).or_default().insert(x.component.as_str());
                continue;
            }
        }
        if !a.flag("--all")
            && matches!(x.outcome, Outcome::Match | Outcome::NoValue | Outcome::PlaceholderMatch)
        {
            hidden += 1;
            continue;
        }
        println!(
            "{:<7} {:<34} {:<13} {:<28} {:<28}",
            mark(x.outcome),
            truncate(&format!("{}.{}", x.component, x.attribute), 34),
            x.category.as_str(),
            truncate(&show(&x.left), 28),
            truncate(&show(&x.right), 28)
        );
    }
    if hidden > 0 {
        println!("({hidden} matching / empty / placeholder attributes hidden; use --all to show)");
    }
    for ((side, class), comps) in &not_collected {
        println!("  ??    {class}: {} component(s) not collected by {side} (source not implemented there)", comps.len());
    }
    let c = &cmp.counts;
    println!();
    println!(
        "match {}  mismatch {}  unverifiable {}  placeholder {}  no-value {}  only-left {}  only-right {}",
        c.r#match, c.mismatch, c.unverifiable, c.placeholder_match, c.no_value, c.only_left, c.only_right
    );
    println!("VERDICT: {}", cmp.verdict.as_str());
    Ok(code)
}

fn byte(b: Option<u8>) -> String {
    b.map(|v| format!("0x{v:02x}")).unwrap_or_else(|| "--".into())
}

fn print_raw(left: &Report, right: &Report, raw: Option<&compare::RawComparison>) {
    let Some(raw) = raw else {
        // Reports from hwpassport 0.1.0 only carry a table hash.
        let lsm = left.sources.iter().find(|s| s.name == "smbios").and_then(|s| s.sha256.clone());
        let rsm = right.sources.iter().find(|s| s.name == "smbios").and_then(|s| s.sha256.clone());
        match (lsm, rsm) {
            (Some(x), Some(y)) if x == y => println!("raw SMBIOS table: byte-identical (sha256 {})", &x[..16]),
            (Some(_), Some(_)) => println!(
                "raw SMBIOS table: DIFFERENT bytes (re-collect with hwpassport >= 0.2 to locate them)"
            ),
            _ => println!("raw SMBIOS table: not available on both sides"),
        }
        return;
    };
    if raw.identical {
        println!("raw SMBIOS table: byte-identical ({} structures)", raw.identical_structures);
        return;
    }
    println!(
        "raw SMBIOS table: {} of {} structures differ ({} identical)",
        raw.differences.len(),
        raw.structures_left.max(raw.structures_right),
        raw.identical_structures
    );
    for d in &raw.differences {
        let impact = if d.extracted {
            "used for attributes: see table below"
        } else {
            "not used for attributes"
        };
        let what = match d.status {
            compare::RawStatus::Differs => format!("{} byte(s) differ", d.differing_bytes),
            compare::RawStatus::OnlyLeft => "only in LEFT".into(),
            compare::RawStatus::OnlyRight => "only in RIGHT".into(),
            compare::RawStatus::Identical => "identical".into(),
        };
        println!(
            "  type {:>3} ({}) handle 0x{:04x}: {what}  [{impact}]",
            d.ty, d.type_name, d.handle
        );
        if d.left_len != d.right_len && d.status == compare::RawStatus::Differs {
            println!(
                "      length: {} -> {} bytes",
                d.left_len.unwrap_or(0),
                d.right_len.unwrap_or(0)
            );
        }
        for b in &d.bytes {
            println!(
                "      +0x{:02x} ({:<9}) {} -> {}",
                b.offset,
                b.area,
                byte(b.left),
                byte(b.right)
            );
        }
        if d.differing_bytes as usize > d.bytes.len() {
            println!("      ... {} more", d.differing_bytes as usize - d.bytes.len());
        }
    }
}

// --------------------------------------------------------------------------- profile

fn cmd_profile(a: &[String]) -> Result<u8, String> {
    let a = parse_args(a, &[], &["--portable", "--json"])?;
    if !a.flag("--portable") {
        return Err("only 'profile --portable' is supported".into());
    }
    if a.pos.is_empty() {
        return Err("profile needs at least one report file".into());
    }
    let reports = a.pos.iter().map(|p| load(p)).collect::<Result<Vec<_>, _>>()?;
    let prof = compare::portable_profile(&reports);
    if a.flag("--json") {
        println!("{}", serde_json::to_string_pretty(&prof).map_err(|e| e.to_string())?);
        return Ok(0);
    }
    let envs: Vec<String> = reports.iter().map(|r| r.environment.os.clone()).collect();
    println!("environments: {}", envs.join(", "));
    for rec in [Recommendation::Certify, Recommendation::Track, Recommendation::Exclude] {
        let rows: Vec<_> = prof.iter().filter(|e| e.recommendation == rec).collect();
        println!();
        println!("== {} ({}) ==", rec.as_str().to_uppercase(), rows.len());
        for e in rows {
            let v = e.value.as_ref().map(|v| v.to_string()).unwrap_or_default();
            println!(
                "  {:<34} {:<13} {:<30} {}",
                truncate(&format!("{}.{}", e.component, e.attribute), 34),
                e.category.as_str(),
                truncate(&v, 30),
                e.reason
            );
        }
    }
    Ok(0)
}

// --------------------------------------------------------------------------- capabilities / dump

fn cmd_capabilities() -> Result<u8, String> {
    println!("environment: {} / {}", collect::OS_NAME, std::env::consts::ARCH);
    println!();
    println!("{:<8} {:<16} {:<40} DETAIL", "SOURCE", "STATUS", "METHOD");
    for c in collect::capabilities() {
        println!("{:<8} {:<16} {:<40} {}", c.source, c.status.as_str(), truncate(&c.method, 40), c.detail);
    }
    Ok(0)
}

fn cmd_dump(a: &[String]) -> Result<u8, String> {
    let a = parse_args(a, &["--output", "-o"], &[])?;
    let out = a.opt("--output").or(a.opt("-o")).ok_or("dump-smbios needs --output FILE")?;
    let raw = collect::smbios::read().map_err(|e| e.to_string())?;
    collect::smbios::write_dump(&raw, Path::new(out)).map_err(|e| format!("{out}: {e}"))?;
    eprintln!("wrote {out}: SMBIOS {} ({} bytes) via {}", raw.version, raw.table.len(), raw.method);
    Ok(0)
}

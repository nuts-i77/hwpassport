//! Comparison of reports (cross-OS consistency) and portable-profile analysis.
//!
//! Core rule: **"could not be read" is never treated as "matches".**

use crate::model::{Attribute, Category, Report, State, Value};
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Both present and equal.
    Match,
    /// Values or states differ.
    Mismatch,
    /// Same firmware placeholder on both sides: consistent, but not identifying.
    PlaceholderMatch,
    /// Absent on both sides: consistent, but carries no information.
    NoValue,
    /// At least one side could not be read: cannot be verified.
    Unverifiable,
    /// Only present in the left / right report.
    OnlyLeft,
    OnlyRight,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Match => "match",
            Outcome::Mismatch => "mismatch",
            Outcome::PlaceholderMatch => "placeholder_match",
            Outcome::NoValue => "no_value",
            Outcome::Unverifiable => "unverifiable",
            Outcome::OnlyLeft => "only_left",
            Outcome::OnlyRight => "only_right",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observed {
    pub state: State,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
}

impl From<&Attribute> for Observed {
    fn from(a: &Attribute) -> Self {
        Observed { state: a.state, value: a.value.clone() }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttrResult {
    pub component: String,
    pub attribute: String,
    pub category: Category,
    pub outcome: Outcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left: Option<Observed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub right: Option<Observed>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Every strict attribute matched; nothing else changed.
    Consistent,
    /// Strict attributes matched; mutable / OS-dependent attributes differ
    /// (e.g. BIOS update, hypervisor on/off). Needs a policy decision.
    ConsistentWithChanges,
    /// No contradiction found, but some strict attributes could not be verified.
    PartiallyVerified,
    /// A strict attribute (identity / product / configuration) differs.
    Inconsistent,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Consistent => "consistent",
            Verdict::ConsistentWithChanges => "consistent_with_changes",
            Verdict::PartiallyVerified => "partially_verified",
            Verdict::Inconsistent => "inconsistent",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    pub r#match: usize,
    pub mismatch: usize,
    pub placeholder_match: usize,
    pub no_value: usize,
    pub unverifiable: usize,
    pub only_left: usize,
    pub only_right: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Comparison {
    pub verdict: Verdict,
    pub counts: Counts,
    pub results: Vec<AttrResult>,
    /// Byte-level comparison of the raw SMBIOS tables (informational: the
    /// verdict is decided by the normalized attributes). `None` when either
    /// report carries no raw structures.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_smbios: Option<RawComparison>,
}

// ---------------------------------------------------------------------------
// Raw SMBIOS structure comparison
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawStatus {
    Identical,
    Differs,
    OnlyLeft,
    OnlyRight,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByteDiff {
    /// Offset within the structure.
    pub offset: u32,
    /// `formatted` (fixed fields) or `strings` (string set).
    pub area: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub right: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructureDiff {
    #[serde(rename = "type")]
    pub ty: u8,
    pub type_name: String,
    pub handle: u16,
    pub status: RawStatus,
    /// True if hwpassport extracts attributes from this structure type, i.e.
    /// the difference may affect the attribute comparison.
    pub extracted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left_len: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub right_len: Option<u32>,
    pub differing_bytes: u32,
    /// First differing bytes (at most [`MAX_BYTE_DIFFS`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bytes: Vec<ByteDiff>,
}

pub const MAX_BYTE_DIFFS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawComparison {
    pub identical: bool,
    pub structures_left: u32,
    pub structures_right: u32,
    pub identical_structures: u32,
    /// Non-identical structures only.
    pub differences: Vec<StructureDiff>,
}

/// Compare raw SMBIOS structures, matched by (type, handle).
pub fn compare_raw(
    left: &[crate::smbios::RawStructure],
    right: &[crate::smbios::RawStructure],
) -> RawComparison {
    use crate::smbios::{type_name, EXTRACTED_TYPES};
    let key = |s: &crate::smbios::RawStructure| (s.ty, s.handle);
    let lm: BTreeMap<_, _> = left.iter().map(|s| (key(s), s)).collect();
    let rm: BTreeMap<_, _> = right.iter().map(|s| (key(s), s)).collect();
    let mut keys: Vec<_> = lm.keys().chain(rm.keys()).copied().collect();
    keys.sort();
    keys.dedup();

    let mut differences = Vec::new();
    let mut identical_structures = 0u32;
    for k in keys {
        let (l, r) = (lm.get(&k), rm.get(&k));
        let mut d = StructureDiff {
            ty: k.0,
            type_name: String::from(type_name(k.0)),
            handle: k.1,
            status: RawStatus::Identical,
            extracted: EXTRACTED_TYPES.contains(&k.0),
            left_len: l.map(|s| (s.hex.len() / 2) as u32),
            right_len: r.map(|s| (s.hex.len() / 2) as u32),
            differing_bytes: 0,
            bytes: Vec::new(),
        };
        match (l, r) {
            (Some(l), Some(r)) => {
                if l.hex == r.hex {
                    identical_structures += 1;
                    continue;
                }
                d.status = RawStatus::Differs;
                let (lb, rb) = (l.bytes(), r.bytes());
                let fl = usize::from(l.formatted_len.min(r.formatted_len));
                for i in 0..lb.len().max(rb.len()) {
                    let (x, y) = (lb.get(i).copied(), rb.get(i).copied());
                    if x != y {
                        d.differing_bytes += 1;
                        if d.bytes.len() < MAX_BYTE_DIFFS {
                            d.bytes.push(ByteDiff {
                                offset: i as u32,
                                area: String::from(if i < fl { "formatted" } else { "strings" }),
                                left: x,
                                right: y,
                            });
                        }
                    }
                }
            }
            (Some(_), None) => d.status = RawStatus::OnlyLeft,
            (None, Some(_)) => d.status = RawStatus::OnlyRight,
            (None, None) => unreachable!(),
        }
        differences.push(d);
    }
    RawComparison {
        identical: differences.is_empty(),
        structures_left: left.len() as u32,
        structures_right: right.len() as u32,
        identical_structures,
        differences,
    }
}

type Key = (String, String);

fn index(r: &Report) -> BTreeMap<Key, &Attribute> {
    let mut m = BTreeMap::new();
    for c in &r.components {
        for a in &c.attributes {
            m.insert((c.id.clone(), a.name.clone()), a);
        }
    }
    m
}

fn outcome_of(l: &Attribute, r: &Attribute) -> Outcome {
    use State::*;
    match (l.state, r.state) {
        (Unavailable, _) | (_, Unavailable) => Outcome::Unverifiable,
        (Absent, Absent) => Outcome::NoValue,
        (Present, Present) if l.value == r.value => Outcome::Match,
        (Placeholder, Placeholder) if l.value == r.value => Outcome::PlaceholderMatch,
        _ => Outcome::Mismatch,
    }
}

/// Whether `report` did not try to read the source a component class comes
/// from (e.g. the UEFI front-end before PCI support): the component's absence
/// there is "not collected", not "not present".
fn not_collected(report: &Report, class: &str) -> bool {
    report.sources.iter().any(|s| s.name == class && s.status == crate::model::SourceStatus::NotImplemented)
}

fn class_of<'a>(r: &'a Report, id: &str) -> &'a str {
    r.component(id).map(|c| c.class.as_str()).unwrap_or("")
}

/// Compare two reports attribute by attribute.
pub fn compare(left: &Report, right: &Report) -> Comparison {
    let li = index(left);
    let ri = index(right);
    let mut keys: Vec<&Key> = li.keys().chain(ri.keys()).collect();
    keys.sort();
    keys.dedup();

    let mut results = Vec::new();
    let mut counts = Counts::default();
    let (mut inconsistent, mut partial, mut changes) = (false, false, false);

    for k in keys {
        let l = li.get(k).copied();
        let r = ri.get(k).copied();
        let (outcome, category) = match (l, r) {
            (Some(l), Some(r)) => (outcome_of(l, r), l.category.max_strictness(r.category)),
            (Some(l), None) if not_collected(right, class_of(left, &k.0)) => (Outcome::Unverifiable, l.category),
            (None, Some(r)) if not_collected(left, class_of(right, &k.0)) => (Outcome::Unverifiable, r.category),
            (Some(l), None) => (Outcome::OnlyLeft, l.category),
            (None, Some(r)) => (Outcome::OnlyRight, r.category),
            (None, None) => unreachable!(),
        };
        match outcome {
            Outcome::Match => counts.r#match += 1,
            Outcome::Mismatch => counts.mismatch += 1,
            Outcome::PlaceholderMatch => counts.placeholder_match += 1,
            Outcome::NoValue => counts.no_value += 1,
            Outcome::Unverifiable => counts.unverifiable += 1,
            Outcome::OnlyLeft => counts.only_left += 1,
            Outcome::OnlyRight => counts.only_right += 1,
        }
        let differs = matches!(outcome, Outcome::Mismatch | Outcome::OnlyLeft | Outcome::OnlyRight);
        if category.is_strict() {
            inconsistent |= differs;
            partial |= outcome == Outcome::Unverifiable;
        } else if matches!(category, Category::Mutable | Category::OsDependent) {
            changes |= differs;
        }
        results.push(AttrResult {
            component: k.0.clone(),
            attribute: k.1.clone(),
            category,
            outcome,
            left: l.map(Observed::from),
            right: r.map(Observed::from),
        });
    }

    let verdict = if inconsistent {
        Verdict::Inconsistent
    } else if partial {
        Verdict::PartiallyVerified
    } else if changes {
        Verdict::ConsistentWithChanges
    } else {
        Verdict::Consistent
    };
    let raw_smbios = if left.raw_smbios.is_empty() || right.raw_smbios.is_empty() {
        None
    } else {
        Some(compare_raw(&left.raw_smbios, &right.raw_smbios))
    };
    Comparison { verdict, counts, results, raw_smbios }
}

impl Category {
    /// When two reports disagree on the category of the same attribute
    /// (different tool versions), use the stricter one.
    fn max_strictness(self, other: Category) -> Category {
        if self <= other { self } else { other }
    }
}

// ---------------------------------------------------------------------------
// Portable profile: which attributes can go into a Platform Certificate?
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Recommendation {
    /// Consistent across all environments and hardware-bound: certify it.
    Certify,
    /// Consistent but legitimately changeable: record, verify under a change policy.
    Track,
    /// Do not use for verification.
    Exclude,
}

impl Recommendation {
    pub fn as_str(self) -> &'static str {
        match self {
            Recommendation::Certify => "certify",
            Recommendation::Track => "track",
            Recommendation::Exclude => "exclude",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileEntry {
    pub component: String,
    pub attribute: String,
    pub category: Category,
    pub recommendation: Recommendation,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
}

/// Decide, for every attribute seen in any report, whether it is portable
/// across all given environments (e.g. Windows + Linux + UEFI captures of the
/// same machine).
pub fn portable_profile(reports: &[Report]) -> Vec<ProfileEntry> {
    let indexes: Vec<_> = reports.iter().map(index).collect();
    let mut keys: Vec<&Key> = indexes.iter().flat_map(|m| m.keys()).collect();
    keys.sort();
    keys.dedup();

    let mut out = Vec::new();
    for k in keys {
        let seen: Vec<Option<&Attribute>> = indexes.iter().map(|m| m.get(k).copied()).collect();
        let first = seen.iter().flatten().next().copied().expect("key comes from some report");
        let category = first.category;
        let entry = |rec, reason: String, value: Option<Value>| ProfileEntry {
            component: k.0.clone(),
            attribute: k.1.clone(),
            category,
            recommendation: rec,
            reason,
            value,
        };

        if matches!(category, Category::Dynamic | Category::OsDependent) {
            out.push(entry(
                Recommendation::Exclude,
                format!("category '{}' is never certified", category.as_str()),
                None,
            ));
            continue;
        }
        if let Some(i) = seen.iter().position(|a| a.is_none()) {
            out.push(entry(Recommendation::Exclude, format!("missing in report #{}", i + 1), None));
            continue;
        }
        let all: Vec<&Attribute> = seen.into_iter().flatten().collect();
        if let Some((i, a)) = all.iter().enumerate().find(|(_, a)| a.state != State::Present) {
            out.push(entry(
                Recommendation::Exclude,
                format!("state '{}' in report #{}", a.state.as_str(), i + 1),
                None,
            ));
            continue;
        }
        if all.iter().any(|a| a.value != all[0].value) {
            out.push(entry(Recommendation::Exclude, String::from("value differs between reports"), None));
            continue;
        }
        let rec = if category == Category::Mutable { Recommendation::Track } else { Recommendation::Certify };
        let reason = if reports.len() > 1 {
            format!("identical in all {} reports", reports.len())
        } else {
            String::from("present (single report: cross-OS consistency not yet tested)")
        };
        out.push(entry(rec, reason, all[0].value.clone()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::*;
    use crate::smbios;
    use alloc::string::ToString;
    use alloc::vec;

    fn report(os: &str) -> Report {
        let raw = smbios::tests::sample_table();
        let t = smbios::parse(&raw);
        Report {
            schema: crate::SCHEMA.to_string(),
            tool: ToolInfo { name: "t".into(), version: "0".into() },
            collected_at: "x".into(),
            environment: Environment { os: os.into(), os_detail: None, arch: "x86_64".into(), elevated: None },
            sources: vec![],
            components: smbios::extract(&t, smbios::SmbiosVersion::new(3, 4, 0)),
            raw_smbios: smbios::raw_structures(&t),
            attachments: Vec::new(),
        }
    }

    #[test]
    fn raw_oem_byte_difference_is_located() {
        let a = report("windows");
        let mut b = report("linux");
        // Append an OEM structure (type 219) to both, differing in one byte.
        let oem = |v: u8| smbios::RawStructure {
            ty: 219,
            handle: 0x52,
            offset: 0,
            formatted_len: 0x10,
            hex: crate::normalize::hex(&[219, 0x10, 0x52, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, v, 0, 0, 0]),
        };
        let mut a = a;
        a.raw_smbios.push(oem(0x8b));
        b.raw_smbios.push(oem(0x86));
        let c = compare(&a, &b);
        assert_eq!(c.verdict, Verdict::Consistent, "raw-only difference must not change the verdict");
        let raw = c.raw_smbios.unwrap();
        assert!(!raw.identical);
        assert_eq!(raw.differences.len(), 1);
        let d = &raw.differences[0];
        assert_eq!((d.ty, d.handle, d.status, d.extracted), (219, 0x52, RawStatus::Differs, false));
        assert_eq!(d.differing_bytes, 1);
        assert_eq!(d.bytes[0], ByteDiff { offset: 0x0e, area: "formatted".into(), left: Some(0x8b), right: Some(0x86) });
    }

    #[test]
    fn old_reports_without_raw_data_still_compare() {
        let mut a = report("windows");
        a.raw_smbios.clear();
        let c = compare(&a, &report("linux"));
        assert!(c.raw_smbios.is_none());
        assert_eq!(c.verdict, Verdict::Consistent);
    }

    fn set(r: &mut Report, comp: &str, attr: &str, f: impl FnOnce(&mut Attribute)) {
        let c = r.components.iter_mut().find(|c| c.id == comp).unwrap();
        f(c.attributes.iter_mut().find(|a| a.name == attr).unwrap());
    }

    /// A component whose source one side did not try to read (status
    /// `not_implemented`, e.g. an early UEFI build) is "unverifiable", not
    /// "only on one side"; with the source actually read, a missing
    /// component is still a contradiction.
    #[test]
    fn not_collected_source_is_unverifiable_not_missing() {
        let mut a = report("uefi");
        let mut b = report("linux");
        let mut pci = Component::new("pci[00:1f.6]".into(), "pci");
        pci.attributes.push(Attribute::present("vendor_id", Category::Product, "t".into(), Value::Text("8086".into())));
        b.components.push(pci);
        let src = |status| SourceRecord {
            name: "pci".into(),
            method: "-".into(),
            status,
            version: None,
            bytes: None,
            sha256: None,
            detail: None,
            warnings: vec![],
        };
        a.sources.push(src(SourceStatus::NotImplemented));
        let c = compare(&a, &b);
        assert_eq!(c.verdict, Verdict::PartiallyVerified);
        assert_eq!((c.counts.only_right, c.counts.unverifiable), (0, 1));

        a.sources[0] = src(SourceStatus::Ok);
        let c = compare(&a, &b);
        assert_eq!(c.verdict, Verdict::Inconsistent);
        assert_eq!(c.counts.only_right, 1);
    }

    #[test]
    fn identical_is_consistent() {
        let c = compare(&report("windows"), &report("linux"));
        assert_eq!(c.verdict, Verdict::Consistent);
        assert_eq!(c.counts.mismatch, 0);
    }

    #[test]
    fn unavailable_is_never_a_match() {
        let a = report("windows");
        let mut b = report("linux");
        set(&mut b, "memory[0]", "serial_number", |a| {
            a.state = State::Unavailable;
            a.value = None;
        });
        let c = compare(&a, &b);
        assert_eq!(c.verdict, Verdict::PartiallyVerified);
        assert_eq!(c.counts.unverifiable, 1);
    }

    #[test]
    fn serial_change_is_inconsistent_and_firmware_update_is_a_change() {
        let a = report("windows");
        let mut b = report("linux");
        set(&mut b, "memory[0]", "asset_tag", |a| {
            a.state = State::Present;
            a.value = Some(Value::Text("NEW".into()));
        });
        assert_eq!(compare(&a, &b).verdict, Verdict::ConsistentWithChanges);
        set(&mut b, "system", "serial_number", |a| a.value = Some(Value::Text("OTHER".into())));
        assert_eq!(compare(&a, &b).verdict, Verdict::Inconsistent);
    }

    #[test]
    fn profile_excludes_placeholders() {
        let p = portable_profile(&[report("windows"), report("linux")]);
        let fam = p.iter().find(|e| e.component == "system" && e.attribute == "family").unwrap();
        assert_eq!(fam.recommendation, Recommendation::Exclude);
        let sn = p.iter().find(|e| e.component == "system" && e.attribute == "serial_number").unwrap();
        assert_eq!(sn.recommendation, Recommendation::Certify);
    }
}

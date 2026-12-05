//! Report data model.
//!
//! Design rules
//! * Every attribute carries its **provenance** (`source`) and a **state**.
//! * A value that could not be obtained is never replaced by `""` or `0`:
//!   it is `state = unavailable` with no value.
//! * Every attribute is classified into a [`Category`] that tells whether it
//!   is suitable for a Platform Certificate.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use serde::{Deserialize, Serialize};

/// What kind of information an attribute is (see design doc section 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    /// Identifies an individual part (serial numbers, UUID, EK ...).
    Identity,
    /// Identifies a product / model (model names, PCI IDs, CPUID signature).
    Product,
    /// Describes the build configuration (capacity, slot, core count ...).
    Configuration,
    /// Legitimately changeable (firmware versions, asset tags ...).
    Mutable,
    /// Depends on the running OS / hypervisor, not on the hardware.
    OsDependent,
    /// Changes at run time (current clock, temperature ...). Never certified.
    Dynamic,
}

impl Category {
    /// Categories whose disagreement means "different hardware".
    pub fn is_strict(self) -> bool {
        matches!(self, Category::Identity | Category::Product | Category::Configuration)
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Category::Identity => "identity",
            Category::Product => "product",
            Category::Configuration => "configuration",
            Category::Mutable => "mutable",
            Category::OsDependent => "os_dependent",
            Category::Dynamic => "dynamic",
        }
    }
}

/// Observation state of an attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// A meaningful value was read.
    Present,
    /// A value was read but it is a firmware filler such as
    /// "To Be Filled By O.E.M." — it must not be used for identification.
    Placeholder,
    /// The field exists but the firmware reports "no value"
    /// (string index 0, all-zero UUID, empty slot ...).
    Absent,
    /// The value could not be obtained (not defined in this structure
    /// version, access denied, not implemented on this OS ...).
    Unavailable,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Present => "present",
            State::Placeholder => "placeholder",
            State::Absent => "absent",
            State::Unavailable => "unavailable",
        }
    }
}

/// Normalized value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Value {
    Bool(bool),
    Integer(u64),
    Text(String),
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Bool(b) => write!(f, "{b}"),
            Value::Integer(i) => write!(f, "{i}"),
            Value::Text(s) => f.write_str(s),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attribute {
    pub name: String,
    pub category: Category,
    pub state: State,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
    /// Original value before normalization, only when it differs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw: Option<String>,
    /// Where the value came from, e.g. `smbios:t1@0x07` or `cpuid:0x1.eax`.
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl Attribute {
    pub fn new(name: &str, category: Category, state: State, source: String) -> Self {
        Attribute {
            name: name.to_string(),
            category,
            state,
            value: None,
            raw: None,
            source,
            note: None,
        }
    }
    pub fn present(name: &str, category: Category, source: String, value: Value) -> Self {
        let mut a = Self::new(name, category, State::Present, source);
        a.value = Some(value);
        a
    }
    pub fn unavailable(name: &str, category: Category, source: String, note: &str) -> Self {
        Self::new(name, category, State::Unavailable, source).with_note(note)
    }
    pub fn absent(name: &str, category: Category, source: String, note: &str) -> Self {
        Self::new(name, category, State::Absent, source).with_note(note)
    }
    pub fn with_note(mut self, note: &str) -> Self {
        self.note = Some(note.to_string());
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Component {
    /// Stable identifier, e.g. `system`, `memory[2]`, `cpu`.
    pub id: String,
    /// Component class, e.g. `memory`, `processor`, `baseboard`.
    pub class: String,
    pub attributes: Vec<Attribute>,
}

impl Component {
    pub fn new(id: String, class: &str) -> Self {
        Component { id, class: class.to_string(), attributes: Vec::new() }
    }
    pub fn attr(&self, name: &str) -> Option<&Attribute> {
        self.attributes.iter().find(|a| a.name == name)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceStatus {
    Ok,
    /// Source exists on this platform but reading it failed.
    Failed,
    /// Reading requires more privileges.
    AccessDenied,
    /// Not supported on this OS / architecture.
    Unsupported,
    /// Planned but not implemented in this version.
    NotImplemented,
}

impl SourceStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            SourceStatus::Ok => "ok",
            SourceStatus::Failed => "failed",
            SourceStatus::AccessDenied => "access_denied",
            SourceStatus::Unsupported => "unsupported",
            SourceStatus::NotImplemented => "not_implemented",
        }
    }
}

/// Record of one acquisition source (what was read, how, and whether it worked).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceRecord {
    pub name: String,
    pub method: String,
    pub status: SourceStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    /// SHA-256 of the raw data (e.g. raw SMBIOS table), lowercase hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolInfo {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Environment {
    /// `windows`, `linux`, `uefi` ...
    pub os: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_detail: Option<String>,
    pub arch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elevated: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub schema: String,
    pub tool: ToolInfo,
    pub collected_at: String,
    pub environment: Environment,
    pub sources: Vec<SourceRecord>,
    pub components: Vec<Component>,
    /// Raw SMBIOS structures, for byte-level cross-OS comparison.
    /// Absent in reports produced by hwpassport 0.1.0.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub raw_smbios: Vec<crate::smbios::RawStructure>,
    /// Data supplied from outside the machine after collection (e.g. an EK
    /// certificate brought in on removable media). Kept apart from
    /// `components`, which hold only what was observed on the hardware, and
    /// never compared by `diff`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<Component>,
}

impl Report {
    pub fn component(&self, id: &str) -> Option<&Component> {
        self.components.iter().find(|c| c.id == id)
    }
}

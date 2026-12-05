//! Network interface identification by *permanent* (burned-in) MAC address.
//!
//! The current MAC address can be changed by the OS (randomization, teaming,
//! user override) and is therefore recorded only as OS-dependent information.

use crate::model::{Attribute, Category, Component, Value};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NicRaw {
    /// Location key of the adapter's PCI function (`pci::location_key`),
    /// if it is a PCI device. Same key as the `pci[...]` component.
    pub pci: Option<String>,
    pub permanent_mac: Option<[u8; 6]>,
    pub current_mac: Option<[u8; 6]>,
    pub wireless: Option<bool>,
    /// OS interface name (`Ethernet 2`, `enp2s0`): OS-dependent.
    pub os_name: String,
    /// Source description for the permanent MAC (`ethtool:GPERMADDR`, `iphlpapi:...`).
    pub source: String,
}

pub fn mac_string(m: &[u8; 6]) -> String {
    let parts: Vec<String> = m.iter().map(|b| format!("{b:02x}")).collect();
    parts.join(":")
}

fn valid(m: &[u8; 6]) -> bool {
    m.iter().any(|&b| b != 0) && m.iter().any(|&b| b != 0xFF)
}

pub fn component_id(raw: &NicRaw) -> String {
    match (&raw.pci, &raw.permanent_mac) {
        (Some(k), _) => format!("nic[{k}]"),
        (None, Some(m)) if valid(m) => format!("nic[{}]", mac_string(m)),
        _ => format!("nic[{}]", raw.os_name),
    }
}

pub fn extract(raw: &NicRaw) -> Component {
    use Category::*;
    let mut c = Component::new(component_id(raw), "nic");
    let src = |f: &str| format!("{}#{f}", raw.source);
    c.attributes.push(match &raw.permanent_mac {
        Some(m) if valid(m) => Attribute::present("permanent_mac", Identity, src("permanent"), Value::Text(mac_string(m))),
        Some(_) => Attribute::absent("permanent_mac", Identity, src("permanent"), "all-zero / broadcast address"),
        None => Attribute::unavailable("permanent_mac", Identity, src("permanent"), "permanent address not readable"),
    });
    if let Some(w) = raw.wireless {
        c.attributes.push(Attribute::present("wireless", Product, src("type"), Value::Bool(w)));
    }
    if let Some(m) = &raw.current_mac {
        c.attributes.push(
            Attribute::present("current_mac", OsDependent, src("current"), Value::Text(mac_string(m)))
                .with_note("may be randomized or overridden by the OS"),
        );
    }
    c.attributes.push(Attribute::present(
        "os_interface_name",
        OsDependent,
        src("name"),
        Value::Text(raw.os_name.clone()),
    ));
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyed_by_pci_location() {
        let raw = NicRaw {
            pci: Some("00:1f.6".into()),
            permanent_mac: Some([0x02, 0x00, 0x5e, 0x10, 0x20, 0x30]),
            current_mac: None,
            wireless: Some(false),
            os_name: "eth0".into(),
            source: "t".into(),
        };
        let c = extract(&raw);
        assert_eq!(c.id, "nic[00:1f.6]");
        assert_eq!(c.attr("permanent_mac").unwrap().value, Some(Value::Text("02:00:5e:10:20:30".into())));
    }
}

//! CPUID interpretation. The OS front-end executes the instruction and hands
//! the raw registers to [`extract`], so Windows, Linux and UEFI produce the
//! same normalized output.

use crate::model::{Attribute, Category, Component, Value};
use crate::normalize::firmware_string;
use alloc::format;
use alloc::string::String;

/// Raw CPUID registers needed by [`extract`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuidRaw {
    /// Leaf 0: EBX, EDX, ECX concatenated (e.g. "GenuineIntel").
    pub vendor: [u8; 12],
    pub max_leaf: u32,
    /// Leaf 1: (EAX, EBX, ECX, EDX)
    pub leaf1: Option<[u32; 4]>,
    /// Leaves 0x8000_0002..=0x8000_0004 (48 bytes).
    pub brand: Option<[u8; 48]>,
}

pub fn extract(raw: &CpuidRaw) -> Component {
    use Category::*;
    let mut c = Component::new(String::from("cpu"), "cpu");
    let src = |s: &str| format!("cpuid:{s}");

    c.attributes.push(Attribute::present(
        "vendor",
        Product,
        src("0x0.ebx_edx_ecx"),
        Value::Text(firmware_string(&raw.vendor)),
    ));

    match raw.brand {
        Some(b) => {
            let v = firmware_string(&b);
            let mut a = Attribute::present("brand", Product, src("0x80000002-4"), Value::Text(v.clone()));
            let r = String::from_utf8_lossy(&b);
            if r != v.as_str() {
                a.raw = Some(String::from(r));
            }
            c.attributes.push(a);
        }
        None => c.attributes.push(Attribute::unavailable(
            "brand",
            Product,
            src("0x80000002-4"),
            "brand string leaves not supported",
        )),
    }

    match raw.leaf1 {
        Some([eax, _ebx, ecx, _edx]) => {
            let base_family = (eax >> 8) & 0xF;
            let ext_family = (eax >> 20) & 0xFF;
            let base_model = (eax >> 4) & 0xF;
            let ext_model = (eax >> 16) & 0xF;
            let family = if base_family == 0xF { base_family + ext_family } else { base_family };
            let model = if base_family == 0x6 || base_family == 0xF {
                (ext_model << 4) | base_model
            } else {
                base_model
            };
            c.attributes.push(Attribute::present(
                "signature",
                Product,
                src("0x1.eax"),
                Value::Text(format!("{eax:08x}")),
            ));
            c.attributes.push(Attribute::present("family", Product, src("0x1.eax"), Value::Integer(family.into())));
            c.attributes.push(Attribute::present("model", Product, src("0x1.eax"), Value::Integer(model.into())));
            c.attributes.push(Attribute::present(
                "stepping",
                Product,
                src("0x1.eax"),
                Value::Integer((eax & 0xF).into()),
            ));
            // Set by hypervisors (incl. Windows VBS / Hyper-V root partition):
            // reflects the software environment, not the hardware.
            c.attributes.push(
                Attribute::present(
                    "hypervisor_present",
                    OsDependent,
                    src("0x1.ecx[31]"),
                    Value::Bool(ecx & (1 << 31) != 0),
                )
                .with_note("reflects the software environment (e.g. Hyper-V/VBS), not the hardware"),
            );
        }
        None => {
            for n in ["signature", "family", "model", "stepping"] {
                c.attributes.push(Attribute::unavailable(n, Product, src("0x1.eax"), "leaf 1 not supported"));
            }
        }
    }
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zen4_signature() {
        let mut brand = [0u8; 48];
        brand[..24].copy_from_slice(b"AMD Ryzen 9 7950X 16-Cor");
        let raw = CpuidRaw {
            vendor: *b"AuthenticAMD",
            max_leaf: 0x10,
            leaf1: Some([0x00A6_0F12, 0, 1 << 31, 0]),
            brand: Some(brand),
        };
        let c = extract(&raw);
        assert_eq!(c.attr("family").unwrap().value, Some(Value::Integer(0x19)));
        assert_eq!(c.attr("model").unwrap().value, Some(Value::Integer(0x61)));
        assert_eq!(c.attr("stepping").unwrap().value, Some(Value::Integer(2)));
        assert_eq!(c.attr("hypervisor_present").unwrap().value, Some(Value::Bool(true)));
    }
}

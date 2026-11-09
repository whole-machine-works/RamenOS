//! Byte-only PCI modern virtio-block capability decoding.

/// A capability range relative to a BAR; this value grants no mapping authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BarSpan {
    pub(crate) bar: u8,
    pub(crate) offset: u32,
    pub(crate) length: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ModernBlockConfig {
    pub(crate) common: BarSpan,
    pub(crate) notify: BarSpan,
    pub(crate) isr: BarSpan,
    pub(crate) device: BarSpan,
    pub(crate) notify_multiplier: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DecodeError {
    Identity,
    CapabilityList,
    CapabilityShape,
    Bar,
    Missing,
    Duplicate,
}

fn u32_at(config: &[u8; 256], at: usize) -> u32 {
    u32::from_le_bytes([config[at], config[at + 1], config[at + 2], config[at + 3]])
}

// Validate that the selected BAR is the low half of a valid memory BAR.
// Address bits are neither returned nor treated as a resource claim.
fn memory_bar(config: &[u8; 256], selected: u8) -> bool {
    if selected >= 6 {
        return false;
    }
    let mut bar = 0u8;
    while bar < 6 {
        let raw = u32_at(config, 0x10 + 4 * usize::from(bar));
        if raw & 1 != 0 {
            if bar == selected {
                return false;
            }
            bar += 1;
            continue;
        }
        let width = match (raw >> 1) & 3 {
            0 => 1,
            2 if bar < 5 => 2,
            _ => return false,
        };
        if bar == selected {
            return true;
        }
        if width == 2 && bar + 1 == selected {
            return false;
        }
        bar += width;
    }
    false
}

/// Decode one complete conventional PCI configuration header, without effects.
pub(crate) fn decode(config: &[u8; 256]) -> Result<ModernBlockConfig, DecodeError> {
    if config[..4] != [0xf4, 0x1a, 0x42, 0x10] || config[0x0e] & 0x7f != 0 {
        return Err(DecodeError::Identity);
    }
    if config[0x06] & 0x10 == 0 {
        return Err(DecodeError::CapabilityList);
    }
    let mut occupied = [false; 256];
    let mut pointer = config[0x34] as usize;
    let mut common = None;
    let mut notify = None;
    let mut isr = None;
    let mut device = None;
    let mut multiplier = None;
    while pointer != 0 {
        if !(0x40..=0xfc).contains(&pointer) || pointer & 3 != 0 {
            return Err(DecodeError::CapabilityList);
        }
        let next = config[pointer + 1] as usize;
        let id = config[pointer];
        let length = if id == 9 {
            let len = config[pointer + 2] as usize;
            if len < 16 || pointer.checked_add(len).is_none_or(|end| end > 256) {
                return Err(DecodeError::CapabilityShape);
            }
            len
        } else if id == 0x11 {
            // MSI-X has a fixed 12-byte conventional capability body.
            if pointer + 12 > config.len() {
                return Err(DecodeError::CapabilityShape);
            }
            12
        } else {
            2
        };
        for byte in &mut occupied[pointer..pointer + length] {
            if *byte {
                return Err(DecodeError::CapabilityList);
            }
            *byte = true;
        }
        if id == 9 {
            let kind = config[pointer + 3];
            if (kind == 2 || kind == 5) && length < 20 {
                return Err(DecodeError::CapabilityShape);
            }
            if (1..=4).contains(&kind) {
                // This bounded decoder admits only the observed 32-bit-capability
                // layouts; longer forms may carry high offset/length words.
                let expected_cap_length = if kind == 2 { 20 } else { 16 };
                if length != expected_cap_length {
                    return Err(DecodeError::CapabilityShape);
                }
                let bar = config[pointer + 4];
                if !memory_bar(config, bar) {
                    return Err(DecodeError::Bar);
                }
                let offset = u32_at(config, pointer + 8);
                let length = u32_at(config, pointer + 12);
                // The common register prefix is 56 bytes; notify uses at
                // least a 16-bit write. Virtio block capacity needs 8 bytes;
                // ISR needs one byte. Optional block fields are not assumed.
                let minimum = match kind {
                    1 => 56,
                    2 => 2,
                    4 => 8,
                    _ => 1,
                };
                if length < minimum || offset.checked_add(length).is_none() {
                    return Err(DecodeError::CapabilityShape);
                }
                let span = BarSpan {
                    bar,
                    offset,
                    length,
                };
                let target = match kind {
                    1 => &mut common,
                    2 => &mut notify,
                    3 => &mut isr,
                    4 => &mut device,
                    _ => unreachable!(),
                };
                if target.replace(span).is_some() {
                    return Err(DecodeError::Duplicate);
                }
                if kind == 2 {
                    multiplier = Some(u32_at(config, pointer + 16));
                }
            }
        }
        pointer = next;
    }
    let result = ModernBlockConfig {
        common: common.ok_or(DecodeError::Missing)?,
        notify: notify.ok_or(DecodeError::Missing)?,
        isr: isr.ok_or(DecodeError::Missing)?,
        device: device.ok_or(DecodeError::Missing)?,
        notify_multiplier: multiplier.ok_or(DecodeError::Missing)?,
    };
    // This decoder admits only the 16-bit notification profile. Feature
    // negotiation and per-queue notification bounds remain later obligations.
    if result.common.offset % 4 != 0
        || result.device.offset % 4 != 0
        || result.notify.offset % 2 != 0
        || (result.notify_multiplier != 0
            && (result.notify_multiplier < 2 || !result.notify_multiplier.is_power_of_two()))
    {
        return Err(DecodeError::CapabilityShape);
    }
    let spans = [result.common, result.notify, result.isr, result.device];
    for i in 0..spans.len() {
        let left_end = spans[i]
            .offset
            .checked_add(spans[i].length)
            .ok_or(DecodeError::CapabilityShape)?;
        for right in &spans[i + 1..] {
            let right_end = right
                .offset
                .checked_add(right.length)
                .ok_or(DecodeError::CapabilityShape)?;
            if spans[i].bar == right.bar && spans[i].offset < right_end && right.offset < left_end {
                return Err(DecodeError::CapabilityShape);
            }
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put32(c: &mut [u8; 256], at: usize, value: u32) {
        c[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    // Recreate the accepted profile's capability chain and relative spans, while
    // relocating its BAR to a made-up address; no captured runtime addresses
    // enter the driver fixture. The BAR retains the observed 64-bit type bits.
    fn fixture() -> [u8; 256] {
        let mut c = [0u8; 256];
        c[0..4].copy_from_slice(&[0xf4, 0x1a, 0x42, 0x10]);
        c[6] = 0x10;
        c[0x34] = 0x98;
        put32(&mut c, 0x20, 0x1234_000c);
        put32(&mut c, 0x24, 1);
        c[0x98..0x9a].copy_from_slice(&[0x11, 0x84]);
        for (at, next, len, kind, bar, offset) in [
            (0x84, 0x70, 20, 5, 0, 0),
            (0x70, 0x60, 20, 2, 4, 0x3000),
            (0x60, 0x50, 16, 4, 4, 0x2000),
            (0x50, 0x40, 16, 3, 4, 0x1000),
            (0x40, 0, 16, 1, 4, 0),
        ] {
            c[at..at + 5].copy_from_slice(&[9, next, len, kind, bar]);
            put32(&mut c, at + 8, offset);
            put32(&mut c, at + 12, if kind == 5 { 0 } else { 0x1000 });
        }
        put32(&mut c, 0x80, 4);
        c
    }

    fn fresh_success() {
        let result = decode(&fixture()).expect("valid relocated captured profile");
        assert_eq!(
            result.common,
            BarSpan {
                bar: 4,
                offset: 0,
                length: 0x1000
            }
        );
        assert_eq!(
            result.notify,
            BarSpan {
                bar: 4,
                offset: 0x3000,
                length: 0x1000
            }
        );
        assert_eq!(
            result.isr,
            BarSpan {
                bar: 4,
                offset: 0x1000,
                length: 0x1000
            }
        );
        assert_eq!(
            result.device,
            BarSpan {
                bar: 4,
                offset: 0x2000,
                length: 0x1000
            }
        );
        assert_eq!(result.notify_multiplier, 4);
    }

    #[test]
    fn captured_profile_relative_caps() {
        fresh_success();
        let mut relocated = fixture();
        put32(&mut relocated, 0x20, 0xabcd_000c);
        put32(&mut relocated, 0x24, 2);
        assert_eq!(decode(&relocated), decode(&fixture()));
    }

    #[test]
    fn invalid_capabilities_deny_then_fresh_success() {
        let cases: &[(usize, u8)] = &[
            (0, 0),       // wrong vendor
            (6, 0),       // capabilities absent
            (0x34, 0x99), // misaligned head
            (0x34, 0xfc), // truncated capability
            (0x99, 0x98), // loop
            (0x86, 2),    // short vendor capability
            (0x72, 16),   // truncated notify multiplier
            (0x73, 1),    // duplicate common, no notify
            (0x44, 6),    // BAR index out of bounds
            (0x44, 5),    // high half of 64-bit BAR
        ];
        for &(index, value) in cases {
            let mut c = fixture();
            c[index] = value;
            assert!(
                decode(&c).is_err(),
                "accepted malformed byte {index:#x}={value:#x}"
            );
            fresh_success();
        }
        for value in [1u32, 2u32, 6u32] {
            let mut c = fixture();
            put32(&mut c, 0x20, value);
            assert!(decode(&c).is_err(), "accepted IO/reserved BAR {value}");
            fresh_success();
        }
        let mut c = fixture();
        put32(&mut c, 0x48, u32::MAX - 1);
        assert!(decode(&c).is_err(), "accepted overflowing relative span");
        fresh_success();
        let mut c = fixture();
        put32(&mut c, 0x4c, 0);
        assert!(decode(&c).is_err(), "accepted empty span");
        fresh_success();
        let mut c = fixture();
        put32(&mut c, 0x4c, 55);
        assert!(decode(&c).is_err(), "accepted undersized common range");
        fresh_success();
        let mut c = fixture();
        put32(&mut c, 0x7c, 1);
        assert!(decode(&c).is_err(), "accepted undersized notify range");
        fresh_success();
        let mut c = fixture();
        c[0x42] = 24;
        assert!(
            decode(&c).is_err(),
            "accepted unhandled extended capability"
        );
        fresh_success();
        let mut c = fixture();
        c[0x34] = 0xfc;
        c[0xfc] = 0x11;
        assert!(decode(&c).is_err(), "accepted truncated MSI-X");
        fresh_success();
        let mut c = fixture();
        c[0x70] = 0x11;
        assert!(decode(&c).is_err(), "accepted missing required notify");
        fresh_success();
    }
    #[test]
    fn reject_common_alignment() {
        let mut c = fixture();
        put32(&mut c, 0x48, 1);
        assert!(decode(&c).is_err());
        fresh_success();
    }
    #[test]
    fn reject_notify_alignment() {
        let mut c = fixture();
        put32(&mut c, 0x78, 0x3001);
        assert!(decode(&c).is_err());
        fresh_success();
    }
    #[test]
    fn reject_device_alignment() {
        let mut c = fixture();
        put32(&mut c, 0x68, 0x2001);
        assert!(decode(&c).is_err());
        fresh_success();
    }
    #[test]
    fn reject_invalid_multiplier() {
        let mut c = fixture();
        put32(&mut c, 0x80, 3);
        assert!(decode(&c).is_err());
        fresh_success();
    }
    #[test]
    fn reject_alias_regions() {
        let mut c = fixture();
        put32(&mut c, 0x78, 0);
        assert!(decode(&c).is_err());
        fresh_success();
    }
    #[test]
    fn well_shaped_duplicate_and_vendor_truncation() {
        let mut c = fixture();
        c[0x72] = 16;
        c[0x73] = 1;
        assert_eq!(decode(&c), Err(DecodeError::Duplicate));
        fresh_success();
        let mut c = fixture();
        c[0x34] = 0xfc;
        c[0xfc] = 9;
        c[0xfe] = 16;
        assert_eq!(decode(&c), Err(DecodeError::CapabilityShape));
        fresh_success();
    }

    #[test]
    fn alignment_multiplier_and_overlap_controls() {
        for (offset, value) in [
            (0x48, 1),
            (0x78, 0x3001),
            (0x68, 0x2001),
            (0x80, 3),
            (0x80, 1),
            (0x80, 6),
        ] {
            let mut c = fixture();
            put32(&mut c, offset, value);
            assert!(
                decode(&c).is_err(),
                "accepted bad alignment/multiplier at {offset:#x} value {value:#x}"
            );
            fresh_success();
        }
        // All six pairs overlap on the same BAR; the original adjacent spans
        // are a non-overlap control and are checked after each denial.
        let caps = [0x40usize, 0x70, 0x50, 0x60];
        for i in 0..caps.len() {
            for j in i + 1..caps.len() {
                let mut c = fixture();
                let other = u32_at(&c, caps[i] + 8);
                put32(&mut c, caps[j] + 8, other);
                assert!(
                    decode(&c).is_err(),
                    "accepted aliased required regions {i},{j}"
                );
                fresh_success();
            }
        }
        let mut c = fixture();
        put32(&mut c, 0x78, 0x800);
        assert!(decode(&c).is_err(), "accepted partial same-BAR overlap");
        fresh_success();
        for value in [0, 2, 4, 8] {
            let mut c = fixture();
            put32(&mut c, 0x80, value);
            assert_eq!(decode(&c).unwrap().notify_multiplier, value);
        }
        let mut c = fixture();
        c[0x74] = 0; // same offset, separate valid 32-bit memory BAR
        put32(&mut c, 0x78, 0);
        assert!(
            decode(&c).is_ok(),
            "distinct BARs must not be treated as aliasing"
        );
        fresh_success();
    }
    #[test]
    fn block_capacity_needs_eight_bytes() {
        let mut c = fixture();
        put32(&mut c, 0x6c, 7);
        assert!(
            decode(&c).is_err(),
            "accepted a truncated mandatory capacity"
        );
        fresh_success();
        put32(&mut c, 0x6c, 8);
        assert!(decode(&c).is_ok(), "rejected complete mandatory capacity");
        fresh_success();
    }
}

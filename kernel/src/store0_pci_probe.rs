//! Read-only bounded bus-zero PCI observation; never a device authority.

/// A BAR-relative observation, not a physical mapping or access grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BarSpan {
    pub bar: u8,
    pub offset: u32,
    pub length: u32,
}

/// A unique bus-zero configuration observation; it does not claim the device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PciObservation {
    pub device: u8,
    pub function: u8,
    pub common: BarSpan,
    pub notify: BarSpan,
    pub isr: BarSpan,
    pub device_config: BarSpan,
    pub notify_multiplier: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeError {
    Read,
    NotFound,
    Duplicate,
    IdentityChanged,
    Malformed,
}

fn span(value: crate::store0_pci_decode::BarSpan) -> BarSpan {
    BarSpan {
        bar: value.bar,
        offset: value.offset,
        length: value.length,
    }
}

fn read_dword<F>(
    read: &mut F,
    config: &mut [u8; 256],
    device: u8,
    function: u8,
    offset: u8,
) -> Result<(), ProbeError>
where
    F: FnMut(u8, u8, u8) -> Result<u32, ()>,
{
    let value = read(device, function, offset).map_err(|()| ProbeError::Read)?;
    let i = usize::from(offset);
    config[i..i + 4].copy_from_slice(&value.to_le_bytes());
    Ok(())
}

/// Scan bus zero in the fixed QEMU 8.2.2 modern-block capability profile.
/// The sparse aligned-dword reader and returned values grant no ownership.
pub fn probe_bus_zero<F>(mut read: F) -> Result<PciObservation, ProbeError>
where
    F: FnMut(u8, u8, u8) -> Result<u32, ()>,
{
    const MODERN_BLOCK: u32 = 0x1042_1af4;
    let mut selected = None;
    for device in 0..32u8 {
        let first = read(device, 0, 0).map_err(|()| ProbeError::Read)?;
        if first as u16 == u16::MAX {
            continue;
        }
        let header = read(device, 0, 0x0c).map_err(|()| ProbeError::Read)?;
        let functions = if header & (1 << 23) != 0 { 8 } else { 1 };
        for function in 0..functions {
            let identity = if function == 0 {
                first
            } else {
                read(device, function, 0).map_err(|()| ProbeError::Read)?
            };
            if identity == MODERN_BLOCK {
                if selected.replace((device, function, identity)).is_some() {
                    return Err(ProbeError::Duplicate);
                }
            }
        }
    }
    let (device, function, identity) = selected.ok_or(ProbeError::NotFound)?;
    // Fixed QEMU 8.2.2 modern-block profile: each next pointer is checked
    // against this source-established sequence *before* it can be read.
    // In particular the optional PCI_CFG body is never accessed.
    let mut config = [0u8; 256];
    read_dword(&mut read, &mut config, device, function, 0)?;
    let snapshot_id = u32::from_le_bytes([config[0], config[1], config[2], config[3]]);
    if identity != snapshot_id {
        return Err(ProbeError::IdentityChanged);
    }
    for offset in [4u8, 0x0c] {
        read_dword(&mut read, &mut config, device, function, offset)?;
    }
    if config[6] & 0x10 == 0 || config[0x0e] & 0x7f != 0 {
        return Err(ProbeError::Malformed);
    }
    for offset in [0x10u8, 0x14, 0x18, 0x1c, 0x20, 0x24, 0x34] {
        read_dword(&mut read, &mut config, device, function, offset)?;
    }
    let expected = [
        (0x98u8, 0x11u8, 0x84u8, 0u8, 0u8),
        (0x84, 9, 0x70, 20, 5),
        (0x70, 9, 0x60, 20, 2),
        (0x60, 9, 0x50, 16, 4),
        (0x50, 9, 0x40, 16, 3),
        (0x40, 9, 0, 16, 1),
    ];
    let mut pointer = config[0x34];
    for (at, id, next, len, kind) in expected {
        if pointer != at {
            return Err(ProbeError::Malformed);
        }
        read_dword(&mut read, &mut config, device, function, at)?;
        let p = usize::from(at);
        if config[p] != id
            || config[p + 1] != next
            || (id == 9 && (config[p + 2] != len || config[p + 3] != kind))
        {
            return Err(ProbeError::Malformed);
        }
        if (1..=4).contains(&kind) {
            for relative in [4u8, 8, 12] {
                read_dword(&mut read, &mut config, device, function, at + relative)?;
            }
            if kind == 2 {
                read_dword(&mut read, &mut config, device, function, at + 16)?;
            }
        }
        pointer = next;
    }
    let last_id = read(device, function, 0).map_err(|()| ProbeError::Read)?;
    if identity != last_id {
        return Err(ProbeError::IdentityChanged);
    }
    let decoded = crate::store0_pci_decode::decode(&config).map_err(|_| ProbeError::Malformed)?;
    Ok(PciObservation {
        device,
        function,
        common: span(decoded.common),
        notify: span(decoded.notify),
        isr: span(decoded.isr),
        device_config: span(decoded.device),
        notify_multiplier: decoded.notify_multiplier,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::vec::Vec;

    const ID: u32 = 0x1042_1af4;
    fn put32(c: &mut [u8; 256], at: usize, value: u32) {
        c[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    fn fixture() -> [u8; 256] {
        let mut c = [0u8; 256];
        put32(&mut c, 0, ID);
        c[6] = 0x10;
        c[0x34] = 0x98;
        put32(&mut c, 0x20, 0x1234_000c);
        c[0x98..0x9a].copy_from_slice(&[0x11, 0x84]);
        for (at, next, len, kind, bar, off) in [
            (0x84, 0x70, 20, 5, 0, 0),
            (0x70, 0x60, 20, 2, 4, 0x3000),
            (0x60, 0x50, 16, 4, 4, 0x2000),
            (0x50, 0x40, 16, 3, 4, 0x1000),
            (0x40, 0, 16, 1, 4, 0),
        ] {
            c[at..at + 5].copy_from_slice(&[9, next, len, kind, bar]);
            put32(&mut c, at + 8, off);
            put32(&mut c, at + 12, if kind == 5 { 0 } else { 0x1000 });
        }
        put32(&mut c, 0x80, 4);
        c
    }
    #[derive(Default)]
    struct Fake {
        devices: BTreeMap<(u8, u8), [u8; 256]>,
        calls: Vec<(u8, u8, u8)>,
        failure: Option<(u8, u8, u8)>,
        change: Option<(u8, u8, usize)>,
    }
    impl Fake {
        fn read(&mut self, d: u8, f: u8, o: u8) -> Result<u32, ()> {
            assert!(d < 32 && f < 8 && o % 4 == 0);
            self.calls.push((d, f, o));
            if self.failure == Some((d, f, o)) {
                return Err(());
            }
            if let Some((dd, ff, ordinal)) = self.change {
                if (d, f, o) == (dd, ff, 0)
                    && self.calls.iter().filter(|x| **x == (d, f, o)).count() == ordinal
                {
                    return Ok(0x1234_1af4);
                }
            }
            let Some(c) = self.devices.get(&(d, f)) else {
                return Ok(u32::MAX);
            };
            let at = o as usize;
            Ok(u32::from_le_bytes(c[at..at + 4].try_into().unwrap()))
        }
    }
    fn good() -> Fake {
        let mut f = Fake::default();
        f.devices.insert((3, 0), fixture());
        f
    }
    fn run(f: &mut Fake) -> Result<PciObservation, ProbeError> {
        probe_bus_zero(|d, fnc, off| f.read(d, fnc, off))
    }
    fn fresh() {
        let mut f = good();
        let o = run(&mut f).unwrap();
        assert_eq!((o.device, o.function), (3, 0));
        assert_eq!(o.common.bar, 4);
        assert_eq!(o.notify_multiplier, 4);
    }

    #[test]
    fn unique_scans_every_slot_and_copies_only_after_selection() {
        let mut f = good();
        let o = run(&mut f).unwrap();
        assert_eq!((o.device, o.function), (3, 0));
        assert!((0..32).all(|d| f.calls.contains(&(d, 0, 0))));
        for offset in [
            0, 4, 12, 0x10, 0x14, 0x18, 0x1c, 0x20, 0x24, 0x34, 0x98, 0x84, 0x70, 0x74, 0x78, 0x7c,
            0x80, 0x60, 0x64, 0x68, 0x6c, 0x50, 0x54, 0x58, 0x5c, 0x40, 0x44, 0x48, 0x4c,
        ] {
            assert!(f.calls.contains(&(3, 0, offset)));
        }
        for offset in [0x88, 0x8c, 0x90, 0x94] {
            assert!(
                !f.calls.contains(&(3, 0, offset)),
                "read optional PCI_CFG body"
            );
        }
        assert!(f.calls.iter().all(|&(d, _, o)| d == 3 || o == 0));
        assert_eq!(
            f.calls
                .iter()
                .filter(|&&(d, f, o)| (d, f, o) == (3, 0, 0))
                .count(),
            3
        );
    }
    #[test]
    fn missing_duplicate_and_malformed_fail_then_fresh() {
        assert_eq!(run(&mut Fake::default()), Err(ProbeError::NotFound));
        fresh();
        let mut f = good();
        f.devices.insert((31, 0), fixture());
        assert_eq!(run(&mut f), Err(ProbeError::Duplicate));
        fresh();
        let mut f = good();
        f.devices.get_mut(&(3, 0)).unwrap()[0x34] = 0x99;
        assert_eq!(run(&mut f), Err(ProbeError::Malformed));
        fresh();
    }
    #[test]
    fn multifunction_slot31_function7_and_hidden_functions() {
        let mut f = Fake::default();
        let mut parent = fixture();
        put32(&mut parent, 0, 0x1234_1af4);
        parent[0x0e] = 0x80;
        f.devices.insert((31, 0), parent);
        f.devices.insert((31, 7), fixture());
        let o = run(&mut f).unwrap();
        assert_eq!((o.device, o.function), (31, 7));
        assert!((1..=7).all(|n| f.calls.contains(&(31, n, 0))));
        fresh();
        let mut f = Fake::default();
        f.devices.insert((31, 7), fixture());
        assert_eq!(run(&mut f), Err(ProbeError::NotFound));
        fresh();
        let mut f = Fake::default();
        let mut parent = fixture();
        put32(&mut parent, 0, 0x1234_1af4);
        f.devices.insert((31, 0), parent);
        f.devices.insert((31, 7), fixture());
        assert_eq!(run(&mut f), Err(ProbeError::NotFound));
        assert!(!f.calls.contains(&(31, 7, 0)));
        fresh();
    }
    #[test]
    fn read_failure_and_changing_identity_refuse_then_fresh() {
        for bad in [(2, 0, 0), (3, 0, 12), (3, 0, 0x7c)] {
            let mut f = good();
            f.failure = Some(bad);
            assert_eq!(run(&mut f), Err(ProbeError::Read));
            fresh();
        }
        for n in [2, 3] {
            let mut f = good();
            f.change = Some((3, 0, n));
            assert_eq!(run(&mut f), Err(ProbeError::IdentityChanged));
            fresh();
        }
    }
    #[test]
    fn pci_cfg_data_must_never_be_read() {
        let mut f = good();
        f.failure = Some((3, 0, 0x94));
        assert!(run(&mut f).is_ok(), "unneeded PCI_CFG_DATA access");
        assert!(!f.calls.contains(&(3, 0, 0x94)));
        fresh();
    }
    #[test]
    fn redirected_headers_refuse_before_forbidden_read() {
        for pointer in [0x34, 0x99, 0x85, 0x71, 0x61, 0x51, 0x41] {
            let mut f = good();
            f.devices.get_mut(&(3, 0)).unwrap()[pointer] = 0x94;
            f.failure = Some((3, 0, 0x94));
            assert_eq!(run(&mut f), Err(ProbeError::Malformed));
            assert!(!f.calls.contains(&(3, 0, 0x94)));
            fresh();
        }
        for (at, value) in [(0x86, 16), (0x87, 2), (0x72, 16), (0x73, 5), (0x42, 24)] {
            let mut f = good();
            f.devices.get_mut(&(3, 0)).unwrap()[at] = value;
            assert_eq!(run(&mut f), Err(ProbeError::Malformed));
            assert!(!f.calls.contains(&(3, 0, 0x94)));
            fresh();
        }
    }
    #[test]
    fn changed_identity_or_bad_header_stops_before_body() {
        let mut f = good();
        f.change = Some((3, 0, 2));
        assert_eq!(run(&mut f), Err(ProbeError::IdentityChanged));
        let second_id = f.calls.iter().rposition(|x| *x == (3, 0, 0)).unwrap();
        assert_eq!(
            second_id + 1,
            f.calls.len(),
            "continued after changed identity"
        );
        fresh();
        for (byte, value) in [(6, 0), (0x0e, 1)] {
            let mut f = good();
            f.devices.get_mut(&(3, 0)).unwrap()[byte] = value;
            assert_eq!(run(&mut f), Err(ProbeError::Malformed));
            let second_id = f
                .calls
                .iter()
                .enumerate()
                .filter(|(_, x)| **x == (3, 0, 0))
                .nth(1)
                .unwrap()
                .0;
            assert!(
                f.calls[second_id + 1..]
                    .iter()
                    .all(|&(_, _, off)| off == 4 || off == 12),
                "read body after bad header"
            );
            fresh();
        }
    }
}

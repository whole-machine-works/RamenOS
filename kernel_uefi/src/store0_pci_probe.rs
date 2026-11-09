//! Development-only PCI config observation on the pinned QEMU q35 profile.

fn valid_nonce(nonce: &str) -> bool {
    nonce.len() == 32
        && nonce.bytes().any(|byte| byte != b'0')
        && nonce
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn selector(device: u8, function: u8, offset: u8) -> Option<u32> {
    if device >= 32 || function >= 8 || offset & 3 != 0 {
        return None;
    }
    Some(0x8000_0000 | u32::from(device) << 11 | u32::from(function) << 8 | u32::from(offset))
}

fn valid_profile(hypervisor: bool, vendor: [u8; 12], privilege: u16) -> bool {
    hypervisor && vendor == *b"TCGTCGTCGTCG" && privilege == 0
}

#[cfg(not(test))]
mod firmware {
    use super::{selector, valid_nonce, valid_profile};
    use core::arch::{asm, x86_64::__cpuid};
    use kernel::store0_pci_probe::probe_bus_zero;
    use uefi::{prelude::*, table::runtime::ResetType};

    pub(super) const NONCE: Option<&str> = option_env!("RAMEN_STORE0_PCI_NONCE");

    fn is_tcg_ring_zero() -> bool {
        let segment: u16;
        // Reading the current code segment makes the port privilege check explicit.
        unsafe {
            asm!("mov {segment:x}, cs", segment = out(reg) segment, options(nomem, nostack, preserves_flags))
        };
        let hypervisor = __cpuid(1).ecx & (1 << 31) != 0;
        if !hypervisor {
            return false;
        }
        let id = __cpuid(0x4000_0000);
        let mut vendor = [0; 12];
        for (bytes, value) in vendor.chunks_exact_mut(4).zip([id.ebx, id.ecx, id.edx]) {
            bytes.copy_from_slice(&value.to_le_bytes());
        }
        valid_profile(hypervisor, vendor, segment & 3)
    }

    #[inline(never)]
    fn read_config(device: u8, function: u8, offset: u8) -> Result<u32, ()> {
        let address = selector(device, function, offset).ok_or(())?;
        let value: u32;
        let restored: u32;
        // The launch plan admits one q35 TCG vCPU with SMM and external NMI
        // injection disabled. Hold maskable interrupts off from the first
        // selector read through the exact full-width restore. No CFC write.
        unsafe {
            asm!(
                "pushfq",
                "cli",
                "in eax, dx",
                "mov esi, eax",
                "mov eax, ecx",
                "out dx, eax",
                "add dx, 4",
                "in eax, dx",
                "mov ecx, eax",
                "sub dx, 4",
                "mov eax, esi",
                "out dx, eax",
                "in eax, dx",
                "xor edi, edi",
                "cmp eax, esi",
                "sete dil",
                "popfq",
                inout("dx") 0xcf8u16 => _,
                inout("ecx") address => value,
                out("eax") _,
                out("esi") _,
                out("edi") restored,
                options(preserves_flags),
            );
        }
        (restored == 1).then_some(value).ok_or(())
    }

    fn marker(value: u8) {
        // This port is bound to the byte-wide QEMU debugcon by the reviewed plan.
        unsafe {
            asm!("out dx, al", in("dx") 0xe9u16, in("al") value, options(nostack, preserves_flags))
        };
    }

    pub(super) fn run(st: &SystemTable<Boot>, nonce: &str) -> Status {
        if !valid_nonce(nonce) || !is_tcg_ring_zero() {
            return Status::UNSUPPORTED;
        }
        let echo: u8;
        // Check the pinned debugcon readback before opening the observed window.
        unsafe {
            asm!("in al, dx", in("dx") 0xe9u16, out("al") echo, options(nostack, preserves_flags))
        };
        if echo != 0xe9 {
            return Status::DEVICE_ERROR;
        }
        marker(0x17);
        let result = probe_bus_zero(read_config);
        marker(0x97);
        kernel::serial::init();
        match result {
            Ok(value) => kernel::kprintln!(
                "ramen_store0_pci_v0 nonce={} outcome=observed device={} function={} common={:x}:{:x}:{:x} notify={:x}:{:x}:{:x} isr={:x}:{:x}:{:x} config={:x}:{:x}:{:x} multiplier={:x}",
                nonce,
                value.device,
                value.function,
                value.common.bar,
                value.common.offset,
                value.common.length,
                value.notify.bar,
                value.notify.offset,
                value.notify.length,
                value.isr.bar,
                value.isr.offset,
                value.isr.length,
                value.device_config.bar,
                value.device_config.offset,
                value.device_config.length,
                value.notify_multiplier,
            ),
            Err(error) => kernel::kprintln!(
                "ramen_store0_pci_v0 nonce={} outcome=denied reason={:?}",
                nonce,
                error,
            ),
        }
        st.runtime_services()
            .reset(ResetType::SHUTDOWN, Status::SUCCESS, None);
    }
}

#[cfg(not(test))]
pub(super) fn requested(
    st: &uefi::prelude::SystemTable<uefi::prelude::Boot>,
) -> Option<uefi::Status> {
    firmware::NONCE.map(|nonce| firmware::run(st, nonce))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_nonzero_lowercase_run_nonce_is_admitted() {
        for bad in [
            "",
            "00000000000000000000000000000000",
            "ABCDEF01234567890123456789012345",
            "0123456789abcdef0123456789abcdeg",
        ] {
            assert!(!valid_nonce(bad));
            assert!(valid_nonce("0123456789abcdef0123456789abcdef"));
        }
    }

    #[test]
    fn config_selector_cannot_address_another_bus_or_unaligned_dword() {
        assert_eq!(selector(0, 0, 0), Some(0x8000_0000));
        assert_eq!(selector(31, 7, 252), Some(0x8000_fffc));
        for (device, function, offset) in [(32, 0, 0), (0, 8, 0), (0, 0, 1), (0, 0, 255)] {
            assert_eq!(selector(device, function, offset), None);
            assert_eq!(selector(2, 3, 4), Some(0x8000_1304));
        }
    }

    #[test]
    fn profile_requires_tcg_signature_and_kernel_privilege() {
        assert!(valid_profile(true, *b"TCGTCGTCGTCG", 0));
        assert!(!valid_profile(false, *b"TCGTCGTCGTCG", 0));
        assert!(!valid_profile(true, *b"KVMKVMKVM\0\0\0", 0));
        assert!(!valid_profile(true, *b"TCGTCGTCGTCG", 3));
    }
}

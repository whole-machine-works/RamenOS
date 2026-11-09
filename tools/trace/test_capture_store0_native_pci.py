import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from capture_store0_native_pci import boot_argv, read_plan, snapshot_vars
from store0_oracle_owner import CaptureError


def plan():
    return {
        "schema": 1,
        "qemu": {"path": "/pinned/qemu"},
        "firmware_code": {"path": "/pinned/code.fd"},
        "firmware_vars": {"path": "/pinned/vars.fd"},
        "esp": {"path": "/pinned/esp.img"},
        "roms": {
            name: {}
            for name in (
                "bios-256k.bin",
                "linuxboot_dma.bin",
                "linuxboot.bin",
                "kvmvapic.bin",
            )
        },
        "libraries": [{}],
        "guest_sha256": "a" * 64,
        "nonce": "b" * 32,
    }


class NativeBootPlanTests(unittest.TestCase):
    def test_variable_image_can_change_bytes_but_cannot_change_inode(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "vars.fd"
            path.write_bytes(b"initial")
            version = path.stat()
            before = {"device": version.st_dev, "inode": version.st_ino, "bytes": 7}
            path.write_bytes(b"changed")
            self.assertEqual(
                snapshot_vars(path, before)["sha256"],
                hashlib.sha256(b"changed").hexdigest(),
            )
            original = path.with_name("old.fd")
            path.rename(original)
            path.symlink_to(original)
            with self.assertRaises(OSError):
                snapshot_vars(path, before)
            path.unlink()
            path.write_bytes(b"changed")
            with self.assertRaises(CaptureError):
                snapshot_vars(path, before)
            path.unlink()
            original.rename(path)
            self.assertEqual(snapshot_vars(path, before)["inode"], before["inode"])

    def test_only_fixed_read_only_virtio_and_separate_usb_boot_media(self):
        argv = boot_argv(plan(), Path("/private/capture"), 7)
        self.assertIn("pc-q35-8.2,accel=tcg,smm=off,sata=off", argv)
        self.assertEqual(argv[argv.index("-smp") + 1], "1")
        self.assertEqual(argv[argv.index("-monitor") + 1], "none")
        self.assertNotIn("-qmp", argv)
        self.assertIn("fd=7,set=1", argv)
        devices = [argv[i + 1] for i, arg in enumerate(argv) if arg == "-device"]
        block = [arg for arg in devices if arg.startswith("virtio-blk-pci,")]
        self.assertEqual(len(block), 1)
        self.assertIn("bus=pcie.0", block[0])
        self.assertIn("vectors=2", block[0])
        self.assertIn("modern-pio-notify=off", block[0])
        self.assertTrue(any(arg.startswith("usb-storage,") for arg in devices))
        for drive in (
            "file=/dev/fdset/1",
            "file=/pinned/esp.img",
            "file=/pinned/code.fd",
        ):
            self.assertTrue(any(drive in arg and "readonly=on" in arg for arg in argv))

    def test_manifest_refuses_duplicate_nonce_and_qemu_argument_delimiter(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "plan.json"
            raw = json.dumps(plan()).encode()
            bad = (
                raw.replace(b'"nonce":', b'"nonce":0,"nonce":', 1),
                raw.replace(b"b" * 32, b"0" * 32),
                raw.replace(b"esp.img", b"esp.img,readonly=off"),
            )
            for candidate in bad:
                path.write_bytes(candidate)
                with self.assertRaises(CaptureError):
                    read_plan(path, hashlib.sha256(candidate).hexdigest())
                path.write_bytes(raw)
                self.assertEqual(
                    read_plan(path, hashlib.sha256(raw).hexdigest()), plan()
                )

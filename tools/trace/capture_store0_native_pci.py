#!/usr/bin/env python3
"""Own one fixed QEMU boot of the RamenOS read-only PCI probe."""

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import sys
from pathlib import Path

from capture_virtio_blk_flush_oracle import (
    ENV,
    ROM_NAMES,
    digest_text,
    input_snapshot,
    unique_object,
)
from store0_oracle_owner import (
    CaptureError,
    create_disk,
    open_disk,
    private_root,
    read_owned_stream,
    require,
    run_boot,
    verify_disk,
)

INPUTS = ("qemu", "firmware_code", "firmware_vars", "esp")
EVENTS = (
    "store0_pci_cfg_read",
    "store0_pci_cfg_write",
    "store0_debugcon_write",
    "qemu_system_shutdown_request",
)
SAFE_PATH = re.compile(r"/[A-Za-z0-9_./-]+")


def read_plan(path, expected_sha):
    require(digest_text(expected_sha), "invalid plan digest")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        require(stat.S_ISREG(os.fstat(fd).st_mode), "plan must be a regular file")
        raw = source.read(65537)
    require(
        len(raw) <= 65536 and hashlib.sha256(raw).hexdigest() == expected_sha,
        "plan digest differs",
    )
    plan = json.loads(raw, object_pairs_hook=unique_object)
    require(
        isinstance(plan, dict)
        and set(plan)
        == {*INPUTS, "schema", "roms", "libraries", "guest_sha256", "nonce"}
        and type(plan["schema"]) is int
        and plan["schema"] == 1
        and digest_text(plan["guest_sha256"]),
        "invalid native PCI plan schema",
    )
    nonce = plan["nonce"]
    require(
        isinstance(nonce, str)
        and re.fullmatch(r"[0-9a-f]{32}", nonce)
        and nonce != "0" * 32,
        "invalid native PCI nonce",
    )
    require(
        all(
            isinstance(plan[key], dict)
            and isinstance(plan[key].get("path"), str)
            and SAFE_PATH.fullmatch(plan[key]["path"])
            for key in INPUTS
        ),
        "invalid native PCI command path",
    )
    require(
        isinstance(plan["roms"], dict)
        and set(plan["roms"]) == ROM_NAMES
        and isinstance(plan["libraries"], list)
        and 1 <= len(plan["libraries"]) <= 64,
        "invalid native PCI ROM or loader roster",
    )
    return plan


def snapshot(plan):
    inputs = {key: input_snapshot(plan[key]) for key in INPUTS}
    inputs["roms"] = {
        name: input_snapshot(pin) for name, pin in sorted(plan["roms"].items())
    }
    inputs["libraries"] = [input_snapshot(pin) for pin in plan["libraries"]]
    require(
        len({pin["path"] for pin in inputs["libraries"]}) == len(inputs["libraries"]),
        "duplicate runtime library",
    )
    return inputs


def snapshot_vars(path, before):
    """Hash the still-owned mutable pflash file without following a replacement."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        require(
            stat.S_ISREG(info.st_mode)
            and (info.st_dev, info.st_ino, info.st_size)
            == (before["device"], before["inode"], before["bytes"]),
            "firmware variable image identity changed",
        )
        data = stream.read(info.st_size + 1)

        def version(st):
            return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns

        require(
            len(data) == info.st_size
            and version(info) == version(os.fstat(fd)) == version(path.lstat()),
            "firmware variable image changed while reading",
        )
    return {
        **before,
        "sha256": hashlib.sha256(data).hexdigest(),
        "mtime_ns": info.st_mtime_ns,
        "ctime_ns": info.st_ctime_ns,
    }


def boot_argv(plan, root, disk):
    return [
        plan["qemu"]["path"],
        "-no-user-config",
        "-nodefaults",
        "-machine",
        "pc-q35-8.2,accel=tcg,smm=off,sata=off",
        "-cpu",
        "max",
        "-smp",
        "1",
        "-m",
        "512",
        "-display",
        "none",
        "-monitor",
        "none",
        "-serial",
        "stdio",
        "-nic",
        "none",
        "-no-reboot",
        "-boot",
        "strict=on",
        "-msg",
        "timestamp=off",
        "-L",
        str(root / "roms"),
        "-drive",
        f"if=pflash,unit=0,format=raw,readonly=on,file={plan['firmware_code']['path']}",
        "-drive",
        f"if=pflash,unit=1,format=raw,file={root / 'vars.fd'}",
        "-drive",
        f"if=none,id=esp,format=raw,readonly=on,file={plan['esp']['path']}",
        "-device",
        "qemu-xhci,bus=pcie.0,id=bootusb",
        "-device",
        "usb-storage,bus=bootusb.0,drive=esp,bootindex=1,removable=on",
        "-chardev",
        "null,id=marker",
        "-device",
        "isa-debugcon,iobase=0xe9,readback=0xe9,chardev=marker",
        "-add-fd",
        f"fd={disk},set=1",
        "-drive",
        "if=none,id=store0,format=raw,readonly=on,file=/dev/fdset/1",
        "-device",
        (
            "virtio-blk-pci,bus=pcie.0,drive=store0,num-queues=1,queue-size=128,"
            "vectors=2,ioeventfd=off,packed=off,disable-legacy=on,disable-modern=off,"
            "modern-pio-notify=off,romfile="
        ),
        "-trace",
        f"events={root / 'events.txt'}",
    ]


def capture(plan, plan_sha, root, inputs_before):
    from store0_native_pci_evidence import verify_native_pci_observation

    require(sys.platform == "linux", "native PCI capture requires Linux")
    require(
        SAFE_PATH.fullmatch(str(root))
        and root.parent.resolve(strict=True) == root.parent,
        "invalid private output path",
    )
    private_root(root.parent)
    root.mkdir(mode=0o700)
    result = {
        "scope": "ramenos-uefi-read-only-pci-observation",
        "plan_sha256": plan_sha,
        "nonce": plan["nonce"],
        "status": "INCOMPLETE",
        "inputs_before": inputs_before,
    }
    with (root / "capture.json").open("x") as receipt:
        try:
            rom_dir = root / "roms"
            rom_dir.mkdir(mode=0o700)
            copies = {}
            for name, pin in plan["roms"].items():
                path = rom_dir / name
                shutil.copyfile(pin["path"], path)
                copies[name] = {**pin, "path": str(path)}
            vars_path = root / "vars.fd"
            shutil.copyfile(plan["firmware_vars"]["path"], vars_path)
            vars_path.chmod(0o600)
            vars_pin = {**plan["firmware_vars"], "path": str(vars_path)}
            result["vars_before"] = input_snapshot(vars_pin)
            result["staged_roms"] = {
                name: input_snapshot(pin) for name, pin in copies.items()
            }
            event_bytes = ("\n".join(EVENTS) + "\n").encode("ascii")
            with (root / "events.txt").open("xb") as events:
                events.write(event_bytes)

            with create_disk(root) as identity:
                require(
                    snapshot(plan) == inputs_before,
                    "native PCI inputs changed before boot",
                )
                require(
                    input_snapshot(vars_pin) == result["vars_before"]
                    and {name: input_snapshot(pin) for name, pin in copies.items()}
                    == result["staged_roms"]
                    and (root / "events.txt").read_bytes() == event_bytes,
                    "staged native PCI inputs changed before boot",
                )
                with open_disk(root, identity, writable=False) as disk:
                    result["disk_identity"] = identity
                    result["image_before"] = verify_disk(disk, 0x55)
                    result["owner"] = run_boot(
                        boot_argv(plan, root, disk), disk, root, "native", env=ENV
                    )
                    result["image_after"] = verify_disk(disk, 0x55)
                    require(
                        result["image_after"] == result["image_before"],
                        "scratch image changed",
                    )

            result["vars_after"] = snapshot_vars(vars_path, result["vars_before"])
            result["inputs_after"] = snapshot(plan)
            require(
                result["inputs_after"] == inputs_before,
                "native PCI inputs changed after boot",
            )
            require(
                {name: input_snapshot(pin) for name, pin in copies.items()}
                == result["staged_roms"]
                and (root / "events.txt").read_bytes() == event_bytes,
                "staged native PCI inputs changed",
            )
            streams = result["owner"]["streams"]
            serial = read_owned_stream(root, "native", "serial", streams["serial"])
            trace = read_owned_stream(root, "native", "trace", streams["trace"])
            result["observation"] = verify_native_pci_observation(
                serial, trace, plan["nonce"]
            )
            result["status"] = "PASS_RAMENOS_UEFI_PCI_OBSERVATION"
        except BaseException as error:
            result["error"] = str(error)
            raise
        finally:
            json.dump(result, receipt, indent=2)
            receipt.write("\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--execute", type=Path, metavar="FRESH_OUTPUT")
    args = parser.parse_args()
    try:
        plan = read_plan(args.plan, args.plan_sha256)
        before = snapshot(plan)
        if args.execute is None:
            print(f"STORE0_NATIVE_PCI: PLAN_INPUTS_VERIFIED plan={args.plan_sha256}")
        else:
            capture(plan, args.plan_sha256, args.execute, before)
            print(
                f"STORE0_NATIVE_PCI: PASS_RAMENOS_UEFI_PCI_OBSERVATION evidence={args.execute}"
            )
    except (OSError, CaptureError, ValueError, ImportError) as error:
        print(f"STORE0_NATIVE_PCI: INCOMPLETE {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

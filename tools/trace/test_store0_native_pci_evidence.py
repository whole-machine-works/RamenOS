import unittest

from store0_native_pci_evidence import verify_native_pci_observation

NONCE = "123456789abcdef0123456789abcdef0"
ID = 0x10421AF4
SAFE = [
    0,
    4,
    12,
    0x10,
    0x14,
    0x18,
    0x1C,
    0x20,
    0x24,
    0x34,
    0x98,
    0x84,
    0x70,
    0x74,
    0x78,
    0x7C,
    0x80,
    0x60,
    0x64,
    0x68,
    0x6C,
    0x50,
    0x54,
    0x58,
    0x5C,
    0x40,
    0x44,
    0x48,
    0x4C,
    0,
]


def samples():
    cfg = bytearray(256)

    def put(off, word):
        cfg[off : off + 4] = word.to_bytes(4, "little")

    put(0, ID)
    put(4, 0x00100000)
    put(0x20, 0x1234000C)
    put(0x34, 0x98)
    cfg[0x98:0x9C] = bytes([0x11, 0x84, 0, 0])
    for at, nxt, length, kind, bar, offset in [
        (0x84, 0x70, 20, 5, 0, 0),
        (0x70, 0x60, 20, 2, 4, 0x3000),
        (0x60, 0x50, 16, 4, 4, 0x2000),
        (0x50, 0x40, 16, 3, 4, 0x1000),
        (0x40, 0, 16, 1, 4, 0),
    ]:
        cfg[at : at + 5] = bytes([9, nxt, length, kind, bar])
        put(at + 8, offset)
        put(at + 12, 0 if kind == 5 else 0x1000)
    put(0x80, 4)

    def row(pdev, slot, off, value, op="read", func=0, size=4):
        return (
            f"store0_pci_cfg_{op} pdev={pdev} bus=0 slot={slot} func={func} "
            f"offset=0x{off:x} size={size} value=0x{value:x}"
        )

    def selected(off):
        return row("0xaaa", 1, off, int.from_bytes(cfg[off : off + 4], "little"))

    lines = (
        [
            row("0xbbb", 0, 0x94, 0, "write"),
            "store0_debugcon_write debugcon 0xabc offset 0x0 width 1 value 0x17",
            row("0xbbb", 0, 0, 0x29C08086),
            row("0xbbb", 0, 12, 0),
            selected(0),
            selected(12),
        ]
        + [selected(off) for off in SAFE]
        + [
            "store0_debugcon_write debugcon 0xabc offset 0x0 width 1 value 0x97",
            "qemu_system_shutdown_request reason=6",
        ]
    )
    serial = (
        f"ramen_store0_pci_v0 nonce={NONCE} outcome=observed device=1 function=0 "
        "common=4:0:1000 notify=4:3000:1000 isr=4:1000:1000 "
        "config=4:2000:1000 multiplier=4\n"
    ).encode()
    return serial, ("\n".join(lines) + "\n").encode()


class NativePciEvidenceTests(unittest.TestCase):
    def valid(self):
        serial, trace = samples()
        return verify_native_pci_observation(serial, trace, NONCE)

    def test_positive(self):
        result = self.valid()
        self.assertEqual((result["device"], result["function"]), (1, 0))
        self.assertEqual(result["common"], {"bar": 4, "offset": 0, "length": 4096})

    def test_reject_mutations_then_fresh(self):
        serial, trace = samples()
        cases = [
            (serial.replace(NONCE.encode(), b"0" * 32), trace),
            (serial.replace(b"common=4:0:1000", b"common=4:4:1000"), trace),
            (serial + serial, trace),
            (serial, trace.replace(b"value 0x97", b"value 0x17")),
            (
                serial,
                trace.replace(
                    b"debugcon 0xabc offset 0x0 width 1 value 0x97",
                    b"debugcon 0xdef offset 0x0 width 1 value 0x97",
                ),
            ),
            (
                serial,
                trace.replace(
                    b"store0_pci_cfg_read pdev=0xaaa bus=0 slot=1 func=0 offset=0x70",
                    b"store0_pci_cfg_write pdev=0xaaa bus=0 slot=1 func=0 offset=0x70",
                ),
            ),
            (serial, trace.replace(b"offset=0x70 size=4", b"offset=0x94 size=4")),
            (
                serial,
                trace.replace(
                    b"pdev=0xaaa bus=0 slot=1 func=0 offset=0x70",
                    b"pdev=0xabc bus=0 slot=1 func=0 offset=0x70",
                ),
            ),
            (
                serial,
                trace.replace(
                    b"qemu_system_shutdown_request reason=6",
                    b"qemu_system_shutdown_request reason=1",
                ),
            ),
            (
                serial,
                trace.replace(
                    b"offset=0x0 size=4 value=0x29c08086",
                    b"offset=0x0 size=4 value=0x10421af4",
                ),
            ),
            (
                serial,
                trace.replace(
                    b"offset=0x84 size=4 value=0x5147009",
                    b"offset=0x84 size=4 value=0x5149409",
                ),
            ),
        ]
        for index, (bad_serial, bad_trace) in enumerate(cases):
            with self.subTest(index=index):
                self.assertTrue(bad_serial != serial or bad_trace != trace)
                with self.assertRaises(ValueError):
                    verify_native_pci_observation(bad_serial, bad_trace, NONCE)
                self.valid()

    def test_realistic_scan_and_identity_controls(self):
        serial, trace = samples()
        lines = trace.splitlines()
        pos = next(
            i
            for i, line in enumerate(lines)
            if b"pdev=0xaaa bus=0 slot=1 func=0 offset=0xc " in line
        )
        extra = [
            b"store0_pci_cfg_read pdev=0xccc bus=0 slot=31 func=0 offset=0x0 size=4 value=0x56781234",
            b"store0_pci_cfg_read pdev=0xccc bus=0 slot=31 func=0 offset=0xc size=4 value=0x0",
        ]
        expanded = lines[: pos + 1] + extra + lines[pos + 1 :]
        good = b"\n".join(expanded) + b"\n"
        verify_native_pci_observation(serial, good, NONCE)
        for ordinal in (1, 2):
            changed = expanded.copy()
            matches = [
                i
                for i, line in enumerate(changed)
                if b"pdev=0xaaa bus=0 slot=1 func=0 offset=0x0 " in line
            ]
            changed[matches[ordinal]] = changed[matches[ordinal]].replace(
                b"0x10421af4", b"0x10431af4"
            )
            with self.assertRaises(ValueError):
                verify_native_pci_observation(
                    serial, b"\n".join(changed) + b"\n", NONCE
                )
            self.valid()
        for transform in (
            lambda rows: rows + [rows[3]],  # unexpected after shutdown
            lambda rows: (
                rows[: pos + 1] + extra[:1] + rows[pos + 1 :]
            ),  # missing header
            lambda rows: (
                rows[: pos + 1]
                + [extra[0].replace(b"0x56781234", b"0x10421af4"), extra[1]]
                + rows[pos + 1 :]
            ),
        ):
            with self.assertRaises(ValueError):
                verify_native_pci_observation(
                    serial, b"\n".join(transform(lines)) + b"\n", NONCE
                )
            self.valid()

    def test_bounds_and_mutation_really_change_input(self):
        serial, trace = samples()
        for nonce in ("0" * 32, NONCE.upper(), NONCE + "0"):
            with self.assertRaises(ValueError):
                verify_native_pci_observation(serial, trace, nonce)
            self.valid()
        for bad in (
            trace[:-1],
            trace + b"unknown\n",
            trace.replace(b"size=4 value=0x5147009", b"size=2 value=0x5147009"),
        ):
            self.assertNotEqual(bad, trace)
            with self.assertRaises(ValueError):
                verify_native_pci_observation(serial, bad, NONCE)
            self.valid()

    def test_matching_serial_does_not_excuse_invalid_config(self):
        serial, trace = samples()
        cases = [
            (
                b"common=4:0:1000",
                b"common=4:1:1000",
                b"offset=0x48 size=4 value=0x0",
                b"offset=0x48 size=4 value=0x1",
            ),
            (
                b"multiplier=4",
                b"multiplier=3",
                b"offset=0x80 size=4 value=0x4",
                b"offset=0x80 size=4 value=0x3",
            ),
            (
                b"notify=4:3000:1000",
                b"notify=4:0:1000",
                b"offset=0x78 size=4 value=0x3000",
                b"offset=0x78 size=4 value=0x0",
            ),
        ]
        for source_row, bad_row, source_event, bad_event in cases:
            self.assertIn(source_row, serial)
            self.assertIn(source_event, trace)
            with self.assertRaises(ValueError):
                verify_native_pci_observation(
                    serial.replace(source_row, bad_row),
                    trace.replace(source_event, bad_event),
                    NONCE,
                )
            self.valid()

    def test_multifunction_selection_and_undeclared_function_refusal(self):
        serial, trace = samples()
        serial = serial.replace(b"device=1 function=0", b"device=31 function=7")
        lines = trace.replace(b"slot=1 func=0", b"slot=31 func=7").splitlines()
        first_selected = next(
            i for i, line in enumerate(lines) if b"pdev=0xaaa " in line
        )
        self.assertIn(b"offset=0xc", lines[first_selected + 1])
        del lines[first_selected + 1]  # selected function seven has no scan header
        parent = [
            b"store0_pci_cfg_read pdev=0xccc bus=0 slot=31 func=0 offset=0x0 size=4 value=0x56781234",
            b"store0_pci_cfg_read pdev=0xccc bus=0 slot=31 func=0 offset=0xc size=4 value=0x800000",
        ]
        lines[first_selected:first_selected] = parent
        good = b"\n".join(lines) + b"\n"
        result = verify_native_pci_observation(serial, good, NONCE)
        self.assertEqual((result["device"], result["function"]), (31, 7))
        bad = good.replace(b"value=0x800000", b"value=0x0")
        self.assertNotEqual(bad, good)
        with self.assertRaises(ValueError):
            verify_native_pci_observation(serial, bad, NONCE)
        self.valid()

    def test_visible_ffff_vendor_stops_before_header(self):
        serial, trace = samples()
        lines = trace.splitlines()
        pos = next(
            i
            for i, line in enumerate(lines)
            if b"pdev=0xaaa bus=0 slot=1 func=0 offset=0xc " in line
        )
        absent = b"store0_pci_cfg_read pdev=0xccc bus=0 slot=31 func=0 offset=0x0 size=4 value=0xffffffff"
        valid = b"\n".join(lines[: pos + 1] + [absent] + lines[pos + 1 :]) + b"\n"
        verify_native_pci_observation(serial, valid, NONCE)
        verify_native_pci_observation(
            serial, valid.replace(b"0xffffffff", b"0x1234ffff"), NONCE
        )
        self.valid()

    def test_visible_ffff_vendor_with_header_refused(self):
        serial, trace = samples()
        lines = trace.splitlines()
        pos = next(
            i
            for i, line in enumerate(lines)
            if b"pdev=0xaaa bus=0 slot=1 func=0 offset=0xc " in line
        )
        absent = b"store0_pci_cfg_read pdev=0xccc bus=0 slot=31 func=0 offset=0x0 size=4 value=0xffffffff"
        header = b"store0_pci_cfg_read pdev=0xccc bus=0 slot=31 func=0 offset=0xc size=4 value=0x0"
        bad = b"\n".join(lines[: pos + 1] + [absent, header] + lines[pos + 1 :]) + b"\n"
        with self.assertRaises(ValueError):
            verify_native_pci_observation(serial, bad, NONCE)
        self.valid()

    def test_serial_256k_boundary(self):
        serial, trace = samples()
        limit = 256 * 1024
        exact = b"x" * (limit - len(serial) - 1) + b"\n" + serial
        self.assertEqual(len(exact), limit)
        verify_native_pci_observation(exact, trace, NONCE)
        with self.assertRaises(ValueError):
            verify_native_pci_observation(b"x" + exact, trace, NONCE)
        self.valid()

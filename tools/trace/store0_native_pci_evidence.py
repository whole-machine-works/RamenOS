"""Receive one fixed-profile RamenOS PCI observation; never grant authority."""

import re

_SERIAL_LIMIT = 256 * 1024
_TRACE_LIMIT = 2 * 1024 * 1024
_ID = 0x10421AF4
_SAFE = (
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
)
_ROW = re.compile(
    rb"ramen_store0_pci_v0 nonce=([0-9a-f]{32}) outcome=observed device=(0|[1-9][0-9]*) "
    rb"function=(0|[1-9][0-9]*) common=([0-9a-f]+):([0-9a-f]+):([0-9a-f]+) "
    rb"notify=([0-9a-f]+):([0-9a-f]+):([0-9a-f]+) "
    rb"isr=([0-9a-f]+):([0-9a-f]+):([0-9a-f]+) "
    rb"config=([0-9a-f]+):([0-9a-f]+):([0-9a-f]+) multiplier=([0-9a-f]+)"
)
_PCI = re.compile(
    rb"store0_pci_cfg_(read|write) pdev=(0x[0-9a-f]+) bus=([0-9]+) "
    rb"slot=([0-9]+) func=([0-9]+) offset=0x([0-9a-f]+) size=([124]) value=0x([0-9a-f]+)"
)
_MARK = re.compile(
    rb"store0_debugcon_write debugcon (0x[0-9a-f]+) offset 0x0 width 1 value 0x([0-9a-f]+)"
)
_SHUTDOWN = re.compile(rb"qemu_system_shutdown_request reason=([0-9]+)")


def _require(ok, reason):
    if not ok:
        raise ValueError(reason)


def _span(bar, offset, length):
    return {"bar": bar, "offset": offset, "length": length}


def _decode(words):
    def u32(offset):
        _require(offset in words, "missing needed configuration dword")
        return words[offset]

    _require(
        u32(0) == _ID and u32(4) & 0x00100000 and (u32(12) >> 16) & 0x7F == 0,
        "invalid PCI identity or header",
    )
    _require(u32(0x34) & 0xFF == 0x98, "invalid capability head")
    headers = (
        (0x98, 0x11, 0x84, None, None),
        (0x84, 9, 0x70, 20, 5),
        (0x70, 9, 0x60, 20, 2),
        (0x60, 9, 0x50, 16, 4),
        (0x50, 9, 0x40, 16, 3),
        (0x40, 9, 0, 16, 1),
    )
    for at, ident, nxt, length, kind in headers:
        h = u32(at).to_bytes(4, "little")
        _require(
            h[0] == ident
            and h[1] == nxt
            and (length is None or (h[2], h[3]) == (length, kind)),
            "wrong fixed capability chain",
        )

    def valid_memory_bar(selected):
        if selected >= 6:
            return False
        bar = 0
        while bar < 6:
            raw = u32(0x10 + 4 * bar)
            if raw & 1:
                if bar == selected:
                    return False
                bar += 1
                continue
            kind = (raw >> 1) & 3
            if kind == 0:
                width = 1
            elif kind == 2 and bar < 5:
                width = 2
            else:
                return False
            if selected == bar:
                return True
            if width == 2 and selected == bar + 1:
                return False
            bar += width
        return False

    spans = []
    for at, minimum, alignment in (
        (0x40, 56, 4),
        (0x70, 2, 2),
        (0x50, 1, 1),
        (0x60, 8, 4),
    ):
        bar = u32(at + 4) & 0xFF
        offset, length = u32(at + 8), u32(at + 12)
        _require(
            valid_memory_bar(bar)
            and length >= minimum
            and offset % alignment == 0
            and offset + length <= 0xFFFFFFFF,
            "invalid BAR-relative region",
        )
        spans.append(_span(bar, offset, length))
    for index, left in enumerate(spans):
        for right in spans[index + 1 :]:
            _require(
                left["bar"] != right["bar"]
                or left["offset"] + left["length"] <= right["offset"]
                or right["offset"] + right["length"] <= left["offset"],
                "overlapping required regions",
            )
    mul = u32(0x80)
    _require(mul == 0 or (mul >= 2 and mul & (mul - 1) == 0), "bad notify multiplier")
    return dict(zip(("common", "notify", "isr", "device_config"), spans)), mul


def verify_native_pci_observation(serial: bytes, trace: bytes, nonce: str) -> dict:
    _require(
        isinstance(nonce, str)
        and re.fullmatch(r"[0-9a-f]{32}", nonce)
        and nonce != "0" * 32,
        "invalid nonce",
    )
    _require(
        isinstance(serial, bytes)
        and 0 < len(serial) <= _SERIAL_LIMIT
        and serial.endswith(b"\n"),
        "invalid serial",
    )
    lines = serial.splitlines()
    tagged = [line for line in lines if b"ramen_store0_pci_v0" in line]
    _require(len(tagged) == 1, "missing or duplicate observation")
    row = _ROW.fullmatch(tagged[0])
    _require(
        row is not None and row[1].decode("ascii") == nonce,
        "malformed or foreign observation",
    )
    device, function = int(row[2]), int(row[3])
    _require(device < 32 and function < 8, "out-of-range selected BDF")
    values = [int(field, 16) for field in row.groups()[3:]]
    _require(all(value <= 0xFFFFFFFF for value in values), "oversized observation")
    expected = {
        name: _span(*values[i : i + 3])
        for i, name in zip((0, 3, 6, 9), ("common", "notify", "isr", "device_config"))
    }
    _require(
        isinstance(trace, bytes)
        and 0 < len(trace) <= _TRACE_LIMIT
        and trace.endswith(b"\n"),
        "incomplete trace",
    )
    events = []
    for line in trace.splitlines():
        if match := _PCI.fullmatch(line):
            op, pdev, bus, slot, func, offset, size, value = match.groups()
            bus, slot, func, offset, size, value = (
                int(bus),
                int(slot),
                int(func),
                int(offset, 16),
                int(size),
                int(value, 16),
            )
            _require(
                bus < 256
                and slot < 32
                and func < 8
                and offset < 4096
                and offset + size <= 4096
                and value <= 0xFFFFFFFF
                and pdev != b"0x0",
                "invalid PCI row",
            )
            events.append(("pci", op, pdev, bus, slot, func, offset, size, value))
        elif match := _MARK.fullmatch(line):
            pdev, value = match.groups()
            _require(pdev != b"0x0", "invalid debugcon")
            events.append(("marker", pdev, int(value, 16)))
        elif match := _SHUTDOWN.fullmatch(line):
            events.append(("shutdown", int(match[1])))
        else:
            raise ValueError("unrecognized or malformed trace row")
    markers = [(i, e) for i, e in enumerate(events) if e[0] == "marker"]
    _require(
        len(markers) == 2
        and markers[0][1][2] == 0x17
        and markers[1][1][2] == 0x97
        and markers[0][1][1] == markers[1][1][1],
        "invalid observation markers",
    )
    start, end = markers[0][0], markers[1][0]
    _require(
        start < end
        and events[-1] == ("shutdown", 6)
        and sum(event[0] == "shutdown" for event in events) == 1,
        "missing natural shutdown",
    )
    window = events[start + 1 : end]
    _require(
        window
        and all(
            e[0] == "pci"
            and e[1] == b"read"
            and e[3] == 0
            and e[7] == 4
            and e[6] % 4 == 0
            for e in window
        ),
        "unexpected read or write in observation",
    )
    selected_indexed = [
        (i, e) for i, e in enumerate(window) if (e[4], e[5]) == (device, function)
    ]
    selected = [event for _, event in selected_indexed]
    expected_offsets = [0] + ([12] if function == 0 else []) + list(_SAFE)
    _require(
        [e[6] for e in selected] == expected_offsets,
        "unexpected selected read sequence",
    )
    _require(len({e[2] for e in selected}) == 1, "selected device identity drift")
    scan_length = 1 + (function == 0)
    _require(
        selected[0][8] == _ID
        and selected[scan_length][8] == _ID
        and selected[-1][8] == _ID,
        "selected identity changed",
    )
    if function == 0:
        _require(
            selected[1][8] == selected[scan_length + 2][8], "selected header changed"
        )
    other = [e for e in window if (e[4], e[5]) != (device, function)]
    _require(
        all(e[6] in (0, 12) and (e[6] == 0 or e[5] == 0) for e in other),
        "nonselected unexpected config access",
    )
    _require(
        all(not (e[6] == 0 and e[8] == _ID) for e in other), "duplicate modern device"
    )
    identities = {}
    for e in window:
        bdf = (e[4], e[5])
        if bdf in identities:
            _require(identities[bdf] == e[2], "BDF changed device")
        identities[bdf] = e[2]
    _require(len(set(identities.values())) == len(identities), "device aliases BDF")
    selected_start = selected_indexed[scan_length][0]
    _require(
        all((e[4], e[5]) == (device, function) for e in window[selected_start:]),
        "scan resumed after snapshot",
    )
    scan = window[:selected_start]
    cursor = 0
    previous_slot = -1
    while cursor < len(scan):
        first = scan[cursor]
        _require(
            first[5] == 0 and first[6] == 0 and first[4] > previous_slot,
            "malformed function-zero scan",
        )
        slot = first[4]
        if first[8] & 0xFFFF == 0xFFFF:
            # The kernel treats vendor-ffff as absent and skips the header and
            # remaining functions even if QEMU emitted this ID callback.
            cursor += 1
            previous_slot = slot
            continue
        _require(
            cursor + 1 < len(scan)
            and (scan[cursor + 1][4], scan[cursor + 1][5], scan[cursor + 1][6])
            == (slot, 0, 12),
            "missing function-zero header",
        )
        multifunction = bool(scan[cursor + 1][8] & (1 << 23))
        cursor += 2
        last_function = 0
        while cursor < len(scan) and scan[cursor][4] == slot:
            event = scan[cursor]
            _require(
                multifunction and event[6] == 0 and event[5] > last_function,
                "unexpected multifunction scan",
            )
            last_function = event[5]
            cursor += 1
        previous_slot = slot
    words = {e[6]: e[8] for e in selected[scan_length:-1]}
    spans, multiplier = _decode(words)
    _require(
        spans == expected and multiplier == values[-1], "serial/configuration mismatch"
    )
    return {
        "nonce": nonce,
        "bus": 0,
        "device": device,
        "function": function,
        "pdev": selected[0][2].decode("ascii"),
        **spans,
        "notify_multiplier": multiplier,
    }

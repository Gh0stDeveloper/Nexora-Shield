#!/usr/bin/env python3
"""Build a binary AndroidManifest.xml (AXML) for the profile fixture APK.

Adapted from the round-7 reflection fixture's `build_manifest.py`
(same hand-built AXML layout, same repo-reader contract); the package
and label differ, and the <application> element carries NO
android:name on purpose: the fixture uses the DEFAULT Application
(android.app.Application). That is the whole point of this fixture —
the guard's manifest audit (`android_manifest_guard.rs`,
`audit_process_contract`) only vouches for the Shield stub
Application, so an app WITH a custom Application can never take the
unpacked lane; a default-Application app is the only input the
DEX-only (Standard, unpacked) profile can protect today. The
launcher <activity android:name=".ProfileActivity"> is the R4
manifest case: its name must survive the manifest alias pass —
renamed in the DEX, re-pointed in the manifest.
No aapt exists in this VM, so the manifest is emitted by hand.
"""
import struct
import sys
from pathlib import Path

ANDROID_NS = "http://schemas.android.com/apk/res/android"
PACKAGE = "dev.nexora.shield.profile"
MIN_SDK = 26  # Packed DEX loader needs InMemoryDexClassLoader (API 26+).
TARGET_SDK = 34
VERSION_CODE = 1
VERSION_NAME = "1.0"
LABEL = "Nexora Shield Profile Fixture"
ACTIVITY = ".ProfileActivity"

# String pool, in fixed order. Indices are referenced below by name.
STRINGS = [
    PACKAGE,                          # 0
    ANDROID_NS,                        # 1
    "android",                         # 2
    "manifest",                        # 3
    "package",                         # 4
    "versionCode",                     # 5
    "versionName",                     # 6
    VERSION_NAME,                      # 7
    "uses-sdk",                        # 8
    "minSdkVersion",                   # 9
    "targetSdkVersion",                # 10
    "application",                     # 11
    "label",                           # 12
    LABEL,                             # 13
    "activity",                        # 14
    "name",                            # 15
    ACTIVITY,                          # 16
    "exported",                        # 17
    "intent-filter",                   # 18
    "action",                          # 19
    "android.intent.action.MAIN",      # 20
    "category",                        # 21
    "android.intent.category.LAUNCHER",  # 22
]
S = {value: index for index, value in enumerate(STRINGS)}

# android R.attr ids for attribute-name strings (0 = not an android attr).
RESOURCE_IDS = {
    "versionCode": 0x0101021B,
    "versionName": 0x0101021C,
    "minSdkVersion": 0x0101020C,
    "targetSdkVersion": 0x01010210,
    "label": 0x01010001,
    "name": 0x01010003,
    "exported": 0x01010010,
}

TYPE_STRING = 0x03
TYPE_INT_DEC = 0x10
TYPE_INT_BOOLEAN = 0x12
NO_NS = 0xFFFFFFFF
NO_RAW = 0xFFFFFFFF


def u16(value: int) -> bytes:
    return struct.pack("<H", value)


def u32(value: int) -> bytes:
    return struct.pack("<I", value)


def encode_pool(strings) -> bytes:
    """UTF-16 string pool chunk (type 0x0001, header 28, flags 0)."""
    data = bytearray()
    offsets = []
    for text in strings:
        offsets.append(len(data))
        units = text.encode("utf-16-le")
        count = len(units) // 2
        assert count <= 0x7FFF, "fixture strings are short"
        data += struct.pack("<H", count)
        data += units
        data += b"\x00\x00"
    while len(data) % 4:
        data += b"\x00"
    strings_start = 28 + 4 * len(strings)
    header = (
        u16(0x0001) + u16(28) + u32(strings_start + len(data))
        + u32(len(strings)) + u32(0) + u32(0)  # count, styles, flags
        + u32(strings_start) + u32(0)          # stringsStart, stylesStart
    )
    body = b"".join(u32(off) for off in offsets) + bytes(data)
    return header + body


def encode_resource_map(strings) -> bytes:
    entries = b"".join(u32(RESOURCE_IDS.get(text, 0)) for text in strings)
    return u16(0x0180) + u16(8) + u32(8 + len(entries)) + entries


def ns_start(prefix_idx: int, uri_idx: int) -> bytes:
    return (
        u16(0x0100) + u16(16) + u32(24) + u32(1) + u32(NO_RAW)
        + u32(prefix_idx) + u32(uri_idx)
    )


def ns_end(prefix_idx: int, uri_idx: int) -> bytes:
    return (
        u16(0x0101) + u16(16) + u32(24) + u32(1) + u32(NO_RAW)
        + u32(prefix_idx) + u32(uri_idx)
    )


def element_start(ns_idx: int, name_idx: int, attrs) -> bytes:
    """attrs: list of (ns, name, raw, data_type, data)."""
    body = bytearray()
    for ns, name, raw, data_type, data in attrs:
        body += u32(ns) + u32(name) + u32(raw)
        body += u16(8) + bytes([0, data_type]) + u32(data)
    size = 36 + len(body)
    return (
        u16(0x0102) + u16(16) + u32(size) + u32(1) + u32(NO_RAW)
        + u32(ns_idx) + u32(name_idx)
        + u16(20) + u16(20) + u16(len(attrs)) + u16(0) + u16(0) + u16(0)
        + bytes(body)
    )


def element_end(ns_idx: int, name_idx: int) -> bytes:
    return (
        u16(0x0103) + u16(16) + u32(24) + u32(1) + u32(NO_RAW)
        + u32(ns_idx) + u32(name_idx)
    )


def build() -> bytes:
    android = S[ANDROID_NS]
    chunks = [
        encode_pool(STRINGS),
        encode_resource_map(STRINGS),
        ns_start(S["android"], android),
        element_start(NO_NS, S["manifest"], [
            (NO_NS, S["package"], S[PACKAGE], TYPE_STRING, S[PACKAGE]),
            (android, S["versionCode"], NO_RAW, TYPE_INT_DEC, VERSION_CODE),
            (android, S["versionName"], S[VERSION_NAME], TYPE_STRING, S[VERSION_NAME]),
        ]),
        element_start(NO_NS, S["uses-sdk"], [
            (android, S["minSdkVersion"], NO_RAW, TYPE_INT_DEC, MIN_SDK),
            (android, S["targetSdkVersion"], NO_RAW, TYPE_INT_DEC, TARGET_SDK),
        ]),
        element_end(NO_NS, S["uses-sdk"]),
        # NOTE: no android:name here — default Application, by design.
        element_start(NO_NS, S["application"], [
            (android, S["label"], S[LABEL], TYPE_STRING, S[LABEL]),
        ]),
        element_start(NO_NS, S["activity"], [
            (android, S["name"], S[ACTIVITY], TYPE_STRING, S[ACTIVITY]),
            (android, S["exported"], NO_RAW, TYPE_INT_BOOLEAN, 1),
        ]),
        element_start(NO_NS, S["intent-filter"], []),
        element_start(NO_NS, S["action"], [
            (android, S["name"], S["android.intent.action.MAIN"], TYPE_STRING,
             S["android.intent.action.MAIN"]),
        ]),
        element_end(NO_NS, S["action"]),
        element_start(NO_NS, S["category"], [
            (android, S["name"], S["android.intent.category.LAUNCHER"], TYPE_STRING,
             S["android.intent.category.LAUNCHER"]),
        ]),
        element_end(NO_NS, S["category"]),
        element_end(NO_NS, S["intent-filter"]),
        element_end(NO_NS, S["activity"]),
        element_end(NO_NS, S["application"]),
        element_end(NO_NS, S["manifest"]),
        ns_end(S["android"], android),
    ]
    payload = b"".join(chunks)
    root = u16(0x0003) + u16(8) + u32(8 + len(payload))
    return root + payload


def main() -> int:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).parent / "AndroidManifest.xml"
    data = build()
    out.write_bytes(data)
    print(f"wrote {out} ({len(data)} B, package={PACKAGE}, minSdk={MIN_SDK})")
    return 0


if __name__ == "__main__":
    sys.exit(main())

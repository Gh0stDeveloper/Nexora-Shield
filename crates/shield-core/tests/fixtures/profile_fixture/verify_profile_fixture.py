#!/usr/bin/env python3
"""Verify the round-8 profile fixture APK (independent checks).

Same pattern as round 7's `verify_reflection_resources_fixture.py`,
cut down for the profile case: ZIP inventory, DEX header/map audit,
baksmali class/method/literal inventory, binary-manifest parse via
the round-4 `parse_axml.py`, resource/asset content. No CLI
dependency: the protect path is covered by the `profile_e2e.rs`
gated tests; this script pins the fixture itself.

The checks that matter most for this fixture's purpose:
  * NO custom Application: the <application> element carries no
    android:name — the default Application is the point (the guard
    audit only vouches for the stub Application, so a custom
    Application can never take the unpacked lane).
  * 1 DEX, 5 classes, the expected defined-method count, no native
    methods, the expected fixture literals present.
  * The layout and strings.xml name Widget by its dotted name (the
    R4 re-point case for the unpacked lane).

Usage: verify_profile_fixture.py [path/to/profile_fixture.apk]
Exit 0 when every check passes, 1 otherwise.
"""
import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIXTURE = HERE / "profile_fixture.apk"


def find_root() -> Path:
    for ancestor in [HERE, *HERE.parents]:
        if (ancestor / "work" / "integ" / "tools" / "temurin-21-jdk").is_dir():
            return ancestor
    raise SystemExit(f"project root not found above {HERE}")


ROOT = find_root()
ROUND4 = ROOT / "work" / "nexora-player" / "round4"
SMALI_DIR = ROUND4 / "tools" / "smali-3.0.9"
JAVA = ROOT / "work" / "integ" / "tools" / "temurin-21-jdk" / "bin" / "java"
EXPECTED_ENTRIES = [
    "AndroidManifest.xml",
    "assets/profile/config.json",
    "classes.dex",
    "res/layout/profile_main.xml",
    "res/values/strings.xml",
]
EXPECTED_CLASSES = {
    "Ldev/nexora/shield/profile/Calc;",
    "Ldev/nexora/shield/profile/ProfileActivity;",
    "Ldev/nexora/shield/profile/Secrets;",
    "Ldev/nexora/shield/profile/Store;",
    "Ldev/nexora/shield/profile/Widget;",
}
# Defined methods: Calc 5 (ctor + 4) + ProfileActivity 3 (ctor +
# onCreate + describe) + Secrets 3 (ctor + 2) + Store 5 (ctor + 4)
# + Widget 3 (2 ctors + paintLabel) = 19.
EXPECTED_METHODS = 19
EXPECTED_LITERALS = {
    "api.profile.nexora.dev",
    "profile-fixture-token",
    "profile-fixture-main",
    "profile-widget-label",
}
FAILURES = []


def check(label, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'}  {label}" + (f" — {detail}" if detail else ""))
    if not ok:
        FAILURES.append(label)


def u32(data, off):
    return struct.unpack_from("<I", data, off)[0]


def dex_inventory(dex: bytes):
    if dex[:4] != b"dex\n" or dex[7:8] != b"\x00":
        raise ValueError(f"bad DEX magic {dex[:8]!r}")
    header = {
        "version": dex[4:7].decode(),
        "file_size": u32(dex, 32),
        "string_ids_size": u32(dex, 56), "type_ids_size": u32(dex, 64),
        "proto_ids_size": u32(dex, 72), "field_ids_size": u32(dex, 80),
        "method_ids_size": u32(dex, 88), "class_defs_size": u32(dex, 96),
        "map_off": u32(dex, 52), "link_size": u32(dex, 44),
    }
    if header["file_size"] != len(dex):
        raise ValueError(f"header file_size {header['file_size']} != actual {len(dex)}")
    return header


def map_audit(dex: bytes, header):
    if header["map_off"] == 0:
        return {"map": "absent (map_off==0)"}
    size = u32(dex, header["map_off"])
    entries = {}
    for i in range(size):
        base = header["map_off"] + 4 + 12 * i
        entries[u32(dex, base) & 0xFFFF] = u32(dex, base + 4)
    expected = {
        0x0001: header["string_ids_size"], 0x0002: header["type_ids_size"],
        0x0003: header["proto_ids_size"], 0x0004: header["field_ids_size"],
        0x0005: header["method_ids_size"], 0x0006: header["class_defs_size"],
    }
    mismatches = []
    for code, want in expected.items():
        got = entries.get(code)
        if got is None:
            if want != 0:
                mismatches.append(f"type {code:#06x} missing from map")
        elif got != want:
            mismatches.append(f"type {code:#06x}: map={got} header={want}")
    return {"entries": len(entries), "mismatches": mismatches}


def run(cmd, what: str):
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    if result.returncode != 0:
        print(f"--- {what} stdout ---\n{result.stdout}--- {what} stderr ---\n{result.stderr}")
        raise SystemExit(f"{what} failed (exit {result.returncode})")
    return result


def main() -> int:
    apk = Path(sys.argv[1]) if len(sys.argv) > 1 else FIXTURE
    print(f"fixture: {apk} ({apk.stat().st_size} B)")
    print(f"SHA-256: {hashlib.sha256(apk.read_bytes()).hexdigest()}")

    with zipfile.ZipFile(apk) as zf:
        names = zf.namelist()
        bad = zf.testzip()
    check("zip integrity (testzip)", bad is None)
    check("zip entries exactly the expected 5", names == EXPECTED_ENTRIES, str(names))
    check("exactly one DEX", sum(n.startswith("classes") and n.endswith(".dex") for n in names) == 1)
    check("no native libraries in the fixture", not any(n.startswith("lib/") for n in names))
    check("res/ entries present",
          "res/layout/profile_main.xml" in names and "res/values/strings.xml" in names)

    with zipfile.ZipFile(apk) as zf:
        manifest = zf.read("AndroidManifest.xml")
        config_json = zf.read("assets/profile/config.json")
        layout = zf.read("res/layout/profile_main.xml").decode("utf-8")
        strings_xml = zf.read("res/values/strings.xml").decode("utf-8")
        dex = zf.read("classes.dex")

    check("asset config.json parses as JSON",
          json.loads(config_json)["app"] == "profile-fixture")
    check("layout names Widget by its dotted name",
          "dev.nexora.shield.profile.Widget" in layout)
    check("strings.xml names Widget by its dotted name",
          "dev.nexora.shield.profile.Widget" in strings_xml)
    check("layout is plain text XML (no resources.arsc)",
          layout.lstrip().startswith("<?xml")
          and strings_xml.lstrip().startswith("<?xml"))
    check("manifest is binary AXML, not text",
          manifest[:2] == b"\x03\x00")

    with tempfile.TemporaryDirectory(prefix="r8-verify-") as tmp:
        tmp = Path(tmp)
        mpath = tmp / "AndroidManifest.xml"
        mpath.write_bytes(manifest)
        result = subprocess.run(
            [sys.executable, str(ROUND4 / "parse_axml.py"), str(mpath)],
            capture_output=True, text=True)
        print(result.stdout, end="")
        check("binary manifest parses (package + minSdk>=26)",
              result.returncode == 0, result.stderr.strip())
        lines = result.stdout.splitlines()
        app_line = [ln for ln in lines if "<application>" in ln]
        check("NO custom Application on <application> (default Application by design)",
              app_line and ":name=" not in app_line[0],
              app_line[0] if app_line else "no <application> line")
        act_line = [ln for ln in lines if "<activity>" in ln]
        check("launcher Activity (.ProfileActivity) on <activity>",
              act_line and ":name='.ProfileActivity'" in act_line[0],
              act_line[0] if act_line else "no <activity> line")
        check("no <service> in the fixture manifest",
              not any("<service>" in ln for ln in lines))

    try:
        header = dex_inventory(dex)
        check("DEX magic dex\\n037", header["version"] == "037", header["version"])
        check("DEX link_size == 0 (not linked)", header["link_size"] == 0)
        check("5 classes", header["class_defs_size"] == 5,
              str(header["class_defs_size"]))
        audit = map_audit(dex, header)
        check("map_list audit (id tables match header)",
              not audit.get("mismatches"), str(audit.get("mismatches") or audit))
        print(f"classes.dex inventory: strings={header['string_ids_size']} "
              f"types={header['type_ids_size']} protos={header['proto_ids_size']} "
              f"fields={header['field_ids_size']} methods={header['method_ids_size']} "
              f"classes={header['class_defs_size']} size={len(dex)} B "
              f"map_entries={audit.get('entries')}")
    except ValueError as exc:
        check("DEX header/map audit", False, str(exc))

    cp = ":".join(str(p) for p in sorted(SMALI_DIR.glob("*.jar")))
    with tempfile.TemporaryDirectory(prefix="r8-verify-") as tmp:
        tmp = Path(tmp)
        dex_path = tmp / "classes.dex"
        dex_path.write_bytes(dex)
        out_dir = tmp / "smali-out"
        run([str(JAVA), "-Xmx512m", "-cp", cp, "com.android.tools.smali.baksmali.Main",
             "disassemble", str(dex_path), "--api", "24", "--output", str(out_dir)],
            "baksmali disassemble classes.dex")
        smali_files = sorted(out_dir.rglob("*.smali"))
        classes = set()
        for path in smali_files:
            text = path.read_text()
            for match in re.finditer(r"^\.class .* (L\S+);", text, re.M):
                classes.add(match.group(1) + ";")
        check("baksmali: exactly the expected 5 classes",
              classes == EXPECTED_CLASSES, f"found {sorted(classes)}")
        joined = "".join(p.read_text() for p in smali_files)
        defined = sum(1 for _ in re.finditer(r"^\.method ", joined, re.M))
        check(f"baksmali: {EXPECTED_METHODS} defined methods",
              defined == EXPECTED_METHODS, f"found {defined}")
        check("baksmali: no native methods", " native " not in joined)
        const_strings = re.findall(
            r'const-string(?:/jumbo)?\s+\w+,\s*"([^"]*)"', joined)
        check("baksmali: expected fixture literals present",
              EXPECTED_LITERALS <= set(const_strings),
              f"missing={sorted(EXPECTED_LITERALS - set(const_strings))}")
        check("baksmali: no reflection API refs (forName/getMethod)",
              "Ljava/lang/Class;->forName" not in joined
              and "Ljava/lang/Class;->getMethod" not in joined)
        check("baksmali: Activity calls Calc.addNums + Secrets.getApiHost + Store.bumpTally",
              "Ldev/nexora/shield/profile/Calc;->addNums" in joined
              and "Ldev/nexora/shield/profile/Secrets;->getApiHost" in joined
              and "Ldev/nexora/shield/profile/Store;->bumpTally" in joined)
        check("baksmali: String.<init>([C)V referenced (inline decoder prerequisites)",
              "Ljava/lang/String;-><init>([C)V" in joined
              and "Ldev/nexora/shield/profile/Store;->fromChars" in joined)

    print()
    if FAILURES:
        print(f"VERIFY FAILED: {len(FAILURES)} check(s): {', '.join(FAILURES)}")
        return 1
    print("ALL FIXTURE CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline APK evidence collector. No downloads, installs, extraction or approval."""
import argparse
import hashlib
import io
import json
import pathlib
import re
import stat
import struct
import subprocess
import tempfile
import zipfile

LIMIT = 64 * 1024 * 1024
EXPANDED = 512 * 1024 * 1024
PINS = {
    "koreader": ("org.koreader.launcher", 29085335, "37c5b72202241ee8e85d186b9147534ffde28d39a98981e3e8f794274ee7df93", True),
    "aard2": ("itkach.aard2", 8976570, "18a05ea9e63252acad22fae93a807b5c4fc3cea24131d762ed7ef9610d7a3aed", False),
}

def require(ok, message):
    if not ok:
        raise ValueError(message)

def fingerprint(path):
    require(path.is_file() and not path.is_symlink(), "ordinary immutable scratch file required")
    h = hashlib.sha256()
    n = 0
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            n += len(chunk)
            require(n <= LIMIT, "APK exceeds bound")
            h.update(chunk)
    return n, h.hexdigest()

def arm_elf(header):
    require(len(header) >= 52 and header[:7] == b"\x7fELF\x01\x01\x01", "not little-endian ELF32")
    kind, machine, version = struct.unpack_from("<HHI", header, 16)
    require(kind == 3 and machine == 40 and version == 1, "not ARM shared object")
    return "0x%08x" % struct.unpack_from("<I", header, 36)[0]

def archive(path, need_arm):
    with zipfile.ZipFile(path) as z:
        entries = z.infolist()
        require(0 < len(entries) <= 20000, "ZIP entry count")
        names = set()
        expanded = 0
        native = {}
        for item in entries:
            name = item.filename
            parts = name.rstrip("/").split("/")
            require(name == item.orig_filename and all(x not in ("", ".", "..") for x in parts)
                    and "\\" not in name and not name.startswith("/") and name.rstrip("/") not in names
                    and not any(ord(c) < 32 or ord(c) == 127 for c in name),
                    "unsafe/duplicate ZIP name")
            names.add(name.rstrip("/"))
            require(not item.flag_bits & 1 and not stat.S_ISLNK(item.external_attr >> 16), "encrypted/symlink ZIP entry")
            expanded += item.file_size
            require(expanded <= EXPANDED, "expanded ZIP exceeds bound")
            if parts[0] == "lib" and name.endswith(".so"):
                require(len(parts) == 3 and not item.is_dir(), "unexpected native library path")
                if parts[1] == "armeabi-v7a":
                    with z.open(item) as stream:
                        native[name] = arm_elf(stream.read(52))
                else:
                    native[name] = "other ABI (not inspected)"
        require("AndroidManifest.xml" in z.namelist() and z.getinfo("AndroidManifest.xml").file_size > 0, "missing manifest")
        require("classes.dex" in z.namelist() and z.getinfo("classes.dex").file_size > 0, "missing primary DEX")
        require(not need_arm or any(k.startswith("lib/armeabi-v7a/") for k in native), "no ARMv7 native library")
        require(not native or any(k.startswith("lib/armeabi-v7a/") for k in native), "native APK without ARMv7")
        return {"entries": len(entries), "declared_expanded_bytes": expanded, "native_libraries": native}

def run(tool, *args):
    require(tool.is_absolute() and tool.is_file(), "absolute reviewed SDK tool path required")
    result = subprocess.run([str(tool), *map(str, args)], capture_output=True, text=True, timeout=45, check=True)
    return result.stdout

def manifest_evidence(badging, pkg):
    lines = badging.splitlines()
    package = [line for line in lines if line.startswith("package:")]
    require(len(package) == 1 and re.match(r"^package: name='" + re.escape(pkg) + r"'(?: |$)", package[0]), "unexpected package")
    require(not re.search(r"\bsplit=", package[0]), "split APK not supported")
    def sdk(field):
        found = [line for line in lines if line.startswith(field + ":")]
        require(len(found) == 1 and re.fullmatch(field + r":'[0-9]+'", found[0]), "ambiguous or missing " + field)
        return int(found[0].split("'")[1])
    minimum, target = sdk("sdkVersion"), sdk("targetSdkVersion")
    require(1 <= minimum <= 27 and target >= minimum, "incompatible SDK")
    version_code = re.search(r"\bversionCode='([0-9]+)'", package[0])
    version_name = re.search(r"\bversionName='([^']*)'", package[0])
    require(version_code is not None and version_name is not None, "missing version evidence")
    return {"min_sdk": minimum, "target_sdk": target, "version_code": int(version_code.group(1)),
            "version_name": version_name.group(1),
            "permissions": [line for line in lines if line.startswith(("uses-permission", "uses-implied-permission"))],
            "native_code_badging": [line for line in lines if line.startswith("native-code:")]}

def signer_evidence(signed, expected):
    require(re.fullmatch("[0-9a-f]{64}", expected) is not None, "independently authenticated signer pin required")
    certs = re.findall(r"^Signer #(\d+) certificate SHA-256 digest: ([0-9a-fA-F]{64})\s*$", signed, re.M)
    require([(n, c.lower()) for n,c in certs] == [("1", expected)], "signer mismatch or multiple/unknown signers")
    return expected

def inspect(args):
    pkg, size, digest, need_arm = PINS[args.candidate]
    require(re.fullmatch("[0-9a-f]{64}", args.signer) is not None, "independently authenticated signer pin required")
    require(fingerprint(args.apk) == (size, digest), "publisher transport pin mismatch")
    info = archive(args.apk, need_arm)
    info.update(manifest_evidence(run(args.aapt, "dump", "badging", args.apk), pkg))
    signed = run(args.apksigner, "verify", "--min-sdk-version", "27", "--max-sdk-version", "27", "--verbose", "--print-certs", args.apk)
    signer = signer_evidence(signed, args.signer)
    require(fingerprint(args.apk) == (size, digest), "APK changed during review")
    info.update({"status": "EVIDENCE_ONLY_NOT_INSTALL_APPROVAL", "candidate": args.candidate,
        "package": pkg, "sha256": digest, "bytes": size, "verified_api27_signer_sha256": signer,
        "limits": "ELF headers only; no DT_NEEDED/API symbol/linker validation, embedded asset libraries, license audit, installed size or runtime test. SDK lock and signer authenticity are external gates."})
    return info

def self_test():
    def refuses(call):
        try:
            call()
        except ValueError:
            return
        raise AssertionError("invalid fixture accepted")
    good = "package: name='org.example.reader' versionCode='1' versionName='0.1'\nsdkVersion:'18'\ntargetSdkVersion:'30'\n"
    assert manifest_evidence(good, "org.example.reader")["min_sdk"] == 18
    refuses(lambda: manifest_evidence(good.replace("'18'", "'28'"), "org.example.reader"))
    refuses(lambda: manifest_evidence(good + "sdkVersion:'18'\n", "org.example.reader"))
    refuses(lambda: manifest_evidence(good.replace("versionCode=", "split='x' versionCode="), "org.example.reader"))
    refuses(lambda: manifest_evidence(good, "org.example.other"))
    pin = "a" * 64
    receipt = "Signer #1 certificate SHA-256 digest: " + pin + "\n"
    assert signer_evidence(receipt, pin) == pin
    refuses(lambda: signer_evidence(receipt, "b" * 64))
    refuses(lambda: signer_evidence(receipt + receipt.replace("#1", "#2"), pin))
    refuses(lambda: signer_evidence("", pin))
    elf = bytearray(52)
    elf[:7] = b"\x7fELF\x01\x01\x01"
    struct.pack_into("<HHI", elf, 16, 3, 40, 1)
    assert arm_elf(elf) == "0x00000000"
    refuses(lambda: arm_elf(b"invalid"))
    wrong = bytearray(elf)
    struct.pack_into("<H", wrong, 18, 183)
    refuses(lambda: arm_elf(wrong))
    with tempfile.TemporaryDirectory() as tmp:
        apk = pathlib.Path(tmp) / "fixture.apk"
        def make(extra):
            with zipfile.ZipFile(apk, "w") as z:
                z.writestr("AndroidManifest.xml", b"fixture")
                z.writestr("classes.dex", b"fixture")
                for name, data in extra:
                    z.writestr(name, data)
        make([("lib/armeabi-v7a/libfixture.so", elf)])
        assert len(archive(apk, True)["native_libraries"]) == 1
        assert fingerprint(apk)[0] == apk.stat().st_size
        make([("lib/arm64-v8a/libfixture.so", elf)])
        refuses(lambda: archive(apk, True))
        make([("../escape", b"x")])
        refuses(lambda: archive(apk, False))
        make([("lib/armeabi-v7a/libfixture.so", wrong)])
        refuses(lambda: archive(apk, True))
        make([])
        assert archive(apk, False)["native_libraries"] == {}
        refuses(lambda: archive(apk, True))
    print("APK archive/ELF synthetic checks passed; no real APK or SDK tool invoked")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--candidate", choices=PINS)
    parser.add_argument("--apk", type=pathlib.Path)
    parser.add_argument("--aapt", type=pathlib.Path)
    parser.add_argument("--apksigner", type=pathlib.Path)
    parser.add_argument("--signer")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return
    require(all((args.candidate, args.apk, args.aapt, args.apksigner, args.signer)), "all evidence inputs required")
    print(json.dumps(inspect(args), indent=2, sort_keys=True))

if __name__ == "__main__":
    main()

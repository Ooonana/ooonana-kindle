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
                    and "\\" not in name and not name.startswith("/") and name not in names,
                    "unsafe/duplicate ZIP name")
            names.add(name)
            require(not item.flag_bits & 1 and not stat.S_ISLNK(item.external_attr >> 16), "encrypted/symlink ZIP entry")
            expanded += item.file_size
            require(expanded <= EXPANDED, "expanded ZIP exceeds bound")
            if len(parts) >= 3 and parts[0] == "lib" and name.endswith(".so"):
                if parts[1] == "armeabi-v7a":
                    with z.open(item) as stream:
                        native[name] = arm_elf(stream.read(52))
                else:
                    native[name] = "other ABI (not inspected)"
        require("AndroidManifest.xml" in names, "missing manifest")
        require("classes.dex" in names, "missing primary DEX")
        require(not need_arm or any(k.startswith("lib/armeabi-v7a/") for k in native), "no ARMv7 native library")
        require(not native or any(k.startswith("lib/armeabi-v7a/") for k in native), "native APK without ARMv7")
        return {"entries": len(entries), "declared_expanded_bytes": expanded, "native_libraries": native}

def run(tool, *args):
    require(tool.is_absolute() and tool.is_file(), "absolute reviewed SDK tool path required")
    result = subprocess.run([str(tool), *map(str, args)], capture_output=True, text=True, timeout=45, check=True)
    return result.stdout

def inspect(args):
    pkg, size, digest, need_arm = PINS[args.candidate]
    require(re.fullmatch("[0-9a-f]{64}", args.signer) is not None, "independently authenticated signer pin required")
    require(fingerprint(args.apk) == (size, digest), "publisher transport pin mismatch")
    info = archive(args.apk, need_arm)
    badging = run(args.aapt, "dump", "badging", args.apk)
    package = re.search(r"^package: name='([^']+)'", badging, re.M)
    minimum = re.search(r"^sdkVersion:'([0-9]+)'", badging, re.M)
    target = re.search(r"^targetSdkVersion:'([0-9]+)'", badging, re.M)
    require(package is not None and package.group(1) == pkg, "unexpected package")
    require(minimum is not None and int(minimum.group(1)) <= 27, "incompatible or missing minSDK")
    require(target is not None, "missing targetSDK")
    require(not re.search(r"^package: .*\bsplit=", badging, re.M), "split APK not supported")
    signed = run(args.apksigner, "verify", "--min-sdk-version", "27", "--max-sdk-version", "27", "--print-certs", args.apk)
    certs = re.findall(r"^Signer #\d+ certificate SHA-256 digest: ([0-9a-fA-F]{64})\s*$", signed, re.M)
    require([c.lower() for c in certs] == [args.signer], "signer mismatch or multiple/unknown signers")
    require(fingerprint(args.apk) == (size, digest), "APK changed during review")
    info.update({"status": "EVIDENCE_ONLY_NOT_INSTALL_APPROVAL", "candidate": args.candidate,
        "package": pkg, "sha256": digest, "bytes": size, "min_sdk": int(minimum.group(1)),
        "target_sdk": int(target.group(1)), "verified_api27_signer_sha256": args.signer,
        "permissions": re.findall(r"^uses-permission(?:-sdk-23)?: name='([^']+)'", badging, re.M),
        "native_code_badging": re.findall(r"^native-code: (.*)$", badging, re.M),
        "limits": "ELF headers only; no DT_NEEDED/API symbol/linker validation, embedded asset libraries, license audit, installed size or runtime test. SDK lock and signer authenticity are external gates."})
    return info

def self_test():
    def refuses(call):
        try:
            call()
        except ValueError:
            return
        raise AssertionError("invalid fixture accepted")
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

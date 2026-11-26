#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Strict reference-derived ROM editor. Equal-length existing property edits only.
No mounts, root, new inodes, APK changes, installer generation or device actions.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "docs/ooonana/baseline"))
from verify import REFERENCE, SYSTEM, checked, ext4_header, need, sha

RAW_SHA = "968ca8e2b358107a17757770f80cc4291809d9bda0657753b6b5c3e5de74371a"
PAYLOAD = "readom-system-v0.1.0.img.zst"
# Narrow reviewed scope, not a general raw image patcher. Team 4 owns content.
ORIGINAL_INCREMENTAL = "eng.builde.20261104.042050"
ALPHA_INCREMENTAL = "ooonana.alpha.000100.00001"
ALLOWED = {"ro.product.locale": {("zh-CN", "en-US"), ("zh_CN", "en_US")},
           "ro.build.version.incremental": {(ORIGINAL_INCREMENTAL, ALPHA_INCREMENTAL)}}
TARGET = "/build.prop"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unique_object(pairs):
    obj = {}
    for k, v in pairs:
        need(k not in obj, "duplicate JSON key")
        obj[k] = v
    return obj


def read_manifest(path):
    return json.loads(path.read_text(), object_pairs_hook=unique_object)


def command(*args):
    env = dict(os.environ, LC_ALL="C", TZ="UTC")
    return subprocess.run(args, check=True, capture_output=True, text=True, env=env).stdout


def debug(image, request):
    return command("debugfs", "-R", request, str(image))


def fsck(image):
    command("e2fsck", "-f", "-n", str(image))


def dump(image, directory):
    path = directory / "prop"
    need(not path.exists(), "dump exists")
    need(re.fullmatch(r"[/A-Za-z0-9_.-]+", str(path)), "unsafe debugfs scratch path")
    debug(image, f"dump {TARGET} {path}")
    need(path.is_file() and not path.is_symlink(), "missing build.prop")
    return path.read_bytes()


def read_file(image, scratch):
    with tempfile.TemporaryDirectory(dir=scratch) as d:
        return dump(image, Path(d))


def layout(image, data):
    with image.open("rb") as stream:
        header = stream.read(2048)
    ext4_header(header, image.stat().st_size)
    block_size = 1024 << struct.unpack_from("<I", header, 1048)[0]
    stat = debug(image, "stat " + TARGET)
    need(re.search(r"Type:\s+regular\b", stat) is not None, "target not regular")
    need(re.search(r"Links:\s+1\b", stat) is not None, "target hardlinked")
    flags = re.search(r"Flags:\s+0x([0-9a-fA-F]+)", stat)
    # e2fsprogs ext2_fs.h: 0x80000 EXT4_EXTENTS_FL, 0x80 EXT2_NOATIME_FL.
    # No-atime is not immutable, append-only, encrypted, verity or inline-data.
    # Preserve flags exactly; accept only observed combinations.
    need(flags and int(flags.group(1), 16) in (0, 0x80000, 0x80080), "unsupported inode flags: " + (flags.group(1) if flags else "missing"))
    size = re.search(r"\bSize:\s+(\d+)", stat)
    need(size and int(size.group(1)) == len(data) and 0 < len(data) <= 65536, "target size")
    need(re.search(r"Mode:\s+0?(?:600|644)\b", stat) is not None, "unexpected mode")
    need(re.search(r"User:\s+0\b", stat) and re.search(r"Group:\s+0\b", stat), "unexpected uid/gid")
    blocks = []
    for logical in range((len(data) + block_size - 1) // block_size):
        mapped = debug(image, f"bmap {TARGET} {logical}").strip()
        need(re.fullmatch(r"[1-9][0-9]*", mapped), "hole or unsupported block mapping")
        offset = int(mapped) * block_size
        need(offset >= block_size and offset + block_size <= image.stat().st_size, "block outside image")
        blocks.append(offset)
    need(len(set(blocks)) == len(blocks), "aliased data block")
    with image.open("rb") as stream:
        actual = bytearray()
        for offset in blocks:
            stream.seek(offset)
            actual.extend(stream.read(block_size))
    need(bytes(actual[:len(data)]) == data, "physical/logical data mismatch")
    attrs = debug(image, "ea_list " + TARGET)
    need(re.search(r'security\.selinux\s+\(\d+\)\s*=\s*"u:object_r:system_file:s0(?:\\000)?"', attrs), "unexpected SELinux label")
    return block_size, blocks, stat, attrs


def plan(data, manifest, image_sha):
    need(set(manifest) == {"schema", "kind", "base_raw_sha256", "target", "before_sha256", "after_sha256", "edits", "asset_commit"}, "manifest fields")
    need(type(manifest["schema"]) is int and manifest["schema"] == 1 and manifest["kind"] == "reference-property-edit", "manifest schema")
    need(manifest["target"] == TARGET and manifest["base_raw_sha256"] == image_sha, "base/target mismatch")
    need(re.fullmatch(r"[0-9a-f]{40}", manifest["asset_commit"]) is not None, "asset commit")
    need(manifest["before_sha256"] == digest(data), "before digest")
    need(isinstance(manifest["edits"], list) and 0 < len(manifest["edits"]) <= len(ALLOWED), "edit count")
    need(b"\0" not in data and b"\r" not in data and data.endswith(b"\n"), "unsupported property encoding")
    result = data
    seen = set()
    for edit in manifest["edits"]:
        need(isinstance(edit, dict) and set(edit) == {"key", "before", "after"}, "edit fields")
        key, old, new = (edit[k] for k in ("key", "before", "after"))
        need(all(isinstance(x, str) for x in (key, old, new)), "edit values")
        need(key not in seen and key in ALLOWED and (old, new) in ALLOWED[key], "unapproved property edit")
        seen.add(key)
        prefix = key.encode() + b"="
        lines = result.splitlines(keepends=True)
        matches = [i for i, line in enumerate(lines) if line.lstrip().startswith(prefix)]
        need(len(matches) == 1 and lines[matches[0]] == prefix + old.encode() + b"\n", "missing, duplicate or unexpected property")
        lines[matches[0]] = prefix + new.encode() + b"\n"
        result = b"".join(lines)
    need("ro.product.locale" in seen, "locale edit required; no identity-only candidate")
    need(len(result) == len(data) and result != data and digest(result) == manifest["after_sha256"], "after digest or length")
    return result


def alpha_manifest(data, locale_manifest, image_sha):
    """Compute exact second-stage receipt from already pinned original bytes.
    No arbitrary identity values or unreviewed paths are accepted.
    """
    need(len(locale_manifest["edits"]) == 1 and locale_manifest["edits"][0]["key"] == "ro.product.locale", "expected locale-only plan")
    locale = plan(data, locale_manifest, image_sha)
    old = ("ro.build.version.incremental=" + ORIGINAL_INCREMENTAL + "\n").encode()
    new = ("ro.build.version.incremental=" + ALPHA_INCREMENTAL + "\n").encode()
    need(len(old) == len(new) and locale.splitlines(keepends=True).count(old) == 1, "expected original incremental")
    revised = locale.replace(old, new, 1)
    manifest = dict(locale_manifest, after_sha256=digest(revised),
                    edits=[*locale_manifest["edits"], {"key": "ro.build.version.incremental",
                           "before": ORIGINAL_INCREMENTAL, "after": ALPHA_INCREMENTAL}])
    need(plan(data, manifest, image_sha) == revised, "alpha plan verification")
    return manifest


def exact_diff(original, candidate, ranges):
    """Whole-image check: each byte must equal source or exact approved replacement."""
    ranges = sorted(ranges)
    pos = 0
    with original.open("rb") as left, candidate.open("rb") as right:
        for offset, replacement in ranges:
            need(offset >= pos, "overlapping writes")
            remaining = offset - pos
            while remaining:
                count = min(remaining, 1024 * 1024)
                a, b = left.read(count), right.read(count)
                need(len(a) == count and a == b, "unexpected image change")
                remaining -= count
            need(len(left.read(len(replacement))) == len(replacement) and right.read(len(replacement)) == replacement, "wrong replacement")
            pos = offset + len(replacement)
        while True:
            a, b = left.read(1024 * 1024), right.read(1024 * 1024)
            need(a == b, "unexpected image tail change")
            if not a:
                break


def verify_existing(image, manifest, candidate, expected_sha, expected_size):
    checked(image, expected_size, expected_sha)
    need(candidate.is_file() and not candidate.is_symlink() and candidate.stat().st_size == expected_size, "candidate geometry")
    need(not os.path.samefile(image, candidate), "candidate aliases reference")
    fsck(image)
    fsck(candidate)
    with tempfile.TemporaryDirectory(prefix="rom-verify-") as d:
        scratch = Path(d)
        original = read_file(image, scratch)
        revised = plan(original, manifest, expected_sha)
        bs, blocks, stat, attrs = layout(image, original)
        ranges = [(off, revised[i * bs:(i + 1) * bs]) for i, off in enumerate(blocks)]
        exact_diff(image, candidate, ranges)
        need(read_file(candidate, scratch) == revised, "candidate readback")
        need(layout(candidate, revised) == (bs, blocks, stat, attrs), "candidate metadata changed")
    checked(image, expected_size, expected_sha)
    return {"raw_sha256": sha(candidate), "base_raw_sha256": expected_sha,
            "manifest_sha256": digest(json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()),
            "before_sha256": digest(original), "after_sha256": digest(revised),
            "whole_image_diff_verified": True, "filesystem_metadata_unchanged": True,
            "apk_bytes_unchanged": True, "installer_bound": False, "installable": False}


def edit_image(image, manifest, output, expected_sha, expected_size):
    checked(image, expected_size, expected_sha)
    need(not output.exists() and not output.is_symlink(), "output exists")
    need(output.parent.is_dir() and shutil.disk_usage(output.parent).free >= expected_size + (64 << 20), "scratch space")
    fsck(image)
    with tempfile.TemporaryDirectory(dir=output.parent, prefix="rom-") as d:
        scratch = Path(d)
        original = read_file(image, scratch)
        revised = plan(original, manifest, expected_sha)
        bs, blocks, stat, attrs = layout(image, original)
        ranges = [(off, revised[i * bs:(i + 1) * bs]) for i, off in enumerate(blocks)]
        copy = scratch / "system.raw.img"
        shutil.copyfile(image, copy)
        with copy.open("r+b") as stream:
            for offset, replacement in ranges:
                stream.seek(offset)
                stream.write(replacement)
            stream.flush()
            os.fsync(stream.fileno())
        exact_diff(image, copy, ranges)
        need(read_file(copy, scratch) == revised, "readback")
        need(layout(copy, revised) == (bs, blocks, stat, attrs), "metadata/xattrs changed")
        fsck(copy)
        checked(image, expected_size, expected_sha)
        receipt = {"schema": 1, "kind": "reference-derived-image",
            "base_raw_sha256": expected_sha, "raw_sha256": sha(copy), "raw_bytes": expected_size,
            "manifest_sha256": digest(json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()),
            "asset_commit": manifest["asset_commit"], "target": TARGET,
            "before_sha256": digest(original), "after_sha256": digest(revised),
            "filesystem_metadata_unchanged": True, "whole_image_diff_verified": True,
            "apk_bytes_unchanged": True, "source_compiled_os": False,
            "installer_bound": False, "installable": False, "hardware_verified": False}
        # Never publish an incomplete image. Hard-link only after all checks, no overwrite.
        os.link(copy, output)
        return receipt


def make_reference_raw(packed, raw):
    size, h = REFERENCE[PAYLOAD]
    checked(packed, size, h)
    need(not raw.exists(), "raw exists")
    with raw.open("xb") as out, subprocess.Popen(["zstd", "-q", "-dc", str(packed)], stdout=subprocess.PIPE) as p:
        total = 0
        try:
            for chunk in iter(lambda: p.stdout.read(1024 * 1024), b""):
                total += len(chunk)
                need(total <= SYSTEM, "oversize raw image")
                out.write(chunk)
            need(p.wait() == 0, "zstd failed")
        except BaseException:
            p.kill()
            raise
    checked(raw, SYSTEM, RAW_SHA)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("raw", type=Path)
    ap.add_argument("manifest", type=Path)
    ap.add_argument("output", type=Path)
    ap.add_argument("--verify-existing", action="store_true", help="recompute exact expected diff of existing candidate")
    a = ap.parse_args()
    need(not a.raw.is_symlink() and not a.manifest.is_symlink() and not a.output.is_symlink(), "symlink input")
    operation = verify_existing if a.verify_existing else edit_image
    result = operation(a.raw.resolve(), read_manifest(a.manifest), a.output.absolute(), RAW_SHA, SYSTEM)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, TypeError, OSError, KeyError, subprocess.SubprocessError) as exc:
        sys.exit(f"ROM EDIT FAIL: {exc}")

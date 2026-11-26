#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline synthetic positive/negative tests; never claim real compilation."""
import importlib.util
import json
from pathlib import Path
import tempfile

HERE = Path(__file__).resolve().parent
def load(name):
    spec = importlib.util.spec_from_file_location(name, HERE / (name + ".py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m

v = load("verify-kernel-artifact")
p = load("aosp-plan")
full = p.plan(p.ROOT, "full")
trim = p.plan(p.ROOT, "trimmed")
boot = p.plan(p.ROOT, "bootstrap")
assert len(full["selected"]) == 580
assert 3 == len(boot["selected"]) < len(trim["selected"]) < len(full["selected"])
assert all(not x["build_verified"] for x in (full, trim, boot))
commit = "a" * 40
with tempfile.TemporaryDirectory() as tmp:
    b = Path(tmp)
    for name in v.EXPECTED:
        f = b / name
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text("fixture " + name)
    (b / "source-commit.txt").write_text(commit + "\n")
    lock = json.loads((v.ROOT / "source-lock.json").read_text())
    k = {"profile": "android-core", "source_lock": lock,
         "patches": {f.relative_to(v.ROOT).as_posix(): v.sha(f)
                     for d in ("patches", "patches/android-core")
                     for f in (v.ROOT / d).glob("*.patch")},
         "artifacts": {n: {"sha256": v.sha(b / "android-core-kernel" / n),
                           "bytes": (b / "android-core-kernel" / n).stat().st_size}
                       for n in v.KERNEL}}
    (b / "android-core-kernel/build-result.json").write_text(json.dumps(k))
    f = b / "unpack/pw3-unpack"
    u = {"schema": 1, "binary": f.name, "bytes": f.stat().st_size, "sha256": v.sha(f),
         "zstd_archive_sha256": lock["installer_zstd"]["archive_sha256"],
         "zstd_version": lock["installer_zstd"]["version"],
         "sources_sha256": {n: v.sha(v.ROOT / n) for n in v.UNPACK_SOURCES}}
    (b / "unpack/build-result.json").write_text(json.dumps(u))
    def sums():
        (b / "SHA256SUMS").write_text("".join(f"{v.sha(b / n)}  ./{n}\n" for n in sorted(v.EXPECTED)))
    def rejects(c=commit):
        try:
            v.verify(b, c)
        except ValueError:
            return
        raise AssertionError("bad bundle accepted")
    sums()
    v.verify(b, commit)
    rejects("b" * 40)
    original = f.read_bytes()
    f.write_bytes(b"tampered")
    rejects()
    sums()
    rejects()  # even rewritten outer checksums cannot fake receipt
    f.write_bytes(original)
    sums()
    (b / "extra").write_text("unexpected")
    rejects()
    (b / "extra").unlink()
    with (b / "SHA256SUMS").open("a") as s:
        s.write("0"*64 + "  ./../outside\n")
    rejects()
    sums()
    v.verify(b, commit)
print("CLOUD_FIXTURES_PASS: manifest profiles, valid fixture and five negative cases")

# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: GPL-2.0-only
"""Run the actual upstream C installer on isolated generations, never a Kindle."""
import argparse
import hashlib
import json
import random
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "installer/install"))
from test_install import build, store_shim, zstd, Release, Tests, state
from generation import (storage_plan, publish_fixture, select, uninstall_review)
from recovery import sha, RESERVE
from backup import verify_backup


def require(ok, message, result=None):
    if not ok:
        raise AssertionError((message, result))


def fixture_journal(tmp, tx, old, new):
    phases = ("backup", "staged", "trial", "accepted")
    cuts = ("write", "flush", "file-sync", "rename", "renamed-sync", "directory-sync")
    # Exceptions exercise real host I/O boundaries, not abrupt media loss.
    count = 0
    for phase in phases:
        for op in cuts:
            for side in ("before:", "after:"):
                d = tmp / ("journal-%d" % count)
                d.mkdir()
                for prior in phases[:phases.index(phase)]:
                    publish_fixture(d, tx, prior)
                def stop(label):
                    if label == side + op:
                        raise OSError("injected interruption")
                try:
                    publish_fixture(d, tx, phase, stop)
                except OSError as exc:
                    require(str(exc) == "injected interruption", "unexpected journal error")
                else:
                    raise AssertionError("fault did not fire")
                result = select(d, tx, old, new, backup_verified=True,
                                external_floor=max(1, phases.index(phase)))
                require(result != "KEEP_CANDIDATE_RETAIN_OLD", "accepted without fresh receipt")
                count += 1
    print("real-file journal boundary injections:", count)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--zstd-archive", type=Path, required=True)
    a = p.parse_args()
    with tempfile.TemporaryDirectory(prefix="pw3-generation-fixture-") as t:
        tmp = Path(t)
        (tmp / "build").mkdir()
        binary = build(tmp / "build", a.zstd_archive)
        shim = store_shim(tmp / "build")
        rng = random.Random(23)
        old_system = rng.randbytes(2 << 20) + bytes(10 << 20)
        new_system = rng.randbytes(2 << 20) + bytes(10 << 20)
        empty = bytes(4 << 20)
        payload1, payload2, template = zstd(old_system), zstd(new_system), zstd(empty)
        old_release = Release(tmp, "v1", old_system, payload1, template, empty)
        new_release = Release(tmp, "v2", new_system, payload2, template, empty)
        T = Tests(binary, tmp)
        u, w = T.store()
        (u / "documents" / old_release.payload_name).write_bytes(payload1)
        r = T.run(old_release, u, w, "online=0")
        require(r["exit"] == 0 and r["code"] == 0, "old install", r)
        old = u / "android"
        # Populate data and protected sentinels, then capture independent readback.
        (old / "data.img").write_bytes(b"user" + empty[4:])
        protected = [u / "documents/book.txt", u / "jailbreak.fixture", u / "stock.fixture"]
        for p in protected:
            p.write_bytes(p.name.encode())
        old_hash = {p: sha(p) for p in [old / "system.img", old / "data.img", old / "state", *protected]}
        backup = tmp / "backup"
        backup.mkdir()
        for name in ("system.img", "data.img", "state"):
            shutil.copyfile(old / name, backup / name)
            require(sha(backup / name) == old_hash[old / name], "backup readback")

        # Synthetic entry, not a real launcher. Backup verifier binds all four members.
        (backup / "Readom.sh").write_bytes(b"old entry fixture")
        manifest = tmp / "backup-manifest.json"
        manifest.write_text(json.dumps({"schema": 1, "data_format": 1, "files": {
            name: {"bytes": (backup / name).stat().st_size, "sha256": sha(backup / name)}
            for name in ("system.img", "data.img", "state", "Readom.sh")}}))
        pin = sha(manifest)
        restored = tmp / "restored"
        shutil.copytree(backup, restored)
        require(verify_backup(backup, manifest, pin, restored, system_size=len(old_system),
                              data_size=len(empty))["restored_bytes_verified"], "restore readback")

        def stage():
            user, work = T.store()
            cand = user / "android"
            cand.mkdir()
            for name in ("data.img", "state"):
                shutil.copyfile(backup / name, cand / name)
            (user / "documents" / new_release.payload_name).write_bytes(payload2)
            return user, work, cand

        for option in ("die=system:0", "die=system:4194304",
                       "die=system:%d" % len(new_system)):
            user, work, cand = stage()
            r = T.run(new_release, user, work, "online=0", option)
            require(r["exit"] == 99, "actual C progress cut " + option, r)
            require(sha(cand / "data.img") == old_hash[old / "data.img"], "clone damaged")
            require(all(sha(p) == h for p, h in old_hash.items()), "old generation changed")
            r = T.run(new_release, user, work, "online=0")
            require(r["exit"] == 0 and r["code"] == 0 and
                    (cand / "system.img").read_bytes() == new_system, "resume", r)
            require(sha(cand / "data.img") == old_hash[old / "data.img"], "resume reset clone")
        # Force real upstream statvfs failure gate with its existing shim.
        user, work, cand = stage()
        r = T.run(new_release, user, work, "online=0",
                  env={"LD_PRELOAD": str(shim), "PW3_TEST_FREE_BYTES": "1"})
        require(r["exit"] == 0 and r["code"] == 401, "actual E401 gate", r)
        require(sha(cand / "data.img") == old_hash[old / "data.img"], "space failure reset data")
        user, work, cand = stage()
        r = T.run(new_release, user, work, "online=0",
                  env={"LD_PRELOAD": str(shim), "PW3_TEST_UNOPENABLE": str(cand / "state")})
        require(r["exit"] == 0 and r["code"] == 402, "actual E402 state gate", r)
        require(sha(cand / "data.img") == old_hash[old / "data.img"], "IO failure reset clone")
        user, work, cand = stage()
        r = T.run(new_release, user, work, "online=0")
        require(r["exit"] == 0 and r["code"] == 0 and r["downloads"] == 0, "offline candidate", r)
        require((cand / "system.img").read_bytes() == new_system, "candidate bytes")
        require(sha(cand / "data.img") == old_hash[old / "data.img"], "candidate clone")
        tx = {"id": "fixture-1", "old_system": old_hash[old / "system.img"],
              "old_data": old_hash[old / "data.img"], "new_system": sha(cand / "system.img"),
              "initial_data": sha(cand / "data.img"), "backup_pin": pin,
              "old_entry": hashlib.sha256(b"old entry fixture").hexdigest(),
              "new_entry": hashlib.sha256(b"new entry fixture").hexdigest(),
              "data_format": 1, "incremental": new_release.incremental}
        fixture_journal(tmp, tx, old, cand)
        journal = tmp / "journal"
        journal.mkdir()
        for phase in ("backup", "staged", "trial"):
            publish_fixture(journal, tx, phase)
        require(select(journal, tx, old, cand, backup_verified=True, external_floor=3)
                == "ROLLBACK_REVIEW_ONLY", "unchanged candidate rollback")
        (cand / "data.img").write_bytes(b"new!" + empty[4:])
        require(select(journal, tx, old, cand, backup_verified=True, external_floor=3)
                == "RECONCILE_CANDIDATE_DATA", "changed data must reconcile")
        publish_fixture(journal, tx, "accepted")
        receipt = {"transaction": tx["id"], "incremental": tx["incremental"],
                   "system": tx["new_system"], "data": sha(cand / "data.img"),
                   "stock_reboot": True, "apps_ok": True, "fresh_verified": True}
        require(select(journal, tx, old, cand, backup_verified=True, external_floor=4,
                       acceptance=receipt) == "KEEP_CANDIDATE_RETAIN_OLD", "accepted")
        require(select(journal, tx, old, cand, backup_verified=False, external_floor=4,
                       acceptance=receipt) == "STOP_PRESERVE", "missing backup")
        require(all(sha(p) == h for p, h in old_hash.items()), "protected/old changed")
        owned = {name: sha(old / name) for name in ("system.img", "data.img", "state")}
        require(uninstall_review(owned, dict(owned, foreign="x"), backup_verified=True,
                                 stock_boot_verified=True, consent=True) == "STOP_PRESERVE", "foreign file")
        require(uninstall_review(owned, owned, backup_verified=True,
                                 stock_boot_verified=True, consent=True) == "UNINSTALL_REVIEW_ONLY", "review")
        space = storage_plan(0, len(payload2), 0)
        require(not space["review_only"] and space["retained_image_bytes"] == 2*(512+1792)*(1<<20),
                "retained capacity")
        require(space["additional_free_required"] > RESERVE + (512+1792)*(1<<20), "clone headroom")
        print("actual C installer integration: 3 process cuts + resumes, E401/E402 and offline stage; old bytes preserved")


if __name__ == "__main__":
    main()

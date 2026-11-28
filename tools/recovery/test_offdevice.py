# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Small readback fixtures; owner USB and physical media remain untested."""
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from recovery import DATA, SYSTEM, RESERVE, sha
from backup import NAMES
from offdevice import (capture_snapshot, compare_transfer, verify_generation,
                       restore_status, capacity, recovery_review, capture_salvage, verify_salvage)


class RecoveryTransfer(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def generation(self, name, role, data=b"user"):
        directory = self.root / name
        directory.mkdir()
        (directory / "system.img").write_bytes(name.encode())
        (directory / "data.img").write_bytes(data)
        (directory / "Readom.sh").write_bytes(b"fixture-entry-" + name.encode())
        boot = "a" * 64
        (directory / "state").write_text("schema=1\nsystem=ready " + name + " " +
            sha(directory / "system.img") + "\nboot=" + boot + "\ndata=ready 1\n")
        sizes = dict(system_size=len(name), data_size=len(data))
        m = capture_snapshot(directory, "tx-1", role, **sizes)
        mp = self.root / (name + "-manifest.json")
        mp.write_text(json.dumps(m))
        ir = {"version": name, "data_format": 1, "payload": {
            "name": "readom-system-" + name + ".img.zst", "sha256": "b"*64, "bytes": 10},
            "boot_image_sha256": boot, "build_incremental": "fixture." + name}
        entry = {"schema": 3, "entry": "release", "contains_device_data": False,
                 "launcher": "launcher/Readom.sh", "system": {"path": "android/system.img",
                 **m["files"]["system.img"]}, "data": "android/data.img:" + str(len(data)),
                 "kernel_sha256": "c"*64, "public_initramfs": {"sha256": "d"*64}, "installer": ir}
        launcher = {"schema": 1, "launcher": "Readom.sh", "contains_device_data": False,
                    "data_path": "android/data.img", "data_size": len(data),
                    "launcher_bytes": m["files"]["Readom.sh"]["bytes"],
                    "launcher_sha256": m["files"]["Readom.sh"]["sha256"],
                    "kernel_sha256": "c"*64, "public_initramfs_sha256": "d"*64, "installer": ir}
        ep, lp = self.root / (name+"-entry.json"), self.root / (name+"-launcher.json")
        ep.write_text(json.dumps(entry))
        lp.write_text(json.dumps(launcher))
        return directory, mp, ep, lp, sizes

    def verify(self, g):
        d,m,e,l,sizes = g
        return verify_generation(d,m,sha(m),e,sha(e),l,sha(l),**sizes)

    def test_transfer_and_interruptions(self):
        g = self.generation("v1", "previous")
        source, manifest, _, _, sizes = g
        backup = self.root / "backup"
        shutil.copytree(source, backup)
        verified = compare_transfer(source, backup, manifest, sha(manifest), **sizes)
        self.assertTrue(verified["source_and_copy_verified"])
        self.assertFalse(verified["physical_media_independence_verified"])
        destination = self.root / "restore"
        destination.mkdir()
        for i, name in enumerate(NAMES):
            original = (backup / name).read_bytes()
            (destination / name).write_bytes(original[:len(original)//2])
            result = restore_status(destination, backup, manifest, sha(manifest), **sizes)
            self.assertFalse(result["complete_readback"])
            self.assertEqual(result["members"][name], "different-or-partial")
            (destination / name).write_bytes(original)
            result = restore_status(destination, backup, manifest, sha(manifest), **sizes)
            self.assertEqual(result["complete_readback"], i == len(NAMES)-1)
            self.assertFalse(result["boot_authorized"])
        (destination / "data.img").unlink()
        (destination / "data.img").hardlink_to(backup / "data.img")
        self.assertEqual(restore_status(destination,backup,manifest,sha(manifest),**sizes)
                         ["members"]["data.img"], "unsafe")
        (backup / "system.img").write_bytes(b"xx")
        with self.assertRaises(ValueError):
            compare_transfer(source, backup, manifest, sha(manifest), **sizes)

    def test_binding(self):
        g = self.generation("v1", "previous")
        self.assertTrue(self.verify(g)["boot_receipt_binding_verified"])
        self.assertFalse(self.verify(g)["signature_verified"])
        d,m,e,l,sizes = g
        for key, value in (("data_path", "other/data.img"), ("launcher_sha256", "e"*64),
                           ("kernel_sha256", "e"*64)):
            original = l.read_text()
            obj = json.loads(original)
            obj[key] = value
            l.write_text(json.dumps(obj))
            with self.assertRaises(ValueError):
                self.verify(g)
            l.write_text(original)
        with self.assertRaises(ValueError):
            verify_generation(d,m,sha(m),e,"f"*64,l,sha(l),**sizes)

    def test_changed_data_and_stale_backup(self):
        a = self.generation("v1", "previous")
        b = self.generation("v2", "candidate", b"new!")
        old, new = self.verify(a), self.verify(b)
        def transfer(g):
            d,m,_,_,sizes = g
            copy = self.root / (d.name + '-backup')
            shutil.copytree(d, copy)
            return compare_transfer(d,copy,m,sha(m),**sizes)
        opts = dict(media_confirmed=True, quiescent=True, owner_consented=True, transaction="tx-1",
                    previous_transfer=transfer(a), candidate_transfer=transfer(b))
        current = b[0] / "data.img"
        self.assertEqual(recovery_review(old,new,current,**opts), "PRESERVE_CANDIDATE_AND_RECONCILE")
        current.write_bytes(b"late")
        self.assertEqual(recovery_review(old,new,current,**opts), "STOP_PRESERVE")
        current.write_bytes(b"user")
        c = self.generation("v3", "candidate")
        opts["candidate_transfer"] = transfer(c)
        self.assertEqual(recovery_review(old,self.verify(c),current,**opts), "RESTORE_REVIEW_ONLY")
        self.assertEqual(recovery_review(old,self.verify(c),current,**dict(opts,candidate_transfer={})),
                         "STOP_PRESERVE")
        self.assertEqual(recovery_review(old,self.verify(c),current,**dict(opts,media_confirmed=False)),
                         "STOP_PRESERVE")

    def test_interrupted_candidate_salvage(self):
        data, copy = self.root / "data.img", self.root / "saved.img"
        data.write_bytes(b"new!")
        copy.write_bytes(b"new!")
        m = self.root / "salvage.json"
        m.write_text(json.dumps(capture_salvage(data, "tx-1", data_size=4)))
        result = verify_salvage(data,copy,m,sha(m),data_size=4)
        self.assertTrue(result["raw_data_copy_verified"])
        self.assertFalse(result["restore_authorized"])
        with self.assertRaises(ValueError):
            verify_salvage(data,data,m,sha(m),data_size=4)
        data.write_bytes(b"late")
        with self.assertRaises(ValueError):
            verify_salvage(data,copy,m,sha(m),data_size=4)

    def test_capacity_4gb(self):
        packed, entry = 191_000_000, 8_000_000
        result = capacity(300<<20, 6<<30, packed, entry, old_system_allocation_verified=True)
        self.assertEqual(result["local_image_bytes"], SYSTEM+DATA)
        self.assertTrue(result["capacity_review_only"])
        self.assertFalse(result["instant_rollback"])
        self.assertFalse(capacity(300<<20,6<<30,packed,entry)["capacity_review_only"])
        self.assertFalse(capacity(300<<20,1<<30,packed,entry,
                                  old_system_allocation_verified=True)["capacity_review_only"])
        self.assertGreater(result["offdevice_free_floor"], 2*(SYSTEM+DATA))


if __name__ == "__main__":
    unittest.main()

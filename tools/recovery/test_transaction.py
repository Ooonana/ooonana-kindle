# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Bounded host fixtures, no physical device, root, external tools or downloads."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from transaction import Upgrade, OLD, NEW, migration_allowed
from recovery import RESERVE, sha
from backup import NAMES, verify_backup

CERT = "a" * 64
SOURCE = {"format": 1, "verified": True, "apps": {"org.example": CERT}}
EXTENTS = dict.fromkeys(OLD + NEW, 1024)


def scenario(accepted=True):
    tx = Upgrade(b"old system", b"user data", b"new system")
    report = {"transaction": tx.txid, "system": tx.expected[NEW[0]],
              "data": tx.expected[NEW[1]], "stock_reboot": True, "apps_ok": True}
    if not accepted:
        report["transaction"] = "stale"
    tx.run(RESERVE + 100, EXTENTS, SOURCE, SOURCE, report)
    return tx


class Transactions(unittest.TestCase):
    def test_all_boundaries(self):
        tx = scenario()
        counts = {}
        for label, side, a, b, files, backup in tx.crash_cases():
            with self.subTest(label=label, side=side, store=a, backup=b):
                self.assertTrue(all(files[k] == v for k, v in tx.old.items()))
                self.assertTrue(all(files[k] == v for k, v in tx.protected.items()))
                result = tx.recover(files, backup)
                counts[result] = counts.get(result, 0) + 1
                if result == "KEEP_NEW_RETAIN_OLD":
                    self.assertTrue(all(files[k] == v for k, v in tx.new.items()))
                    self.assertIn("journal/accepted", files)
                    self.assertTrue(all(backup[k] == v for k, v in tx.old.items()))
        self.assertEqual(sum(counts.values()), 1440)
        self.assertEqual(set(counts), {"STOP_PRESERVE", "KEEP_OLD", "REVIEW_ROLLBACK",
                                       "KEEP_NEW_RETAIN_OLD"})
        print("transaction crash cases:", sum(counts.values()), counts, flush=True)

    def test_acceptance_and_corruption(self):
        tx = scenario()
        files, backup = tx.store.crash("lost"), tx.backup.crash("lost")
        self.assertEqual(tx.recover(files, backup), "KEEP_NEW_RETAIN_OLD")
        for name in OLD:
            bad = dict(backup)
            del bad[name]
            self.assertEqual(tx.recover(files, bad), "STOP_PRESERVE")
            bad[name] = b"corrupt"
            self.assertEqual(tx.recover(files, bad), "STOP_PRESERVE")
        for name in ("journal/intent", "journal/accepted"):
            bad = dict(files)
            bad[name] = b"torn"
            self.assertEqual(tx.recover(bad, backup), "STOP_PRESERVE")
        bad = dict(files)
        bad[NEW[1]] = b"corrupt"
        self.assertEqual(tx.recover(bad, backup), "REVIEW_ROLLBACK")
        tx = scenario(False)
        self.assertEqual(tx.recover(tx.store.crash("lost"), tx.backup.crash("lost")),
                         "REVIEW_ROLLBACK")

    def test_migration_and_preflight(self):
        for other in ({}, dict(SOURCE, format=2), dict(SOURCE, verified=False),
                      dict(SOURCE, apps={}), dict(SOURCE, apps={"org.example": "b" * 64})):
            self.assertFalse(migration_allowed(SOURCE, other))
        self.assertTrue(migration_allowed(SOURCE, SOURCE))
        for free, ext in ((0, EXTENTS), (RESERVE + 100, dict(EXTENTS, **{NEW[0]: 1025}))):
            tx = Upgrade(b"old", b"data", b"new")
            with self.assertRaises(ValueError):
                tx.run(free, ext, SOURCE, SOURCE, {})
            self.assertEqual(tx.trace, [])

    def test_backup_and_restored_readback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            original, restored = root / "backup", root / "restore"
            original.mkdir()
            restored.mkdir()
            records = {}
            for name in NAMES:
                content = name.encode()
                for folder in (original, restored):
                    (folder / name).write_bytes(content)
                records[name] = {"bytes": len(content), "sha256": hashlib.sha256(content).hexdigest()}
            m = root / "manifest.json"
            m.write_text(json.dumps({"schema": 1, "data_format": 1, "files": records}))
            def verify(dest):
                return verify_backup(original, m, sha(m), dest,
                                     system_size=records["system.img"]["bytes"],
                                     data_size=records["data.img"]["bytes"])
            self.assertTrue(verify(restored)["restored_bytes_verified"])
            with self.assertRaises(ValueError):
                verify(original)
            (restored / "data.img").write_bytes(b"X" * records["data.img"]["bytes"])
            with self.assertRaises(ValueError):
                verify(restored)
            (original / "state").unlink()
            with self.assertRaises(ValueError):
                verify(None)


if __name__ == "__main__":
    unittest.main()

# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Read-only verification of a quiescent off-device backup and restored copy."""
import argparse
import json
import sys
from pathlib import Path

from recovery import checked, digest, integer, json_object, need, sha, DATA, SYSTEM

NAMES = ("system.img", "data.img", "state", "Readom.sh")


def verify_copy(directory, records):
    need(directory.is_dir() and not directory.is_symlink(), "invalid copy directory")
    need(set(records) == set(NAMES), "unexpected or missing backup members")
    for name in NAMES:
        record = records[name]
        checked(directory / name, integer(record["bytes"], 1), digest(record["sha256"]))


def verify_backup(directory, manifest, pin, restored=None, *, system_size=SYSTEM, data_size=DATA):
    need(manifest.is_file() and not manifest.is_symlink(), "invalid manifest")
    need(manifest.stat().st_size <= 1024 * 1024, "manifest too large")
    need(sha(manifest) == digest(pin), "manifest pin mismatch")
    m = json_object(manifest)
    need(type(m["schema"]) is int and m["schema"] == 1, "backup schema")
    need(type(m["data_format"]) is int and m["data_format"] == 1, "backup data format")
    rec = m["files"]
    need(rec["system.img"]["bytes"] == system_size and rec["data.img"]["bytes"] == data_size,
         "backup image geometry")
    verify_copy(directory, rec)
    if restored is not None:
        need(restored.resolve() != directory.resolve(), "restore must be separate")
        verify_copy(restored, rec)
        for name in NAMES:
            need(not (restored / name).samefile(directory / name), "restore aliases backup")
    return {"backup_bytes_verified": True, "restored_bytes_verified": restored is not None,
            "device_identity_verified": False, "independent_storage_verified": False,
            "restoration_authorized": False}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("directory", type=Path)
    p.add_argument("--manifest", type=Path, required=True)
    p.add_argument("--manifest-sha256", required=True)
    p.add_argument("--restored", type=Path)
    a = p.parse_args()
    print(json.dumps(verify_backup(a.directory, a.manifest, a.manifest_sha256, a.restored),
                     sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, TypeError, KeyError, OSError) as exc:
        sys.exit("STOP: " + str(exc))

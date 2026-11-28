#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""The exact existing Phase 4 naming rule; no aliases or compacted versions."""
import hashlib
from pathlib import Path
import re
import sys
ROOT = Path(__file__).resolve().parents[2]

def version(commit, stage):
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("exact checkout SHA required")
    if stage == "control":
        return "phase4-"+commit[:12]+"-control"
    if stage == "alpha-001":
        digest = hashlib.sha256((ROOT/"tools/rom/manifests/alpha-001.json").read_bytes()).hexdigest()
        return "phase4-"+commit[:12]+"-e"+digest[:8]
    raise ValueError("unsupported stage")

def payload_name(v):
    if not re.fullmatch(r"phase4-[a-z0-9-]{1,32}",v):
        raise ValueError("candidate version")
    return "readom-system-"+v+".img.zst"

if __name__ == "__main__":
    print(version(*sys.argv[1:]))

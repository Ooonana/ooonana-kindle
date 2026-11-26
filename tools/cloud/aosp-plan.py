#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Plan exact-revision AOSP subsets; only the tiny bootstrap sync is enabled."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
BOOT = {"build/make", "build/soong", "build/blueprint"}
# Deliberately conservative candidate. No platform or app dependencies removed.
DROP_PREFIX = ("device/asus/", "device/google/", "device/huawei/",
               "device/lge/", "device/linaro/")
DROP_EXACT = {"prebuilts/android-emulator", "prebuilts/qemu-kernel",
              "prebuilts/gcc/linux-x86/host/x86_64-w64-mingw32-4.8"}

def plan(root, profile):
    lock = json.loads((root / "source-lock.json").read_text())["aosp"]
    raw = (root / lock["resolved_manifest"]).read_bytes()
    if hashlib.sha256(raw).hexdigest() != lock["resolved_manifest_sha256"]:
        raise ValueError("manifest hash mismatch")
    doc = ET.fromstring(raw)
    if doc.findall("include") or doc.findall("remove-project") or doc.findall("extend-project"):
        raise ValueError("expected flattened resolved manifest")
    patched = {line.split()[0] for line in (root / "patches/projects.txt").read_text().splitlines()
               if line.strip() and not line.lstrip().startswith("#")}
    all_projects = {}
    for node in doc.findall("project"):
        name = node.attrib["name"]
        path = node.get("path", name)
        rev = node.attrib["revision"]
        if not all(re.fullmatch(r"[A-Za-z0-9_.+-]+(?:/[A-Za-z0-9_.+-]+)*", x)
                   and not {"..", ".", ".git"}.intersection(x.split("/")) for x in (name, path)):
            raise ValueError("unsafe project path")
        if path in all_projects or not re.fullmatch("[0-9a-f]{40}", rev):
            raise ValueError("duplicate path or unpinned revision: " + path)
        all_projects[path] = {"path": path, "name": name, "revision": rev,
                              "links": [dict(child.attrib, kind=child.tag) for child in node]}
    if not patched | BOOT <= all_projects.keys():
        raise ValueError("missing patch or bootstrap project")
    if profile == "bootstrap":
        keep = BOOT
    elif profile == "trimmed":
        keep = {p for p in all_projects if not p.startswith(DROP_PREFIX) and p not in DROP_EXACT}
        if not patched <= keep:
            raise ValueError("trim removed a patched project")
        if any(p not in keep and all_projects[p]["links"] for p in all_projects):
            raise ValueError("trim removed copy/link project")
    elif profile == "full":
        keep = set(all_projects)
    else:
        raise ValueError("unknown profile")
    return {"profile": profile, "manifest_sha256": lock["resolved_manifest_sha256"],
            "total": len(all_projects), "selected": [all_projects[p] for p in sorted(keep)],
            "omitted": sorted(all_projects.keys() - keep), "build_verified": False}

def sync_bootstrap(result, dest):
    if result["profile"] != "bootstrap":
        raise ValueError("only bootstrap fetch enabled")
    dest.mkdir(parents=True, exist_ok=False)
    for item in result["selected"]:
        path = dest / item["path"]
        path.mkdir(parents=True)
        url = "https://android.googlesource.com/" + item["name"]
        def git(*args):
            subprocess.run(["git", "-C", str(path), *args], check=True)
        git("init", "-q")
        git("remote", "add", "origin", url)
        # Gitiles server filter support and exact SHA fetch still need a live trial.
        git("fetch", "--depth=1", "--no-tags", "--filter=blob:none", "origin", item["revision"])
        git("checkout", "--detach", "FETCH_HEAD")
        head = subprocess.check_output(["git", "-C", str(path), "rev-parse", "HEAD"], text=True).strip()
        if head != item["revision"]:
            raise ValueError("revision mismatch")
        subprocess.run(["du", "-sk", str(path)], check=True)
    # Deliberately NOT a repo/AOSP build tree: copy/link setup and dependencies
    # require a complete manifest. Never label the result a successful AOSP sync.
    print("BOOTSTRAP SUBSET FETCHED; NOT A BUILD TREE")

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--profile", choices=["bootstrap", "trimmed", "full"], required=True)
    p.add_argument("--output", type=Path)
    p.add_argument("--sync", type=Path)
    a = p.parse_args()
    result = plan(ROOT, a.profile)
    print(f"{a.profile}: {len(result['selected'])}/{result['total']} projects; "
          f"omitted={len(result['omitted'])}; build_verified=false", flush=True)
    if a.output:
        a.output.write_text(json.dumps(result, indent=2) + "\n")
    if a.sync:
        sync_bootstrap(result, a.sync)

if __name__ == "__main__":
    main()

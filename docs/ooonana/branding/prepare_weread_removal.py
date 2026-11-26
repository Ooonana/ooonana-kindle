#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Prepare fresh-layout/source deltas in scratch; never mutate ROM or /data."""
import argparse
import hashlib
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

NS = "{http://schemas.android.com/apk/res-auto/com.android.launcher3}"
LAYOUT_SHA = "c7d6b08da4b41d4c7448d9b315fd791821199aca2869832ae351e35660c70343"
PACKAGE = "org.readom.wereadinstaller"
ACTIVITY = PACKAGE + ".StatusActivity"
MODULE = "PRODUCT_PACKAGES += WeReadInstaller"
VERSION = '<integer name="pw3_workspace_layout_version">2</integer>'

def sha(data):
    return hashlib.sha256(data).hexdigest()

def reconstruct_layout(directory):
    """Replay only the exact layout hunks from the checked-in patch series."""
    target = "res/xml/default_workspace_pw3.xml"
    lines = []
    found = 0
    for path in sorted(directory.glob("*.patch")):
        patch = path.read_text(encoding="utf-8").splitlines()
        for i, line in enumerate(patch):
            if line != "+++ b/" + target:
                continue
            found += 1
            index = i + 1
            offset = 0
            while index < len(patch):
                match = re.match(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", patch[index])
                if not match:
                    break
                old_start, old_count, new_start, new_count = (
                    int(match[1]), int(match[2] or 1), int(match[3]), int(match[4] or 1))
                index += 1
                before, after = [], []
                while len(before) < old_count or len(after) < new_count:
                    if index >= len(patch) or patch[index][:1] not in (" ", "+", "-"):
                        raise ValueError("truncated layout hunk: " + path.name)
                    item = patch[index]
                    if item[0] in (" ", "-"):
                        before.append(item[1:])
                    if item[0] in (" ", "+"):
                        after.append(item[1:])
                    index += 1
                at = (old_start - 1 if old_start else 0) + offset
                if len(before) != old_count or len(after) != new_count or lines[at:at+old_count] != before:
                    raise ValueError("layout hunk mismatch: " + path.name)
                if at != (new_start - 1 if new_start else 0):
                    raise ValueError("layout target line mismatch: " + path.name)
                lines[at:at+old_count] = after
                offset += new_count - old_count
    if found < 3:
        raise ValueError("layout patch coverage incomplete")
    result = "\n".join(lines) + "\n"
    if sha(result.encode()) != LAYOUT_SHA:
        raise ValueError("reconstructed layout differs from upstream pinned SHA")
    return result

def prepare(product, layout, config, expected_layout_sha=LAYOUT_SHA):
    if sha(layout.encode()) != expected_layout_sha:
        raise ValueError("launcher layout hash mismatch")
    if product.splitlines().count(MODULE) != 1 or product.count(MODULE+"\n") != 1 or config.count(VERSION) != 1:
        raise ValueError("product/version anchor mismatch")
    root = ET.fromstring(layout)
    hits = [x for x in root if x.tag == "favorite" and x.get(NS+"packageName")==PACKAGE]
    if len(hits)!=1 or hits[0].get(NS+"className")!=ACTIVITY:
        raise ValueError("expected exact installer activity")
    # Preserve source formatting and all unrelated launcher rows; do not
    # reseed an existing workspace. No broad package or user data deletion.
    pattern = re.compile(r'(?m)^[ \t]*<favorite\b[^>]*?launcher:packageName="' + re.escape(PACKAGE) +
                         r'"[^>]*?launcher:className="' + re.escape(ACTIVITY) + r'"\s*/>[ \t]*\n')
    if len(pattern.findall(layout)) != 1:
        raise ValueError("exact launcher source block mismatch")
    updated = pattern.sub("",layout)
    after = ET.fromstring(updated)
    # ElementTree serializes the whitespace tail of each element too. That
    # tail legitimately changes at the deletion boundary; compare the
    # semantic content of every remaining row, including children/attributes.
    def row(element):
        return (element.tag, tuple(sorted(element.attrib.items())),
                (element.text or "").strip(), tuple(row(x) for x in element))
    expected = [row(x) for x in root if x is not hits[0]]
    if [row(x) for x in after] != expected:
        raise ValueError("unrelated layout changed")
    return product.replace(MODULE+"\n","",1), updated, config.replace(VERSION,VERSION.replace(">2<",">3<"),1)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--product", required=True, type=Path)
    p.add_argument("--launcher", required=True, type=Path, help="applied pinned Launcher3 tree")
    p.add_argument("--output", required=True,type=Path)
    a=p.parse_args()
    paths=[a.product, a.launcher/"res/xml/default_workspace_pw3.xml", a.launcher/"res/values/config.xml"]
    values=[x.read_bytes().decode("utf-8") for x in paths]
    result=prepare(*values)
    if a.output.exists():
        raise SystemExit("output must be a new scratch directory")
    a.output.mkdir(parents=True)
    names=["pw3.mk","default_workspace_pw3.xml","config.xml"]
    receipt={}
    for name,old,new in zip(names,values,result):
        (a.output/name).write_bytes(new.encode())
        receipt[name]={"before_sha256":sha(old.encode()),"after_sha256":sha(new.encode())}
    (a.output/"receipt.json").write_text(json.dumps(receipt,indent=2)+"\n")
    print(json.dumps(receipt,sort_keys=True))

if __name__=="__main__":
    main()

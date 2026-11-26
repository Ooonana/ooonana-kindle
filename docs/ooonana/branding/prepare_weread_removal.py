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

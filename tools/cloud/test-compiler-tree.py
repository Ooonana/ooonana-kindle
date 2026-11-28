#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Synthetic tar and real public inventory root tests. No compiler binary."""
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("archive",HERE/"diagnose-compiler-archive.py")
a=importlib.util.module_from_spec(spec);spec.loader.exec_module(a)
inv=json.loads((HERE/"compiler-tree-inventory.json").read_text())
assert a.tree_hash(inv["blobs"])==a.TREE
assert len(inv["blobs"])==185 and sum(x["bytes"] for x in inv["blobs"])==120686632
rows=[{"path":"bin/gcc","mode":"100755","sha":a.object_sha("blob",b"fixture"),"bytes":7},
      {"path":"bin/alias","mode":"120000","sha":a.object_sha("blob",b"gcc"),"bytes":3}]
with tempfile.TemporaryDirectory() as d:
    p=Path(d)/"fixture.tar.gz"
    def make(name="bin/gcc",data=b"fixture",mode=0o755,link="gcc",extra=False):
        with tarfile.open(p,"w:gz") as t:
            m=tarfile.TarInfo(name);m.mode=mode;m.size=len(data);t.addfile(m,io.BytesIO(data))
            m=tarfile.TarInfo("bin/alias");m.type=tarfile.SYMTYPE;m.linkname=link;t.addfile(m)
            if extra:
                m=tarfile.TarInfo("unknown");t.addfile(m)
    make()
    assert a.inspect(p,rows)==10
    cases=[{"data":b"changed"},{"mode":0o644},{"link":"../.."},{"name":"../gcc"},{"extra":True}]
    for kw in cases:
        make(**kw)
        try: a.inspect(p,rows)
        except ValueError: pass
        else: raise AssertionError("invalid archive accepted")
print("COMPILER_TREE_DIAGNOSTIC_FIXTURES_PASS real_inventory_root=true synthetic_archive_negatives=5")

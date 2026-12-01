#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Stage English-first bilingual installer renderer source, never replace a runtime file."""
import argparse
import ast
import hashlib
import json
from pathlib import Path

# Pinned source blob from integrated main; Git object ID, not a raw SHA-256.
SOURCE_BLOB = "21dd2ffa32adbe2c9435ce8074365bed814bd9a3"
OLD = "    rows.append((title_zh, fonts.cjk[TITLE_ZH], TITLE_ZH, 0))\n    rows.append((title_en, fonts.latin_title, TITLE_EN, GAP_LANG))\n    for zh, en in paragraphs:\n        for i, line in enumerate(wrap(scratch, zh, fonts.cjk[BODY_ZH], REGION_W, True)):\n            rows.append((line, fonts.cjk[BODY_ZH], BODY_ZH, GAP_PARA if i == 0 else 0))\n        for i, line in enumerate(wrap(scratch, en, fonts.latin[BODY_EN], REGION_W, False)):\n            rows.append((line, fonts.latin[BODY_EN], BODY_EN, GAP_LANG if i == 0 else 0))\n"
NEW = "    rows.append((title_en, fonts.latin_title, TITLE_EN, 0))\n    rows.append((title_zh, fonts.cjk[TITLE_ZH], TITLE_ZH, GAP_LANG))\n    for zh, en in paragraphs:\n        for i, line in enumerate(wrap(scratch, en, fonts.latin[BODY_EN], REGION_W, False)):\n            rows.append((line, fonts.latin[BODY_EN], BODY_EN, GAP_PARA if i == 0 else 0))\n        for i, line in enumerate(wrap(scratch, zh, fonts.cjk[BODY_ZH], REGION_W, True)):\n            rows.append((line, fonts.cjk[BODY_ZH], BODY_ZH, GAP_LANG if i == 0 else 0))\n"

def sha(data):
    return hashlib.sha256(data).hexdigest()

def git_blob(data):
    return hashlib.sha1(("blob %d\0" % len(data)).encode()+data).hexdigest()

def other_nodes(module):
    tree=ast.parse(module)
    matches=[x for x in tree.body if isinstance(x,ast.FunctionDef) and x.name=="text_block"]
    if len(matches)!=1:
        raise ValueError("one renderer text_block required")
    return [ast.dump(x,include_attributes=False) for x in tree.body if x is not matches[0]]

def prepare(source):
    data=source.encode("utf-8")
    if git_blob(data)!=SOURCE_BLOB or source.count(OLD)!=1:
        raise ValueError("installer source anchor/blob mismatch")
    updated=source.replace(OLD,NEW,1)
    if other_nodes(source)!=other_nodes(updated):
        raise ValueError("unrelated renderer source changed")
    return updated

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("source",type=Path)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    raw=a.source.read_bytes()
    updated=prepare(raw.decode("utf-8")).encode("utf-8")
    if a.output.exists():
        raise SystemExit("new scratch directory required")
    a.output.mkdir(parents=True)
    (a.output/"render_screens.py").write_bytes(updated)
    receipt={"status":"source-only-not-bound","original_git_blob":SOURCE_BLOB,
             "before_sha256":sha(raw),"after_sha256":sha(updated),
             "preserve":"all existing Chinese and English copy, error codes, progress and warnings",
             "gates":["render all original screens with pinned fonts","check height and text coverage",
                      "regenerate screens.bin and matching handoff start-picture.h",
                      "recompile/rebind boot and installer with exact verification"]}
    (a.output/"receipt.json").write_text(json.dumps(receipt,indent=2)+"\n")
    print(json.dumps(receipt,sort_keys=True))

if __name__=="__main__":
    main()

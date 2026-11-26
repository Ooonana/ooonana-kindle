#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Enumerate checked-in default resource surfaces; not a compiled APK audit."""
import argparse
import json
import os
import re
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PW3 = ROOT / "device/amazon/pw3"
HAN = re.compile(r"[\u3400-\u9fff\uf900-\ufaff\U00020000-\U0002fa1f]")
JAVA_TOKEN = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', re.S)

def inventory(root=PW3):
    resources = []
    findings = []
    intentional = []
    for path in sorted(root.rglob("*.xml")):
        rel = path.relative_to(root)
        if "res" not in rel.parts or any(x.startswith(("values-zh", "xml-zh", "layout-zh")) for x in rel.parts):
            continue
        tree = ET.parse(path)
        resources.append(str(rel))
        for node in tree.iter():
            tag = node.tag.split("}")[-1]
            if tag in ("string", "item", "plurals", "string-array"):
                value = "".join(node.itertext()).strip()
                if HAN.search(value):
                    findings.append(dict(path=str(rel), kind="resource", key=node.get("name", tag), text=value))
            for k, v in node.attrib.items():
                attr = k.split("}")[-1]
                if attr in ("label", "labels", "text", "hint", "title", "summary", "contentDescription") and HAN.search(v):
                    hit = dict(path=str(rel), kind="attribute", key=attr, text=v)
                    # Exact, single input-content exception: the Chinese
                    # emoticon itself is inserted as a character, not a label
                    # for an action. Preserve it alongside the other emoticons.
                    if (str(rel) == "apps/PinyinIME/res/xml/skb_smiley.xml" and
                            tag == "key" and attr == "label" and v == "囧" and
                            node.get("icon") == "@drawable/emotion_icon_24"):
                        intentional.append(hit)
                    else:
                        findings.append(hit)
    java = []
    for path in sorted((root / "apps").rglob("*.java")):
        rel = str(path.relative_to(root))
        java.append(rel)
        text = path.read_text(encoding="utf-8")
        for token in JAVA_TOKEN.finditer(text):
            value = token.group()
            if value.startswith(('"', "'")) and HAN.search(value):
                findings.append(dict(path=rel, kind="java-literal", line=text.count("\n", 0, token.start()) + 1, text=value))
    return dict(scope="checked-in PW3 XML resources excluding Chinese qualifiers, app Java literals; not compiled APKs, binary glyphs, installer or external AOSP", xml_count=len(resources), java_count=len(java), xml_paths=resources, java_paths=java, findings=findings, intentional_input=intentional)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    report = inventory()
    print(json.dumps(report, ensure_ascii=False, sort_keys=True))
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write("\n## Branding source inventory\n")
            f.write("XML resources: %d; application Java files: %d; candidate findings: %d.\n" %
                    (report["xml_count"], report["java_count"], len(report["findings"])))
            f.write("\n```json\n" + json.dumps({"findings": report["findings"], "intentional_input": report["intentional_input"]}, ensure_ascii=False, indent=2) + "\n```\n")
    # Java literal hits are review candidates (input data, logs and hardcoded UI
    # are not semantically distinguishable by a lexer). XML default display
    # labels with Han characters must not silently regress.
    return int(args.check and (not report["xml_count"] or not report["java_count"] or any(x["kind"] != "java-literal" for x in report["findings"])))

if __name__ == "__main__":
    raise SystemExit(main())

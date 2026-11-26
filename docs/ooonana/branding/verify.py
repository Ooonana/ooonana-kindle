#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Bounded source checks; never assert ROM or hardware success."""
import json
import re
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
BRAND = Path(__file__).resolve().parent
PW3 = ROOT / "device/amazon/pw3"
IME = PW3 / "apps/PinyinIME"
HAN = re.compile(r"[\u3400-\u9fff\U00020000-\U0002fa1f]")

def strings(path):
    return {node.attrib["name"]: "".join(node.itertext())
            for node in ET.parse(path).getroot().findall("string")}

def validate_locale(text):
    rows = re.findall(r"^PRODUCT_LOCALES\s*:=\s*(.+)$", text, re.M)
    if rows != ["en_US zh_CN"]:
        raise ValueError("Expected exactly English-first and retained Chinese")

def validate_english(values):
    if not values or any(HAN.search(value) for value in values.values()):
        raise ValueError("Empty or untranslated default strings")

class Branding(unittest.TestCase):
    def test_locale(self):
        validate_locale((PW3 / "pw3.mk").read_text())
        for bad in ("", "PRODUCT_LOCALES := zh_CN en_US", "PRODUCT_LOCALES := en_US"):
            with self.assertRaises(ValueError):
                validate_locale(bad)

    def test_strings(self):
        default = strings(IME / "res/values/strings.xml")
        chinese = strings(IME / "res/values-zh-rCN/strings.xml")
        validate_english(default)
        self.assertEqual(default["setting_others"], "Other settings")
        self.assertEqual(default["setting_others_summary"], "Dictionary sync and more")
        self.assertEqual(chinese["setting_others"], "其它设置")
        self.assertEqual(chinese["setting_others_summary"], "词典同步等")
        for bad in ({}, {"x": "中文"}):
            with self.assertRaises(ValueError):
                validate_english(bad)
        for path in (PW3 / "overlay/frameworks/base/core/res/res/values/strings.xml",
                     PW3 / "overlay/packages/apps/Settings/res/values/strings.xml",
                     PW3 / "apps/BrowserName/res/values/strings.xml",
                     PW3 / "apps/WeReadInstaller/res/values/strings.xml"):
            validate_english(strings(path))

    def test_keyboard(self):
        text = (IME / "src/com/android/inputmethod/pinyin/InputModeSwitcher.java").read_text()
        for name in ("mPreviousInputMode", "mRecentLauageInputMode"):
            self.assertIn("private int " + name + " = MODE_SKB_ENGLISH_LOWER;", text)
        self.assertIn("USERDEF_KEYCODE_LANG_2", text)
        ns = "{http://schemas.android.com/apk/res/android}"
        subtype = ET.parse(IME / "res/xml/method.xml").getroot().find("subtype")
        self.assertEqual(subtype.get(ns + "isAsciiCapable"), "true")
        self.assertEqual(subtype.get(ns + "imeSubtypeLocale"), "zh_CN")

    def test_identity_and_art(self):
        identity = json.loads((BRAND / "identity.json").read_text())
        self.assertEqual(identity["product_name"], "Ooonana Kindle")
        self.assertEqual(identity["locale"], "en-US")
        self.assertEqual(identity["upstream"], "Readom")
        self.assertFalse(identity["google_services"])
        self.assertEqual(identity["installer_entry_name"], "Readom")
        self.assertEqual(set(identity["artwork"]), {"icon", "boot", "sleep"})
        for key, relative in identity["artwork"].items():
            self.assertEqual(relative, "art/" + key + ".svg")
            svg = ET.parse(BRAND / relative).getroot()
            self.assertEqual(svg.tag, "{http://www.w3.org/2000/svg}svg")
            dims = ("256", "256") if key == "icon" else ("1072", "1448")
            self.assertEqual((svg.get("width"), svg.get("height")), dims)
            self.assertEqual(svg.get("viewBox"), "0 0 " + " ".join(dims))
            for element in svg.iter():
                self.assertNotIn(element.tag.split("}")[-1], {"script", "image", "foreignObject"})
                self.assertFalse(any("href" in attr or attr.startswith("on") for attr in element.attrib))
            if key != "icon":
                self.assertIn("Ooonana Kindle", "".join(svg.itertext()))
        copy = json.loads((BRAND / "installer-copy.json").read_text())
        self.assertEqual(copy["entry_name"], identity["installer_entry_name"])
        self.assertEqual(copy["status"], "proposed-not-wired")
        validate_english(copy["screens"])

if __name__ == "__main__":
    unittest.main()

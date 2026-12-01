#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Bounded source checks; never assert ROM or hardware success."""
import json
import os
import subprocess
import sys
import tempfile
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

    def test_keyboard_action_labels(self):
        default = strings(IME / "res/values/strings.xml")
        chinese = strings(IME / "res/values-zh-rCN/strings.xml")
        for name in ["key_action_go","key_action_send","key_action_next","key_action_done","key_language_cn","key_language_en","key_symbols_cn","key_symbols_en","key_phone_pause","key_phone_wait"]:
            self.assertTrue(default[name])
            self.assertTrue(HAN.search(chinese[name]))
        for name in ("skb_template1.xml", "skb_sym1.xml", "skb_sym2.xml", "skb_phone.xml"):
            tree = ET.parse(IME / "res/xml" / name)
            for node in tree.iter():
                self.assertFalse(HAN.search(node.get("label", "")))
        from inventory import inventory
        report = inventory()
        self.assertGreaterEqual(report["xml_count"],54)
        self.assertGreaterEqual(report["java_count"],27)
        self.assertEqual(report["intentional_input"], [
            {"path":"apps/PinyinIME/res/xml/skb_smiley.xml","kind":"attribute","key":"label","text":"囧"}])
        subprocess.run([sys.executable, str(BRAND / "inventory.py"), "--check"], check=True)

    def test_removal_transform(self):
        from prepare_weread_removal import prepare, sha, PACKAGE, ACTIVITY, MODULE, VERSION
        layout = ('<favorites xmlns:launcher="http://schemas.android.com/apk/res-auto/com.android.launcher3">\n'
                  '    <favorite launcher:packageName="other" launcher:className="other.Main" />\n'
                  '    <favorite launcher:packageName="' + PACKAGE + '" launcher:className="' + ACTIVITY + '" />\n'
                  '</favorites>\n')
        digest = sha(layout.encode())
        product = MODULE + "\nPRODUCT_PACKAGES += PinyinIME\n"
        config = "<resources>" + VERSION + "</resources>"
        new = prepare(product, layout, config, digest)
        self.assertEqual(new[0], "PRODUCT_PACKAGES += PinyinIME\n")
        self.assertNotIn(PACKAGE, new[1])
        self.assertIn("other.Main", new[1])
        self.assertIn(">3<", new[2])
        for bad in ((product,layout,config,"wrong"), ("",layout,config,digest),
                    (product,layout,config+config,digest)):
            with self.assertRaises(ValueError):
                prepare(*bad)

    def test_pinned_launcher_removal(self):
        from prepare_weread_removal import reconstruct_layout, prepare, sha, LAYOUT_SHA, VERSION, PACKAGE
        layout = reconstruct_layout(ROOT / "patches/aosp-launcher3")
        self.assertEqual(sha(layout.encode()), LAYOUT_SHA)
        product = (PW3 / "pw3.mk").read_text()
        updated, result, config = prepare(product, layout, "<resources>"+VERSION+"</resources>")
        self.assertNotIn("PRODUCT_PACKAGES += WeReadInstaller", updated)
        root = ET.fromstring(result)
        self.assertEqual(len(list(root)), 4)
        self.assertFalse(any(PACKAGE in value for node in root for value in node.attrib.values()))
        self.assertIn(">3<", config)
        self.assertIn("org.readom.action.ALL_APPS", result)
        self.assertIn("info.plateaukao.einkbro", result)
        self.assertIn("com.android.documentsui", result)
        self.assertIn("com.android.settings", result)

    def test_runtime_conversion(self):
        # CI provisions distro renderer packages explicitly. No CI skip.
        # Other hosts can opt in with the same installed dependencies.
        if os.environ.get("GITHUB_ACTIONS") != "true" and os.environ.get("OOONANA_RENDER_TEST") != "1":
            self.skipTest("runtime conversion requires GitHub runner or explicit opt-in")
        from render_runtime import render, validate_pgm
        with tempfile.TemporaryDirectory() as tmp:
            receipt = render(Path(tmp))
            print("BRANDING_RASTER_RECEIPT " + json.dumps(receipt, sort_keys=True), flush=True)
            summary = os.environ.get("GITHUB_STEP_SUMMARY")
            if summary:
                with open(summary, "a", encoding="utf-8") as f:
                    f.write("\n## Branding raster conversion receipt (candidate only)\n\n```json\n"
                            + json.dumps(receipt, indent=2, sort_keys=True) + "\n```\n")
            self.assertEqual(set(receipt["files"]), {"icon.png","sleep-en.pgm","boot-preview.pgm"})
            lock=json.loads((BRAND/"review/receipt.json").read_text())
            self.assertEqual(receipt,lock["render"],"renderer/font/output receipt drift; review required")
            from render_review import png_from_gray, validate_pgm, W, H
            self.assertEqual((Path(tmp)/"icon.png").read_bytes(),(BRAND/"review/icon.png").read_bytes())
            for runtime,preview in (("boot-preview.pgm","boot.png"),("sleep-en.pgm","sleep.png")):
                pixels=validate_pgm((Path(tmp)/runtime).read_bytes())
                self.assertEqual(png_from_gray(pixels,W,H),(BRAND/"review"/preview).read_bytes())
            with tempfile.TemporaryDirectory() as again:
                repeated = render(Path(again))
                self.assertEqual(receipt, repeated)
                for name in receipt["files"]:
                    self.assertEqual((Path(tmp)/name).read_bytes(),(Path(again)/name).read_bytes())
            with self.assertRaises(ValueError):
                validate_pgm((Path(tmp) / "sleep-en.pgm").read_bytes()[:-1])

    def test_independent_english_ime(self):
        app = ROOT / "apps/english-keyboard"
        ns = "{http://schemas.android.com/apk/res/android}"
        manifest = ET.parse(app / "AndroidManifest.xml").getroot()
        self.assertEqual(manifest.get("package"), "org.ooonana.inputmethod.english")
        self.assertIsNone(manifest.get(ns+"sharedUserId"))
        self.assertFalse(manifest.findall("uses-permission"))
        sdk = manifest.find("uses-sdk")
        self.assertEqual((sdk.get(ns+"minSdkVersion"),sdk.get(ns+"targetSdkVersion")),("27","27"))
        application = manifest.find("application")
        self.assertEqual(application.get(ns+"allowBackup"),"false")
        self.assertEqual(len(list(application)),1)
        service = application.find("service")
        self.assertEqual(service.get(ns+"permission"), "android.permission.BIND_INPUT_METHOD")
        method = ET.parse(app / "res/xml/method.xml").getroot()
        self.assertEqual(method.get(ns+"isDefault"), "false")
        subtype = method.find("subtype")
        self.assertEqual(subtype.get(ns+"imeSubtypeLocale"), "en_US")
        self.assertEqual(subtype.get(ns+"isAsciiCapable"), "true")
        pkg = Path("org/ooonana/inputmethod/english")
        source = app / "src" / pkg
        service_source = (source / "EnglishImeService.java").read_text()
        for forbidden in ("getTextBeforeCursor", "getTextAfterCursor", "getSelectedText", "android.util.Log", "java.net.", "Settings.Secure.put", "Runtime.getRuntime"):
            self.assertNotIn(forbidden, service_source)
        if os.environ.get("GITHUB_ACTIONS") == "true" or os.environ.get("OOONANA_IME_HOST_TEST") == "1":
            subprocess.run(["bash",str(app/"tests/run-host.sh")],check=True)

    def test_integration_manifest(self):
        manifest = json.loads((BRAND / "integration-manifest.json").read_text())
        self.assertEqual(manifest["status"], "source-handoff-not-authorized-image-edit")
        self.assertEqual(manifest["reference"]["raw_bytes"], 536870912)
        ops = {op["id"]: op for op in manifest["operations"]}
        self.assertEqual(set(ops), {"locale","keyboard","english-ime","sleep","icon","boot","weread"})
        self.assertEqual((ops["locale"]["before"],ops["locale"]["after"]), ("zh-CN","en-US"))
        self.assertEqual(ops["locale"]["target"], "/build.prop")
        self.assertEqual(ops["keyboard"]["status"], "blocked")
        self.assertEqual(ops["english-ime"]["status"], "standalone-source-only")
        self.assertEqual(ops["english-ime"]["source"], "apps/english-keyboard/")
        self.assertEqual(ops["english-ime"]["package"], "org.ooonana.inputmethod.english")
        self.assertIsNone(ops["english-ime"]["signed_apk_sha256"])
        self.assertIsNone(ops["keyboard"]["after_sha256"])
        self.assertIsNone(ops["sleep"]["after_sha256"])
        self.assertEqual(ops["sleep"]["before_sha256"], "d705a0bb0a95936f8177b55c9e11489550266cbbfbabd8252e9e9b0411ce8627")
        self.assertEqual(ops["sleep"]["original_bytes"],1552273)
        self.assertEqual(ops["keyboard"]["image_path"],"/app/PinyinIME/PinyinIME.apk")
        self.assertEqual(ops["weread"]["apk_path"],"/priv-app/WeReadInstaller/WeReadInstaller.apk")
        self.assertEqual(ops["boot"]["status"], "preview-only")
        self.assertEqual(ops["weread"]["status"], "prepared-source-transform-only")
        self.assertTrue(all(op["gates"] for op in ops.values()))

    def test_review_png_and_binary_closure(self):
        import struct
        from render_review import png_from_gray, decode_gray_png
        pixels = bytes([0, 255, 17, 238, 128, 64])
        png = png_from_gray(pixels,3,2)
        self.assertEqual(decode_gray_png(png),(3,2,pixels))
        with self.assertRaises((ValueError, struct.error)):
            decode_gray_png(png[:-1])
        closure = json.loads((BRAND/"weread-closure.json").read_text())
        inv = json.loads((ROOT/"docs/ooonana/rom/alpha-001-binary-inventory.json").read_text())
        self.assertEqual(closure["status"],"blocked-no-image-removal")
        self.assertEqual(closure["alpha_raw_sha256"],inv["raw_sha256"])
        records = {x["package"]:x for x in inv["apks"]}
        for record in [closure["remove_candidate"],closure["launcher_dependency"],*closure["preserve"]]:
            original=records[record["package"]]
            for key in ("path","sha256","certificate_sha256","dex","associated_art","permissions"):
                self.assertEqual(record[key],original[key])
        self.assertIsNone(closure["remove_candidate"]["privapp_allowlist_sha256"])
        self.assertTrue(closure["remove_candidate"]["preserve_target_user_package"])
        self.assertEqual(closure["launcher_dependency"]["weread_workspace_refs"],["res/xml/default_workspace_pw3.xml"])

    def test_review_receipt(self):
        import hashlib
        review=BRAND/"review"
        receipt=json.loads((review/"receipt.json").read_text())
        self.assertEqual(receipt["status"],"visual-review-only")
        self.assertTrue(receipt["same_worker_repeat_verified"])
        self.assertFalse(receipt["approved_for_image_edit"])
        self.assertFalse(receipt["boot_runtime_bound"])
        self.assertEqual(receipt["run_id"],"45918897324")
        def sha(path):
            return hashlib.sha256(path.read_bytes()).hexdigest()
        self.assertEqual(sha(BRAND/"render_runtime.py"),receipt["renderer_source_sha256"])
        self.assertEqual(sha(BRAND/"render_review.py"),receipt["review_source_sha256"])
        for name,entry in receipt["previews"].items():
            self.assertEqual((review/name).stat().st_size,entry["bytes"])
            self.assertEqual(sha(review/name),entry["sha256"])
        for name,file in (("icon","icon.png"),("boot","boot-preview.pgm"),("sleep","sleep-en.pgm")):
            self.assertEqual(sha(BRAND/"art"/(name+".svg")),receipt["render"]["files"][file]["source_sha256"])
        manifest=json.loads((BRAND/"integration-manifest.json").read_text())
        sleep=next(op for op in manifest["operations"] if op["id"]=="sleep")
        self.assertIsNone(sleep["after_sha256"])
        self.assertFalse(sleep["visual_approval"])
        self.assertEqual(sleep["proposed_after_sha256"],receipt["render"]["files"]["sleep-en.pgm"]["sha256"])
        self.assertEqual(sleep["proposed_bytes"],sleep["original_bytes"])

    def test_staged_installer_english_first(self):
        from prepare_installer_locale import prepare, other_nodes, OLD, NEW
        source=(ROOT/"installer/screens/render_screens.py").read_text()
        updated=prepare(source)
        self.assertEqual(updated.replace(NEW,OLD,1),source)
        self.assertEqual(other_nodes(source),other_nodes(updated))
        self.assertLess(updated.index("rows.append((title_en"),updated.index("rows.append((title_zh"))
        with self.assertRaises(ValueError):
            prepare(source+"\n")

    def test_retained_workspace_review(self):
        from weread_workspace_plan import review_rows, PACKAGE, ACTIVITY
        row=dict(id=1,profile=0,item_type=0,component_package=PACKAGE,
                 component_class=ACTIVITY,restored=0)
        rows=[row,dict(row,id=2,profile=10),dict(row,id=3,restored=1),
              dict(row,id=4,item_type=1),dict(row,id=5,component_class=PACKAGE+".Other"),
              dict(row,id=6,component_package="com.tencent.weread.eink"),
              dict(row,id=7,component_package=PACKAGE+".fake"),
              dict(row,id=8,component_package=None,component_class=None)]
        self.assertEqual(review_rows(rows,0,"absent")["exact_stale_candidates"],[1])
        self.assertEqual(review_rows(rows,10,"absent")["exact_stale_candidates"],[2])
        for presence in ("present","disabled","unknown"):
            self.assertEqual(review_rows(rows,0,presence)["exact_stale_candidates"],[])
        with self.assertRaises(ValueError):
            review_rows(rows+[row],0,"absent")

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

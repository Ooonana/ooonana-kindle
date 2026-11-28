#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Bounded common-suite tests. No SDK, network, APK, device or dependencies."""
from pathlib import Path
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
NS = "{http://schemas.android.com/apk/res/android}"
SRC = ROOT / "src/org/ooonana/launcher"


class LauncherTests(unittest.TestCase):
    def test_model_and_ui_state(self):
        with tempfile.TemporaryDirectory(prefix="launcher-host-") as out:
            subprocess.run(["javac", "--release", "8", "-encoding", "UTF-8", "-d", out,
                            str(SRC / "LauncherModel.java"), str(SRC / "ImageOrientation.java"), str(SRC / "ImportScratch.java"),
                            str(ROOT / "tests/LauncherModelTest.java")], check=True, timeout=25)
            subprocess.run(["java", "-cp", out, "org.ooonana.launcher.LauncherModelTest"],
                           check=True, timeout=15)

    def test_manifest_contract(self):
        m = ET.parse(ROOT / "AndroidManifest.xml").getroot()
        self.assertEqual(m.tag, "manifest")
        self.assertEqual(m.get("package"), "org.ooonana.launcher")
        self.assertNotIn(NS + "sharedUserId", m.attrib)
        self.assertEqual([e.tag for e in m], ["uses-sdk", "application"])
        sdk = m.find("uses-sdk")
        self.assertEqual(sdk.attrib, {NS+"minSdkVersion":"27", NS+"targetSdkVersion":"27"})
        app = m.find("application")
        self.assertEqual(app.get(NS+"allowBackup"), "false")
        self.assertEqual(app.get(NS+"hardwareAccelerated"), "false")
        for attr in ("debuggable", "persistent", "usesCleartextTraffic"):
            self.assertNotEqual(app.get(NS+attr), "true")
        self.assertEqual([e.tag for e in app], ["activity"])
        a = app.find("activity")
        self.assertEqual(a.get(NS+"name"), ".HomeActivity")
        self.assertEqual(a.get(NS+"exported"), "true")
        self.assertEqual(a.get(NS+"launchMode"), "singleTask")
        actual = set()
        for f in a.findall("intent-filter"):
            self.assertEqual([x.get(NS+"name") for x in f.findall("action")],
                             ["android.intent.action.MAIN"])
            self.assertTrue(all(x.tag in ("action", "category") for x in f))
            actual.add(frozenset(x.get(NS+"name") for x in f.findall("category")))
        self.assertEqual(actual, {frozenset(("android.intent.category.HOME", "android.intent.category.DEFAULT")),
                                  frozenset(("android.intent.category.LAUNCHER",))})

    def assert_window_background(self, manifest, resources):
        # Check the actual manifest-selected theme, not just an arbitrary style.
        app = manifest.find("application")
        self.assertIsNotNone(app)
        theme = app.get(NS+"theme")
        self.assertEqual(theme, "@style/Mono")
        matches = [s for s in resources.findall("style") if s.get("name") == theme[7:]]
        self.assertEqual(len(matches), 1)
        backgrounds = [i for i in matches[0].findall("item")
                       if i.get("name") == "android:windowBackground"]
        self.assertEqual(len(backgrounds), 1)
        self.assertEqual(backgrounds[0].text, "@android:color/white")

    def test_api27_window_background_reference(self):
        manifest = ET.parse(ROOT / "AndroidManifest.xml").getroot()
        resources = ET.parse(ROOT / "res/values/styles.xml").getroot()
        self.assert_window_background(manifest, resources)

    def test_api27_window_background_rejects_regressions(self):
        manifest = ET.parse(ROOT / "AndroidManifest.xml").getroot()
        source = (ROOT / "res/values/styles.xml").read_text()
        for value in ("#FFFFFF", "#ffffff", "@android:color/black", "@null", ""):
            with self.subTest(value=value):
                resources = ET.fromstring(source.replace(
                    '@android:color/white', value))
                with self.assertRaises(AssertionError):
                    self.assert_window_background(manifest, resources)
        for duplicate in (False, True):
            resources = ET.fromstring(source)
            theme = resources.find("style")
            item = next(i for i in theme.findall("item")
                        if i.get("name") == "android:windowBackground")
            if duplicate:
                ET.SubElement(theme, "item", {"name": "android:windowBackground"}).text = "@android:color/white"
            else:
                theme.remove(item)
            with self.assertRaises(AssertionError):
                self.assert_window_background(manifest, resources)
        manifest.find("application").set(NS+"theme", "@style/Other")
        with self.assertRaises(AssertionError):
            self.assert_window_background(manifest, ET.fromstring(source))

    def test_resources(self):
        style = ET.parse(ROOT / "res/values/styles.xml").getroot()
        self.assertEqual(style.find("string").text, "Ooonana Launcher")
        items = {i.get("name"): i.text for i in style.find("style")}
        self.assertEqual(items["android:windowAnimationStyle"], "@null")
        self.assertEqual(items["android:windowBackground"], "@android:color/white")
        self.assertEqual(items["android:navigationBarColor"], "#FFFFFF")
        icon = ET.parse(ROOT / "res/drawable/ic_launcher.xml").getroot()
        self.assertEqual(icon.tag, "vector")
        self.assertEqual({p.get(NS+"fillColor") for p in icon.findall("path")}, {"#00000000", "#FFFFFF"})
        self.assertEqual(icon.findall("path")[1].get(NS+"strokeColor"), "#000000")

    def test_runtime_source_boundaries(self):
        source = (SRC / "HomeActivity.java").read_text()
        for forbidden in ("Runtime.getRuntime", "ProcessBuilder", "SystemProperties",
                          "UsageStatsManager", "AccessibilityService", "Settings.Secure",
                          "FLAG_GRANT_WRITE_URI_PERMISSION", "FLAG_GRANT_PREFIX_URI_PERMISSION"):
            self.assertNotIn(forbidden, source)
        for expected in ("Intent.ACTION_OPEN_DOCUMENT", "SHOW_RECENTS",
                         "Intent.FLAG_GRANT_READ_URI_PERMISSION", "org.ooonana.readerhub",
                         "catalogGeneration.publish(token, active, destroyed)", "worker.submit",
                         "Settings.ACTION_HOME_SETTINGS", "org.ooonana.eink",
                         "onSaveInstanceState", "onResume", "queryIntentActivities"):
            self.assertIn(expected, source)
        for absent in ("takePersistableUriPermission", "releasePersistableUriPermission", "Intent.ACTION_VIEW", "getActivityIcon", "getLaunchIntentForPackage", "OpenableColumns"):
            self.assertNotIn(absent, source)
        self.assertIn("org.ooonana.readerhub.action.SHOW_RECENTS", source)
        self.assertIn("Intent.CATEGORY_HOME", source)
        self.assertIn("ApplicationInfo.FLAG_SYSTEM", source)
        self.assertNotIn("clearPackagePreferredActivities", source)
        self.assertNotIn("setComponentEnabledSetting", source)
        wallpaper = (SRC / "WallpaperStore.java").read_text()
        for expected in ("DocumentsContract.isDocumentUri", "checkUriPermission", "imageTypesMatch",
                         "withinInputLimit", "inJustDecodeBounds", "imageSample", "decodedSize", "AtomicFile", "failWrite", "ImageOrientation.read", "ImportScratch.cleanup", "ImportScratch.check"):
            self.assertIn(expected, wallpaper)
        self.assertNotIn("takePersistableUriPermission", wallpaper)
        self.assertNotIn("FLAG_GRANT_WRITE_URI_PERMISSION", wallpaper)


if __name__ == "__main__":
    unittest.main(verbosity=2)

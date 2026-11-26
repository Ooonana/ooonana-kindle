#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""No SDK downloads: test manifest safety and deterministic hash contract."""
import importlib.util
from pathlib import Path
import tempfile
spec=importlib.util.spec_from_file_location("apk",Path(__file__).with_name("standalone-apk.py"))
a=importlib.util.module_from_spec(spec);spec.loader.exec_module(a)
good='<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="org.ooonana.eink"><uses-sdk android:minSdkVersion="27" android:targetSdkVersion="27"/><application android:allowBackup="false"><service android:exported="true" android:permission="android.permission.BIND_QUICK_SETTINGS_TILE"/></application></manifest>'
with tempfile.TemporaryDirectory() as d:
    p=Path(d)/"AndroidManifest.xml"
    p.write_text(good)
    a.need(a.manifest(p,"eink-center")=="org.ooonana.eink","manifest fixture")
    bad=[good.replace("org.ooonana.eink","com.android.inputmethod.pinyin"),
         good.replace('package="','android:sharedUserId="android.uid.system" package="'),
         good.replace('minSdkVersion="27"','minSdkVersion="28"'),
         good.replace('allowBackup="false"','allowBackup="true"'),
         good.replace('android:permission="android.permission.BIND_QUICK_SETTINGS_TILE"',''),
         good.replace("<application",'<uses-permission android:name="android.permission.INTERNET"/><application'),
         good.replace("</application>","<provider/></application>"),
         good.replace('android:exported="true"',''),
         good.replace("</application>",'<uses-library android:name="private.lib"/></application>')]
    for value in bad:
        p.write_text(value)
        try: a.manifest(p,"eink-center")
        except ValueError: pass
        else: raise AssertionError("unsafe manifest accepted")
    a.need(a.digest({"b":1,"a":2})==a.digest({"a":2,"b":1}),"canonical hash")
    a.need(a.digest({"a":1})!=a.digest({"a":2}),"lock mutation")
print("STANDALONE_APK_FIXTURES_PASS nine negative manifests; SDK not downloaded")

# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
import contextlib
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
import adb_policy as p

class Fake:
    def __init__(self):
        self.values={k:"" for k in p.FIELDS}
        self.fail=None
    def read(self,k): return self.values[k]
    def write(self,k,v):
        if k==self.fail and v!="": raise RuntimeError("denied")
        self.values[k]=v

class Tests(unittest.TestCase):
    def test_allowlist_and_bounds(self):
        for key in p.FIELDS:
            for bad in (";id","-1","10000",1):
                d=p.preset("BALANCED"); d[key]=bad
                with self.assertRaises(ValueError): p.validate(d)
        d=p.preset("BALANCED"); d["arbitrary"]="1"
        with self.assertRaises(ValueError): p.validate(d)
    def test_restore_after_success_and_failure(self):
        for fail in (None,"contrast"):
            shell=Fake(); shell.fail=fail
            with tempfile.TemporaryDirectory() as tmp, patch.object(p,"observe"), contextlib.redirect_stdout(io.StringIO()):
                path=Path(tmp)/"snapshot.json"
                if fail:
                    with self.assertRaises(RuntimeError): p.trial(shell,p.preset("FAST"),path,"fake")
                else: p.trial(shell,p.preset("FAST"),path,"fake")
                self.assertTrue(path.exists())
                self.assertEqual(shell.values,{k:"" for k in p.FIELDS})
                with self.assertRaises(FileExistsError): p.trial(shell,p.preset("FAST"),path,"fake")
    def test_restore_reports_denial(self):
        shell=Fake(); shell.fail="contrast"
        with self.assertRaisesRegex(RuntimeError,"RESTORE INCOMPLETE"):
            p.restore(shell,p.preset("BALANCED"))
    def test_usb_gate(self):
        with patch.object(p.UsbShell,"run",return_value="List of devices attached\nabc device product:pw3"):
            with self.assertRaises(RuntimeError): p.UsbShell("abc")
        with self.assertRaises(ValueError): p.UsbShell("1.2.3.4:5555")
    def test_readback_mismatch(self):
        with patch.object(p.UsbShell,"check_usb"), patch.object(p.UsbShell,"run",return_value=""), patch.object(p.UsbShell,"read",return_value="0"):
            s=p.UsbShell("abc")
            with self.assertRaisesRegex(RuntimeError,"readback mismatch"): s.write("fast","1")
            with self.assertRaises(ValueError): s.write("fast","1;id")


class ManifestContract(unittest.TestCase):
    def test_exact_client_permissions_and_disabled_helper(self):
        import xml.etree.ElementTree as ET
        base=Path(__file__).resolve().parents[1]
        ns="{http://schemas.android.com/apk/res/android}"
        m=ET.parse(base/"AndroidManifest.xml").getroot()
        self.assertEqual(m.get("package"),"org.ooonana.eink")
        self.assertEqual(sorted(e.get(ns+"name") for e in m.findall("uses-permission")),["android.permission.WRITE_SETTINGS","org.ooonana.eink.backend.CONTROL_EPDC"])
        self.assertIsNone(m.get(ns+"sharedUserId"))
        helper=ET.parse(base/"service-candidate/AndroidManifest.xml").getroot()
        perm=helper.find("permission");self.assertEqual(perm.get(ns+"protectionLevel"),"signature")
        svc=helper.find("application/service");self.assertEqual(svc.get(ns+"enabled"),"false");self.assertEqual(svc.get(ns+"permission"),perm.get(ns+"name"))
        self.assertIsNone(helper.get(ns+"sharedUserId"))

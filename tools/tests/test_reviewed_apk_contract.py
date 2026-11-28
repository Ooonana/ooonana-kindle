#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline gate/adapter/manifest fixtures. No SDK installation or compilation."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
import xml.etree.ElementTree as ET

ROOT=Path(__file__).resolve().parents[2]
SPEC=importlib.util.spec_from_file_location("reviewed",ROOT/"tools/cloud/reviewed-apk.py")
r=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(r)

class ReviewedAPKTests(unittest.TestCase):
    def test_workflow_contract(self):
        source=(ROOT/".github/workflows/reviewed-apk.yml").read_text()
        for app,(sha,relative,package,activity,host) in r.TARGETS.items():
            self.assertEqual(source.count("ref: "+sha),1)
            self.assertEqual(source.count("if: inputs.app == '"+app+"'"),1)
        self.assertIn("vars.REVIEWED_APK_TRIAL_AUTHORIZED == 'true'",source)
        self.assertIn("github.actor_id == '155229451'",source)
        self.assertIn("github.triggering_actor == github.repository_owner",source)
        self.assertIn("github.ref == 'refs/heads/main'",source)
        self.assertLess(source.index("EXPECTED_SHA:"),source.index("uses: actions/checkout"))
        self.assertIn('[[ "$SDK_LOCK" =~ ^[0-9a-f]{64}$ ]]',source)
        self.assertNotIn("upload-artifact",source)
        self.assertNotIn("pull_request",source)
        self.assertEqual(r.TARGETS["launcher"][4],"apps/launcher/tests/test_launcher.py")
        self.assertEqual(r.TARGETS["performance-endpoint"][4],"tools/performance/test_diagnostics.py")

    def test_host_adapters(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            for app,(_,_,_,_,host) in r.TARGETS.items():
                with self.assertRaises(ValueError):
                    r.host_command(root,app)
                p=root/host
                p.parent.mkdir(parents=True,exist_ok=True)
                p.write_text("synthetic fixture")
                cmd=r.host_command(root,app)
                self.assertEqual(cmd[1],p)
                self.assertEqual(cmd[0],"bash" if p.suffix==".sh" else r.sys.executable)

    def test_manifests(self):
        n=r.apk.NS
        for app,filters in r.FILTERS.items():
            with tempfile.TemporaryDirectory() as tmp:
                p=Path(tmp)/"AndroidManifest.xml"
                package,activity=r.TARGETS[app][2:4]
                m=ET.Element("manifest",{"package":package})
                ET.SubElement(m,"uses-sdk",{n+"minSdkVersion":"27",n+"targetSdkVersion":"27"})
                a=ET.SubElement(m,"application",{n+"allowBackup":"false"})
                act=ET.SubElement(a,"activity",{n+"name":activity,n+"exported":"true"})
                for action,cats in filters:
                    f=ET.SubElement(act,"intent-filter")
                    ET.SubElement(f,"action",{n+"name":action})
                    for cat in cats:
                        ET.SubElement(f,"category",{n+"name":cat})
                def validate():
                    ET.ElementTree(m).write(p)
                    r.ordinary_manifest(p,app)
                validate()
                perm=ET.SubElement(m,"uses-permission",{n+"name":"android.permission.INTERNET"})
                with self.assertRaises(ValueError): validate()
                m.remove(perm)
                act.set(n+"exported","false")
                with self.assertRaises(ValueError): validate()
                act.set(n+"exported","true")
                extra=ET.SubElement(a,"service",{n+"name":".Unexpected",n+"exported":"false"})
                with self.assertRaises(ValueError): validate()
                a.remove(extra)
                f=act.find("intent-filter")
                ET.SubElement(f,"data",{n+"scheme":"file"})
                with self.assertRaises(ValueError): validate()

if __name__=="__main__": unittest.main()

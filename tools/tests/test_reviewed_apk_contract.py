#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline gate/adapter/manifest fixtures. No SDK installation or compilation."""
import importlib.util
from pathlib import Path
import tempfile
import re
from unittest.mock import patch
import unittest
import xml.etree.ElementTree as ET

ROOT=Path(__file__).resolve().parents[2]
SPEC=importlib.util.spec_from_file_location("reviewed",ROOT/"tools/cloud/reviewed-apk.py")
r=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(r)

EXPECTED_BACKEND="337511b88007a8a8639318af2843a91f04cfebb2"
EXPECTED_CHECKOUTS={
    "launcher":("0957744d32eb3c039d2f28c3bd8c705fda0f1771","apps/launcher"),
    "reader-hub":("4385997291d79468986a396321b8f6a0c9c6cd0f","apps/reader-hub"),
    "performance-endpoint":("d94a9919bd48fc266bf8011beff4ce98fd2dab1b","tools/performance"),
    "eink-backend-compile-only":(EXPECTED_BACKEND,"apps/eink-center"),
}

def checkout_contract(source,targets):
    # Bind each conditional checkout to its OWN ref and sparse scope, not a
    # global substring count that accepts refs swapped between two apps.
    pattern=r"^      - name: [^\n]+\n        if: inputs\.app == '([^']+)'\n        uses: actions/checkout@[0-9a-f]{40}\n        with:\n          ref: ([0-9a-f]{40})\n          path: \.reviewed-app\n          sparse-checkout: ([^\n]+)\n          persist-credentials: false$"
    rows=re.findall(pattern,source,re.M)
    assert len(rows)==len(EXPECTED_CHECKOUTS)
    assert {app:(sha,sparse) for app,sha,sparse in rows}==EXPECTED_CHECKOUTS
    assert set(targets)==set(EXPECTED_CHECKOUTS)
    for app,(sha,sparse) in EXPECTED_CHECKOUTS.items():
        assert targets[app][0]==sha
        assert targets[app][1]==sparse or targets[app][1].startswith(sparse+"/")
        assert targets[app][4].startswith(sparse+"/")

class ReviewedAPKTests(unittest.TestCase):
    def test_exact_pin_consistency(self):
        source=(ROOT/".github/workflows/reviewed-apk.yml").read_text()
        checkout_contract(source,r.TARGETS)
        stale_launcher="436a3badce91cc360ba31697096fd9afc779a6a7"
        with self.assertRaises(AssertionError):
            checkout_contract(source.replace(EXPECTED_CHECKOUTS["launcher"][0],stale_launcher),r.TARGETS)
        changed_launcher=dict(r.TARGETS)
        changed_launcher["launcher"]=(stale_launcher,*changed_launcher["launcher"][1:])
        with self.assertRaises(AssertionError):
            checkout_contract(source,changed_launcher)
        old="5cd3ac7af60d55d60df31d21a37c634642a02a6b"
        with self.assertRaises(AssertionError):
            checkout_contract(source.replace(EXPECTED_BACKEND,old),r.TARGETS)
        changed=dict(r.TARGETS)
        changed["eink-backend-compile-only"]=(old,*changed["eink-backend-compile-only"][1:])
        with self.assertRaises(AssertionError):
            checkout_contract(source,changed)
        with self.assertRaises(AssertionError):
            checkout_contract(source.replace(EXPECTED_BACKEND,"SWAP").replace(EXPECTED_CHECKOUTS["launcher"][0],EXPECTED_BACKEND).replace("SWAP",EXPECTED_CHECKOUTS["launcher"][0]),r.TARGETS)
        with self.assertRaises(AssertionError):
            checkout_contract(source.replace("sparse-checkout: apps/eink-center","sparse-checkout: apps/eink-center/src"),r.TARGETS)
        self.assertEqual(r.TARGETS["eink-backend-compile-only"][2:4],(None,None))

    def test_canonical_backend_closure(self):
        expected={
            "BrokerWire.java":"510269db69a26bb45dfe2d41f5aa4e4b3da9dd1b",
            "AndroidParcelWire.java":"d981ab7b519193e05e278e897fb8c66513ff89e1",
            "BrokerWireTest.java":"e37548dc22ff06cae355ace37d679ef577bb4337",
            "platform-contract/run-host.sh":"99307df187b04d2408584d50a75b7f5c5f88e6f5",
            "service-candidate/check-api27.sh":"bdde2298f9c1032db38fdd42964d4a1e917f7fee",
            "tests/run-host.sh":"85c15fd7c57e7c4fa1631608c69d916b9f38331d",
        }
        actual={p if p.endswith(".sh") else Path(p).name:h for p,h in r.BACKEND_BLOBS.items()}
        self.assertEqual(actual,expected)
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            fixture={}
            for p in r.BACKEND_BLOBS:
                path=root/p
                path.parent.mkdir(parents=True,exist_ok=True)
                path.write_bytes(p.encode())
                fixture[p]=r.git_blob(path)
            self.assertEqual(r.git_blob(root/"tests/run-host.sh"),fixture["tests/run-host.sh"])
            with patch.object(r,"BACKEND_BLOBS",fixture):
                self.assertEqual(r.verify_backend_closure(root),fixture)
                extra=root/"platform-contract/src/Extra.java"
                extra.write_text("synthetic")
                with self.assertRaises(ValueError): r.verify_backend_closure(root)
                extra.unlink()
                path=root/"tests/run-host.sh"
                data=path.read_bytes()
                path.write_bytes(data+b"x")
                with self.assertRaises(ValueError): r.verify_backend_closure(root)
                path.unlink()
                with self.assertRaises(ValueError): r.verify_backend_closure(root)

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

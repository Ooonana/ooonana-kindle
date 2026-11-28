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

    def test_ordinary_apk_component_and_activation_contract(self):
        import json
        import xml.etree.ElementTree as ET
        base=Path(__file__).resolve().parents[1]
        repo=base.parents[1]
        ns="{http://schemas.android.com/apk/res/android}"
        m=ET.parse(base/"AndroidManifest.xml").getroot()
        self.assertEqual([x.tag for x in m],["uses-sdk","uses-permission","uses-permission","application"])
        self.assertEqual(m.find("uses-sdk").attrib,{ns+"minSdkVersion":"27",ns+"targetSdkVersion":"27"})
        self.assertTrue(all(set(x.attrib)=={ns+"name"} for x in m.findall("uses-permission")))
        app=m.find("application")
        self.assertEqual(app.get(ns+"allowBackup"),"false")
        for k in ("debuggable","persistent","testOnly"):
            self.assertNotEqual(app.get(ns+k),"true")
        self.assertEqual([x.tag for x in app],["activity","service"])
        self.assertEqual(app.find("activity").get(ns+"name"),".MainActivity")
        self.assertEqual(app.find("service").get(ns+"name"),".CenterTile")
        self.assertEqual(app.find("service").get(ns+"permission"),"android.permission.BIND_QUICK_SETTINGS_TILE")
        src=base/"src/org/ooonana/eink"
        self.assertFalse(list((base/"src").rglob("EpdcService.java")))
        self.assertIn("CLIENT_DEPLOYMENT_APPROVED=false;",(src/"ServiceBackend.java").read_text())
        helper=(base/"service-candidate/src/org/ooonana/eink/backend/EpdcService.java").read_text()
        for marker in ("DEPLOYMENT_APPROVED=false;","OWNER_AUTHORIZATION_IMPLEMENTED=false;"):
            self.assertIn(marker,helper)
        contract=json.loads((repo/"docs/ooonana/eink/integration.json").read_text())
        self.assertEqual(contract["requestedPermissions"],sorted(x.get(ns+"name") for x in m.findall("uses-permission")))
        self.assertEqual(contract["applicationId"],m.get("package"))
        self.assertFalse(contract["serviceCandidate"]["enabled"])
        self.assertFalse(contract["serviceCandidate"]["clientDeploymentGate"])
        self.assertFalse(contract["runtimePropertyWriter"])

    def test_backend_continuation_gates_and_identity(self):
        base=Path(__file__).resolve().parents[1]
        svc=(base/"service-candidate/src/org/ooonana/eink/backend/EpdcService.java").read_text()
        for marker in ("DEPLOYMENT_APPROVED=false;","OWNER_AUTHORIZATION_IMPLEMENTED=false;","APPROVED_INCREMENTAL=\"\";","RuntimeEvidence.verify(bootEvidence","budget.beginRecovery()"):
            self.assertIn(marker,svc)
        self.assertNotIn("EpdcProtocol.GRANT",svc)
        self.assertIn("static String grantLocal",svc)
        self.assertIn("CLIENT_DEPLOYMENT_APPROVED=false;",(base/"src/org/ooonana/eink/ServiceBackend.java").read_text())

    def test_owner_interface_and_async_contract(self):
        import xml.etree.ElementTree as ET
        base=Path(__file__).resolve().parents[1]
        ns="{http://schemas.android.com/apk/res/android}"
        a=ET.parse(base/"service-candidate/AndroidManifest.xml").getroot().find("application/activity")
        self.assertEqual(a.get(ns+"name"),".OwnerControlActivity")
        self.assertEqual(a.get(ns+"permission"),"org.ooonana.eink.backend.CONTROL_EPDC")
        self.assertEqual(a.get(ns+"exported"),"true")
        owner=(base/"service-candidate/src/org/ooonana/eink/backend/OwnerControlActivity.java").read_text()
        self.assertIn("createConfirmDeviceCredentialIntent",owner)
        self.assertIn("getCallingPackage()",owner)
        self.assertIn("setFilterTouchesWhenObscured(true)",owner)
        self.assertIn("result!=RESULT_OK",owner)
        svc=(base/"service-candidate/src/org/ooonana/eink/backend/EpdcService.java").read_text()
        self.assertIn("linkToDeath(recipient,0)",svc)
        self.assertIn("operations.execute",svc)
        self.assertIn("RuntimeEvidence.UNAVAILABLE",svc)

    def test_platform_port_stays_unavailable(self):
        base=Path(__file__).resolve().parents[1]
        helper=base/"service-candidate/src/org/ooonana/eink/backend"
        self.assertIn("PlatformPort.UNAVAILABLE",(helper/"EpdcService.java").read_text())
        self.assertIn("ACTION_SCREEN_OFF",(helper/"EpdcService.java").read_text())
        self.assertIn("return false;",(helper/"PlatformPort.java").read_text())

    def test_platform_consumer_remains_unselected(self):
        base=Path(__file__).resolve().parents[1]
        helper=base/"service-candidate/src/org/ooonana/eink/backend"
        svc=(helper/"EpdcService.java").read_text()
        self.assertIn("PlatformPort.UNAVAILABLE",svc)
        self.assertIn("RuntimeEvidence.UNAVAILABLE",svc)
        self.assertIn("challenge.service!=s",svc)
        self.assertIn("PROCESS_TRANSACTION.tryLock()",svc)
        self.assertIn("Binder.getCallingUid()!=uid",(helper/"PlatformBinderReceiver.java").read_text())
        self.assertIn("FLAG_ONEWAY",(helper/"PlatformBinderPort.java").read_text())

    def test_api27_compile_preparation(self):
        base=Path(__file__).resolve().parents[1]
        script=(base/"service-candidate/check-api27.sh").read_text()
        self.assertIn("APPROVED_ANDROID_JAR_SHA256",script)
        self.assertIn("-bootclasspath",script)
        self.assertIn("API27_COMPILE_ONLY_PASS",script)
        self.assertNotIn("sdkmanager",script)
        svc=(base/"service-candidate/src/org/ooonana/eink/backend/EpdcService.java").read_text()
        self.assertIn("PlatformPort.UNAVAILABLE",svc)
        self.assertIn("RuntimeEvidence.UNAVAILABLE",svc)
        self.assertIn("r.fullRefresh()",svc)

    def test_boot_receipt_independent_of_event_channel(self):
        base=Path(__file__).resolve().parents[1]
        helper=base/"service-candidate/src/org/ooonana/eink/backend"
        svc=(helper/"EpdcService.java").read_text()
        self.assertIn("bootEvidence=RuntimeEvidence.UNAVAILABLE",svc)
        self.assertIn("PlatformPort.UNAVAILABLE",svc)
        provider=(helper/"BootReceiptProvider.java").read_text()
        for marker in ("O_NOFOLLOW","publisherApproved","st_uid==0","BootEvidence.parse"):
            self.assertIn(marker,provider)
        port=(helper/"PlatformBinderPort.java").read_text()
        self.assertIn("bootEvidence.observe()",port)
        self.assertNotIn("LocalRuntimeEvidence.verify(context,receipt",port)

    def test_focus_epoch_uses_same_dispatch_guard(self):
        base=Path(__file__).resolve().parents[1]
        svc=(base/"service-candidate/src/org/ooonana/eink/backend/EpdcService.java").read_text()
        self.assertNotIn("freshForeground()",svc)
        self.assertIn("r.freshForeground(automaticFocus,automaticPolicy)",svc)
        self.assertIn("FOCUS_CANCELLED_RESTORED",svc)
        self.assertIn("finally{if(fd.valid())Os.close(fd);}",(base/"service-candidate/src/org/ooonana/eink/backend/BootReceiptProvider.java").read_text())

    def test_subscription_only_during_owner_runtime(self):
        base=Path(__file__).resolve().parents[1]
        helper=base/"service-candidate/src/org/ooonana/eink/backend"
        port=(helper/"PlatformBinderPort.java").read_text()
        connection=port.split("public void onServiceConnected",1)[1].split("public void onServiceDisconnected",1)[0]
        self.assertNotIn("send(REGISTER",connection)
        self.assertIn("send(REGISTER,0,receiver)",port.split("public void register",1)[1])
        self.assertIn("public void unregister(){listener=null;close();}",port)
        runtime=(helper/"PlatformRuntime.java").read_text()
        self.assertIn("cancelOutstanding();events.stop()",runtime)

    def test_ordered_reading_watch_remains_gated(self):
        base=Path(__file__).resolve().parents[1]
        helper=base/"service-candidate/src/org/ooonana/eink/backend"
        port=(helper/"PlatformBinderPort.java").read_text()
        self.assertIn("ORDERED_FOCUS_APPROVED=false;",port)
        wire=(base/"platform-contract/src/org/ooonana/platform/epdc/wire/BrokerWire.java").read_text()
        self.assertIn("control.v2",wire)
        self.assertIn("events.v2",wire)
        self.assertIn("BrokerWire.writeControl",port)
        self.assertIn("BrokerWire.readEvent",(helper/"PlatformBinderReceiver.java").read_text())
        events=(helper/"PlatformEvents.java").read_text()
        self.assertIn("watch.accept(sequence,request,time",events)
        self.assertIn("port.requestFocus(epoch,ticket)",events)
        self.assertIn("deliveredSequence==watch.sequence()",events)
        self.assertIn("enableAutomation&&!port.orderedFocusApproved()",events)

    def test_oreo_oneway_and_unique_owner_peer(self):
        base=Path(__file__).resolve().parents[1]
        helper=base/"service-candidate/src/org/ooonana/eink/backend"
        receiver=(helper/"PlatformBinderReceiver.java").read_text()
        self.assertNotIn("reply!=null",receiver)
        self.assertIn("flags!=IBinder.FLAG_ONEWAY",receiver)
        self.assertIn("Binder.getCallingUid()!=uid",receiver)
        self.assertIn("closed=true;sink.lost(epoch)",receiver)
        self.assertIn("getUserHandleForUid(si.applicationInfo.uid)",(helper/"PlatformBinderPort.java").read_text())

    def test_broker_loss_fences_before_handler_cleanup(self):
        base=Path(__file__).resolve().parents[1]
        helper=base/"service-candidate/src/org/ooonana/eink/backend"
        port=(helper/"PlatformBinderPort.java").read_text()
        signal=port.split("private void signalLoss",1)[1].split("private void send",1)[0]
        self.assertIn("expected!=peer||generation!=epoch",signal)
        self.assertLess(signal.index("l.lost(generation)"),signal.index("handler.post("))
        self.assertIn("watch.close();sink.invalidateForward();handler.post",(helper/"PlatformEvents.java").read_text())

    def test_shared_platform_codec_compilation_scope(self):
        base=Path(__file__).resolve().parents[1]
        wire=base/"platform-contract"
        self.assertTrue((wire/"tests/BrokerWireTest.java").is_file())
        self.assertIn("bash platform-contract/run-host.sh",(base/"tests/run-host.sh").read_text())
        self.assertIn('"${wire[@]}"',(base/"service-candidate/check-api27.sh").read_text())
        self.assertFalse(list((base/"src").rglob("BrokerWire.java")))

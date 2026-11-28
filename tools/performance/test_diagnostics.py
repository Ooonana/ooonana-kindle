#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Synthetic fixtures only: never contact ADB or a device."""
import unittest
import sys
import hashlib
import json
import tempfile
import uuid
from pathlib import Path
import evidence as e
import campaign as c
from unittest.mock import patch
import diagnostics as d
import tuning_plan as t


class ParserTests(unittest.TestCase):
    def test_memory_units_missing_duplicate(self):
        m = d.meminfo("MemTotal: 511000 kB\nMemFree: 1234 kB\nSwapTotal: 262144 kB\n")
        self.assertEqual(m["MemTotal_kib"], 511000)
        self.assertIsNone(m["MemAvailable_kib"])
        self.assertIsNone(d.meminfo("MemFree: 4 MB\n")["MemFree_kib"])
        self.assertIsNone(d.meminfo("MemFree: 1 kB\nMemFree: 2 kB\n")["MemFree_kib"])

    def test_timer_format(self):
        self.assertEqual(d.timer_ns("Timer List Version: v0.6\nnow at 123456789 nsecs\n"), 123456789)
        self.assertIsNone(d.timer_ns("Timer List Version: v0.6\n"))
        self.assertIsNone(d.timer_ns("now at 1 nsecs\nnow at 2 nsecs\n"))
        self.assertEqual(d.READS["timer"], ("grep -E '^now at [0-9]+ nsecs$' /proc/timer_list",))

    def test_vmstat(self):
        self.assertEqual(d.vmstat("pswpin 11\npswpout 22\n")["pswpout"], 22)
        self.assertIsNone(d.vmstat("pgmajfault -4\n")["pgmajfault"])

    def test_launch(self):
        self.assertEqual(d.launch("Status: ok\nTotalTime: 1500\nWaitTime: 1600\n")["total_ms"], 1500)
        for raw in ("Status: ok\n", "Status: timeout\nTotalTime: 3\n",
                    "Status: ok\nTotalTime: 3\nWarning: Activity not started\n",
                    "Status: ok\nTotalTime: 3\nTotalTime: 4\n", "Status: ok\nTotalTime: 0\n"):
            self.assertFalse(d.launch(raw)["valid_timing"])

    def test_pss_and_gfx(self):
        self.assertEqual(d.app_mem(" TOTAL 124 22 33\n TOTAL PSS: 124\n"), 124)
        self.assertIsNone(d.app_mem(" TOTAL 124 22 33\n TOTAL PSS: 125\n"))
        self.assertIsNone(d.app_mem("No process found"))
        self.assertEqual(d.jank("Total frames rendered: 20\nJanky frames: 2 (10.0%)\n")["jank_pct"], 10)
        self.assertIsNone(d.jank("Total frames rendered: 0\nJanky frames: 2\n")["jank_pct"])

    def test_battery(self):
        b = d.battery("  USB powered: false\n  Charge counter: 123456\n  temperature: 250\n")
        self.assertEqual(b["charge_uah"], 123456)
        self.assertEqual(b["temperature_deci_c"], 250)
        self.assertIsNone(b["AC powered"])

    def test_panel(self):
        p = d.panel("PW3 panel: presents=6 a2=2 du=3 gl16=4 gc16=1 settles=0 failures=0"
                    " recoveries=0 prepare_us_total=15 send_us_total=22 update_pixels_total=300 replaced_areas=1"
                    " pending=0 idle=1 unknown=0\n")
        self.assertEqual(p["gc16"], 1)
        self.assertIsNone(d.panel("Permission denied")["presents"])
        a = {"identity": "i", "boot_epoch": "e", "panel": p}
        b = dict(a, panel=dict(p, gc16=3))
        self.assertEqual(d.panel_delta(a, b)["gc16"], 2)
        with self.assertRaises(ValueError):
            d.panel_delta(b, a)
        with self.assertRaises(ValueError):
            d.panel_delta(a, dict(b, boot_epoch="other"))

    def test_standby(self):
        bat = {"status_code": 3, "AC powered": "false", "USB powered": "false",
               "Wireless powered": "false", "charge_uah": 200000}
        a = {"identity": "i", "boot_epoch": "e", "wakefulness": "Asleep",
             "battery": bat, "uptime_s": 10, "monotonic_ns": 1000000000}
        b = dict(a, uptime_s=3610, monotonic_ns=101000000000,
                 battery=dict(bat, charge_uah=198000))
        self.assertAlmostEqual(d.standby(a, b)["mean_current_ma"], 2)
        for bad in (dict(b, boot_epoch="new"), dict(b, monotonic_ns=None),
                    dict(b, monotonic_ns=3601000000000),
                    dict(b, battery=dict(bat, charge_uah=201000)),
                    dict(b, battery=dict(bat, **{"USB powered": "true"})),
                    dict(b, wakefulness="Awake")):
            with self.assertRaises(ValueError):
                d.standby(a, bad)

    def test_comparison(self):
        self.assertTrue(d.compare_launch([100]*5, [105]*5)["within_proposed_latency_guardrails"])
        self.assertFalse(d.compare_launch([100]*5, [100,100,100,100,111])["within_proposed_latency_guardrails"])
        with self.assertRaises(ValueError):
            d.compare_launch([100]*4, [100]*4)

    @patch("diagnostics._adb")
    def test_transport_refusal(self, adb):
        for raw in ("x device product:pw3 transport_id:2\n", "x unauthorized usb:1 transport_id:2\n",
                    "x device usb:1\n", "x device usb:1 transport_id:2\nx device usb:2 transport_id:3\n"):
            adb.return_value = raw
            with self.assertRaises(ValueError):
                d.Collector("x", "build", "fingerprint", "3.0.35")
        adb.side_effect = ["x device usb:1 transport_id:2\n"]*2 + ["pw3", "27", "build", "fingerprint", "3.0.35", "Permissive", "12345678-1234-1234-1234-123456789abc"]
        with self.assertRaises(ValueError):
            d.Collector("x", "build", "fingerprint", "3.0.35")

    @patch("diagnostics._adb")
    def test_authorized_transport_and_injection(self, adb):
        adb.side_effect = ["x device usb:1 transport_id:2\n"]*2 + ["pw3", "27", "build", "fingerprint", "3.0.35", "Enforcing", "12345678-1234-1234-1234-123456789abc"]
        c = d.Collector("x", "build", "fingerprint", "3.0.35")
        self.assertEqual(c.transport, "2")
        self.assertEqual(adb.call_args.args[0], ["-t", "2", "shell", "cat", "/proc/sys/kernel/random/boot_id"])
        with self.assertRaises(ValueError):
            c.launch("com.example/.A;id")
        with self.assertRaises(ValueError):
            c.snapshot("com.example;id")
        self.assertEqual(adb.call_count, 9)
        adb.side_effect = ["x device usb:2 transport_id:3\n"]
        with self.assertRaises(ValueError):
            c.check_epoch()


class TuningTests(unittest.TestCase):
    def setUp(self):
        self.s = {"schema": 1, "identity": "i", "boot_epoch": "e", "boot_completed": True,
                  "swappiness": 100, "zram_bytes": 268435456, "swap_listing_readable": True,
                  "swap_non_zram_or_unparsed": False, "swap_devices": ["/dev/block/zram0"],
                  "governor": "ondemand", "governors": ["ondemand", "performance"]}

    def test_plan_and_rollback(self):
        p = t.plan(self.s, "ram-pressure")
        self.assertFalse(p["apply_authorized"])
        self.assertEqual(p["rollback"]["restore"], 100)
        self.assertEqual(t.rollback_decision(p, self.s), "already_original")
        self.assertEqual(t.rollback_decision(p, dict(self.s, swappiness=80)), "restore_original_requires_approval")
        self.assertEqual(t.rollback_decision(p, dict(self.s, swappiness=75)), "refuse_conflict_or_unreadable")
        self.assertEqual(t.rollback_decision(p, dict(self.s, boot_epoch="new")), "refuse_identity")

    def test_reject_unsupported(self):
        for bad in (dict(self.s, swappiness=None), dict(self.s, zram_bytes=1),
                    dict(self.s, swap_non_zram_or_unparsed=True), dict(self.s, swap_devices=[]),
                    dict(self.s, boot_completed=False)):
            with self.assertRaises(ValueError):
                t.plan(bad, "ram-pressure")
        self.assertEqual(t.plan(self.s, "cpu-control")["original"], "ondemand")
        with self.assertRaises(ValueError):
            t.plan(dict(self.s, governors=["ondemand"]), "cpu-control")


class CampaignTests(unittest.TestCase):
    def test_bounded_output(self):
        self.assertEqual(d.bounded_command([sys.executable, "-c", "print('ok')"], limit=16), "ok\n")
        with self.assertRaises(RuntimeError):
            d.bounded_command([sys.executable, "-c", "print('x'*100000)"], limit=1024)
        with self.assertRaises(d.subprocess.TimeoutExpired):
            d.bounded_command([sys.executable, "-c", "import time; time.sleep(3)"], timeout=.1)

    def test_offline_standby(self):
        a = {"schema": 1, "source": "api27-offline-endpoint", "device_token": "12345678-1234-1234-1234-123456789abc",
             "build_sha256": "a"*64, "device": "pw3", "sdk": 27, "boot_count": 5, "charge_uah": 200000,
             "plugged": 0, "status": 3, "elapsed_before_ms": 10000, "elapsed_after_ms": 10010, "uptime_ms": 1000}
        b = dict(a, elapsed_before_ms=28810100, elapsed_after_ms=28810110, uptime_ms=1001000, charge_uah=184000)
        proof = {"method": "continuous-independent-power-isolation", "all_charge_paths_isolated": True,
                 "no_cable_or_wireless_power": True, "complete_interval": True, "local_evidence_sha256": "b"*64,
                 "device_token": a["device_token"], "begin_elapsed_ms": a["elapsed_before_ms"],
                 "end_elapsed_ms": b["elapsed_after_ms"]}
        out = c.standby(a,b,proof)
        self.assertTrue(out["eight_hour_duration_met"])
        self.assertAlmostEqual(out["current_ma_upper"], 2, places=3)
        self.assertFalse(out["release_approved"])
        for bad in ({}, dict(proof, complete_interval=False), dict(proof, begin_elapsed_ms=0)):
            with self.assertRaises(ValueError):
                c.standby(a,b,bad)
        for bad in (dict(b, plugged=2), dict(b, boot_count=6), dict(b, charge_uah=0),
                    dict(b, elapsed_after_ms=28811000), dict(b, uptime_ms=28810000)):
            with self.assertRaises(ValueError):
                c.standby(a,bad,proof)

    def test_standby_comparison(self):
        token = "12345678-1234-1234-1234-123456789abc"
        conditions = {"radio_state":"off", "frontlight":0, "thermal_band":"same",
                      "battery_band":"same", "workload":"sleep"}
        builds = {"baseline":"a"*64, "candidate":"b"*64}
        def trial(arm):
            a = {"schema":1, "source":"api27-offline-endpoint", "device_token":token,
                 "build_sha256":builds[arm], "device":"pw3", "sdk":27, "boot_count":1,
                 "charge_uah":200000, "plugged":0, "status":3, "elapsed_before_ms":10000,
                 "elapsed_after_ms":10010, "uptime_ms":1000}
            b = dict(a, elapsed_before_ms=28810100, elapsed_after_ms=28810110,
                     uptime_ms=1001000, charge_uah=184000)
            e = {"method":"continuous-independent-power-isolation", "all_charge_paths_isolated":True,
                 "no_cable_or_wireless_power":True, "complete_interval":True,
                 "local_evidence_sha256":"c"*64, "device_token":token,
                 "begin_elapsed_ms":10000, "end_elapsed_ms":28810110}
            return {"arm":arm, "conditions":conditions, "status":"ok",
                    "begin":a, "end":b, "isolation":e}
        pairs = [[trial(x) for x in (("baseline","candidate") if i%2==0 else ("candidate","baseline"))]
                 for i in range(3)]
        m = {"schema":1, "device_token":token, "conditions":conditions, "builds":builds, "pairs":pairs}
        self.assertTrue(c.standby_comparison(m)["within_proposed_guardrails"])
        pairs[0][1]["status"] = "reboot"
        self.assertFalse(c.standby_comparison(m)["within_proposed_guardrails"])

    def test_matched_trials_and_failure(self):
        token = "12345678-1234-1234-1234-123456789abc"
        conditions = {"workload": "home", "app_sha256": "c"*64, "data_state": "fixed",
                      "launch_state": "warm", "frontlight": 20, "radio_state": "off",
                      "thermal_band": "same", "settle_ms": 1000}
        builds = {"baseline": "a"*64, "candidate": "b"*64}
        def trial(arm):
            return {"arm": arm, "build_sha256": builds[arm], "conditions": conditions,
                    "device_token": token, "status": "ok", "total_ms": 100}
        pairs = [[trial(x) for x in (("baseline","candidate") if i%2 == 0 else ("candidate","baseline"))]
                 for i in range(5)]
        m = {"schema": 1, "device_token": token, "conditions": conditions, "builds": builds, "pairs": pairs}
        self.assertTrue(c.launch_comparison(m)["within_proposed_guardrails"])
        pairs[0][1]["status"] = "timeout"
        self.assertFalse(c.launch_comparison(m)["within_proposed_guardrails"])
        pairs[0][1]["status"] = "ok"
        pairs[0][1]["build_sha256"] = "d"*64
        with self.assertRaises(ValueError):
            c.launch_comparison(m)

    def test_memory_budgets(self):
        r = c.memory_budget({"launcher": [25000]*5, "persistent_services": [11000]*5})
        self.assertEqual(r["launcher"]["status"], "within")
        self.assertEqual(r["persistent_services"]["status"], "exceeds")
        self.assertEqual(r["lightweight_reader"]["status"], "insufficient")


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.store = self.root / "store"
        self.store.mkdir()
        self.schedule_file = self.root / "schedule.json"
        self.ledger_file = self.root / "ledger.json"
        self.token = str(uuid.UUID(int=900, version=4))
        self.campaign = str(uuid.UUID(int=901, version=4))

    def uid(self, n):
        return str(uuid.UUID(int=n, version=4))

    def raw(self, data):
        return json.dumps(data, sort_keys=True).encode()

    def put(self, data):
        raw = data if isinstance(data, bytes) else self.raw(data)
        sha = hashlib.sha256(raw).hexdigest()
        (self.store / sha).write_bytes(raw)
        return sha

    def plan(self, mode):
        self.mode = mode
        self.builds = {"baseline": "a"*64, "candidate": "b"*64}
        if mode == "memory":
            self.builds.pop("baseline")
        self.conditions = {"workload": "fixture", "app_sha256": "c"*64, "data_state": "fixed",
                           "launch_state": "warm", "frontlight": 0, "radio_state": "off",
                           "thermal_band": "same", "battery_band": "same", "settle_ms": 1000}
        count = {"launch": 10, "standby-compare": 6, "memory": 5}[mode]
        self.planned = []
        for i in range(count):
            arm = "candidate" if mode == "memory" else ("baseline","candidate","candidate","baseline")[i%4]
            row = {"trial_id": self.uid(i+1), "arm": arm}
            if mode == "standby-compare":
                row["endpoint_ids"] = [self.uid(100+2*i), self.uid(101+2*i)]
            if mode == "memory":
                row["group"] = "launcher"
            self.planned.append(row)
        self.schedule = {"schema":1, "campaign_id":self.campaign, "mode":mode,
                         "device_token":self.token, "builds":self.builds,
                         "conditions":self.conditions, "trials":self.planned}
        self.schedule_sha = hashlib.sha256(self.raw(self.schedule)).hexdigest()
        self.schedule_file.write_bytes(self.raw(self.schedule))
        self.receipts = [self.receipt(i, plan) for i,plan in enumerate(self.planned)]

    def receipt(self, i, plan):
        arm = plan["arm"]
        begin = 10000 + i*30000000
        end = begin + 28800100 if self.mode == "standby-compare" else begin + 2000
        epoch = "1" if self.mode == "standby-compare" else "d"*64
        receipt = dict(plan, schema=1, campaign_id=self.campaign, schedule_sha256=self.schedule_sha,
                       device_token=self.token, build_sha256=self.builds[arm], conditions=self.conditions,
                       status="ok", interval={"epoch":epoch, "start_ms":begin, "end_ms":end})
        if self.mode == "standby-compare":
            a = {"schema":1, "source":"api27-offline-endpoint", "device_token":self.token,
                 "build_sha256":self.builds[arm], "device":"pw3", "sdk":27, "boot_count":1,
                 "charge_uah":200000, "plugged":0, "status":3, "elapsed_before_ms":begin,
                 "elapsed_after_ms":begin+10, "uptime_ms":1000+i*1100000}
            b = dict(a, elapsed_before_ms=end-10, elapsed_after_ms=end,
                     uptime_ms=a["uptime_ms"]+1000000, charge_uah=184000)
            raw = self.put(("independent fixture "+str(i)).encode())
            proof = {"method":"continuous-independent-power-isolation", "all_charge_paths_isolated":True,
                     "no_cable_or_wireless_power":True, "complete_interval":True,
                     "local_evidence_sha256":raw, "device_token":self.token,
                     "begin_elapsed_ms":begin, "end_elapsed_ms":end}
            receipt["evidence"] = {"begin":self.put(a), "end":self.put(b),
                                   "isolation":self.put(proof), "isolation_record":raw}
        elif self.mode == "launch":
            receipt["evidence"] = {"capture":self.put({"identity":"e"*64, "boot_epoch":epoch,
                                     "active_test":True, "valid_timing":True,
                                     "total_ms":100+i%2, "wait_ms":200+i})}
        else:
            receipt["evidence"] = {"capture":self.put({"group":plan["group"], "boot_epoch":epoch,
                                                      "pss_kib":24000+i})}
        return receipt

    def fail(self, i, status):
        row = self.receipts[i]
        row["status"] = status
        row["interval"] = None
        row["evidence"] = {"failure":self.put({"trial_id":row["trial_id"], "status":status,
                                              "reason":"synthetic failure retained"})}

    def verify(self, modify=None):
        ledger = {"schema":1, "campaign_id":self.campaign, "schedule_sha256":self.schedule_sha,
                  "receipts":[{"trial_id":r["trial_id"], "receipt_sha256":self.put(r)} for r in self.receipts]}
        if modify:
            modify(ledger)
        raw = self.raw(ledger)
        self.ledger_file.write_bytes(raw)
        return e.verify(self.schedule_file,self.schedule_sha,self.ledger_file,
                        hashlib.sha256(raw).hexdigest(),self.store)

    def test_verified_launch_and_failed_attempt(self):
        self.plan("launch")
        out = self.verify()
        self.assertTrue(out["evidence_bytes_verified"])
        self.assertEqual(out["verified_unique_files"],20)
        self.assertTrue(out["analysis"]["within_proposed_guardrails"])
        self.assertFalse(out["release_approved"])
        self.fail(2,"timeout")
        self.fail(3,"not_started")
        out = self.verify()
        self.assertEqual(out["failed_or_unstarted_attempts"],2)
        self.assertEqual(len(out["attempts"]),10)
        self.assertEqual(out["attempts"][2]["status"],"timeout")
        self.assertEqual(out["attempts"][3]["status"],"not_started")
        self.assertFalse(out["analysis"]["within_proposed_guardrails"])

    def test_missing_reordered_and_duplicate_attempts(self):
        self.plan("launch")
        for change in (lambda l:l["receipts"].pop(),
                       lambda l:l["receipts"].reverse(),
                       lambda l:l["receipts"].__setitem__(1,l["receipts"][0])):
            with self.assertRaises(ValueError):
                self.verify(change)

    def test_duplicate_receipt_and_capture(self):
        self.plan("launch")
        def reuse(ledger):
            ledger["receipts"][1]["receipt_sha256"] = ledger["receipts"][0]["receipt_sha256"]
        with self.assertRaisesRegex(ValueError,"duplicate"):
            self.verify(reuse)
        self.receipts[3]["evidence"] = self.receipts[0]["evidence"]
        with self.assertRaisesRegex(ValueError,"duplicate"):
            self.verify()

    def test_hash_mismatch_and_missing_blob(self):
        self.plan("launch")
        path = self.store / self.receipts[0]["evidence"]["capture"]
        path.write_bytes(b"tampered")
        with self.assertRaisesRegex(ValueError,"SHA-256 mismatch"):
            self.verify()
        path.unlink()
        with self.assertRaises(OSError):
            self.verify()

    def test_schedule_pin_and_symlink(self):
        self.plan("launch")
        self.schedule_file.write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError,"SHA-256 mismatch"):
            self.verify()
        self.schedule_file.write_bytes(self.raw(self.schedule))
        path = self.store / self.receipts[0]["evidence"]["capture"]
        other = self.root / "original"
        path.rename(other)
        path.symlink_to(other)
        with self.assertRaises(OSError):
            self.verify()

    def test_standby_overlap_and_isolation_bytes(self):
        self.plan("standby-compare")
        self.assertTrue(self.verify()["analysis"]["within_proposed_guardrails"])
        self.receipts[3]["interval"] = dict(self.receipts[0]["interval"])
        with self.assertRaisesRegex(ValueError,"overlapping"):
            self.verify()
        self.receipts[3] = self.receipt(3,self.planned[3])
        path = self.store / self.receipts[0]["evidence"]["isolation_record"]
        path.write_bytes(b"incorrect isolation record")
        with self.assertRaisesRegex(ValueError,"SHA-256 mismatch"):
            self.verify()

    def test_endpoint_identity_and_raw_receipt_binding(self):
        self.plan("standby-compare")
        self.receipts[3]["endpoint_ids"] = self.receipts[0]["endpoint_ids"]
        with self.assertRaisesRegex(ValueError,"endpoint ID mismatch"):
            self.verify()
        self.receipts[3] = self.receipt(3,self.planned[3])
        self.receipts[3]["evidence"]["begin"] = self.receipts[0]["evidence"]["begin"]
        with self.assertRaisesRegex(ValueError,"duplicate"):
            self.verify()

    def test_verified_memory_failure_retained(self):
        self.plan("memory")
        out = self.verify()
        self.assertEqual(out["analysis"]["budgets"]["launcher"]["status"],"within")
        self.fail(0,"aborted")
        out = self.verify()
        self.assertEqual(out["analysis"]["budgets"]["launcher"]["status"],"insufficient")
        self.assertFalse(out["analysis"]["within_proposed_guardrails"])

    def test_duplicate_json_keys(self):
        with self.assertRaisesRegex(ValueError,"duplicate JSON key"):
            e.decode(b'{"status":"timeout","status":"ok"}')


if __name__ == "__main__":
    unittest.main(verbosity=2)

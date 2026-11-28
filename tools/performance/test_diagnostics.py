#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Synthetic fixtures only: never contact ADB or a device."""
import unittest
import sys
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
        self.assertIn("'^now at [0-9]+ nsecs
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

if __name__ == "__main__":
    unittest.main(verbosity=2)
", d.READS["timer"][0])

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

if __name__ == "__main__":
    unittest.main(verbosity=2)

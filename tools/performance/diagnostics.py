#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Host-only PW3 benchmark collector. No root, setting writes, or stock access."""
import argparse
import hashlib
import json
import math
import re
import statistics
import os
import selectors
import subprocess
import time
from pathlib import Path

SCHEMA = 1
COMPONENT = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+/\.?[A-Za-z][A-Za-z0-9_.$]*\Z")
PACKAGE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+\Z")
# No user-supplied shell syntax, paths, arbitrary properties, or commands.
READS = {
    "boot_completed": ("getprop", "sys.boot_completed"),
    "uptime": ("cat", "/proc/uptime"),
    "mem": ("cat", "/proc/meminfo"),
    "vmstat": ("cat", "/proc/vmstat"),
    "swaps": ("cat", "/proc/swaps"),
    "swappiness": ("cat", "/proc/sys/vm/swappiness"),
    "page_cluster": ("cat", "/proc/sys/vm/page-cluster"),
    "lmk": ("cat", "/sys/module/lowmemorykiller/parameters/minfree"),
    "governor": ("cat", "/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor"),
    "governors": ("cat", "/sys/devices/system/cpu/cpu0/cpufreq/scaling_available_governors"),
    "frequency": ("cat", "/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq"),
    "zram_bytes": ("cat", "/sys/block/zram0/disksize"),
    "wifi_link": ("cat", "/sys/class/net/wlan0/operstate"),
    "battery": ("dumpsys", "battery"),
    "power": ("dumpsys", "power"),
    "timer": ("grep -E '^now at [0-9]+ nsecs
    "panel": ("dumpsys", "SurfaceFlinger"),
    "kernel": ("uname", "-r"),
    "low_ram": ("getprop", "ro.config.low_ram"),
    "dexopt_install": ("getprop", "pm.dexopt.install"),
    "dexopt_background": ("getprop", "pm.dexopt.bg-dexopt"),
    "dex2oat_xmx": ("getprop", "dalvik.vm.dex2oat-Xmx"),
}
MAX_BYTES = 4 * 1024 * 1024
PANEL_COUNTERS = ("presents", "a2", "du", "gl16", "gc16", "settles", "failures",
                  "recoveries", "prepare_us_total", "send_us_total", "update_pixels_total", "replaced_areas")


def one(pattern, raw, cast=int):
    """Exactly one match; ambiguous/missing data is not zero."""
    matches = re.findall(pattern, raw, re.M)
    if len(matches) != 1:
        return None
    try:
        return cast(matches[0])
    except (ValueError, TypeError, OverflowError):
        return None


def scalar(raw):
    return one(r"\A([0-9]+)\s*\Z", raw)


def timer_ns(raw):
    return one(r"^now at ([0-9]+) nsecs[ \t]*$", raw)


def meminfo(raw):
    keys = ("MemTotal", "MemFree", "MemAvailable", "Buffers", "Cached",
            "SwapTotal", "SwapFree", "SReclaimable", "Shmem")
    return {key + "_kib": one(r"^" + key + r":\s+([0-9]+) kB[ \t]*$", raw)
            for key in keys}


def vmstat(raw):
    return {key: one(r"^" + key + r" ([0-9]+)$", raw)
            for key in ("pgmajfault", "pswpin", "pswpout", "pgscan_kswapd",
                        "pgscan_direct", "oom_kill")}


def battery(raw):
    out = {}
    for label, key in (("level", "level_pct"), ("scale", "scale"),
                       ("status", "status_code"), ("voltage", "voltage_mv"),
                       ("temperature", "temperature_deci_c"),
                       ("Charge counter", "charge_uah")):
        out[key] = one(r"^\s*" + label + r":\s+(-?[0-9]+)[ \t]*$", raw)
    for label in ("AC powered", "USB powered", "Wireless powered"):
        out[label] = one(r"^\s*" + label + r": (true|false)[ \t]*$", raw, str)
    return out


def panel(raw):
    line = one(r"^\s*PW3 panel: ([^\n]+)$", raw, str)
    return {k: one(r"(?:^| )" + k + r"=([0-9]+)(?= |$)", line or "")
            for k in PANEL_COUNTERS + ("pending", "idle", "unknown")}


def app_mem(raw):
    # Oreo dumpsys meminfo has a TOTAL PSS row, not a reliable RSS column.
    summary = one(r"^\s*TOTAL PSS:\s*([0-9]+)(?:\s|$)", raw)
    row = one(r"^\s*TOTAL\s+([0-9]+)(?:\s|$)", raw)
    return summary if row is None or row == summary else row if summary is None else None


def jank(raw):
    total = one(r"^\s*Total frames rendered: ([0-9]+)[ \t]*$", raw)
    slow = one(r"^\s*Janky frames: ([0-9]+)(?: \([0-9.]+%\))?[ \t]*$", raw)
    return {"frames": total, "janky": slow,
            "jank_pct": 100 * slow / total if total and slow is not None and slow <= total else None}


def launch(raw):
    status = one(r"^Status: (\w+)[ \t]*$", raw, str)
    # am start can deliver a new intent to the currently resumed activity.
    valid = status == "ok" and not re.search(r"(?im)^(warning|error):", raw)
    total = one(r"^TotalTime: ([0-9]+)[ \t]*$", raw) if valid else None
    return {"total_ms": total if total and total > 0 else None,
            "wait_ms": one(r"^WaitTime: ([0-9]+)[ \t]*$", raw) if valid else None,
            "valid_timing": bool(total and total > 0)}


def standby(a, b):
    """Exploratory endpoint-only result; never a qualified standby acceptance."""
    if not a.get("identity") or a.get("identity") != b.get("identity"):
        raise ValueError("identity changed")
    if not a.get("boot_epoch") or a["boot_epoch"] != b.get("boot_epoch"):
        raise ValueError("boot changed or unknown")
    for snap in (a, b):
        bat = snap["battery"]
        if (bat.get("status_code") != 3 or
                any(bat.get(k) != "false" for k in ("AC powered", "USB powered", "Wireless powered"))):
            raise ValueError("not confirmed discharging and unplugged at endpoints")
        if snap.get("wakefulness") != "Asleep":
            raise ValueError("endpoint not asleep")
    values = [a.get("uptime_s"), b.get("uptime_s"), a.get("monotonic_ns"),
              b.get("monotonic_ns"), a["battery"].get("charge_uah"),
              b["battery"].get("charge_uah")]
    if any(type(v) not in (int, float) or not math.isfinite(v) or v < 0 for v in values):
        raise ValueError("missing or invalid clock/charge")
    t0, t1, m0, m1, q0, q1 = values
    dt, awake, used = t1 - t0, (m1 - m0) / 1e9, q0 - q1
    if dt < 3600 or not 0 <= awake <= dt or not 0 < q1 < q0:
        raise ValueError("short interval, clock anomaly, or nonpositive discharge")
    fraction = (dt - awake) / dt
    if fraction < .9:
        raise ValueError("less than 90% suspended")
    return {"elapsed_s": dt, "suspended_fraction": fraction,
            "charge_used_uah": used, "mean_current_ma": used / 1000 * 3600 / dt,
            "endpoint_only": True, "acceptance_eligible": False}


def panel_delta(a, b):
    if (not a.get("identity") or a.get("identity") != b.get("identity")
            or not a.get("boot_epoch") or a["boot_epoch"] != b.get("boot_epoch")):
        raise ValueError("different device/build/boot")
    result = {}
    for key in PANEL_COUNTERS:
        x, y = a["panel"].get(key), b["panel"].get(key)
        if type(x) is not int or type(y) is not int or not 0 <= x <= y:
            raise ValueError("missing/reset counter: " + key)
        result[key] = y - x
    return result


def compare_launch(a, b):
    """Paired workload; input lists contain valid framework TotalTime milliseconds."""
    if len(a) != len(b) or len(a) < 5 or any(
            type(x) is not int or x <= 0 for x in a + b):
        raise ValueError("need >=5 paired positive integer samples per arm")
    p = lambda xs: sorted(xs)[math.ceil(.9 * len(xs)) - 1]
    am, bm = statistics.median(a), statistics.median(b)
    ap, bp = p(a), p(b)
    return {"baseline_median_ms": am, "candidate_median_ms": bm,
            "baseline_p90_ms": ap, "candidate_p90_ms": bp,
            "median_change_pct": 100 * (bm - am) / am,
            "p90_change_pct": 100 * (bp - ap) / ap,
            "within_proposed_latency_guardrails": bm <= am * 1.05 and bp <= ap * 1.10}


def bounded_command(argv, timeout=12, limit=MAX_BYTES):
    """POSIX host: enforce combined output cap during reads and a wall deadline."""
    deadline = time.monotonic() + timeout
    with subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as proc:
        streams = {proc.stdout: bytearray(), proc.stderr: bytearray()}
        try:
            with selectors.DefaultSelector() as sel:
                for stream in streams:
                    sel.register(stream, selectors.EVENT_READ)
                total = 0
                while sel.get_map():
                    left = deadline - time.monotonic()
                    if left <= 0:
                        raise subprocess.TimeoutExpired(argv[:1], timeout)
                    events = sel.select(left)
                    if not events:
                        raise subprocess.TimeoutExpired(argv[:1], timeout)
                    for event, _ in events:
                        stream = event.fileobj
                        chunk = os.read(stream.fileno(), min(65536, limit - total + 1))
                        if not chunk:
                            sel.unregister(stream)
                            continue
                        total += len(chunk)
                        if total > limit:
                            raise RuntimeError("output limit exceeded")
                        streams[stream].extend(chunk)
            proc.wait(timeout=max(0, deadline - time.monotonic()))
            if proc.returncode or streams[proc.stderr].strip():
                raise RuntimeError("command failed or emitted stderr")
            return streams[proc.stdout].decode("utf-8", "strict").replace("\r\n", "\n")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def _adb(args, timeout=12):
    return bounded_command(["adb", *args], timeout)


class Collector:
    def __init__(self, serial, incremental, fingerprint, kernel):
        if not re.fullmatch(r"[A-Za-z0-9_-]+", serial):
            raise ValueError("explicit USB serial required")
        if not all(isinstance(x, str) and x.strip() and len(x) <= 512
                   for x in (incremental, fingerprint, kernel)):
            raise ValueError("expected build and kernel identities required")
        self.serial = serial
        self.expected = ("pw3", "27", incremental, fingerprint, kernel, "Enforcing")
        self.transport = self.usb_transport()
        self.identity, self.epoch = self.verify()

    def usb_transport(self):
        rows = [line.split() for line in _adb(["devices", "-l"]).splitlines()]
        matches = [r for r in rows if r and r[0] == self.serial]
        if len(matches) != 1 or matches[0][1:2] != ["device"]:
            raise ValueError("device not uniquely authorized")
        row = matches[0]
        if len([x for x in row if x.startswith("usb:") and len(x) > 4]) != 1:
            raise ValueError("USB transport not verified; no network/emulator")
        transport = [x.split(":", 1)[1] for x in row if x.startswith("transport_id:")]
        if len(transport) != 1 or not transport[0].isdigit():
            raise ValueError("transport id unavailable")
        return transport[0]

    def verify(self):
        if self.usb_transport() != self.transport:
            raise ValueError("USB transport changed")
        actual = tuple(self.read(*cmd).strip() for cmd in (
            ("getprop", "ro.product.device"), ("getprop", "ro.build.version.sdk"),
            ("getprop", "ro.build.version.incremental"), ("getprop", "ro.build.fingerprint"),
            ("uname", "-r"), ("getenforce",)))
        epoch = self.read("cat", "/proc/sys/kernel/random/boot_id").strip()
        if actual != self.expected or not re.fullmatch(
                r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", epoch):
            raise ValueError("candidate identity, SELinux or boot ID mismatch")
        identity = hashlib.sha256(json.dumps([self.serial, *actual], separators=(",", ":")).encode()).hexdigest()
        return identity, hashlib.sha256(epoch.encode()).hexdigest()

    def check_epoch(self):
        if self.verify() != (self.identity, self.epoch):
            raise ValueError("sample identity or boot changed")

    def read(self, *args, timeout=12):
        return _adb(["-t", self.transport, "shell", *args], timeout)

    def optional(self, args, errors, key):
        try:
            filtered = {"power": "dumpsys power | grep '^  mWakefulness='",
                        "panel": "dumpsys SurfaceFlinger | grep 'PW3 panel:'",
                        "battery": "dumpsys battery | grep -E '^[[:space:]]*(AC powered|USB powered|Wireless powered|Charge counter|level|scale|status|voltage|temperature):'"}
            raw = self.read(filtered[key]) if key in filtered else self.read(*args)
            if re.search(r"(?im)permission denied|can't find service|no such file|^error:", raw):
                raise RuntimeError("unavailable")
            return raw
        except (RuntimeError, UnicodeError, subprocess.TimeoutExpired, OSError):
            errors.append(key)
            return ""

    def snapshot(self, package=None, pid=None):
        if package is not None and not PACKAGE.fullmatch(package):
            raise ValueError("invalid package")
        if pid is not None and not 0 < pid <= 2**31 - 1:
            raise ValueError("invalid pid")
        self.check_epoch()
        errors = []
        start = time.monotonic()
        raw = {k: self.optional(v, errors, k) for k, v in READS.items()}
        # Verify again after all optional reads, including app-specific data.
        up = one(r"\A([0-9]+(?:\.[0-9]+)?)\s+[0-9.]+\s*\Z", raw["uptime"], float)
        out = {"schema": SCHEMA, "identity": self.identity,
               "boot_epoch": self.epoch,
               "boot_completed": raw["boot_completed"].strip() == "1",
               "uptime_s": up, "monotonic_ns": timer_ns(raw["timer"]),
               "memory": meminfo(raw["mem"]), "vmstat": vmstat(raw["vmstat"]),
               "battery": battery(raw["battery"]), "panel": panel(raw["panel"]),
               "wakefulness": one(r"^\s*mWakefulness=(Awake|Asleep|Dreaming|Dozing)\s*$", raw["power"], str),
               "wifi_link": one(r"\A(up|down|dormant|unknown|lowerlayerdown|notpresent|testing)\s*\Z", raw["wifi_link"], str),
               "swappiness": scalar(raw["swappiness"]), "page_cluster": scalar(raw["page_cluster"]),
               "zram_bytes": scalar(raw["zram_bytes"]), "frequency_khz": scalar(raw["frequency"]),
               "governor": one(r"\A([a-z_]+)\s*\Z", raw["governor"], str),
               "governors": raw["governors"].split() if re.fullmatch(r"[a-z_ \n\t]+", raw["governors"]) else [],
               "lmk_minfree_pages": [int(x) for x in raw["lmk"].strip().split(",")]
               if re.fullmatch(r"[0-9]+(?:,[0-9]+)*\s*", raw["lmk"]) else None,
               "swap_devices": [line.split()[0] for line in raw["swaps"].splitlines()[1:]
                                if re.fullmatch(r"/dev/(?:block/)?zram[0-9]+\s+.*", line)],
               "swap_listing_readable": raw["swaps"].startswith("Filename"),
               "swap_non_zram_or_unparsed": any(not re.fullmatch(r"/dev/(?:block/)?zram[0-9]+\s+.*", line)
                                                for line in raw["swaps"].splitlines()[1:] if line.strip()),
               "kernel": raw["kernel"].strip() or None,
               "low_ram": raw["low_ram"].strip() or None,
               "art": {k: raw[k].strip() or None for k in ("dexopt_install", "dexopt_background", "dex2oat_xmx")}}
        if package:
            out["app_pss_kib"] = app_mem(self.optional(("dumpsys", "meminfo", package), errors, "app_mem"))
            out["gfx"] = jank(self.optional(("dumpsys", "gfxinfo", package), errors, "gfx"))
        if pid:
            out["pid_rss_kib"] = one(r"^VmRSS:\s+([0-9]+) kB\s*$",
                                     self.optional(("cat", "/proc/%d/status" % pid), errors, "rss"))
        self.check_epoch()
        out["unavailable"] = errors
        out["collection_s"] = round(time.monotonic() - start, 3)
        return out

    def launch(self, component):
        if not COMPONENT.fullmatch(component) or "$" in component:
            raise ValueError("invalid explicit component")
        self.check_epoch()
        if self.read("getprop", "sys.boot_completed").strip() != "1":
            raise ValueError("boot not complete")
        if one(r"^\s*mWakefulness=(Awake)\s*$", self.read("dumpsys power | grep '^  mWakefulness='"), str) != "Awake":
            raise ValueError("device not awake")
        # No force-stop, cache dropping, data clear or compile. Owner sets test state.
        result = launch(self.read("am", "start", "-W", "-n", component, timeout=90))
        self.check_epoch()
        result.update({"identity": self.identity, "boot_epoch": self.epoch, "active_test": True})
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    for name in ("snapshot", "launch"):
        p = sub.add_parser(name)
        p.add_argument("--serial", required=True)
        p.add_argument("--incremental", required=True)
        p.add_argument("--fingerprint", required=True)
        p.add_argument("--kernel", required=True)
        p.add_argument("--owner-authorized-usb", action="store_true", required=True)
        if name == "snapshot":
            p.add_argument("--package")
            p.add_argument("--pid", type=int)
        else:
            p.add_argument("--component", required=True)
            p.add_argument("--authorize-app-start", action="store_true", required=True)
    for name in ("standby", "panel-delta", "compare-launch"):
        p = sub.add_parser(name)
        p.add_argument("baseline", type=Path)
        p.add_argument("candidate", type=Path)
    args = parser.parse_args()
    try:
        if args.mode in ("snapshot", "launch"):
            c = Collector(args.serial, args.incremental, args.fingerprint, args.kernel)
            result = c.snapshot(args.package, args.pid) if args.mode == "snapshot" else c.launch(args.component)
        else:
            a, b = (json.loads(p.read_text()) for p in (args.baseline, args.candidate))
            result = {"standby": standby, "panel-delta": panel_delta,
                      "compare-launch": compare_launch}[args.mode](a, b)
        print(json.dumps(result, indent=2, allow_nan=False, sort_keys=True))
    except (ValueError, RuntimeError, OSError, KeyError, TypeError, subprocess.TimeoutExpired) as exc:
        parser.exit(1, "measurement refused: " + str(exc) + "\n")


if __name__ == "__main__":
    main()
 /proc/timer_list",),
    "panel": ("dumpsys", "SurfaceFlinger"),
    "kernel": ("uname", "-r"),
    "low_ram": ("getprop", "ro.config.low_ram"),
    "dexopt_install": ("getprop", "pm.dexopt.install"),
    "dexopt_background": ("getprop", "pm.dexopt.bg-dexopt"),
    "dex2oat_xmx": ("getprop", "dalvik.vm.dex2oat-Xmx"),
}
MAX_BYTES = 4 * 1024 * 1024
PANEL_COUNTERS = ("presents", "a2", "du", "gl16", "gc16", "settles", "failures",
                  "recoveries", "prepare_us_total", "send_us_total", "update_pixels_total", "replaced_areas")


def one(pattern, raw, cast=int):
    """Exactly one match; ambiguous/missing data is not zero."""
    matches = re.findall(pattern, raw, re.M)
    if len(matches) != 1:
        return None
    try:
        return cast(matches[0])
    except (ValueError, TypeError, OverflowError):
        return None


def scalar(raw):
    return one(r"\A([0-9]+)\s*\Z", raw)


def meminfo(raw):
    keys = ("MemTotal", "MemFree", "MemAvailable", "Buffers", "Cached",
            "SwapTotal", "SwapFree", "SReclaimable", "Shmem")
    return {key + "_kib": one(r"^" + key + r":\s+([0-9]+) kB[ \t]*$", raw)
            for key in keys}


def vmstat(raw):
    return {key: one(r"^" + key + r" ([0-9]+)$", raw)
            for key in ("pgmajfault", "pswpin", "pswpout", "pgscan_kswapd",
                        "pgscan_direct", "oom_kill")}


def battery(raw):
    out = {}
    for label, key in (("level", "level_pct"), ("scale", "scale"),
                       ("status", "status_code"), ("voltage", "voltage_mv"),
                       ("temperature", "temperature_deci_c"),
                       ("Charge counter", "charge_uah")):
        out[key] = one(r"^\s*" + label + r":\s+(-?[0-9]+)[ \t]*$", raw)
    for label in ("AC powered", "USB powered", "Wireless powered"):
        out[label] = one(r"^\s*" + label + r": (true|false)[ \t]*$", raw, str)
    return out


def panel(raw):
    line = one(r"^\s*PW3 panel: ([^\n]+)$", raw, str)
    return {k: one(r"(?:^| )" + k + r"=([0-9]+)(?= |$)", line or "")
            for k in PANEL_COUNTERS + ("pending", "idle", "unknown")}


def app_mem(raw):
    # Oreo dumpsys meminfo has a TOTAL PSS row, not a reliable RSS column.
    summary = one(r"^\s*TOTAL PSS:\s*([0-9]+)(?:\s|$)", raw)
    row = one(r"^\s*TOTAL\s+([0-9]+)(?:\s|$)", raw)
    return summary if row is None or row == summary else row if summary is None else None


def jank(raw):
    total = one(r"^\s*Total frames rendered: ([0-9]+)[ \t]*$", raw)
    slow = one(r"^\s*Janky frames: ([0-9]+)(?: \([0-9.]+%\))?[ \t]*$", raw)
    return {"frames": total, "janky": slow,
            "jank_pct": 100 * slow / total if total and slow is not None and slow <= total else None}


def launch(raw):
    status = one(r"^Status: (\w+)[ \t]*$", raw, str)
    # am start can deliver a new intent to the currently resumed activity.
    valid = status == "ok" and not re.search(r"(?im)^(warning|error):", raw)
    total = one(r"^TotalTime: ([0-9]+)[ \t]*$", raw) if valid else None
    return {"total_ms": total if total and total > 0 else None,
            "wait_ms": one(r"^WaitTime: ([0-9]+)[ \t]*$", raw) if valid else None,
            "valid_timing": bool(total and total > 0)}


def standby(a, b):
    """Exploratory endpoint-only result; never a qualified standby acceptance."""
    if not a.get("identity") or a.get("identity") != b.get("identity"):
        raise ValueError("identity changed")
    if not a.get("boot_epoch") or a["boot_epoch"] != b.get("boot_epoch"):
        raise ValueError("boot changed or unknown")
    for snap in (a, b):
        bat = snap["battery"]
        if (bat.get("status_code") != 3 or
                any(bat.get(k) != "false" for k in ("AC powered", "USB powered", "Wireless powered"))):
            raise ValueError("not confirmed discharging and unplugged at endpoints")
        if snap.get("wakefulness") != "Asleep":
            raise ValueError("endpoint not asleep")
    values = [a.get("uptime_s"), b.get("uptime_s"), a.get("monotonic_ns"),
              b.get("monotonic_ns"), a["battery"].get("charge_uah"),
              b["battery"].get("charge_uah")]
    if any(type(v) not in (int, float) or not math.isfinite(v) or v < 0 for v in values):
        raise ValueError("missing or invalid clock/charge")
    t0, t1, m0, m1, q0, q1 = values
    dt, awake, used = t1 - t0, (m1 - m0) / 1e9, q0 - q1
    if dt < 3600 or not 0 <= awake <= dt or not 0 < q1 < q0:
        raise ValueError("short interval, clock anomaly, or nonpositive discharge")
    fraction = (dt - awake) / dt
    if fraction < .9:
        raise ValueError("less than 90% suspended")
    return {"elapsed_s": dt, "suspended_fraction": fraction,
            "charge_used_uah": used, "mean_current_ma": used / 1000 * 3600 / dt,
            "endpoint_only": True, "acceptance_eligible": False}


def panel_delta(a, b):
    if (not a.get("identity") or a.get("identity") != b.get("identity")
            or not a.get("boot_epoch") or a["boot_epoch"] != b.get("boot_epoch")):
        raise ValueError("different device/build/boot")
    result = {}
    for key in PANEL_COUNTERS:
        x, y = a["panel"].get(key), b["panel"].get(key)
        if type(x) is not int or type(y) is not int or not 0 <= x <= y:
            raise ValueError("missing/reset counter: " + key)
        result[key] = y - x
    return result


def compare_launch(a, b):
    """Paired workload; input lists contain valid framework TotalTime milliseconds."""
    if len(a) != len(b) or len(a) < 5 or any(
            type(x) is not int or x <= 0 for x in a + b):
        raise ValueError("need >=5 paired positive integer samples per arm")
    p = lambda xs: sorted(xs)[math.ceil(.9 * len(xs)) - 1]
    am, bm = statistics.median(a), statistics.median(b)
    ap, bp = p(a), p(b)
    return {"baseline_median_ms": am, "candidate_median_ms": bm,
            "baseline_p90_ms": ap, "candidate_p90_ms": bp,
            "median_change_pct": 100 * (bm - am) / am,
            "p90_change_pct": 100 * (bp - ap) / ap,
            "within_proposed_latency_guardrails": bm <= am * 1.05 and bp <= ap * 1.10}


def bounded_command(argv, timeout=12, limit=MAX_BYTES):
    """POSIX host: enforce combined output cap during reads and a wall deadline."""
    deadline = time.monotonic() + timeout
    with subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as proc:
        streams = {proc.stdout: bytearray(), proc.stderr: bytearray()}
        try:
            with selectors.DefaultSelector() as sel:
                for stream in streams:
                    sel.register(stream, selectors.EVENT_READ)
                total = 0
                while sel.get_map():
                    left = deadline - time.monotonic()
                    if left <= 0:
                        raise subprocess.TimeoutExpired(argv[:1], timeout)
                    events = sel.select(left)
                    if not events:
                        raise subprocess.TimeoutExpired(argv[:1], timeout)
                    for event, _ in events:
                        stream = event.fileobj
                        chunk = os.read(stream.fileno(), min(65536, limit - total + 1))
                        if not chunk:
                            sel.unregister(stream)
                            continue
                        total += len(chunk)
                        if total > limit:
                            raise RuntimeError("output limit exceeded")
                        streams[stream].extend(chunk)
            proc.wait(timeout=max(0, deadline - time.monotonic()))
            if proc.returncode or streams[proc.stderr].strip():
                raise RuntimeError("command failed or emitted stderr")
            return streams[proc.stdout].decode("utf-8", "strict").replace("\r\n", "\n")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def _adb(args, timeout=12):
    return bounded_command(["adb", *args], timeout)


class Collector:
    def __init__(self, serial, incremental, fingerprint, kernel):
        if not re.fullmatch(r"[A-Za-z0-9_-]+", serial):
            raise ValueError("explicit USB serial required")
        if not all(isinstance(x, str) and x.strip() and len(x) <= 512
                   for x in (incremental, fingerprint, kernel)):
            raise ValueError("expected build and kernel identities required")
        self.serial = serial
        self.expected = ("pw3", "27", incremental, fingerprint, kernel, "Enforcing")
        self.transport = self.usb_transport()
        self.identity, self.epoch = self.verify()

    def usb_transport(self):
        rows = [line.split() for line in _adb(["devices", "-l"]).splitlines()]
        matches = [r for r in rows if r and r[0] == self.serial]
        if len(matches) != 1 or matches[0][1:2] != ["device"]:
            raise ValueError("device not uniquely authorized")
        row = matches[0]
        if len([x for x in row if x.startswith("usb:") and len(x) > 4]) != 1:
            raise ValueError("USB transport not verified; no network/emulator")
        transport = [x.split(":", 1)[1] for x in row if x.startswith("transport_id:")]
        if len(transport) != 1 or not transport[0].isdigit():
            raise ValueError("transport id unavailable")
        return transport[0]

    def verify(self):
        if self.usb_transport() != self.transport:
            raise ValueError("USB transport changed")
        actual = tuple(self.read(*cmd).strip() for cmd in (
            ("getprop", "ro.product.device"), ("getprop", "ro.build.version.sdk"),
            ("getprop", "ro.build.version.incremental"), ("getprop", "ro.build.fingerprint"),
            ("uname", "-r"), ("getenforce",)))
        epoch = self.read("cat", "/proc/sys/kernel/random/boot_id").strip()
        if actual != self.expected or not re.fullmatch(
                r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", epoch):
            raise ValueError("candidate identity, SELinux or boot ID mismatch")
        identity = hashlib.sha256(json.dumps([self.serial, *actual], separators=(",", ":")).encode()).hexdigest()
        return identity, hashlib.sha256(epoch.encode()).hexdigest()

    def check_epoch(self):
        if self.verify() != (self.identity, self.epoch):
            raise ValueError("sample identity or boot changed")

    def read(self, *args, timeout=12):
        return _adb(["-t", self.transport, "shell", *args], timeout)

    def optional(self, args, errors, key):
        try:
            filtered = {"power": "dumpsys power | grep '^  mWakefulness='",
                        "panel": "dumpsys SurfaceFlinger | grep 'PW3 panel:'",
                        "battery": "dumpsys battery | grep -E '^[[:space:]]*(AC powered|USB powered|Wireless powered|Charge counter|level|scale|status|voltage|temperature):'"}
            raw = self.read(filtered[key]) if key in filtered else self.read(*args)
            if re.search(r"(?im)permission denied|can't find service|no such file|^error:", raw):
                raise RuntimeError("unavailable")
            return raw
        except (RuntimeError, UnicodeError, subprocess.TimeoutExpired, OSError):
            errors.append(key)
            return ""

    def snapshot(self, package=None, pid=None):
        if package is not None and not PACKAGE.fullmatch(package):
            raise ValueError("invalid package")
        if pid is not None and not 0 < pid <= 2**31 - 1:
            raise ValueError("invalid pid")
        self.check_epoch()
        errors = []
        start = time.monotonic()
        raw = {k: self.optional(v, errors, k) for k, v in READS.items()}
        # Verify again after all optional reads, including app-specific data.
        up = one(r"\A([0-9]+(?:\.[0-9]+)?)\s+[0-9.]+\s*\Z", raw["uptime"], float)
        out = {"schema": SCHEMA, "identity": self.identity,
               "boot_epoch": self.epoch,
               "boot_completed": raw["boot_completed"].strip() == "1",
               "uptime_s": up, "monotonic_ns": one(r"^now at ([0-9]+) nsecs$", raw["timer"]),
               "memory": meminfo(raw["mem"]), "vmstat": vmstat(raw["vmstat"]),
               "battery": battery(raw["battery"]), "panel": panel(raw["panel"]),
               "wakefulness": one(r"^\s*mWakefulness=(Awake|Asleep|Dreaming|Dozing)\s*$", raw["power"], str),
               "wifi_link": one(r"\A(up|down|dormant|unknown|lowerlayerdown|notpresent|testing)\s*\Z", raw["wifi_link"], str),
               "swappiness": scalar(raw["swappiness"]), "page_cluster": scalar(raw["page_cluster"]),
               "zram_bytes": scalar(raw["zram_bytes"]), "frequency_khz": scalar(raw["frequency"]),
               "governor": one(r"\A([a-z_]+)\s*\Z", raw["governor"], str),
               "governors": raw["governors"].split() if re.fullmatch(r"[a-z_ \n\t]+", raw["governors"]) else [],
               "lmk_minfree_pages": [int(x) for x in raw["lmk"].strip().split(",")]
               if re.fullmatch(r"[0-9]+(?:,[0-9]+)*\s*", raw["lmk"]) else None,
               "swap_devices": [line.split()[0] for line in raw["swaps"].splitlines()[1:]
                                if re.fullmatch(r"/dev/(?:block/)?zram[0-9]+\s+.*", line)],
               "swap_listing_readable": raw["swaps"].startswith("Filename"),
               "swap_non_zram_or_unparsed": any(not re.fullmatch(r"/dev/(?:block/)?zram[0-9]+\s+.*", line)
                                                for line in raw["swaps"].splitlines()[1:] if line.strip()),
               "kernel": raw["kernel"].strip() or None,
               "low_ram": raw["low_ram"].strip() or None,
               "art": {k: raw[k].strip() or None for k in ("dexopt_install", "dexopt_background", "dex2oat_xmx")}}
        if package:
            out["app_pss_kib"] = app_mem(self.optional(("dumpsys", "meminfo", package), errors, "app_mem"))
            out["gfx"] = jank(self.optional(("dumpsys", "gfxinfo", package), errors, "gfx"))
        if pid:
            out["pid_rss_kib"] = one(r"^VmRSS:\s+([0-9]+) kB\s*$",
                                     self.optional(("cat", "/proc/%d/status" % pid), errors, "rss"))
        self.check_epoch()
        out["unavailable"] = errors
        out["collection_s"] = round(time.monotonic() - start, 3)
        return out

    def launch(self, component):
        if not COMPONENT.fullmatch(component) or "$" in component:
            raise ValueError("invalid explicit component")
        self.check_epoch()
        if self.read("getprop", "sys.boot_completed").strip() != "1":
            raise ValueError("boot not complete")
        if one(r"^\s*mWakefulness=(Awake)\s*$", self.read("dumpsys power | grep '^  mWakefulness='"), str) != "Awake":
            raise ValueError("device not awake")
        # No force-stop, cache dropping, data clear or compile. Owner sets test state.
        result = launch(self.read("am", "start", "-W", "-n", component, timeout=90))
        self.check_epoch()
        result.update({"identity": self.identity, "boot_epoch": self.epoch, "active_test": True})
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    for name in ("snapshot", "launch"):
        p = sub.add_parser(name)
        p.add_argument("--serial", required=True)
        p.add_argument("--incremental", required=True)
        p.add_argument("--fingerprint", required=True)
        p.add_argument("--kernel", required=True)
        p.add_argument("--owner-authorized-usb", action="store_true", required=True)
        if name == "snapshot":
            p.add_argument("--package")
            p.add_argument("--pid", type=int)
        else:
            p.add_argument("--component", required=True)
            p.add_argument("--authorize-app-start", action="store_true", required=True)
    for name in ("standby", "panel-delta", "compare-launch"):
        p = sub.add_parser(name)
        p.add_argument("baseline", type=Path)
        p.add_argument("candidate", type=Path)
    args = parser.parse_args()
    try:
        if args.mode in ("snapshot", "launch"):
            c = Collector(args.serial, args.incremental, args.fingerprint, args.kernel)
            result = c.snapshot(args.package, args.pid) if args.mode == "snapshot" else c.launch(args.component)
        else:
            a, b = (json.loads(p.read_text()) for p in (args.baseline, args.candidate))
            result = {"standby": standby, "panel-delta": panel_delta,
                      "compare-launch": compare_launch}[args.mode](a, b)
        print(json.dumps(result, indent=2, allow_nan=False, sort_keys=True))
    except (ValueError, RuntimeError, OSError, KeyError, TypeError, subprocess.TimeoutExpired) as exc:
        parser.exit(1, "measurement refused: " + str(exc) + "\n")


if __name__ == "__main__":
    main()

# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Bounded owner-authorized USB shell probe. No root, network ADB or device actions by default."""
import argparse
import json
import os
from pathlib import Path
import re
import select
import subprocess
import sys

PREFIX = "debug.pw3.epdc."
FIELDS = {
    "fast": (0, 1), "a2": (0, 1), "dither": (0, 1),
    "direct_percent": (0, 101), "page_percent": (1, 100),
    "move_percent": (0, 101), "clean": (0, 1), "contrast": (0, 1000),
    "exact": None, "full_every": (0, 255), "settle_ms": (50, 5000),
}
PRESETS = {
    "QUALITY": (0,0,1,0,50,50,1,12,0,12,350),
    "BALANCED": (1,1,1,0,50,50,0,12,0,20,350),
    "FAST": (1,1,1,101,50,10,0,12,0,30,500),
}

def validate(values, allow_empty=False):
    if not isinstance(values, dict) or set(values) != set(FIELDS):
        raise ValueError("exact property allowlist required")
    for k, v in values.items():
        if not isinstance(v, str):
            raise ValueError(k)
        if allow_empty and v == "":
            continue
        if FIELDS[k] is None:
            if v not in ("gl16", "gc16"):
                raise ValueError(k)
        elif not re.fullmatch(r"0|[1-9][0-9]{0,3}", v) or not FIELDS[k][0] <= int(v) <= FIELDS[k][1]:
            raise ValueError(k)
    return dict(values)

def preset(name):
    return validate({k: ("gc16" if n else "gl16") if k == "exact" else str(n)
                     for k, n in zip(FIELDS, PRESETS[name])})

class UsbShell:
    def __init__(self, serial):
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", serial):
            raise ValueError("explicit USB serial required")
        self.serial = serial
        self.check_usb()

    def run(self, *args):
        env = {k:v for k,v in os.environ.items() if k not in
               ("ADB_SERVER_SOCKET", "ANDROID_ADB_SERVER_ADDRESS", "ANDROID_ADB_SERVER_PORT", "ANDROID_SERIAL")}
        return subprocess.run(["adb", "-H", "localhost", "-P", "5037", *args],
                              env=env, text=True, capture_output=True, timeout=8, check=True).stdout.rstrip("\r\n")

    def check_usb(self):
        rows = [line.split() for line in self.run("devices", "-l").splitlines()]
        if not any(len(r)>2 and r[0]==self.serial and r[1]=="device" and
                   any(v.startswith("usb:") for v in r[2:]) for r in rows):
            raise RuntimeError("authorized USB transport not confirmed")

    def read(self, key):
        if key not in FIELDS:
            raise ValueError(key)
        self.check_usb()
        return self.run("-s", self.serial, "shell", "getprop", PREFIX+key)

    def write(self, key, value):
        # Validate before forming the remote shell command; empty values are
        # sent as a quoted empty argument, never as an omitted argument.
        if key not in FIELDS:
            raise ValueError(key)
        candidate = preset("BALANCED")
        candidate[key] = value
        validate(candidate, allow_empty=True)
        self.check_usb()
        self.run("-s", self.serial, "shell", "setprop", PREFIX+key, "''" if value=="" else value)
        if self.read(key) != value:
            raise RuntimeError("property readback mismatch: "+key)

def snapshot(shell):
    return validate({k:shell.read(k) for k in FIELDS}, allow_empty=True)

def restore(shell, values):
    values = validate(values, allow_empty=True)
    failures = []
    for k, v in values.items():
        try:
            if shell.read(k) != v:
                shell.write(k, v)
        except Exception as e:
            failures.append(k+": "+str(e))
    if failures:
        raise RuntimeError("RESTORE INCOMPLETE: "+"; ".join(failures))
    if snapshot(shell) != values:
        raise RuntimeError("RESTORE INCOMPLETE: final readback differs")

def observe():
    print("Observe authorized device; press Enter to restore (120 second maximum): ", flush=True)
    if select.select([sys.stdin], [], [], 120)[0]:
        sys.stdin.readline()

def trial(shell, desired, save_path, serial):
    desired = validate(desired)
    before = snapshot(shell)
    # Exclusive file, before any writes. Keep the recovery record even on success.
    fd = os.open(save_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w") as stream:
        json.dump({"serial":serial,"values":before}, stream)
        stream.flush()
        os.fsync(stream.fileno())
    try:
        for k, v in desired.items():
            if shell.read(k) != v:
                shell.write(k, v)
        if snapshot(shell) != desired:
            raise RuntimeError("final property readback differs")
        print("Property readback matched; not evidence of waveform behavior.", flush=True)
        observe()
    finally:
        restore(shell, before)
        print("Original property values restored and read back.")

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="mode",required=True)
    sub.add_parser("profiles")
    for mode in ("read","trial","restore"):
        p=sub.add_parser(mode)
        p.add_argument("--serial",required=True)
        p.add_argument("--authorized-usb",action="store_true",required=True)
        if mode!="read": p.add_argument("--snapshot",type=Path,required=True)
        if mode=="trial":
            choice=p.add_mutually_exclusive_group(required=True)
            choice.add_argument("--profile",choices=PRESETS)
            choice.add_argument("--custom",type=Path,help="JSON object containing all 11 canonical string values")
    a=parser.parse_args()
    if a.mode=="profiles":
        for name, values in PRESETS.items(): print(name+"="+",".join(map(str,values)))
        return
    shell=UsbShell(a.serial)
    if a.mode=="read": print(json.dumps(snapshot(shell),indent=2))
    elif a.mode=="trial":
        if not sys.stdin.isatty(): raise RuntimeError("interactive owner observation required")
        if a.custom is not None:
            with a.custom.open() as stream: desired=validate(json.load(stream))
        else: desired=preset(a.profile)
        trial(shell,desired,a.snapshot,a.serial)
    else:
        with a.snapshot.open() as stream: data=json.load(stream)
        if data.get("serial")!=a.serial: raise ValueError("snapshot serial mismatch")
        restore(shell,data["values"])

if __name__ == "__main__":
    try: main()
    except (Exception, KeyboardInterrupt) as e:
        print("Failed: "+str(e), file=sys.stderr); sys.exit(1)

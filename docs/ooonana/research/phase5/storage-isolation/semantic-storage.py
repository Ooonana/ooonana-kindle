# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Detached storage assertion audit; never loads policy into a kernel.
Only checks static expanded AV permissions. Not a device identity or FD proof.
"""
import argparse
import hashlib
import json
from pathlib import Path

RAW = {"pw3_raw_backing_block", "pw3_fat_view_block", "pw3_measured_system_block"}
DATA = "userdata_block_device"
REPORT = "pw3_report_block_device"
CONTROL = "pw3_dm_control_device"
BLOCK = RAW | {DATA, REPORT}
QUERY = {0xfd07, 0xfd0c}
BLOCK_QUERY = {0x125e, 0x1272}
SYSTEM = "pw3_measured_system_block"
VERIFIER = "pw3_system_verify"
REPORT_OWNER = "pw3_boot_report"
CHECK = "pw3_init_check"
NODE_OPS = {"create", "relabelfrom", "relabelto"}
WRITE = {"write", "append"}
# Generic node types remain unresolved: report their effective access, not
# declare them safe from labels alone.
ALIASES = {"block_device", "dm_device", "vold_device", "loop_device"}

def project(policy):
    """Expand concrete source/target pairs, including attribute-mediated grants."""
    if list(policy.bools()):
        raise ValueError("conditional policy needs independent review")
    av, xp = {}, {}
    for rule in policy.terules():
        kind = str(rule.ruletype)
        if kind not in {"allow", "allowxperm"}:
            continue
        cls = str(rule.tclass)
        for src in rule.source.expand():
            for dst in rule.target.expand():
                key = (str(src), str(dst), cls)
                if kind == "allow":
                    av.setdefault(key, set()).update(str(p) for p in rule.perms)
                else:
                    if str(rule.xperm_type) != "ioctl":
                        raise ValueError("unknown extended permission")
                    xp.setdefault(key, set()).update(int(p) for p in rule.perms)
    return av, xp

def audit(av, xp, types, permissive):
    findings = set()
    if not (BLOCK | {CONTROL}).issubset(types):
        findings.add("missing_types")
    if permissive:
        findings.add("permissive_domain")
    for (src, dst, cls), perms in av.items():
        if cls == "blk_file":
            if dst in RAW and perms & WRITE:
                findings.add("raw_or_system_mutation")
            if dst in RAW and "ioctl" in perms and (dst != SYSTEM or src != VERIFIER):
                findings.add("unexpected_block_ioctl")
            if dst in BLOCK and src != "ueventd" and perms & NODE_OPS:
                findings.add("unexpected_node_creator")
            if dst == REPORT and src != REPORT_OWNER and perms & WRITE:
                findings.add("unexpected_report_writer")
        if cls == "chr_file" and dst == CONTROL:
            if src != CHECK and perms & {"open","read","write","append","ioctl"}:
                findings.add("unexpected_dm_controller")
            if src == CHECK and perms & WRITE:
                findings.add("dm_query_writer")
    key = (CHECK, CONTROL, "chr_file")
    if not {"open","read","ioctl"} <= av.get(key, set()):
        findings.add("missing_query_access")
    if xp.get(key, set()) != QUERY:
        findings.add("dm_query_xperm_not_exact")
    system_key = (VERIFIER, SYSTEM, "blk_file")
    if not {"getattr","open","read","ioctl"} <= av.get(system_key, set()):
        findings.add("missing_system_read_access")
    if xp.get(system_key, set()) != BLOCK_QUERY:
        findings.add("block_query_xperm_not_exact")
    for node in BLOCK:
        if "getattr" not in av.get((CHECK,node,"blk_file"),set()):
            findings.add("missing_identity_getattr")
    for (src,dst,cls), codes in xp.items():
        if dst == CONTROL and cls == "chr_file" and src != CHECK and codes:
            findings.add("unexpected_dm_xperm")
        if dst in RAW and cls == "blk_file" and (src,dst,cls) != system_key and codes:
            findings.add("unexpected_block_xperm")
    if not {"getattr","open","read","write"} <= av.get((REPORT_OWNER,REPORT,"blk_file"),set()):
        findings.add("missing_report_access")
    # Existing vold userdata rule is a source-level compatibility floor, not
    # approval of every generic vold operation on this product.
    if not {"open","read","write"} <= av.get(("vold",DATA,"blk_file"),set()):
        findings.add("missing_userdata_access")
    alias_pairs = sum(1 for (_,dst,cls),perms in av.items()
                      if dst in ALIASES and cls == "blk_file" and
                      perms & {"create","write","append","ioctl","relabelto"})
    fd_pairs = sum(1 for (_,_,cls),perms in av.items() if cls == "fd" and "use" in perms)
    return {"violations":sorted(findings), "generic_alias_pairs":alias_pairs,
            "fd_use_pairs":fd_pairs, "static_assertions_pass":not findings,
            "device_identity_verified":False, "continuous_integrity_verified":False,
            "runtime_verified":False, "production_authorized":False}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("policy", type=Path)
    p.add_argument("--sha256", required=True)
    a = p.parse_args()
    import setools
    if a.policy.is_symlink() or not a.policy.is_file():
        raise ValueError("policy input must be a regular file")
    digest = hashlib.sha256(a.policy.read_bytes()).hexdigest()
    if digest != a.sha256:
        raise ValueError("policy digest mismatch")
    policy = setools.SELinuxPolicy(str(a.policy))
    av,xp = project(policy)
    result = audit(av,xp,{str(t) for t in policy.types()},
                   {str(t) for t in policy.types() if t.ispermissive})
    if hashlib.sha256(a.policy.read_bytes()).hexdigest() != digest:
        raise ValueError("policy input changed")
    print(json.dumps(result,sort_keys=True))
    return int(bool(result["violations"]))

if __name__ == "__main__":
    raise SystemExit(main())

# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Synthetic expanded-policy rows only; no real devices or policy load."""
import runpy
import unittest
import subprocess
import sys
import tempfile
from pathlib import Path

M = runpy.run_path(str(Path(__file__).with_name("semantic-storage.py")))
audit = M["audit"]
project = M["project"]
class Symbol:
    def __init__(self,*names): self.names=names
    def expand(self): return self.names
class Rule:
    def __init__(self,src,dst,cls,perms,kind="allow"):
        self.source=Symbol(*src); self.target=Symbol(*dst); self.tclass=cls
        self.perms=perms; self.ruletype=kind; self.xperm_type="ioctl"
class Policy:
    def __init__(self,rules,conditional=False): self.rules=rules; self.conditional=conditional
    def bools(self): return [1] if self.conditional else []
    def terules(self): return self.rules

class Tests(unittest.TestCase):
    def setUp(self):
        self.types=M["BLOCK"] | {M["CONTROL"]}
        self.av={("pw3_init_check",M["CONTROL"],"chr_file"):{"open","read","ioctl"},
                 ("pw3_boot_report",M["REPORT"],"blk_file"):{"getattr","open","read","write"},
                 ("vold",M["DATA"],"blk_file"):{"open","read","write"}}
        self.av[(M["VERIFIER"],M["SYSTEM"],"blk_file")]={"getattr","open","read","ioctl"}
        for node in M["BLOCK"]:
            self.av[(M["CHECK"],node,"blk_file")]={"getattr"}
        self.xp={("pw3_init_check",M["CONTROL"],"chr_file"):M["QUERY"].copy(),
                 (M["VERIFIER"],M["SYSTEM"],"blk_file"):M["BLOCK_QUERY"].copy()}
    def result(self): return audit(self.av,self.xp,self.types,set())
    def test_positive_static_only(self):
        r=self.result()
        self.assertTrue(r["static_assertions_pass"])
        self.assertFalse(r["continuous_integrity_verified"])
        self.assertFalse(r["production_authorized"])
    def test_attribute_expansion(self):
        av,xp=project(Policy([Rule(["vold","init"],list(M["RAW"]),"blk_file",{"write"})]))
        self.av.update(av)
        self.assertIn("raw_or_system_mutation",self.result()["violations"])
    def test_node_creation(self):
        self.av[("vold",M["DATA"],"blk_file")].add("create")
        self.assertIn("unexpected_node_creator",self.result()["violations"])
    def test_dm_mutator(self):
        self.av[("vold",M["CONTROL"],"chr_file")]={"open","ioctl"}
        self.assertIn("unexpected_dm_controller",self.result()["violations"])
    def test_query_xperm(self):
        self.xp[("pw3_init_check",M["CONTROL"],"chr_file")].add(0xfd09)
        self.assertIn("dm_query_xperm_not_exact",self.result()["violations"])
    def test_missing_query_xperm(self):
        self.xp.clear()
        self.assertIn("dm_query_xperm_not_exact",self.result()["violations"])
    def test_raw_ioctl(self):
        self.av[("vold","pw3_raw_backing_block","blk_file")]={"ioctl"}
        self.assertIn("unexpected_block_ioctl",self.result()["violations"])
    def test_mutating_system_ioctl(self):
        self.xp[(M["VERIFIER"],M["SYSTEM"],"blk_file")].add(0x125d)
        self.assertIn("block_query_xperm_not_exact",self.result()["violations"])
    def test_lost_system_query(self):
        self.xp[(M["VERIFIER"],M["SYSTEM"],"blk_file")].remove(0x1272)
        self.assertIn("block_query_xperm_not_exact",self.result()["violations"])
    def test_lost_system_read(self):
        self.av[(M["VERIFIER"],M["SYSTEM"],"blk_file")].remove("read")
        self.assertIn("missing_system_read_access",self.result()["violations"])
    def test_lost_identity_getattr(self):
        self.av.pop((M["CHECK"],"pw3_raw_backing_block","blk_file"))
        self.assertIn("missing_identity_getattr",self.result()["violations"])
    def test_report_writer(self):
        self.av[("vold",M["REPORT"],"blk_file")]={"write"}
        self.assertIn("unexpected_report_writer",self.result()["violations"])
    def test_report_preserved(self):
        self.av.pop(("pw3_boot_report",M["REPORT"],"blk_file"))
        self.assertIn("missing_report_access",self.result()["violations"])
    def test_data_preserved(self):
        self.av.pop(("vold",M["DATA"],"blk_file"))
        self.assertIn("missing_userdata_access",self.result()["violations"])
    def test_alias_and_fd_not_proof(self):
        self.av[("vold","vold_device","blk_file")]={"create","write"}
        self.av[("vold","init","fd")]={"use"}
        r=self.result()
        self.assertEqual((r["generic_alias_pairs"],r["fd_use_pairs"]),(1,1))
        self.assertFalse(r["device_identity_verified"])
    def test_permissive(self):
        self.assertIn("permissive_domain",audit(self.av,self.xp,self.types,{"vold"})["violations"])
    def test_conditional(self):
        with self.assertRaises(ValueError): project(Policy([],True))
    def test_missing_type(self):
        self.assertIn("missing_types",audit(self.av,self.xp,set(),set())["violations"])

def real_policy():
    # A tiny disposable binary policy exercises the actual SETools API, not
    # the Amazon kernel or the production policy. Never load this policy.
    import setools
    types = M["BLOCK"] | {M["CONTROL"], M["CHECK"], M["VERIFIER"], M["REPORT_OWNER"], "vold", "fixture_bad", "vold_device", "init"}
    classes = "class blk_file\nclass chr_file\nclass fd\nsid kernel\nsid security\n"
    perms = "getattr open read write append ioctl create relabelfrom relabelto"
    prefix = classes + "class blk_file { "+perms+" }\nclass chr_file { "+perms+" }\nclass fd { use }\n"
    prefix += "attribute fixture_writers;\n"
    prefix += "".join("type "+name+(", fixture_writers" if name in {"vold","fixture_bad"} else "")+";\n" for name in sorted(types))
    prefix += "role fixture_r;\nrole fixture_r types { "+" ".join(sorted(types))+" };\n"
    rules = """
allow pw3_init_check pw3_dm_control_device:chr_file { open read ioctl };
allowxperm pw3_init_check pw3_dm_control_device:chr_file ioctl { 0xfd07 0xfd0c };
allow pw3_system_verify pw3_measured_system_block:blk_file { getattr open read ioctl };
allowxperm pw3_system_verify pw3_measured_system_block:blk_file ioctl { 0x125e 0x1272 };
allow pw3_init_check { pw3_raw_backing_block pw3_fat_view_block pw3_measured_system_block userdata_block_device pw3_report_block_device }:blk_file getattr;
allow pw3_boot_report pw3_report_block_device:blk_file { getattr open read write };
allow vold userdata_block_device:blk_file { open read write };
allow vold vold_device:blk_file { create write };
allow vold init:fd use;
"""
    suffix = "user fixture_u roles { fixture_r };\nsid kernel fixture_u:fixture_r:pw3_init_check\nsid security fixture_u:fixture_r:pw3_init_check\n"
    cases = [
        ("positive", rules, set()),
        ("attribute", rules+"allow fixture_writers pw3_raw_backing_block:blk_file write;\n", {"raw_or_system_mutation"}),
        ("mutating_block", rules+"allowxperm pw3_system_verify pw3_measured_system_block:blk_file ioctl 0x125d;\n", {"block_query_xperm_not_exact"}),
        ("missing_block_query", rules.replace("0x125e 0x1272","0x125e"), {"block_query_xperm_not_exact"}),
        ("mutating_dm", rules+"allowxperm pw3_init_check pw3_dm_control_device:chr_file ioctl 0xfd09;\n", {"dm_query_xperm_not_exact"}),
        ("missing_report", rules.replace("allow pw3_boot_report pw3_report_block_device:blk_file { getattr open read write };",""), {"missing_report_access"}),
        ("missing_data", rules.replace("allow vold userdata_block_device:blk_file { open read write };",""), {"missing_userdata_access"}),
    ]
    with tempfile.TemporaryDirectory(prefix="pw3-storage-policy-") as tmp:
        root=Path(tmp)
        for name, body, expected in cases:
            source=root/(name+".conf"); binary=root/(name+".bin")
            source.write_text(prefix+body+suffix)
            subprocess.run(["checkpolicy","-c","30","-o",str(binary),str(source)],check=True,timeout=20)
            policy=setools.SELinuxPolicy(str(binary))
            av,xp=project(policy)
            result=audit(av,xp,{str(t) for t in policy.types()},{str(t) for t in policy.types() if t.ispermissive})
            if set(result["violations"]) != expected:
                raise ValueError("unexpected compiled fixture result: "+name)
            if result["production_authorized"] or result["runtime_verified"] or result["continuous_integrity_verified"]:
                raise ValueError("static fixture misrepresented as runtime proof")
            if result["generic_alias_pairs"] < 1 or result["fd_use_pairs"] < 1:
                raise ValueError("compiled generic alias or FD projection missing")
    print("STORAGE_SETOOLS_COMPILED_FIXTURES_PASS",len(cases))

if __name__ == "__main__":
    if sys.argv[1:] == ["--real-policy"]:
        real_policy()
    else:
        unittest.main()

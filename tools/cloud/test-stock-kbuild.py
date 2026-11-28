#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Synthetic parser and ABI comparison only, no stock build proof."""
import importlib.util
from pathlib import Path
spec=importlib.util.spec_from_file_location("stock",Path(__file__).with_name("verify-stock-kbuild.py"))
s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s)
cfg={"CONFIG_MODULES":"y","CONFIG_PREEMPT":"y","CONFIG_MODULE_UNLOAD":"y","CONFIG_MODVERSIONS":"y"}
abi={"vermagic":"3.0.35-lab126 preempt mod_unload modversions ARMv7 ","versions":{"module_layout":0x12345678}}
exports=s.symvers("0x12345678\tmodule_layout\tvmlinux\tEXPORT_SYMBOL\n")
s.verify_abi(abi,cfg,cfg,exports,"3.0.35-lab126")
cases=[lambda:s.verify_abi(abi,cfg,cfg,exports,"3.0.35-other"),
       lambda:s.verify_abi(abi,cfg,dict(cfg,CONFIG_PREEMPT="n"),exports,"3.0.35-lab126"),
       lambda:s.verify_abi(abi,cfg,cfg,{"module_layout":0},"3.0.35-lab126"),
       lambda:s.verify_abi(dict(abi,versions={}),cfg,cfg,exports,"3.0.35-lab126"),
       lambda:s.verify_abi(dict(abi,vermagic="3.0.35-lab126 SMP preempt mod_unload modversions ARMv7"),cfg,cfg,exports,"3.0.35-lab126"),
       lambda:s.symvers("0x12345678 a vmlinux\n0x87654321 a vmlinux"),
       lambda:s.module_abi(b"not a module")]
for case in cases:
    try: case()
    except ValueError: pass
    else: raise AssertionError("invalid ABI fixture accepted")
print("STOCK_KBUILD_ABI_FIXTURES_PASS negatives="+str(len(cases))+" synthetic_only=true")

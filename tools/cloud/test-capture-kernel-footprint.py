#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Synthetic receipt parser tests only; no actual build or footprint derivation."""
import copy
import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location("capture", Path(__file__).with_name("capture-kernel-footprint.py"))
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)
records = {n:{"bytes":i+10,"sha256":format(i+1,"064x")} for i,n in enumerate(c.INPUTS)}
locked = {"head.S":"a"*64,"vmlinux.lds.in":"b"*64}
script = "c"*64
receipt = {"schema":"pw3-kernel-footprint-v1","profile":"pw3",
           "input_sha256":{n:records[n]["sha256"] for n in c.INPUTS},
           "locked_source_sha256":locked.copy(),"script_sha256":script,
           "zimage_bytes":records["arch/arm/boot/zImage"]["bytes"],
           "inflated_image_bytes":records["arch/arm/boot/Image"]["bytes"],
           "derived_from_actual_elf_and_pinned_source":True,"gzip_matches_real_image":True,
           "no_overlap_with_atag_page_or_initramfs_candidate":True,
           "physical_memory_map_bound":False,"staged_object_bound":False,
           "dma_cache_or_recovery_verified":False,"execute_allowed":False}
c.check_receipt(receipt,records,locked,script)
count=0
for key,value in (("schema","old"),("profile","vexpress"),("input_sha256",{}),
                  ("locked_source_sha256",{}),("script_sha256","d"*64),("zimage_bytes",1),
                  ("inflated_image_bytes",1),("derived_from_actual_elf_and_pinned_source",False),
                  ("gzip_matches_real_image",False),("no_overlap_with_atag_page_or_initramfs_candidate",False),
                  ("physical_memory_map_bound",True),("staged_object_bound",True),
                  ("dma_cache_or_recovery_verified",True),("execute_allowed",True)):
    candidate=copy.deepcopy(receipt)
    candidate[key]=value
    try:
        c.check_receipt(candidate,records,locked,script)
    except ValueError:
        count+=1
    else:
        raise AssertionError("unsafe fixture accepted: "+key)
print("KERNEL_FOOTPRINT_RECEIPT_FIXTURES_PASS negatives="+str(count)+" synthetic_only=true")

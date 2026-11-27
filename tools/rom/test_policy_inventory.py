#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
import stat
import policy_inventory as p

def reject(fn):
    try:fn()
    except ValueError:return
    raise ValueError("unexpected policy fixture acceptance")

def main():
    f={"mode":stat.S_IFREG|0o644,"uid":0,"bytes":100,"sha256":"a"*64}
    base={"/":{"mode":stat.S_IFDIR|0o755},"/etc":{"mode":stat.S_IFDIR|0o755}}
    assert p.selection(base,lambda _:None)=="monolithic-ramdisk-by-static-file-selection"
    split={**base,p.SELECTOR:f}
    assert p.selection(split,lambda _:None)=="split-runtime-compilation-required"
    pre={**split,p.PRECOMPILED:f,p.PLAT_HASH:f,p.VEND_HASH:f}
    assert p.selection(pre,lambda _:b"a"*64+b"\n")=="split-precompiled-by-static-hash-selection"
    assert p.selection(pre,lambda x:(b"b" if x==p.PLAT_HASH else b"a")*64+b"\n")=="split-runtime-compilation-required"
    reject(lambda:p.selection({**base,"/etc":{"mode":stat.S_IFLNK|0o777}},lambda _:None))
    reject(lambda:p.selection({**split,p.SELECTOR:{**f,"mode":stat.S_IFREG|0o666}},lambda _:None))
    reject(lambda:p.selection(pre,lambda _:b"not a hash\n"))
    print("POLICY SELECTION FIXTURES PASS; 3 negative cases; no actual image read")

if __name__=="__main__":main()

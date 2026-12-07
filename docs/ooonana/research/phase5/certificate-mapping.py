#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Offline certificate-to-package contract fixtures. Never edits an image."""
import hashlib
import re
import xml.etree.ElementTree as ET

BACKEND="org.ooonana.eink.backend"
CLIENT="org.ooonana.eink"
SEINFO="ooonana_epdc"
SELECTOR="user=_app isOwner=true seinfo=ooonana_epdc name=org.ooonana.eink.backend isPrivApp=false domain=ooonana_epdc_service type=app_data_file levelFrom=user"
def need(ok,why):
    if not ok:raise ValueError(why)
def stanza(cert_der, expected_sha, existing):
    # Caller must supply independently verified public DER and exact approved
    # digest (from APK verification), plus BOTH actual platform/vendor XMLs.
    # No production cert is present in this repository or test.
    need(re.fullmatch("[0-9a-f]{64}",expected_sha) and cert_der and
         hashlib.sha256(cert_der).hexdigest()==expected_sha,"certificate digest mismatch")
    signature=cert_der.hex()
    for xml in existing:
        root=ET.fromstring(xml)
        need(root.tag=="policy","policy root")
        for node in root.iter("signer"):
            certs=[node.get("signature","")]+[c.get("signature","") for c in node.findall("cert")]
            need(all(not c or re.fullmatch("[0-9a-fA-F]+",c) for c in certs),"unresolved signer")
            need(signature not in [c.lower() for c in certs],"signer collision")
        need(not any(x.get("name","").lower()==BACKEND for x in root.iter("package")),"package collision")
        need(not any(x.get("value","").lower()==SEINFO for x in root.iter("seinfo")),"seinfo collision")
    node=ET.Element("signer",signature=signature)
    pkg=ET.SubElement(node,"package",name=BACKEND)
    ET.SubElement(pkg,"seinfo",value=SEINFO)
    return ET.tostring(node,encoding="unicode"),SELECTOR
def self_test():
    # Deliberately synthetic bytes: this tests mapping logic, not X.509 parsing.
    der=b"fixture-only-public-certificate"; digest=hashlib.sha256(der).hexdigest()
    originals=("<policy><signer signature='aabb'><seinfo value='platform'/></signer></policy>","<policy/>")
    xml,selector=stanza(der,digest,originals)
    node=ET.fromstring(xml)
    need(node.find("seinfo") is None and len(node.findall("package"))==1 and
         node.find("package").get("name")==BACKEND and
         node.find("package/seinfo").get("value")==SEINFO,"package-only mapping")
    need(CLIENT+" " not in selector and "isOwner=true" in selector and "isPrivApp=false" in selector,"owner selector")
    for cert,h,old in [
        (der,"0"*64,originals),
        (der,digest,("<policy>"+xml+"</policy>",)),
        (der,digest,("<policy><signer signature='abcd'><package name='"+BACKEND+"'><seinfo value='other'/></package></signer></policy>",)),
        (der,digest,("<policy><signer signature='abcd'><seinfo value='"+SEINFO+"'/></signer></policy>",)),
        (der,digest,("<bad/>",)),
    ]:
        try:stanza(cert,h,old)
        except ValueError:continue
        raise AssertionError("invalid mapping accepted")
    print("EPDC_CERT_MAPPING_FIXTURES_PASS 1 positive / 5 negative (synthetic DER, no APK signing)")
if __name__=="__main__":self_test()

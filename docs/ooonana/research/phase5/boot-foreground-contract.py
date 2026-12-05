#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
# SPDX-License-Identifier: Apache-2.0
"""Host-only boot/foreground/journal contract, no live trust provider or writes.

Inputs called observed must originate from an independently authenticated,
platform-owned source; this module cannot authenticate Android files or Binder.
"""
from dataclasses import dataclass, replace
import hashlib
import json
import re

def sha(x):return isinstance(x,str) and re.fullmatch("[0-9a-f]{64}",x) is not None
def boot(x):return isinstance(x,str) and re.fullmatch("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",x) and x!="00000000-0000-0000-0000-000000000000"
def atom(x):return isinstance(x,str) and re.fullmatch("[A-Za-z0-9._:/+-]{1,256}",x)
def need(ok,msg):
    if not ok:raise ValueError(msg)
@dataclass(frozen=True)
class BootIdentity:
    boot_id:str
    fingerprint:str
    incremental:str
    generation:str
    policy_artifact:str
    loaded_policy_observation:str
    contexts:str
    system:str
    entry:str
    signer:str
    def valid(self):
        return bool(boot(self.boot_id) and atom(self.fingerprint) and atom(self.incremental) and
                    all(sha(x) for x in (self.generation,self.policy_artifact,self.loaded_policy_observation,
                                          self.contexts,self.system,self.entry,self.signer)))
    def binding(self):
        need(self.valid(),"invalid boot identity")
        return hashlib.sha256(json.dumps(self.__dict__,sort_keys=True,separators=(",",":")).encode()).hexdigest()
@dataclass(frozen=True)
class CurrentObservation:
    identity:BootIdentity
    own_domain:str
    enforcing:bool
    owner_uid:int
    # Must be observed live from trusted platform/own kernel mechanisms.
    # These are host fixture fields, not transport authentication tokens.
    def valid(self):
        return (self.identity.valid() and self.own_domain=="u:r:ooonana_epdc_service:s0"
                and self.enforcing is True and self.owner_uid==0)
@dataclass(frozen=True)
class ForegroundEvidence:
    boot_binding:str
    session:str
    sequence:int
    observed_ms:int
    expires_ms:int
    foreground:str
    def valid(self,identity,now,session,last_sequence):
        return (self.boot_binding==identity.binding() and sha(self.session) and self.session==session
                and type(self.sequence) is int and self.sequence>last_sequence
                and type(now) is int and type(self.observed_ms) is int and type(self.expires_ms) is int
                and 0<=self.observed_ms<=now<self.expires_ms
                and 0<self.expires_ms-self.observed_ms<=2000 and atom(self.foreground))
@dataclass(frozen=True)
class Journal:
    boot_binding:str
    before:tuple
    target:tuple
    def valid(self,current):
        # Exact per-field raw value validation remains Team5 PropertyTransaction.
        return (self.boot_binding==current.binding() and type(self.before) is tuple and type(self.target) is tuple
                and len(self.before)==len(self.target)==11 and all(isinstance(v,str) and len(v)<=32 for v in self.before+self.target))

def forward(current,expected,lease,now,session,last_sequence,owner_live):
    return bool(current and current.valid() and expected.valid() and current.identity==expected and
                owner_live is True and lease and lease.valid(expected,now,session,last_sequence))
def recover(current,expected,journal,observed_values,explicit_restore):
    # No foreground lease, broker session, expiry or forward authorization.
    # No write authority if independently observed current boot is unavailable.
    return bool(current and current.valid() and expected.valid() and current.identity==expected and
                explicit_restore is True and journal and journal.valid(expected) and
                type(observed_values) is tuple and len(observed_values)==11 and
                all(v in (a,b) for v,a,b in zip(observed_values,journal.before,journal.target)))

def self_test():
    h="a"*64
    b=BootIdentity("12345678-1234-1234-1234-123456789abc","readom/pw3","candidate.1",h,h,"b"*64,h,h,h,h)
    o=CurrentObservation(b,"u:r:ooonana_epdc_service:s0",True,0)
    f=ForegroundEvidence(b.binding(),h,2,1000,3000,"org.reader")
    j=Journal(b.binding(),("0",)*11,("1",)*11)
    v=("1",)*11
    need(forward(o,b,f,2000,h,1,True),"live forward")
    need(not forward(o,b,f,3000,h,1,True),"expired forward")
    need(not forward(o,b,f,2000,h,2,True),"replay")
    need(not forward(o,b,f,2000,h,1,False),"revoked forward")
    need(recover(o,b,j,v,True),"recovery after lease expiry or broker loss")
    for obs,expected,journal,values,explicit in [
        (None,b,j,v,True),(replace(o,enforcing=False),b,j,v,True),
        (replace(o,own_domain="u:r:shell:s0"),b,j,v,True),
        (replace(o,owner_uid=10),b,j,v,True),
        (replace(o,identity=replace(b,boot_id="12345678-1234-1234-1234-123456789abd")),b,j,v,True),
        (replace(o,identity=replace(b,loaded_policy_observation="c"*64)),b,j,v,True),
        (replace(o,identity=replace(b,contexts="c"*64)),b,j,v,True),
        (o,b,replace(j,boot_binding="0"*64),v,True),
        (o,b,j,("9",)+v[1:],True),(o,b,j,v,False),
        (o,b,replace(j,before=("0",)),v,True)]:
        need(not recover(obs,expected,journal,values,explicit),"unsafe recovery accepted")
    print("EPDC_BOOT_FOREGROUND_CONTRACT_PASS 2 positive / 14 negative (host model, live trust unavailable)")
if __name__=="__main__":self_test()

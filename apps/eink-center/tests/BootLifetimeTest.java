// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink;
public final class BootLifetimeTest {
    static void check(boolean b){if(!b)throw new AssertionError();}
    static void reject(String s){try{BootEvidence.parse(s);throw new AssertionError("accepted");}catch(IllegalArgumentException expected){}}
    public static void main(String[] args){
        String sha=String.join("",java.util.Collections.nCopies(64,"a")),other=String.join("",java.util.Collections.nCopies(64,"b"));
        String boot="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",domain="u:r:ooonana_epdc_service:s0";
        String receipt=BootEvidence.HEADER+"\n"+boot+"\n"+String.join("\n",java.util.Collections.nCopies(6,sha))+"\nenforcing=1\n";
        BootEvidence e=BootEvidence.parse(receipt);
        CandidateIdentity good=e.verify(true,boot,domain,true,"fp","inc",sha,sha,sha,sha,sha,sha,sha);
        check(good!=null);
        check(e.verify(false,boot,domain,true,"fp","inc",sha,sha,sha,sha,sha,sha,sha)==null);
        check(e.verify(true,"ffffffff-bbbb-cccc-dddd-eeeeeeeeeeee",domain,true,"fp","inc",sha,sha,sha,sha,sha,sha,sha)==null);
        check(e.verify(true,boot,domain,false,"fp","inc",sha,sha,sha,sha,sha,sha,sha)==null);
        check(e.verify(true,boot,domain,true,"fp","inc",sha,sha,sha,sha,sha,sha,other)==null);
        check(e.verify(true,boot,domain,true,"fp","inc",sha,sha,sha,sha,sha,other,sha)==null);
        reject(receipt+"extra");reject(receipt.replace("enforcing=1","enforcing=0"));reject(receipt.replace(sha,"short"));
        OwnerSession owner=new OwnerSession();owner.grant(good,0,true,true,true);
        check(!owner.permits(good,OwnerSession.LEASE_MS+10000,true));owner.revoke();
        // Recovery is authorized by the still-current boot receipt, not a foreground event, broker, or expired lease.
        check(OwnerSession.permitsRecovery(good,good.journalIdentity(),true));
        check(!OwnerSession.permitsRecovery(null,good.journalIdentity(),true));
        ForegroundPlanner p=new ForegroundPlanner();Policy fast=Policy.preset(Policy.Profile.FAST);
        p.enable(true,true);p.observe(0,0,"org.reader.app",fast,true,true);
        check(p.observe(1500,1500,"org.reader.app",fast,true,true).kind==ForegroundPlanner.Kind.APPLY);
        p.acknowledge(true,fast,1501);
        check(p.uncertain().kind==ForegroundPlanner.Kind.RESTORE);p.acknowledge(true,null,1502);
        check(p.observe(2000,2000,"org.launcher.home",null,true,true).kind==ForegroundPlanner.Kind.NONE);
        p.observe(3500,3500,"org.reader.app",fast,true,true);
        p.observe(5000,5000,"org.reader.app",fast,true,true);
        check(p.observe(6502,6502,"org.reader.app",fast,true,true).kind==ForegroundPlanner.Kind.APPLY);
        check(p.uncertain().kind==ForegroundPlanner.Kind.NONE);
        check(p.acknowledge(true,fast,6503).kind==ForegroundPlanner.Kind.RESTORE);
        p.acknowledge(true,null,6504);
        System.out.println("Boot lifetime tests passed: independent boot receipt, expired lease recovery, launcher transition and in-flight focus loss.");
    }
}

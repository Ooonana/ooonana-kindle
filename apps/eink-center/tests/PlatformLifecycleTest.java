// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink;
public final class PlatformLifecycleTest {
    static void check(boolean b){if(!b)throw new AssertionError();}
    public static void main(String[] args){
        SessionFence f=new SessionFence();check(f.challenge()<0);
        long a=f.attach();check(f.accepts(a));check(f.consume(a)&&!f.consume(a));f.revoke();check(!f.accepts(a));
        long b=f.challenge();check(f.accepts(b));f.sleep();check(!f.accepts(b)&&f.challenge()<0);
        f.disconnect();long c=f.attach();check(c!=a&&c!=b&&f.accepts(c));
        f.close();check(!f.accepts(c));
        SessionFence fresh=new SessionFence();check(fresh.challenge()<0);
        String sha=String.join("",java.util.Collections.nCopies(64,"a"));
        String boot="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",nonce="bbbbbbbb-cccc-dddd-eeee-ffffffffffff";
        String domain="u:r:ooonana_epdc_service:s0";
        PlatformEvidence e=new PlatformEvidence(nonce,boot,sha,sha,sha,sha,7,100,true,true);
        check(e.verify(true,nonce,7,101,boot,domain,true,"fp","inc",sha,sha,sha,sha,sha)!=null);
        check(e.verify(false,nonce,7,101,boot,domain,true,"fp","inc",sha,sha,sha,sha,sha)==null);
        check(e.verify(true,nonce,8,101,boot,domain,true,"fp","inc",sha,sha,sha,sha,sha)==null);
        check(e.verify(true,nonce,7,2101,boot,domain,true,"fp","inc",sha,sha,sha,sha,sha)==null);
        check(e.verify(true,nonce,7,101,boot,domain,false,"fp","inc",sha,sha,sha,sha,sha)==null);
        check(e.verify(true,nonce,7,101,boot,"u:r:shell:s0",true,"fp","inc",sha,sha,sha,sha,sha)==null);
        check(e.verify(true,nonce,7,101,boot,domain,true,"fp","inc",sha,sha,"wrong",sha,sha)==null);
        ForegroundPlanner p=new ForegroundPlanner();Policy fast=Policy.preset(Policy.Profile.FAST);
        p.enable(true,true);p.observe(0,0,"org.example.reader",fast,true,true);
        check(p.observe(1500,1500,"org.example.reader",fast,true,true).kind==ForegroundPlanner.Kind.APPLY);
        p.acknowledge(true,fast,1600);
        check(p.observe(1700,1500,"org.example.reader",fast,true,true).kind==ForegroundPlanner.Kind.RESTORE);
        p.acknowledge(true,null,1701);
        System.out.println("Platform lifecycle passed: owner challenge fencing, boot evidence negatives, replayed focus rejection.");
    }
}

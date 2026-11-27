// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink;
public final class AdvancedTest {
    static void check(boolean value){if(!value)throw new AssertionError();}
    public static void main(String[] args){
        check(RecoveryEpoch.classify(false,-1,null,-1,null)==RecoveryEpoch.State.EMPTY);
        check(RecoveryEpoch.classify(true,3,"build",3,"build")==RecoveryEpoch.State.CURRENT);
        check(RecoveryEpoch.classify(true,3,"build",4,"build")==RecoveryEpoch.State.STALE_BOOT);
        check(RecoveryEpoch.classify(true,3,"build",3,"other")==RecoveryEpoch.State.DIFFERENT_BUILD);
        check(!RecoveryEpoch.canRestore(RecoveryEpoch.classify(true,-1,null,3,"build")));
        check(!RecoveryEpoch.canRestore(RecoveryEpoch.State.STALE_BOOT));
        check(RecoveryEpoch.canDiscardWithoutWriting(RecoveryEpoch.State.STALE_BOOT));
        check(!RecoveryEpoch.canDiscardWithoutWriting(RecoveryEpoch.State.CURRENT));
        Policy fast=Policy.preset(Policy.Profile.FAST), quality=Policy.preset(Policy.Profile.QUALITY);
        ForegroundPlanner p=new ForegroundPlanner();
        check(p.observe(0,0,"org.example.reader",fast,true,true).kind==ForegroundPlanner.Kind.NONE);
        p.enable(true,true);
        check(p.observe(100,100,"org.example.reader",fast,true,true).kind==ForegroundPlanner.Kind.NONE);
        check(p.observe(1600,1600,"org.example.reader",fast,true,true).kind==ForegroundPlanner.Kind.APPLY);
        p.acknowledge(true,fast,1700);
        check(p.observe(2000,2000,"org.example.reader",fast,true,true).kind==ForegroundPlanner.Kind.NONE);
        check(p.observe(2100,2100,"org.example.other",quality,true,true).kind==ForegroundPlanner.Kind.NONE);
        check(p.observe(3600,3600,"org.example.other",quality,true,true).kind==ForegroundPlanner.Kind.NONE);
        check(p.observe(5100,5100,"org.example.other",quality,true,true).kind==ForegroundPlanner.Kind.NONE);
        check(p.observe(6700,6700,"org.example.other",quality,true,true).kind==ForegroundPlanner.Kind.RESTORE);
        p.acknowledge(true,null,6800);
        check(p.observe(8400,8400,"org.example.other",quality,true,true).kind==ForegroundPlanner.Kind.NONE);
        check(p.observe(10000,10000,"org.example.other",quality,true,true).kind==ForegroundPlanner.Kind.NONE);
        check(p.observe(11800,11800,"org.example.other",quality,true,true).kind==ForegroundPlanner.Kind.APPLY);
        p.acknowledge(true,quality,11801);
        check(p.observe(12000,9000,"org.example.other",quality,true,true).kind==ForegroundPlanner.Kind.RESTORE);
        p.acknowledge(false,null,12001);
        check(p.observe(13000,13000,"org.example.reader",fast,true,true).kind==ForegroundPlanner.Kind.BLOCKED);
        ForegroundPlanner q=new ForegroundPlanner();q.enable(true,true);q.observe(0,0,"org.example.reader",fast,true,true);
        check(q.observe(1500,1500,"org.example.reader",fast,true,true).kind==ForegroundPlanner.Kind.APPLY);
        check(q.stop().kind==ForegroundPlanner.Kind.BLOCKED);
        check(q.acknowledge(true,fast,1501).kind==ForegroundPlanner.Kind.RESTORE);
        q.acknowledge(true,null,1502);
        check(q.observe(2000,2000,"org.example.reader",fast,true,true).kind==ForegroundPlanner.Kind.NONE);
        ForegroundPlanner watchdog=new ForegroundPlanner();watchdog.enable(true,true);
        watchdog.observe(0,0,"org.example.reader",fast,true,true);
        check(watchdog.observe(1500,1500,"org.example.reader",fast,true,true).kind==ForegroundPlanner.Kind.APPLY);
        watchdog.acknowledge(true,fast,1501);
        check(watchdog.tick(3502).kind==ForegroundPlanner.Kind.RESTORE);
        watchdog.acknowledge(true,null,3503);
        ForegroundPlanner delayed=new ForegroundPlanner();delayed.enable(true,true);
        delayed.observe(0,0,"org.example.reader",fast,true,true);
        check(delayed.observe(5000,5000,"org.example.reader",fast,true,true).kind==ForegroundPlanner.Kind.NONE);
        check(delayed.observe(5001,5001,"org.example.reader",fast,true,true).kind==ForegroundPlanner.Kind.NONE);
        check(delayed.observe(6501,6501,"org.example.reader",fast,true,true).kind==ForegroundPlanner.Kind.APPLY);
        delayed.observe(6502,6502,null,null,false,false);
        check(delayed.acknowledge(true,fast,6503).kind==ForegroundPlanner.Kind.RESTORE);
        RefreshCompletion r=new RefreshCompletion();
        check(!r.enqueue(1,0,false,false));check(r.enqueue(1,0,true,false));check(!r.enqueue(2,1,true,false));
        check(!r.submitted(1,1,2,false));check(r.submitted(1,-1,3,true));
        r.completed(1,1,true,4);check(r.state()==RefreshCompletion.State.SUBMITTED);
        r.completed(1,-1,true,5);check(r.state()==RefreshCompletion.State.COMPLETE);
        check(r.enqueue(2,10,true,false));check(r.submitted(2,1,11,true));r.completed(1,1,true,12);check(r.state()==RefreshCompletion.State.SUBMITTED);
        r.completed(2,1,false,13);check(r.state()==RefreshCompletion.State.FAILED);
        check(r.enqueue(3,20,true,false));r.expire(10020);check(r.state()==RefreshCompletion.State.FAILED);
        check(r.enqueue(4,10021,true,false));r.cancel();check(r.state()==RefreshCompletion.State.FAILED);
        System.out.println("Advanced tests passed: reboot epochs, foreground dwell/fallback/failure, exact refresh marker/timeout.");
    }
}

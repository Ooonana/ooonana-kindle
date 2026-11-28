// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink;
public final class ReadingContinuityTest {
    static void check(boolean b){if(!b)throw new AssertionError();}
    public static void main(String[] args){
        ReadingWatch w=new ReadingWatch();
        check(w.next(0,false,false,-1)==0);
        check(w.accept(1,0,100,100));
        check(w.next(100,false,false,-1)==-1); // no idle/unassigned checks
        check(w.next(100,false,false,1600)==1600);
        long dwell=w.request(1600,w.limit(1600,false,false));
        check(dwell>0&&w.next(1600,false,false,1600)==3600);
        check(w.accept(2,dwell,1601,1601));
        check(w.next(1601,true,false,-1)==29601);
        long held=w.request(29601,w.limit(29601,true,false));
        check(held>dwell&&w.accept(3,held,29602,29602));
        check(w.next(29602,true,false,-1)==57602);
        check(w.next(29602,false,true,-1)==30602);
        long op=w.request(30602,w.limit(30602,false,true));
        check(op>held&&w.next(30602,false,true,-1)==31602);
        check(w.expired(31602)&&!w.accept(4,op,31602,31602));
        ReadingWatch bad=new ReadingWatch();check(bad.accept(1,0,0,0));check(!bad.accept(3,0,1,1));
        ReadingWatch replay=new ReadingWatch();check(replay.accept(1,0,0,0));check(!replay.accept(2,999,1,1));
        ReadingWatch sameMs=new ReadingWatch();check(sameMs.accept(1,0,1,1)&&sameMs.accept(2,0,1,1));
        long ticket=sameMs.request(100,2000);check(ticket>0&&!sameMs.accept(3,ticket,99,100)); // sample predates request
        ReadingWatch late=new ReadingWatch();check(late.accept(1,0,0,0));check(!late.accept(2,0,1,2001));
        ForegroundPlanner p=new ForegroundPlanner();Policy fast=Policy.preset(Policy.Profile.FAST),quality=Policy.preset(Policy.Profile.QUALITY);
        p.enable(true,true);p.observeOrdered(0,0,"org.reader.app",fast,true,true);
        check(p.nextEvaluation()==1500);
        check(p.observeOrdered(1500,1500,"org.reader.app",fast,true,true).kind==ForegroundPlanner.Kind.APPLY);
        check(p.writing());p.acknowledge(true,fast,1501);
        check(p.holding()&&p.nextEvaluation()==-1);
        check(p.observeOrdered(29500,29500,"org.reader.app",fast,true,true).kind==ForegroundPlanner.Kind.NONE);
        check(p.holding()); // valid unchanged reading profile across long gap
        check(p.observeOrdered(29501,29501,"org.launcher.home",null,true,true).kind==ForegroundPlanner.Kind.RESTORE);
        p.acknowledge(true,null,29502);check(!p.holding()&&p.nextEvaluation()==-1);
        p.observeOrdered(31000,31000,"org.reader.app",quality,true,true);
        check(p.nextEvaluation()==34502);
        check(p.observeOrdered(34502,34502,"org.reader.app",quality,true,true).kind==ForegroundPlanner.Kind.APPLY);
        p.acknowledge(true,quality,34503);
        check(p.observeOrdered(35000,35000,"org.other.reader",fast,true,true).kind==ForegroundPlanner.Kind.RESTORE);
        FocusFence f=new FocusFence();f.updateOrdered(1,"org.reader.app",fast);long f1=f.capture(fast,1);
        f.updateOrdered(1,"org.other.reader",fast);check(!f.allows(f1,fast,1)&&f.capture(fast,1)>0);
        System.out.println("Reading continuity passed: ordered samples, active-only checkpoints, missed replies, launcher return and sustained profiles.");
    }
}

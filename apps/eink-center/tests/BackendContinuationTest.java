// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink;

public final class BackendContinuationTest {
    static void check(boolean b){if(!b)throw new AssertionError();}
    interface Action{void run()throws Exception;}
    static void reject(Action a)throws Exception{try{a.run();}catch(Exception e){return;}throw new AssertionError("accepted");}
    static final String SHA="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SIGN="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    static final String BOOT="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    static CandidateIdentity id(String inc,String policy,String domain,String boot,boolean enforcing,boolean provenance){
        return new CandidateIdentity("Readom/pw3/pw3:8.1.0/OC/build:user/dev-keys",inc,policy,SIGN,domain,boot,enforcing,provenance);
    }
    static final class FakeClock implements RollbackBudget.Clock{long t;public long now(){return t;}}
    static final class FakeProps implements PropertyTransaction.Transport{
        final String[] values=new String[Policy.Field.values().length];
        final FakeClock clock=new FakeClock();final RollbackBudget budget=new RollbackBudget(clock);
        boolean rollback,failed;
        FakeProps(){java.util.Arrays.fill(values,"");budget.beginForward();}
        public String read(Policy.Field f){budget.remaining();return values[f.ordinal()];}
        public void write(Policy.Field f,String v){
            budget.remaining();values[f.ordinal()]=v;
            if(!rollback&&!failed){failed=true;clock.t=RollbackBudget.FORWARD_MS;throw new IllegalStateException("forward deadline");}
        }
        public void beginRollback(){budget.beginRecovery();rollback=true;}
    }
    public static void main(String[] args)throws Exception{
        String domain="u:r:ooonana_epdc_service:s0";CandidateIdentity good=id("ooonana.phase5.1",SHA,domain,BOOT,true,true);
        check(good.valid()&&good.matches(good.fingerprint,good.incremental,SHA,SIGN));
        check(!good.matches(good.fingerprint,"other",SHA,SIGN));
        check(!good.matches(good.fingerprint,good.incremental,SIGN,SIGN));
        for(CandidateIdentity bad:new CandidateIdentity[]{id("x",SHA,"u:r:shell:s0",BOOT,true,true),id("x",SHA,domain,BOOT,false,true),id("x",SHA,domain,BOOT,true,false),id("x",SHA,domain,null,true,true)})check(!bad.valid());
        OwnerSession owner=new OwnerSession();
        reject(()->owner.grant(good,0,false,true,true));
        reject(()->owner.grant(good,0,true,true,false));
        owner.grant(good,0,true,false,true);check(owner.permits(good,1,false)&&!owner.permits(good,1,true));
        check(!owner.permits(good,OwnerSession.LEASE_MS,false));
        owner.grant(good,10,true,true,true);check(owner.permits(good,11,true));owner.revoke();
        check(!owner.permits(good,12,false));check(OwnerSession.permitsRecovery(good,good.journalIdentity(),true));
        check(!OwnerSession.permitsRecovery(good,good.journalIdentity(),false));
        CandidateIdentity next=id(good.incremental,SHA,domain,"ffffffff-bbbb-cccc-dddd-eeeeeeeeeeee",true,true);
        check(!OwnerSession.permitsRecovery(next,good.journalIdentity(),true));
        check(CandidateIdentity.classifyJournal(true,1,good.journalIdentity(),1,good)==RecoveryEpoch.State.CURRENT);
        check(CandidateIdentity.classifyJournal(true,1,good.journalIdentity(),2,next)==RecoveryEpoch.State.STALE_BOOT);
        check(CandidateIdentity.classifyJournal(true,1,good.journalIdentity(),2,good)==RecoveryEpoch.State.UNKNOWN);
        check(CandidateIdentity.classifyJournal(true,1,"legacy|hash",2,good)==RecoveryEpoch.State.UNKNOWN);
        check(CandidateIdentity.classifyJournal(true,1,good.journalIdentity(),1,id("other",SHA,domain,BOOT,true,true))==RecoveryEpoch.State.DIFFERENT_BUILD);
        check(CandidateIdentity.classifyJournal(true,1,good.journalIdentity(),1,null)==RecoveryEpoch.State.UNKNOWN);
        FakeClock c=new FakeClock();RollbackBudget b=new RollbackBudget(c);b.beginForward();c.t=20000;reject(()->b.remaining());b.beginRecovery();
        check(b.remaining()==20000&&b.commandAllowance()==250);reject(()->b.beginRecovery());c.t=40000;reject(()->b.remaining());
        FakeProps props=new FakeProps();PropertyTransaction tx=new PropertyTransaction(props);String[] before=tx.snapshot();
        reject(()->tx.apply(Policy.preset(Policy.Profile.FAST),before));
        check(props.rollback&&java.util.Arrays.equals(before,tx.snapshot()));
        Policy fast=Policy.preset(Policy.Profile.FAST);
        java.util.List<String> calls=new java.util.ArrayList<>();
        ForegroundCoordinator f=new ForegroundCoordinator((n,k,p)->calls.add(n+":"+k));
        f.enable(true,true);f.event(0,0,"org.example.reader",fast,true,true,true);
        f.event(1500,1500,"org.example.reader",fast,true,true,true);
        check(calls.equals(java.util.Arrays.asList("1:APPLY")));check(!f.acknowledge(99,true,fast,1501));
        f.revoke();check(f.acknowledge(1,true,fast,1501));check(calls.equals(java.util.Arrays.asList("1:APPLY","2:RESTORE")));
        check(f.acknowledge(2,true,null,1502)&&!f.blocked());
        CompositorRefreshBridge bridge=new CompositorRefreshBridge((g,n)->calls.add(g+":"+n),7);
        check(!bridge.request(1,0,false,true,true,false));
        check(bridge.request(1,0,true,true,true,false));check(!bridge.accepted(6,1,3,1,true));
        check(bridge.accepted(7,1,3,1,true));bridge.finished(6,1,3,true,2);
        check(bridge.state()==RefreshCompletion.State.SUBMITTED);bridge.finished(7,1,3,true,3);check(bridge.state()==RefreshCompletion.State.COMPLETE);
        check(bridge.request(2,4,true,true,true,false));bridge.tick(5,false,true,true);check(bridge.state()==RefreshCompletion.State.FAILED);
        System.out.println("Backend continuation passed: candidate identity, owner lease/revoke, independent rollback budget, foreground ack and compositor generation.");
    }
}

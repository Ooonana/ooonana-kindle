// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink;

import java.util.Arrays;
public final class ExtendedTest {
    interface Action {void run() throws Exception;}
    static void check(boolean ok){if(!ok)throw new AssertionError();}
    static void reject(Action action)throws Exception{try{action.run();}catch(Exception expected){return;}throw new AssertionError("accepted invalid action");}
    static final class Props implements PropertyTransaction.Transport {
        String[] v=new String[Policy.Field.values().length]; Policy.Field fail;
        Props(){Arrays.fill(v,"");}
        public String read(Policy.Field f){return v[f.ordinal()];}
        public void write(Policy.Field f,String value){if(f==fail&&!value.isEmpty())throw new SecurityException("denied");v[f.ordinal()]=value;}
    }
    static final class Light implements BrightnessTransaction.Access, BrightnessTransaction.Journal {
        boolean grant=true,manual=true,save=true; int level=40; String record;
        public boolean allowed(){return grant;} public boolean manual(){return manual;}
        public int read(){return level;} public void write(int v){level=v;}
        public String load(){return record;} public boolean save(String r){if(!save)return false;record=r;return true;} public boolean clear(){record=null;return true;}
    }
    public static void main(String[] args)throws Exception {
        Policy balanced=Policy.preset(Policy.Profile.BALANCED), fast=Policy.preset(Policy.Profile.FAST);
        check(StateCodec.decode(StateCodec.encode(Policy.Profile.BALANCED,balanced)).policy.equals(balanced));
        check(StateCodec.decode(StateCodec.encode(Policy.Profile.CUSTOM,fast)).policy.equals(fast));
        reject(()->StateCodec.encode(Policy.Profile.QUALITY,balanced));reject(()->StateCodec.decode("broken"));reject(()->StateCodec.packageKey("x;id"));
        check(StateCodec.packageKey("org.example.app").equals("org.example.app"));
        Props props=new Props(); PropertyTransaction tx=new PropertyTransaction(props);String[] before=tx.snapshot();
        tx.apply(fast);check(Arrays.equals(tx.snapshot(),PropertyTransaction.desired(fast)));tx.restore(before,PropertyTransaction.desired(fast));check(Arrays.equals(tx.snapshot(),before));
        props.fail=Policy.Field.CONTRAST;reject(()->tx.apply(balanced));check(Arrays.equals(tx.snapshot(),before));
        props.v[0]="true";reject(()->tx.apply(fast));check(props.v[0].equals("true"));
        Props conflict=new Props(); PropertyTransaction ctx=new PropertyTransaction(conflict);
        String[] original=ctx.snapshot(); conflict.v[Policy.Field.CONTRAST.ordinal()]="13";
        reject(()->ctx.apply(fast,original));check(conflict.v[Policy.Field.CONTRAST.ordinal()].equals("13")&&conflict.v[0].isEmpty());
        reject(()->ctx.restore(original,PropertyTransaction.desired(fast)));check(conflict.v[Policy.Field.CONTRAST.ordinal()].equals("13"));
        Light light=new Light();BrightnessTransaction b=new BrightnessTransaction(light,light);
        light.grant=false;reject(()->b.apply(100));check(light.record==null&&light.level==40);
        light.grant=true;light.manual=false;reject(()->b.apply(100));light.manual=true;
        light.save=false;reject(()->b.apply(100));check(light.level==40);light.save=true;
        b.apply(100);check(light.level==100&&b.pending());reject(()->b.apply(110));
        BrightnessTransaction restarted=new BrightnessTransaction(light,light);restarted.restore();check(light.level==40&&!restarted.pending());
        b.apply(100);light.level=70;reject(()->b.restore());check(light.level==70&&b.pending());b.discard();check(!b.pending());
        reject(()->b.apply(0));reject(()->b.apply(256));
        System.out.println("Extended tests: property transaction/rollback, state codec, brightness permission, recovery and conflict passed");
    }
}

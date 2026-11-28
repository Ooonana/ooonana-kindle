// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.platform.epdc.wire;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import static org.ooonana.platform.epdc.wire.BrokerWire.*;

/** Shared typed-field interoperability fixture. Independent expected vectors
 * check exact order and Java types, not just round-trip self-consistency.
 * Not a real Parcel or Binder execution; Android lane must run both endpoints. */
public final class BrokerWireTest {
    static final String NONCE="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    static final Header H=new Header(7,NONCE);
    static final Object CALLBACK=new Object();
    static final class Buffer implements Input<Object>,Output<Object>{
        final List<Object> fields=new ArrayList<>();int pos;
        Buffer(Object...values){fields.addAll(Arrays.asList(values));}
        Object take(){if(pos>=fields.size())throw new IllegalArgumentException("truncated");return fields.get(pos++);}
        public void enforce(String d){check(d.equals(take()));}
        public long readLong(){return (Long)take();}
        public int readInt(){return (Integer)take();}
        public String readString(){return (String)take();}
        public Object readBinder(){return take();}
        public boolean exhausted(){return pos==fields.size();}
        public void token(String d){fields.add(d);}
        public void putLong(long v){fields.add(v);}
        public void putInt(int v){fields.add(v);}
        public void putString(String v){fields.add(v);}
        public void putBinder(Object v){fields.add(v);}
    }
    static void check(boolean b){if(!b)throw new IllegalArgumentException("vector mismatch");}
    static void reject(Runnable r){try{r.run();}catch(RuntimeException expected){return;}throw new AssertionError("accepted invalid vector");}
    static void control(int code,long req,Object cb,Object...expected){
        Buffer b=new Buffer();writeControl(b,new Control<>(code,H,req,cb));check(b.fields.equals(Arrays.asList(expected)));
        Control<Object> c=readControl(new Buffer(expected),code);check(c.code==code&&c.header.matches(7,NONCE)&&c.request==req&&c.callback==cb);
    }
    static void event(Event e,Object...expected){
        Buffer b=new Buffer();writeEvent(b,e);check(b.fields.equals(Arrays.asList(expected)));
        Event decoded=readEvent(new Buffer(expected),e.code);check(decoded.header.matches(7,NONCE)&&decoded.code==e.code&&decoded.sequence==e.sequence&&
            decoded.request==e.request&&decoded.elapsed==e.elapsed&&java.util.Objects.equals(decoded.pkg,e.pkg)&&decoded.awake==e.awake&&decoded.marker==e.marker&&decoded.ok==e.ok);
    }
    public static void main(String[] args){
        // Fixed independent descriptor/opcode and payload vectors.
        String c="org.ooonana.platform.epdc.control.v2",e="org.ooonana.platform.epdc.events.v2";
        check(REGISTER==1&&UNREGISTER==2&&REFRESH==3&&CANCEL==4&&SAMPLE==5&&FOCUS==2&&LOST==3&&ACCEPTED==4&&FINISHED==5);
        control(1,0,CALLBACK,c,7L,NONCE,CALLBACK);control(2,0,null,c,7L,NONCE);
        control(3,9,null,c,7L,NONCE,9L);control(4,9,null,c,7L,NONCE,9L);control(5,12,null,c,7L,NONCE,12L);
        event(Event.focus(H,1,0,100,null,true),e,7L,NONCE,1L,0L,100L,null,1);
        event(Event.focus(H,2,12,101,"org.reader.app",true),e,7L,NONCE,2L,12L,101L,"org.reader.app",1);
        event(Event.focus(H,3,0,101,null,false),e,7L,NONCE,3L,0L,101L,null,0);
        event(Event.lost(H),e,7L,NONCE);
        // Preserve all 32 marker bits; high-bit marker is not invalid.
        event(Event.refresh(4,H,9,0x80000001,true),e,7L,NONCE,9L,0x80000001,1);
        event(Event.refresh(5,H,9,0x80000001,false),e,7L,NONCE,9L,0x80000001,0);
        reject(()->readControl(new Buffer(c,7L,NONCE,0L),5));
        reject(()->readControl(new Buffer(c,7L,NONCE,null),1));
        reject(()->readControl(new Buffer(c,7L,NONCE,1L),2));
        reject(()->readControl(new Buffer(c,7L,NONCE),5));
        reject(()->readControl(new Buffer(c,7L,NONCE),6));
        reject(()->readEvent(new Buffer(e,7L,NONCE,1L,0L,100L,null,2),2));
        reject(()->readEvent(new Buffer(e,7L,NONCE,0L,0L,100L,null,1),2));
        reject(()->readEvent(new Buffer(e,7L,NONCE,1L,0L,100L,"org.reader.app",0),2));
        reject(()->readEvent(new Buffer(e,7L,NONCE,1L,0L,100L,"bad package",1),2));
        reject(()->readEvent(new Buffer(e,7L,NONCE,1L,0,100L,null,1),2));
        reject(()->readEvent(new Buffer(e,7L,NONCE,9L,0,1),4));
        reject(()->readEvent(new Buffer(e,7L,NONCE,9L,-1,1,0),5));
        reject(()->readEvent(new Buffer(e,7L,NONCE),1));
        reject(()->readEvent(new Buffer(e.replace(".v2",".v1"),7L,NONCE),3));
        reject(()->readEvent(new Buffer(e,0L,NONCE),3));
        reject(()->readEvent(new Buffer(e,7L,"not-a-nonce"),3));
        check(!readEvent(new Buffer(e,8L,NONCE),3).header.matches(7,NONCE));
        System.out.println("BROKER_V2_SHARED_INTEROP_PASS 11 positive / 17 negative typed-field vectors (host only)");
    }
}

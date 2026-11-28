// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.platform.epdc.wire;

/** Shared v2 codec for both endpoints. No trust decisions or Android dependencies.
 * Binder caller, boot identity, lease, generation, sequence, deadline and marker
 * correlation must additionally be verified by the owning endpoint. */
public final class BrokerWire {
    public static final String CONTROL="org.ooonana.platform.epdc.control.v2", EVENTS="org.ooonana.platform.epdc.events.v2";
    public static final int MAX_BYTES=1024, REGISTER=1,UNREGISTER=2,REFRESH=3,CANCEL=4,SAMPLE=5;
    public static final int FOCUS=2,LOST=3,ACCEPTED=4,FINISHED=5;
    public interface Input<B> {
        void enforce(String descriptor);
        long readLong(); int readInt(); String readString(); B readBinder();
        boolean exhausted();
    }
    public interface Output<B> {
        void token(String descriptor);
        void putLong(long value); void putInt(int value); void putString(String value); void putBinder(B value);
    }
    public static final class Header {
        public final long epoch; public final String nonce;
        public Header(long epoch,String nonce){
            need(epoch>0&&nonce!=null&&nonce.matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"),"header");
            this.epoch=epoch;this.nonce=nonce;
        }
        public boolean matches(long expectedEpoch,String expectedNonce){return epoch==expectedEpoch&&nonce.equals(expectedNonce);}
    }
    public static final class Control<B> {
        public final int code;public final Header header;public final long request;public final B callback;
        public Control(int code,Header h,long request,B callback){
            need(h!=null&&code>=REGISTER&&code<=SAMPLE,"control");
            need(code==REGISTER?request==0&&callback!=null:callback==null&&(code==UNREGISTER?request==0:request>0),"control payload");
            this.code=code;header=h;this.request=request;this.callback=callback;
        }
    }
    public static final class Event {
        public final int code;public final Header header;
        public final long sequence,request,elapsed;public final String pkg;public final boolean awake,ok;public final int marker;
        private Event(int code,Header h,long seq,long req,long time,String pkg,boolean awake,int marker,boolean ok){
            need(h!=null,"header");
            this.code=code;header=h;sequence=seq;request=req;elapsed=time;this.pkg=pkg;this.awake=awake;this.marker=marker;this.ok=ok;
        }
        public static Event focus(Header h,long seq,long req,long time,String pkg,boolean awake){
            need(seq>0&&req>=0&&time>=0,"focus fields");
            need(pkg==null||(awake&&pkg.length()<=200&&pkg.matches("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+")),"focus package");
            return new Event(FOCUS,h,seq,req,time,pkg,awake,0,false);
        }
        public static Event lost(Header h){return new Event(LOST,h,0,0,0,null,false,0,false);}
        public static Event refresh(int code,Header h,long req,int marker,boolean ok){
            need((code==ACCEPTED||code==FINISHED)&&req>0&&marker!=0,"refresh fields");
            return new Event(code,h,0,req,0,null,false,marker,ok);
        }
    }
    private static void need(boolean ok,String why){if(!ok)throw new IllegalArgumentException(why);}
    private static Header header(Input<?> in,String descriptor){in.enforce(descriptor);return new Header(in.readLong(),in.readString());}
    private static void header(Output<?> out,String descriptor,Header h){out.token(descriptor);out.putLong(h.epoch);out.putString(h.nonce);}
    private static boolean bit(Input<?> in){int b=in.readInt();need(b==0||b==1,"boolean");return b==1;}
    public static <B> void writeControl(Output<B> out,Control<B> c){
        header(out,CONTROL,c.header);
        if(c.code==REGISTER)out.putBinder(c.callback);else if(c.code>=REFRESH)out.putLong(c.request);
    }
    public static <B> Control<B> readControl(Input<B> in,int code){
        need(code>=REGISTER&&code<=SAMPLE,"control opcode");
        Header h=header(in,CONTROL);
        B callback=code==REGISTER?in.readBinder():null;long req=code>=REFRESH?in.readLong():0;
        need(in.exhausted(),"trailing control fields");return new Control<>(code,h,req,callback);
    }
    public static void writeEvent(Output<?> out,Event e){
        header(out,EVENTS,e.header);
        if(e.code==FOCUS){
            out.putLong(e.sequence);out.putLong(e.request);out.putLong(e.elapsed);out.putString(e.pkg);out.putInt(e.awake?1:0);
        }else if(e.code==ACCEPTED||e.code==FINISHED){out.putLong(e.request);out.putInt(e.marker);out.putInt(e.ok?1:0);}
    }
    public static Event readEvent(Input<?> in,int code){
        need(code>=FOCUS&&code<=FINISHED,"event opcode");
        Header h=header(in,EVENTS);Event e;
        if(code==FOCUS)e=Event.focus(h,in.readLong(),in.readLong(),in.readLong(),in.readString(),bit(in));
        else if(code==LOST)e=Event.lost(h);
        else e=Event.refresh(code,h,in.readLong(),in.readInt(),bit(in));
        need(in.exhausted(),"trailing event fields");return e;
    }
    private BrokerWire(){}
}

// SPDX-License-Identifier: Apache-2.0
package org.ooonana.platform.epdc;

import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;

/** Private candidate verifier, not a service or durable storage provider.
 * The independently selected server must persist monotonic CAS state before
 * signing, authenticate its peer and enforce exclusive fencing tokens.
 * A signature alone cannot establish server durability or exclusivity. */
public final class AuthenticatedActuatorAnchor implements DurableActuatorJournal.Anchor {
    public interface Transport { Reply exchange(Request request)throws Exception; }
    public static final class Request {
        public final String op,binding,owner,challenge,expected,next;
        private Request(String op,String b,String owner,String nonce,String old,String next){
            this.op=op;binding=b;this.owner=owner;challenge=nonce;expected=old;this.next=next;
        }
        public byte[] signedBytes(String result){
            requireDigest(result);
            return (String.join("\n","PW3_ANCHOR_REPLY_V1",op,binding,owner,challenge,expected,next,result)+"\n").getBytes(StandardCharsets.US_ASCII);
        }
    }
    public static final class Reply {
        public final String digest;
        private final byte[] signature;
        public Reply(String d,byte[] s){requireDigest(d);if(s==null||s.length==0||s.length>1024)throw new IllegalArgumentException("signature");digest=d;signature=s.clone();}
    }
    private final PublicKey key;
    private final String owner;
    private final Transport transport;
    private final SecureRandom random=new SecureRandom();
    // Called only by trusted integration using a separately reviewed immutable
    // public-key pin and independently issued exclusive ownership token.
    public AuthenticatedActuatorAnchor(PublicKey key,String pin,String owner,Transport transport)throws Exception{
        requireDigest(pin);requireDigest(owner);
        if(!(key instanceof RSAPublicKey)||((RSAPublicKey)key).getModulus().bitLength()<2048||
           !pin.equals(DurableActuatorJournal.digest(key.getEncoded()))||transport==null)throw new SecurityException("anchor pin");
        this.key=key;this.owner=owner;this.transport=transport;
    }
    private static void requireDigest(String d){
        if(d==null||!d.matches("[0-9a-f]{64}")||d.matches("0+"))throw new IllegalArgumentException("anchor field");
    }
    private String exchange(String op,String binding,String old,String next)throws Exception{
        requireDigest(binding);
        byte[] nonce=new byte[32];random.nextBytes(nonce);
        StringBuilder hex=new StringBuilder(64);
        for(byte b:nonce){hex.append(Character.forDigit((b&255)>>>4,16));hex.append(Character.forDigit(b&15,16));}
        Request request=new Request(op,binding,owner,hex.toString(),old,next);
        Reply reply=transport.exchange(request);
        if(reply==null)throw new SecurityException("anchor unavailable");
        Signature verifier=Signature.getInstance("SHA256withRSA");
        verifier.initVerify(key);verifier.update(request.signedBytes(reply.digest));
        if(!verifier.verify(reply.signature))throw new SecurityException("anchor signature");
        return reply.digest;
    }
    public boolean exclusive(String b)throws Exception{return current(b)!=null;}
    public String current(String b)throws Exception{return exchange("READ",b,"-","-");}
    public boolean advance(String b,String old,String next)throws Exception{
        requireDigest(old);requireDigest(next);
        if(old.equals(next))return false;
        if(!next.equals(exchange("CAS",b,old,next)))throw new SecurityException("anchor CAS result");
        return true;
    }
}

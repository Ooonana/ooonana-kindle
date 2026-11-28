// SPDX-License-Identifier: Apache-2.0
package org.ooonana.readerhub;

import java.io.*;
import java.net.URI;
import java.util.*;

public final class Library {
    public static final int MAX = 128, PAGE = 16, MAX_STATE = 524288;
    private final LinkedHashMap<String, Book> books = new LinkedHashMap<>();
    public static final class Book {
        public final String uri, name, mime;
        public final long size, opened;
        public Book(String uri, String name, String mime, long size, long opened) {
            if (!validUri(uri) || !validName(name) || mime == null || !mime.equals(type(name)) || size < -1 || opened < 0)
                throw new IllegalArgumentException("Invalid document");
            this.uri=uri; this.name=name; this.mime=mime; this.size=size; this.opened=opened;
        }
    }
    public static boolean validUri(String value) {
        if (value == null || value.length() > 1024) return false;
        try {
            URI u = new URI(value);
            String a=u.getRawAuthority(), p=u.getRawPath();
            return "content".equals(u.getScheme()) &&
                ("com.android.externalstorage.documents".equals(a) ||
                 "com.android.providers.downloads.documents".equals(a) ||
                 "com.android.providers.media.documents".equals(a)) &&
                p != null && p.startsWith("/document/") && p.length()>10 &&
                p.indexOf('/',10)<0 && u.getRawQuery()==null && u.getRawFragment()==null;
        } catch (Exception e) { return false; }
    }
    public static boolean validName(String n) {
        if(n==null || n.isEmpty() || n.length()>200 || n.equals(".") || n.equals("..")) return false;
        for(int i=0;i<n.length();i++) {
            char c=n.charAt(i);
            if(c=='/' || c==92 || Character.isISOControl(c) || Character.getType(c)==Character.FORMAT) return false;
        }
        return true;
    }
    public static String type(String name) {
        if (!validName(name)) return "";
        String n=name.toLowerCase(Locale.ROOT);
        if(n.endsWith(".epub")) return "application/epub+zip";
        if(n.endsWith(".pdf")) return "application/pdf";
        if(n.endsWith(".txt")) return "text/plain";
        if(n.endsWith(".djvu") || n.endsWith(".djv")) return "image/vnd.djvu";
        if(n.endsWith(".cbz")) return "application/vnd.comicbook+zip";
        if(n.endsWith(".fb2")) return "application/x-fictionbook+xml";
        if(n.endsWith(".mobi")) return "application/x-mobipocket-ebook";
        return "";
    }
    public static boolean sameSelection(String expected,String selected){
        return validUri(selected)&&(expected==null||expected.equals(selected));
    }
    // Provider MIME is a consistency signal, not file-content authentication.
    public static boolean matchesProviderType(String expected,String reported){
        if(expected==null||expected.isEmpty())return false;
        if(reported==null||reported.equals("application/octet-stream"))return true;
        if(expected.equals(reported))return true;
        if(expected.equals("application/x-fictionbook+xml"))return reported.equals("application/x-fb2")||reported.equals("application/fb2");
        if(expected.equals("image/vnd.djvu"))return reported.equals("image/djvu")||reported.equals("image/x-djvu");
        if(expected.equals("application/vnd.comicbook+zip"))return reported.equals("application/x-cbz")||reported.equals("application/zip");
        if(expected.equals("application/epub+zip"))return reported.equals("application/zip");
        return false;
    }
    public static boolean canOpen(Book b, boolean granted, boolean handler) {
        return b!=null && !b.mime.isEmpty() && granted && handler;
    }
    public Library copy() throws IOException {return decode(encode());}
    public int size(){return books.size();}
    public boolean contains(String uri){return books.containsKey(uri);}
    public boolean add(Book b) {
        if(b.mime.isEmpty() || (!contains(b.uri) && size()>=MAX)) return false;
        Book old=books.get(b.uri);
        books.put(b.uri,new Book(b.uri,b.name,b.mime,b.size,old==null?0:old.opened));
        return true;
    }
    public void remove(String uri){books.remove(uri);}
    public void opened(String uri,long when) {
        Book b=books.get(uri);
        if(b!=null && when>0) books.put(uri,new Book(uri,b.name,b.mime,b.size,when));
    }
    public List<Book> list(String query, boolean recent) {
        String q=(query==null?"":query).toLowerCase(Locale.ROOT);
        List<Book> result=new ArrayList<>();
        for(Book b:books.values()) if(b.name.toLowerCase(Locale.ROOT).contains(q)) result.add(b);
        Comparator<Book> byName=Comparator.comparing((Book b)->b.name.toLowerCase(Locale.ROOT)).thenComparing(b->b.uri);
        result.sort(recent?Comparator.comparingLong((Book b)->b.opened).reversed().thenComparing(byName):byName);
        return result;
    }
    public String encode() throws IOException {
        ByteArrayOutputStream bytes=new ByteArrayOutputStream();
        DataOutputStream out=new DataOutputStream(bytes);
        out.writeInt(1); out.writeInt(size());
        for(Book b:books.values()){out.writeUTF(b.uri);out.writeUTF(b.name);out.writeUTF(b.mime);out.writeLong(b.size);out.writeLong(b.opened);}
        out.close();
        String encoded=Base64.getEncoder().encodeToString(bytes.toByteArray());
        if(encoded.length()>MAX_STATE) throw new IOException("State too large");
        return encoded;
    }
    public static Library decode(String state) throws IOException {
        Library l=new Library();
        if(state==null || state.isEmpty()) return l;
        if(state.length()>MAX_STATE) throw new IOException("State too large");
        try(DataInputStream in=new DataInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(state)))) {
            if(in.readInt()!=1) throw new IOException("Version");
            int count=in.readInt();
            if(count<0 || count>MAX) throw new IOException("Count");
            for(int i=0;i<count;i++){
                Book b=new Book(in.readUTF(),in.readUTF(),in.readUTF(),in.readLong(),in.readLong());
                if(l.contains(b.uri) || !l.add(b)) throw new IOException("Duplicate or unsupported");
                l.opened(b.uri,b.opened);
            }
            if(in.read()!=-1) throw new IOException("Trailing bytes");
            return l;
        } catch(IllegalArgumentException e){throw new IOException("Invalid state",e);}
    }
}

// SPDX-License-Identifier: Apache-2.0
package org.ooonana.readerhub;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** Private index. Sync file before atomic replacement; not a power-loss guarantee. */
public final class IndexStore {
    private final File file;
    public IndexStore(File file){this.file=file;}
    public boolean exists(){return file.exists();}
    // An absent index with extant grants may mean incomplete restoration, not a new install.
    public static boolean mayInitialize(boolean legacy,boolean grants){return legacy||!grants;}
    public Library load() throws IOException {
        try(InputStream in=new FileInputStream(file);ByteArrayOutputStream out=new ByteArrayOutputStream()){
            byte[] buf=new byte[4096];int n;
            while((n=in.read(buf))!=-1){
                if(n>Library.MAX_STATE-out.size())throw new IOException("Index too large");
                out.write(buf,0,n);
            }
            if(out.size()==0)throw new IOException("Empty index");
            return Library.decode(new String(out.toByteArray(),StandardCharsets.US_ASCII));
        }
    }
    public void save(Library next) throws IOException {
        byte[] bytes=next.encode().getBytes(StandardCharsets.US_ASCII);
        File temp=File.createTempFile("reader-index-", ".tmp",file.getAbsoluteFile().getParentFile());
        try {
            try(FileOutputStream out=new FileOutputStream(temp)){out.write(bytes);out.getFD().sync();}
            Files.move(temp.toPath(),file.toPath(),StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING);
        } finally {if(temp.exists())temp.delete();}
    }
    public static List<String> orphanReads(Library index,Collection<String> readOnlyGrants){
        List<String> result=new ArrayList<>();
        for(String uri:readOnlyGrants)if(Library.validUri(uri)&&!index.contains(uri))result.add(uri);
        return result;
    }
}

// SPDX-License-Identifier: Apache-2.0
package org.ooonana.platform.epdc;
import android.system.Os;
import android.system.OsConstants;
import java.io.*;
import java.nio.charset.StandardCharsets;

/** Candidate store for one independently protected actuator-owned directory.
 * Never instantiate until publisher/domain/dir identity and exclusive service
 * ownership are reviewed. Atomic rename + file and directory fsync required.
 * Unknown/truncated data is not absence; no log output. */
final class ProtectedActuatorJournal implements SerializedActuator.Journal {
    interface Authority { boolean directoryVerified(File dir); }
    private static final Authority UNAVAILABLE=d->false;
    private final Authority authority=UNAVAILABLE;
    private final File dir,file,tmp;
    ProtectedActuatorJournal(File dir){this.dir=dir;file=new File(dir,"pending");tmp=new File(dir,"pending.new");}
    private void verify()throws IOException{if(!authority.directoryVerified(dir))throw new IOException("journal authority unavailable");}
    private void syncDir()throws Exception{
        FileDescriptor fd=Os.open(dir.getPath(),OsConstants.O_RDONLY|OsConstants.O_DIRECTORY|OsConstants.O_NOFOLLOW,0);
        try{Os.fsync(fd);}finally{Os.close(fd);}
    }
    private void checkStat(android.system.StructStat st)throws IOException{
        if(!OsConstants.S_ISREG(st.st_mode)||st.st_nlink!=1||(st.st_mode&0777)!=0600||st.st_uid!=android.os.Process.myUid()||st.st_size<0||st.st_size>2048)throw new IOException("journal metadata");
    }
    private boolean exists(File f)throws Exception{
        try{android.system.StructStat st=Os.lstat(f.getPath());
            checkStat(st);
            return true;
        }catch(android.system.ErrnoException e){if(e.errno==OsConstants.ENOENT)return false;throw e;}
    }
    public synchronized SerializedActuator.Record read()throws Exception{
        verify();if(exists(tmp))throw new IOException("interrupted journal");
        if(!exists(file))return null;
        FileDescriptor fd=Os.open(file.getPath(),OsConstants.O_RDONLY|OsConstants.O_NOFOLLOW,0);
        try(DataInputStream in=new DataInputStream(new FileInputStream(fd))){
            checkStat(Os.fstat(fd));verify();
            // Earlier opaque-binding records require independent review; never migrate or clear.
            if(in.readInt()!=0x5057334b)throw new IOException("journal schema");
            String b=in.readUTF();long e=in.readLong();String n=in.readUTF();long t=in.readLong();
            SerializedActuator.Record r=new SerializedActuator.Record(b,e,n,t,in.readUTF(),in.readUTF());
            if(in.read()!=-1)throw new IOException("journal trailing");return r;
        }
    }
    public synchronized void persist(SerializedActuator.Record r)throws Exception{
        if(read()!=null)throw new IOException("pending journal");
        FileDescriptor fd=Os.open(tmp.getPath(),OsConstants.O_WRONLY|OsConstants.O_CREAT|OsConstants.O_EXCL|OsConstants.O_NOFOLLOW,0600);
        try(FileOutputStream out=new FileOutputStream(fd);DataOutputStream data=new DataOutputStream(out)){
            data.writeInt(0x5057334b);data.writeUTF(r.binding);data.writeLong(r.epoch);data.writeUTF(r.nonce);data.writeLong(r.transaction);
            data.writeUTF(r.before);data.writeUTF(r.target);data.flush();out.getFD().sync();
        }
        verify();Os.rename(tmp.getPath(),file.getPath());syncDir();
        if(!r.same(read()))throw new IOException("journal readback");
    }
    public synchronized void clear(SerializedActuator.Record r)throws Exception{
        if(!r.same(read()))throw new IOException("journal mismatch");
        verify();Os.unlink(file.getPath());syncDir();
    }
}

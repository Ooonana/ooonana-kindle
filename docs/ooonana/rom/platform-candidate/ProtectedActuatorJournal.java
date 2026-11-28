// SPDX-License-Identifier: Apache-2.0
package org.ooonana.platform.epdc;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructStat;
import java.io.*;
import java.nio.channels.FileLock;

/** Disabled Android storage adapter. A permanent pre-provisioned owner lock and
 * independently authenticated directory/anchor are required. No auto-creation,
 * removal, repair, migration or positive authority. */
final class ProtectedActuatorJournal implements SerializedActuator.Journal {
    interface Authority extends DurableActuatorJournal.Anchor {
        boolean directoryVerified(File dir,FileDescriptor fd)throws Exception;
    }
    private static final Authority UNAVAILABLE=new Authority(){
        public boolean directoryVerified(File d,FileDescriptor f){return false;}
        public boolean exclusive(String b){return false;}
        public String current(String b){return null;}
        public boolean advance(String b,String old,String next){return false;}
    };
    private final Authority authority=UNAVAILABLE;
    private final File dir,file,tmp,lockFile;
    private final DurableActuatorJournal state;
    private FileDescriptor dirFd;
    private FileOutputStream lockStream;
    private FileLock ownerLock;
    ProtectedActuatorJournal(File dir){
        this.dir=dir;file=new File(dir,"state");tmp=new File(dir,"state.new");lockFile=new File(dir,"owner.lock");
        state=new DurableActuatorJournal(new DurableActuatorJournal.Storage(){
            public byte[] read()throws Exception{return readState();}
            public void replace(byte[] data)throws Exception{replaceState(data);}
        },authority);
    }
    private static boolean same(StructStat a,StructStat b){return a.st_dev==b.st_dev&&a.st_ino==b.st_ino;}
    private void checkStat(StructStat st)throws IOException{
        if(!OsConstants.S_ISREG(st.st_mode)||st.st_nlink!=1||(st.st_mode&0777)!=0600||st.st_uid!=android.os.Process.myUid()||st.st_size<0||st.st_size>2048)throw new IOException("journal metadata");
    }
    // Lock is held for the service lifetime; never unlink or replace owner.lock.
    // The provider must also prove global property-writer exclusivity.
    private void verify()throws Exception{
        if(dirFd==null){
            FileDescriptor fd=Os.open(dir.getPath(),OsConstants.O_RDONLY|OsConstants.O_DIRECTORY|OsConstants.O_NOFOLLOW,0);
            FileOutputStream stream=null;
            try{
                if(!authority.directoryVerified(dir,fd))throw new IOException("directory authority unavailable");
                FileDescriptor lock=Os.open(lockFile.getPath(),OsConstants.O_RDWR|OsConstants.O_NOFOLLOW,0);
                stream=new FileOutputStream(lock);
                checkStat(Os.fstat(lock));checkStat(Os.lstat(lockFile.getPath()));
                if(!same(Os.fstat(lock),Os.lstat(lockFile.getPath())))throw new IOException("lock identity");
                FileLock acquired=stream.getChannel().tryLock();
                if(acquired==null)throw new IOException("owner busy");
                dirFd=fd;lockStream=stream;ownerLock=acquired;
            }catch(Exception e){
                try{if(stream!=null)stream.close();}finally{Os.close(fd);}throw e;
            }
        }
        if(!ownerLock.isValid()||!authority.directoryVerified(dir,dirFd)||
           !same(Os.fstat(dirFd),Os.lstat(dir.getPath())))throw new IOException("owner directory changed");
        StructStat locked=Os.fstat(lockStream.getFD()),path=Os.lstat(lockFile.getPath());
        checkStat(locked);checkStat(path);
        if(!same(locked,path))throw new IOException("owner lock changed");
    }
    private boolean exists(File f)throws Exception{
        try{checkStat(Os.lstat(f.getPath()));return true;}
        catch(android.system.ErrnoException e){if(e.errno==OsConstants.ENOENT)return false;throw e;}
    }
    private byte[] readState()throws Exception{
        verify();
        if(exists(tmp)||exists(new File(dir,"pending"))||exists(new File(dir,"pending.new")))
            throw new IOException("interrupted or legacy journal");
        // Never interpret ENOENT as clean. Sync even on a fresh process.
        Os.fsync(dirFd);
        FileDescriptor fd=Os.open(file.getPath(),OsConstants.O_RDONLY|OsConstants.O_NOFOLLOW,0);
        try(FileInputStream in=new FileInputStream(fd)){
            StructStat st=Os.fstat(fd);checkStat(st);checkStat(Os.lstat(file.getPath()));
            if(!same(st,Os.lstat(file.getPath())))throw new IOException("state identity");
            byte[] data=new byte[(int)st.st_size];
            new DataInputStream(in).readFully(data);
            if(in.read()!=-1)throw new IOException("state trailing");
            verify();
            if(!same(st,Os.lstat(file.getPath())))throw new IOException("state replaced");
            return data;
        }
    }
    private void replaceState(byte[] data)throws Exception{
        readState(); // authenticated storage metadata, not independent anchor
        if(data.length==0||data.length>2048)throw new IOException("state size");
        FileDescriptor fd=Os.open(tmp.getPath(),OsConstants.O_WRONLY|OsConstants.O_CREAT|OsConstants.O_EXCL|OsConstants.O_NOFOLLOW,0600);
        try(FileOutputStream out=new FileOutputStream(fd)){out.write(data);out.getFD().sync();checkStat(Os.fstat(fd));}
        verify();Os.rename(tmp.getPath(),file.getPath());Os.fsync(dirFd);verify();
    }
    public synchronized SerializedActuator.Record read(String binding)throws Exception{return state.read(binding);}
    public synchronized SerializedActuator.Clean clean(String binding)throws Exception{return state.clean(binding);}
    public synchronized void persist(SerializedActuator.Record r)throws Exception{state.persist(r);}
    public synchronized void clear(SerializedActuator.Record r)throws Exception{state.clear(r);}
}

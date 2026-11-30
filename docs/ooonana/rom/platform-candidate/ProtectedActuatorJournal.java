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
    // Locked Bionic fcabaf45b7a17a2b67b3a7cc019da4b396966bce:
    // libc/kernel/uapi/asm-arm/asm/fcntl.h (f2f14c3cc2588a76e968c875267806c0c91a39da).
    // ARM32 overrides asm-generic; Oreo libcore has no O_DIRECTORY field.
    private static final int PW3_ARM_O_DIRECTORY=040000;
    // One lifetime reservation for this defining service class, independent
    // of paths. Not a guarantee across classloaders or unrelated native/Java
    // opens. Production additionally needs authenticated sole inode access.
    private static ProtectedActuatorJournal admitted;
    private Owner owner;
    private boolean inhibited;
    private static synchronized void reserve(ProtectedActuatorJournal candidate)throws IOException{
        if(admitted==null)admitted=candidate;
        else if(admitted!=candidate)throw new IOException("journal owner already reserved");
    }
    private static synchronized void requireAdmission(ProtectedActuatorJournal candidate)throws IOException{
        if(admitted!=candidate)throw new IOException("journal admission unavailable");
    }
    private void requireUsable()throws IOException{
        if(inhibited)throw new IOException("journal instance inhibited");
    }
    private static void checkAbi()throws IOException{
        android.system.StructUtsname uts=Os.uname();
        if(uts==null||!"armv7l".equals(uts.machine)||android.os.Process.is64Bit()||
           OsConstants.O_RDONLY!=0||OsConstants.O_NOFOLLOW!=0100000||
           OsConstants.O_CLOEXEC!=02000000)throw new IOException("unsupported directory-open ABI");
    }
    // Oreo public File{Input,Output}Stream(FileDescriptor) BORROW the raw FD.
    // All raw opens use this owner; no fallback and no retry of close (even EINTR).
    private static final class RawFd implements AutoCloseable {
        final FileDescriptor fd;
        private boolean closeAttempted;
        RawFd(ProtectedActuatorJournal candidate,File path,int flags,int mode)throws Exception{
            requireAdmission(candidate);
            candidate.requireUsable();
            checkAbi();
            fd=Os.open(path.getPath(),flags|OsConstants.O_NOFOLLOW|OsConstants.O_CLOEXEC,mode);
        }
        public void close()throws Exception{
            if(closeAttempted)return;
            closeAttempted=true;
            Os.close(fd);
        }
    }
    // Pending acquisition owns every acquired resource until the whole tuple
    // has been validated. TWR closes the borrowed stream/channel first, then
    // raw lock and directory FDs, even if an earlier cleanup throws.
    private static final class PendingOwner implements AutoCloseable {
        RawFd directory,lock;
        FileOutputStream stream;
        FileLock held;
        boolean retained,cleanupAttempted;
        public void close()throws Exception{
            if(retained||cleanupAttempted)return;
            cleanupAttempted=true;
            try(RawFd d=directory;RawFd l=lock;FileOutputStream s=stream){}
        }
    }
    // Immutable validated owner identity and strong lifetime resource tuple.
    private static final class Owner {
        final RawFd directory,lock;
        final FileOutputStream stream;
        final FileLock held;
        final long device,inode;
        Owner(PendingOwner pending,StructStat identity){
            directory=pending.directory;lock=pending.lock;stream=pending.stream;held=pending.held;
            device=identity.st_dev;inode=identity.st_ino;
        }
        boolean matches(StructStat st){return device==st.st_dev&&inode==st.st_ino;}
    }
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
    // NOFOLLOW protects the final component only. The independent authority
    // must verify protected ancestors, directory identity and writer exclusivity.
    private void checkDirectory(FileDescriptor fd)throws Exception{
        StructStat opened=Os.fstat(fd),named=Os.lstat(dir.getPath());
        if(!OsConstants.S_ISDIR(opened.st_mode)||!OsConstants.S_ISDIR(named.st_mode)||
           !same(opened,named))throw new IOException("directory identity");
        if(!authority.directoryVerified(dir,fd))throw new IOException("directory authority unavailable");
    }
    private StructStat checkLock(FileDescriptor fd)throws Exception{
        StructStat locked=Os.fstat(fd),named=Os.lstat(lockFile.getPath());
        checkStat(locked);checkStat(named);
        if(!same(locked,named))throw new IOException("owner lock changed");
        return locked;
    }
    private void checkOwner(Owner o)throws Exception{
        requireAdmission(this);
        if(o.held==null||!o.held.isValid()||o.stream.getFD()!=o.lock.fd)
            throw new IOException("owner lock unavailable");
        checkDirectory(o.directory.fd);
        if(!o.matches(checkLock(o.lock.fd)))throw new IOException("owner identity changed");
    }
    // Lock is held for the service lifetime; never unlink, replace or reopen
    // owner.lock. No automatic release/reacquisition after ownership loss.
    private void verify()throws Exception{
        requireUsable();
        try{
            if(owner==null){
                reserve(this);
                checkAbi();
                try(PendingOwner pending=new PendingOwner()){
                    try{
                        pending.directory=new RawFd(this,dir,OsConstants.O_RDONLY|PW3_ARM_O_DIRECTORY,0);
                        checkDirectory(pending.directory.fd);
                        pending.lock=new RawFd(this,lockFile,OsConstants.O_RDWR,0);
                        StructStat identity=checkLock(pending.lock.fd);
                        pending.stream=new FileOutputStream(pending.lock.fd);
                        pending.held=pending.stream.getChannel().tryLock();
                        Owner validated=new Owner(pending,identity);
                        checkOwner(validated);
                        pending.retained=true;
                        owner=validated;
                    }catch(Exception|Error failure){
                        inhibited=true;
                        throw failure;
                    }
                }
            }else checkOwner(owner);
        }catch(Exception|Error failure){
            // The reservation and any established owner tuple are retained.
            // Even initial failure permanently consumes the reservation.
            inhibited=true;
            throw failure;
        }
    }
    private void checkNotOwner(StructStat st)throws Exception{
        // Closing a second FD of the owner inode could release POSIX locks.
        // This disabled adapter fails stop before cleanup, not a promise of
        // continued kernel exclusion after alias close. Protected ancestors,
        // nonalias namespace and sole process inode access are mandatory.
        try{
            requireAdmission(this);
            if(owner==null||owner.matches(st))throw new IOException("state aliases owner lock");
            StructStat live=Os.fstat(owner.lock.fd);
            checkStat(live);
            if(!owner.matches(live)||!owner.held.isValid()||owner.stream.getFD()!=owner.lock.fd)
                throw new IOException("owner identity unavailable");
        }catch(Exception|Error failure){
            inhibited=true;
            throw failure;
        }
    }
    // Check the opened FD before any pathname lookup or borrowed stream.
    // Caller must latch all failures inside the raw resource scope.
    private StructStat checkOpened(RawFd raw,File path)throws Exception{
        StructStat opened=Os.fstat(raw.fd);
        checkNotOwner(opened);checkStat(opened);
        StructStat named=Os.lstat(path.getPath());
        checkNotOwner(named);checkStat(named);
        if(!same(opened,named))throw new IOException("state identity");
        return opened;
    }
    private boolean exists(File f)throws Exception{
        StructStat named;
        try{named=Os.lstat(f.getPath());}
        catch(android.system.ErrnoException e){if(e.errno==OsConstants.ENOENT)return false;throw e;}
        checkNotOwner(named);checkStat(named);
        return true;
    }
    private byte[] readState()throws Exception{
        try{
            verify();
            if(exists(tmp)||exists(new File(dir,"pending"))||exists(new File(dir,"pending.new")))
                throw new IOException("interrupted or legacy journal");
            // Never interpret ENOENT as clean. Sync even on a fresh process.
            Os.fsync(owner.directory.fd);
            StructStat before=Os.lstat(file.getPath());
            checkNotOwner(before);checkStat(before);
            try(RawFd raw=new RawFd(this,file,OsConstants.O_RDONLY,0)){
                try{
                    StructStat st=checkOpened(raw,file);
                    if(!same(st,before))throw new IOException("state identity");
                    try(FileInputStream in=new FileInputStream(raw.fd)){
                        byte[] data=new byte[(int)st.st_size];
                        new DataInputStream(in).readFully(data);
                        if(in.read()!=-1)throw new IOException("state trailing");
                        verify();
                        StructStat after=checkOpened(raw,file);
                        if(!same(st,after))throw new IOException("state replaced");
                        return data; // both closes must succeed before return
                    }
                }catch(Exception|Error failure){
                    inhibited=true;
                    throw failure;
                }
            }
        }catch(Exception|Error failure){
            // Also covers pre-open, raw-open and raw-close errors.
            inhibited=true;
            throw failure;
        }
    }
    private void replaceState(byte[] data)throws Exception{
        try{
            readState(); // authenticated storage metadata, not independent anchor
            if(data.length==0||data.length>2048)throw new IOException("state size");
            StructStat prepared;
            try(RawFd raw=new RawFd(this,tmp,OsConstants.O_WRONLY|OsConstants.O_CREAT|OsConstants.O_EXCL,0600)){
                try{
                    StructStat created=checkOpened(raw,tmp);
                    try(FileOutputStream out=new FileOutputStream(raw.fd)){
                        out.write(data);out.getFD().sync();
                        prepared=checkOpened(raw,tmp);
                        if(!same(created,prepared)||prepared.st_size!=data.length)
                            throw new IOException("temporary state identity");
                    }
                }catch(Exception|Error failure){
                    inhibited=true;
                    throw failure;
                }
            } // close failure prevents rename, readback and anchor advance
            verify();
            StructStat named=Os.lstat(tmp.getPath());
            checkNotOwner(named);checkStat(named);
            if(!same(prepared,named)||named.st_size!=data.length)throw new IOException("temporary state replaced");
            Os.rename(tmp.getPath(),file.getPath());Os.fsync(owner.directory.fd);verify();
        }catch(Exception|Error failure){
            inhibited=true;
            throw failure;
        }
    }
    // Anchor/readback failures also inhibit the instance. A post-CAS failure
    // is not a rollback claim. No later call may attempt another transition.
    public synchronized SerializedActuator.Record read(String binding)throws Exception{
        requireUsable();
        try{return state.read(binding);}
        catch(Exception|Error failure){inhibited=true;throw failure;}
    }
    public synchronized SerializedActuator.Clean clean(String binding)throws Exception{
        requireUsable();
        try{return state.clean(binding);}
        catch(Exception|Error failure){inhibited=true;throw failure;}
    }
    public synchronized void persist(SerializedActuator.Record r)throws Exception{
        requireUsable();
        try{state.persist(r);}
        catch(Exception|Error failure){inhibited=true;throw failure;}
    }
    public synchronized void clear(SerializedActuator.Record r)throws Exception{
        requireUsable();
        try{state.clear(r);}
        catch(Exception|Error failure){inhibited=true;throw failure;}
    }
}

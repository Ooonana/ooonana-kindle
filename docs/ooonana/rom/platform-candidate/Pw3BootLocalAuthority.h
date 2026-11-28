// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <sys/file.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <cerrno>
#include <cstdio>
#include <cstdint>
#include <string>
#include <vector>

namespace pw3boot {
// Candidate init-owned, same-boot authority. No socket, service, grant,
// restart constructor from disk, or property writer. The trusted PID1
// commissioning source and actual mutation integration remain unavailable.
using Bytes = std::vector<uint8_t>;
inline bool reserved_property(const std::string& name) {
    return name.compare(0, 15, "debug.pw3.epdc.") == 0;
}
// Order is pinned to Team5 Policy.Field. Do not use HAL defaults.
static constexpr const char* kPolicyNames[]={
    "debug.pw3.epdc.fast","debug.pw3.epdc.a2","debug.pw3.epdc.dither",
    "debug.pw3.epdc.direct_percent","debug.pw3.epdc.page_percent","debug.pw3.epdc.move_percent",
    "debug.pw3.epdc.clean","debug.pw3.epdc.contrast","debug.pw3.epdc.exact",
    "debug.pw3.epdc.full_every","debug.pw3.epdc.settle_ms"
};
inline bool hex(char c) { return (c>='0'&&c<='9')||(c>='a'&&c<='f'); }
inline bool digest(const std::string& s) {
    if(s.size()!=64||s.find_first_not_of('0')==std::string::npos)return false;
    for(char c:s)if(!hex(c))return false;
    return true;
}
inline bool uuid(const std::string& s) {
    if(s.size()!=36)return false;
    for(size_t i=0;i<s.size();++i){
        if(i==8||i==13||i==18||i==23){if(s[i]!='-')return false;}
        else if(!hex(s[i]))return false;
    }
    return true;
}
inline bool policy_vector(const std::string& s,bool target) {
    static const unsigned lo[]={0,0,0,0,1,0,0,0,0,0,50};
    static const unsigned hi[]={1,1,1,101,100,101,1,1000,1,255,5000};
    if(s.size()>256)return false;
    size_t pos=0;
    for(unsigned i=0;i<11;++i){
        size_t end=s.find(',',pos);
        if((i==10)!=(end==std::string::npos))return false;
        std::string v=s.substr(pos,end==std::string::npos?end:end-pos);
        if(v.empty()){if(target)return false;}
        else if(i==8){if(v!="gl16"&&v!="gc16")return false;}
        else{
            if(v.size()>4||(v.size()>1&&v[0]=='0'))return false;
            unsigned n=0;
            for(char ch:v){if(ch<'0'||ch>'9')return false;n=n*10+unsigned(ch-'0');}
            if(n<lo[i]||n>hi[i])return false;
        }
        pos=end==std::string::npos?s.size():end+1;
    }
    return true;
}
// The actual bionic callback and host fixture use the same collector.
struct Observation {
    const char* expected;
    unsigned calls=0;
    bool valid=false;
    std::string value;
    explicit Observation(const char* name):expected(name){}
    static void receive(void* cookie,const char* name,const char* value,uint32_t){
        auto* o=static_cast<Observation*>(cookie);
        ++o->calls;
        if(o->calls!=1||!name||!value||o->expected!=std::string(name))return;
        o->value=value;
        o->valid=o->value.size()<=4&&o->value.find(',')==std::string::npos;
    }
};
template<class Reader> bool read_snapshot(Reader reader,std::string* out){
    if(!out)return false;
    std::string raw;
    for(const char* name:kPolicyNames){
        Observation o(name);
        if(!reader(name,&Observation::receive,&o)||o.calls!=1||!o.valid)return false;
        if(!raw.empty()||name!=kPolicyNames[0])raw+=",";
        raw+=o.value;
    }
    if(!policy_vector(raw,false))return false;
    *out=raw;return true;
}
class Cursor {
    const Bytes& b; size_t p=0;
public:
    explicit Cursor(const Bytes& bytes):b(bytes){}
    bool number(unsigned count,uint64_t* out){
        if(count>b.size()-p)return false;
        *out=0;while(count--)*out=(*out<<8)|b[p++];return true;
    }
    bool ascii(std::string* out){
        uint64_t n;if(!number(2,&n)||n>b.size()-p)return false;
        out->clear();while(n--){uint8_t c=b[p++];if(c<32||c>126)return false;out->push_back(char(c));}return true;
    }
    bool end()const{return p==b.size();}
};
struct State {
    std::string binding,baseline,commission,nonce,before,target;
    uint64_t sequence=0,phase=0,epoch=0,transaction=0;
};
constexpr uint64_t kMaxSequence=UINT64_C(0x7fffffffffffffff);
inline bool decode(const Bytes& bytes,State* s){
    if(bytes.empty()||bytes.size()>2048)return false;
    Cursor c(bytes);State v;uint64_t magic;
    if(!c.number(4,&magic)||magic!=0x5057334d||!c.ascii(&v.binding)||!digest(v.binding)||
       !c.ascii(&v.baseline)||!policy_vector(v.baseline,false)||!c.ascii(&v.commission)||!digest(v.commission)||
       !c.number(8,&v.sequence)||v.sequence>kMaxSequence||!c.number(1,&v.phase))return false;
    if(v.phase==0){if(v.sequence!=0)return false;}
    else{
        if((v.phase!=1&&v.phase!=2)||v.sequence==0||v.sequence%2!=v.phase%2||
           !c.number(8,&v.epoch)||v.epoch==0||v.epoch>kMaxSequence||
           !c.ascii(&v.nonce)||!uuid(v.nonce)||!c.number(8,&v.transaction)||v.transaction==0||
           v.transaction>kMaxSequence||!c.ascii(&v.before)||v.before!=v.baseline||
           !c.ascii(&v.target)||!policy_vector(v.target,true))return false;
    }
    if(!c.end())return false;
    *s=v;return true;
}
inline bool allowed(const State& a,const State& b){
    if(a.binding!=b.binding||a.commission!=b.commission||a.baseline!=b.baseline||
       a.sequence>=kMaxSequence||b.sequence!=a.sequence+1)return false;
    if(a.phase==0||a.phase==2)return b.phase==1&&b.sequence<kMaxSequence;
    return a.phase==1&&b.phase==2&&a.epoch==b.epoch&&a.transaction==b.transaction&&
        a.nonce==b.nonce&&a.before==b.before&&a.target==b.target;
}
inline bool same_inode(const struct stat& a,const struct stat& b){return a.st_dev==b.st_dev&&a.st_ino==b.st_ino;}
class Fd {
    int fd_;
public:
    explicit Fd(int fd=-1):fd_(fd){}
    ~Fd(){if(fd_>=0)close(fd_);}
    Fd(const Fd&)=delete;Fd& operator=(const Fd&)=delete;
    int get()const{return fd_;}
};
// Directory FD must be obtained from a separately authenticated, protected
// ancestry. The permanent lock is preprovisioned; it is never created/unlinked
// here. Native store is a sole-owner alternative, NOT a second Java writer.
enum class Stage { BeforeTemp, PartialWrite, FileSynced, Renamed, DirectorySynced, Readback };
class Store {
    Fd dir_,lock_;uid_t uid_;
    // Host-only fault hook; no production caller selected.
    bool (*stop_)(Stage);
    bool stop(Stage stage)const{return stop_&&stop_(stage);}
    bool metadata(const struct stat& s,bool directory)const{
        if(s.st_uid!=uid_||(s.st_mode&07777)!=(directory?0700:0600))return false;
        return directory?S_ISDIR(s.st_mode):(S_ISREG(s.st_mode)&&s.st_nlink==1&&s.st_size>=0&&s.st_size<=2048);
    }
    bool exact_file(int fd,const char* name,struct stat* st)const{
        struct stat path;
        return fd>=0&&fstat(fd,st)==0&&metadata(*st,false)&&
            fstatat(dir_.get(),name,&path,AT_SYMLINK_NOFOLLOW)==0&&metadata(path,false)&&same_inode(*st,path);
    }
    bool absent(const char* name)const{
        struct stat st;return fstatat(dir_.get(),name,&st,AT_SYMLINK_NOFOLLOW)<0&&errno==ENOENT;
    }
    bool held_=false;
public:
    Store(int verified_dir,uid_t owner,bool (*fault)(Stage)=nullptr):dir_(fcntl(verified_dir,F_DUPFD_CLOEXEC,0)),
        lock_(openat(dir_.get(),"owner.lock",O_RDWR|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK)),uid_(owner),stop_(fault){
        struct stat st,ds;
        held_=dir_.get()>=0&&fstat(dir_.get(),&ds)==0&&metadata(ds,true)&&
            exact_file(lock_.get(),"owner.lock",&st)&&flock(lock_.get(),LOCK_EX|LOCK_NB)==0;
    }
    bool owns()const{
        struct stat st,ds;
        return held_&&fstat(dir_.get(),&ds)==0&&metadata(ds,true)&&exact_file(lock_.get(),"owner.lock",&st);
    }
    bool no_interruption()const{
        return owns()&&absent("state.new")&&absent("pending")&&absent("pending.new");
    }
    bool empty()const{return no_interruption()&&absent("state");}
    bool read(Bytes* out)const{
        if(!no_interruption()||fsync(dir_.get())!=0)return false;
        Fd fd(openat(dir_.get(),"state",O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK));
        struct stat st,after;
        if(!exact_file(fd.get(),"state",&st)||st.st_size<=0||fsync(fd.get())!=0)return false;
        Bytes b(size_t(st.st_size));size_t pos=0;
        while(pos<b.size()){
            ssize_t n=::read(fd.get(),b.data()+pos,b.size()-pos);
            if(n<0&&errno==EINTR)continue;
            if(n<=0)return false;
            pos+=size_t(n);
        }
        uint8_t extra;ssize_t n;
        do{n=::read(fd.get(),&extra,1);}while(n<0&&errno==EINTR);
        if(n!=0||!exact_file(fd.get(),"state",&after)||!same_inode(st,after)||after.st_size!=st.st_size||!no_interruption())return false;
        *out=b;return true;
    }
    bool replace(const Bytes& expected,const Bytes& next){
        Bytes old;
        if(next.empty()||next.size()>2048||
           (expected.empty()?!empty():(!read(&old)||old!=expected)))return false;
        if(stop(Stage::BeforeTemp))return false;
        Fd tmp(openat(dir_.get(),"state.new",O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK,0600));
        struct stat st;
        if(!exact_file(tmp.get(),"state.new",&st))return false;
        size_t pos=0;
        while(pos<next.size()){
            size_t count=pos==0?1:next.size()-pos;
            ssize_t n=write(tmp.get(),next.data()+pos,count);
            if(n<0&&errno==EINTR)continue;
            if(n<=0)return false;
            pos+=size_t(n);
            if(pos==1&&stop(Stage::PartialWrite))return false;
        }
        if(fsync(tmp.get())!=0||stop(Stage::FileSynced)||!owns()||!exact_file(tmp.get(),"state.new",&st)||
           st.st_size!=static_cast<off_t>(next.size())||renameat(dir_.get(),"state.new",dir_.get(),"state")!=0||
           stop(Stage::Renamed)||fsync(dir_.get())!=0||stop(Stage::DirectorySynced))return false;
        Bytes check;return read(&check)&&check==next&&!stop(Stage::Readback);
    }
};
// Trusted implementation must obtain these observations internally, not from
// broker arguments. No production implementation of Evidence is selected.
struct Measurement {
    std::string boot,system,entry,generation,loaded_policy,contexts,owner;
    bool full_read=false,protected_mapping=false,enforcing=false,continuous=false;
    bool valid()const{
        return uuid(boot)&&boot!="00000000-0000-0000-0000-000000000000"&&digest(system)&&
            digest(entry)&&digest(generation)&&digest(loaded_policy)&&digest(contexts)&&digest(owner)&&
            full_read&&protected_mapping&&enforcing&&continuous;
    }
    bool same(const Measurement& m)const{
        return valid()&&m.valid()&&boot==m.boot&&system==m.system&&entry==m.entry&&generation==m.generation&&
            loaded_policy==m.loaded_policy&&contexts==m.contexts&&owner==m.owner;
    }
};
struct Evidence {
    virtual ~Evidence()=default;
    // Independent issuer must bind this exact measurement, baseline, binding
    // and commission receipt, prior recovery and legacy exclusion.
    virtual bool commission_approved(const State& initial,const Measurement& measurement)=0;
    virtual bool measure(Measurement* out)=0;
    virtual bool current(const State& state)=0;
    virtual bool snapshot(std::string* values)=0; // all 11 present/readable raw values
};
// One latch per continuously trusted PID1 lifetime. No recreation from disk.
// Instantiation itself does not prove PID1 identity; integration must establish it.
class Lifetime {
    bool claimed_=false,dead_=false;
    friend class Authority;
public:
    Lifetime()=default;
    Lifetime(const Lifetime&)=delete;Lifetime& operator=(const Lifetime&)=delete;
};
// Init main-loop serialized only. The RAM copy is the independent same-boot
// reference; disk is never used to reconstruct it. Authority loss is irreversible.
class Authority {
    Store& store_;Evidence& evidence_;Lifetime& lifetime_;
    bool started_=false;
    Bytes bytes_;State state_;Measurement measurement_;
    bool fail(){lifetime_.dead_=true;return false;}
    bool measured(const State& s){
        Measurement now;
        return evidence_.measure(&now)&&measurement_.same(now)&&evidence_.current(s);
    }
    bool baseline(const State& s){
        std::string a,b;return evidence_.snapshot(&a)&&evidence_.snapshot(&b)&&a==s.baseline&&b==s.baseline;
    }
public:
    Authority(Store& store,Evidence& evidence,Lifetime& lifetime):store_(store),evidence_(evidence),lifetime_(lifetime){
        if(lifetime_.claimed_)lifetime_.dead_=true;
        lifetime_.claimed_=true;
    }
    ~Authority(){inhibit();}
    Authority(const Authority&)=delete;Authority& operator=(const Authority&)=delete;
    void inhibit(){lifetime_.dead_=true;}
    bool commission(const Bytes& initial){
        if(started_||lifetime_.dead_)return fail();
        started_=true;State s;
        if(!decode(initial,&s)||s.phase!=0||!store_.empty()||!evidence_.measure(&measurement_)||
           !measurement_.valid()||!evidence_.commission_approved(s,measurement_)||
           !measured(s)||!baseline(s)||!measured(s)||
           !store_.replace({},initial)||!measured(s)||!baseline(s)||!measured(s))return fail();
        state_=s;bytes_=initial;return true;
    }
    bool current(Bytes* out){
        Bytes disk;
        if(!out||!started_||lifetime_.dead_||!measured(state_)||!store_.read(&disk)||disk!=bytes_||
           (state_.phase!=1&&!baseline(state_))||!measured(state_))return fail();
        *out=bytes_;return true;
    }
    bool advance(const Bytes& expected,const Bytes& proposed){
        Bytes old;State next;
        if(!current(&old)||old!=expected||!decode(proposed,&next)||!allowed(state_,next)||
           !baseline(state_)||!measured(state_)||!store_.replace(old,proposed)||
           !measured(next)||(next.phase==2&&!baseline(next))||!measured(next))return fail();
        state_=next;bytes_=proposed;
        return true;
    }
};
} // namespace pw3boot

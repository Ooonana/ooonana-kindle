// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "SurfaceFlinger.h"
#include "MessageQueue.h"
#include "DisplayHardware/HWComposer_hwc1.h"
#include <binder/Binder.h>
#include <binder/IPCThreadState.h>
#include <binder/Parcel.h>
#include <utils/String16.h>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <time.h>

namespace android {
/** Private capability only, never registered in ServiceManager. All wire
 * commands here are internal, NOT the canonical public broker v2 protocol.
 * The owner-thread task calls the exact live HWC1 instance. Binder thread
 * never accesses HWC. A timed-out task may not later submit or report success.
 * This source candidate cannot authorize a peer or publish a capability. */
class Pw3HwcEndpoint final : public BBinder {
    struct Session {
        const uid_t uid;
        const uint64_t epoch,deadline;
        const String16 nonce;
        std::atomic<bool> lost{false},busy{false};
        // Only the SF owner thread accesses admitted, request.
        bool admitted=false;
        uint64_t request=0;
        Session(uid_t u,uint64_t e,uint64_t d,const String16& n):uid(u),epoch(e),deadline(d),nonce(n){}
    };
    struct Result {
        std::mutex lock;
        std::condition_variable cv;
        bool done=false;
        int result=-EACCES;
        uint32_t marker=0;
    };
    wp<SurfaceFlinger> flinger_;
    const std::shared_ptr<Session> session_;
    static uint64_t now(){
        timespec t{};if(clock_gettime(CLOCK_BOOTTIME,&t)||t.tv_sec<0||t.tv_nsec<0||t.tv_nsec>=1000000000)return 0;
        uint64_t s=uint64_t(t.tv_sec);return s>(UINT64_MAX-999)/1000?0:s*1000+uint64_t(t.tv_nsec)/1000000;
    }
    // Must independently verify boot/session, capability registration and
    // dedicated peer UID/domain; one-way PID or claimed UID is not authority.
    static bool registered(const Session& s,uid_t uid){(void)s;(void)uid;return false;}
    static bool permits(const Session& s){
        uint64_t t=now();
        return !s.lost.load()&&t&&t<s.deadline&&registered(s,s.uid);
    }
    class Work final : public MessageBase {
        wp<SurfaceFlinger> flinger;
        std::shared_ptr<Session> session;
        std::shared_ptr<Result> result;
        uint32_t code;
        uint64_t id;
    public:
        Work(const wp<SurfaceFlinger>& f,std::shared_ptr<Session> s,std::shared_ptr<Result> r,uint32_t c,uint64_t i)
          :flinger(f),session(s),result(r),code(c),id(i){}
        bool handler() override {
            int rc=-EACCES;uint32_t marker=0;
            sp<SurfaceFlinger> sf=flinger.promote();
            if(sf!=nullptr){
                auto* transport=sf->pw3Hwc1Transport(); // owner thread only
                if(transport){
                    if(code==4||!permits(*session)){
                        transport->invalidateEpoch(session->epoch);
                        if(session->request)transport->cancel(session->epoch,session->request);
                        if(code==4)rc=0;
                    }else{
                        if(!session->admitted)session->admitted=transport->admit(session->epoch,session->deadline);
                        if(session->admitted&&permits(*session)){
                            if(code==1){rc=transport->refresh(session->epoch,id);if(rc==0)session->request=id;}
                            else if(code==2&&id==session->request)rc=transport->status(session->epoch,id,&marker);
                            else if(code==3&&id==session->request){transport->cancel(session->epoch,id);rc=0;}
                        }
                        if(!permits(*session)){
                            transport->invalidateEpoch(session->epoch);
                            if(session->request)transport->cancel(session->epoch,session->request);
                            rc=-EACCES;marker=0;
                        }
                    }
                }
            }
            if(result){
                std::lock_guard<std::mutex> hold(result->lock);
                result->result=rc;result->marker=marker;result->done=true;result->cv.notify_one();
            }
            session->busy.store(false);
            return true;
        }
    };
    Pw3HwcEndpoint(const sp<SurfaceFlinger>& sf,uid_t u,uint64_t e,uint64_t d,const String16& n)
        :flinger_(sf),session_(std::make_shared<Session>(u,e,d,n)){}
    void revoke(){
        if(session_->lost.exchange(true))return; // before any handler work
        sp<SurfaceFlinger> sf=flinger_.promote();
        if(sf!=nullptr)sf->postMessageAsync(new Work(flinger_,session_,nullptr,4,0));
    }
public:
    // Protected platform registration would use this factory. No registration
    // authority is selected, so even a valid-looking request returns null.
    static sp<Pw3HwcEndpoint> create(const sp<SurfaceFlinger>& sf,uid_t uid,uint64_t e,uint64_t until,const String16& n){
        if(sf==nullptr||!e||n.size()!=36||!now()||until<=now())return nullptr;
        sp<Pw3HwcEndpoint> p=new Pw3HwcEndpoint(sf,uid,e,until,n);
        return permits(*p->session_)?p:nullptr;
    }
    void invalidate(){revoke();}
protected:
    status_t onTransact(uint32_t code,const Parcel& data,Parcel* reply,uint32_t flags=0) override {
        uid_t uid=IPCThreadState::self()->getCallingUid();
        if(uid!=session_->uid||!registered(*session_,uid))return PERMISSION_DENIED;
        int64_t epoch=0,id=0;String16 nonce;
        if(flags!=0||!reply||code<1||code>3||data.dataSize()>1024||
           !data.enforceInterface(String16("org.ooonana.platform.epdc.internal.hwc.v2"))||
           data.readInt64(&epoch)!=NO_ERROR||data.readString16(&nonce)!=NO_ERROR||
           data.readInt64(&id)!=NO_ERROR||data.dataAvail()!=0||
           epoch<=0||uint64_t(epoch)!=session_->epoch||nonce!=session_->nonce||id<=0){
            revoke();return BAD_VALUE;
        }
        if(!permits(*session_)||session_->busy.exchange(true)){revoke();return PERMISSION_DENIED;}
        sp<SurfaceFlinger> sf=flinger_.promote();auto result=std::make_shared<Result>();
        if(sf==nullptr||sf->postMessageAsync(new Work(flinger_,session_,result,code,uint64_t(id)))!=NO_ERROR){
            session_->busy.store(false);revoke();return DEAD_OBJECT;
        }
        std::unique_lock<std::mutex> hold(result->lock);
        if(!result->cv.wait_for(hold,std::chrono::milliseconds(500),[&]{return result->done;})||!permits(*session_)){
            hold.unlock();revoke();return TIMED_OUT;
        }
        status_t rc=reply->writeInt32(result->result);if(rc!=NO_ERROR)return rc;
        return reply->writeInt32(static_cast<int32_t>(result->marker));
    }
};
}

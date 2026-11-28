// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <hardware/hwcomposer.h>
#include <dlfcn.h>
#include <stdint.h>
#include <errno.h>
#include <time.h>
#include <pthread.h>
#include <atomic>
#include <cstring>
namespace ooonana {
/** Candidate member owned by existing HWComposer_hwc1, constructed and called
 * on SurfaceFlinger owner thread. Resolve from *already loaded* module only.
 * No alternate device, service publication or driver wait. */
class Hwc1Transport {
    using Request=int(*)(hwc_composer_device_1_t*,uint64_t,uint64_t);
    using Status=int(*)(hwc_composer_device_1_t*,uint64_t,uint64_t,uint32_t*);
    using Cancel=void(*)(hwc_composer_device_1_t*,uint64_t,uint64_t);
    hwc_composer_device_1_t* live_=nullptr;
    Request request_=nullptr; Status status_=nullptr; Cancel cancel_=nullptr;
    pthread_t owner_{};
    uint64_t epoch_=0,id_=0,deadline_=0,last_=0;
    std::atomic<bool> fenced_{true};
    bool owner()const{return live_&&pthread_equal(owner_,pthread_self());}
    static uint64_t now(){
        timespec t{};if(clock_gettime(CLOCK_BOOTTIME,&t)||t.tv_sec<0||t.tv_nsec<0||t.tv_nsec>=1000000000)return 0;
        uint64_t s=uint64_t(t.tv_sec);return s>(UINT64_MAX-999)/1000?0:s*1000+uint64_t(t.tv_nsec)/1000000;
    }
    // Independently authenticated native capability provider NOT installed.
    static bool authorized(uint64_t epoch){(void)epoch;return false;}
    bool permits(uint64_t ep){
        uint64_t t=now();
        if(!owner()||fenced_.load()||!authorized(ep)||ep!=epoch_||!t||t<last_||t>=deadline_){fenced_.store(true);return false;}
        last_=t;return true;
    }
public:
    bool attach(hwc_composer_device_1_t* api){
        if(live_||!api||api->common.version!=HWC_DEVICE_API_VERSION_1_5||!api->common.module||!api->common.module->dso||
           !api->common.module->id||std::strcmp(api->common.module->id,HWC_HARDWARE_MODULE_ID)!=0)return false;
        void* handle=api->common.module->dso;
        request_=reinterpret_cast<Request>(dlsym(handle,"pw3_composer_refresh"));
        status_=reinterpret_cast<Status>(dlsym(handle,"pw3_composer_refresh_status"));
        cancel_=reinterpret_cast<Cancel>(dlsym(handle,"pw3_composer_refresh_cancel"));
        if(!request_||!status_||!cancel_){request_=nullptr;status_=nullptr;cancel_=nullptr;return false;}
        live_=api;owner_=pthread_self();return true;
    }
    // Only future protected registration, not caller-supplied grant.
    bool admit(uint64_t ep,uint64_t until){
        uint64_t t=now();
        if(!owner()||!authorized(ep)||ep<=epoch_||!t||until<=t||until-t>900000)return false;
        epoch_=ep;last_=t;deadline_=until;id_=0;fenced_.store(false);return true;
    }
    void invalidate(){fenced_.store(true);} // local lifecycle destruction
    void powerTransition(){invalidate();if(owner()&&id_)cancel_(live_,epoch_,id_);}
    // Only on owner thread: delayed cleanup for old capability cannot fence new epoch.
    void invalidateEpoch(uint64_t ep){if(owner()&&epoch_==ep)fenced_.store(true);}
    int refresh(uint64_t ep,uint64_t id){
        if(!permits(ep)||!id||id<=id_)return -EACCES;
        id_=id;int result=request_(live_,ep,id);
        if(!permits(ep)){cancel_(live_,ep,id);return -EACCES;}return result;
    }
    int status(uint64_t ep,uint64_t id,uint32_t* marker){
        if(!marker||!permits(ep)||id!=id_)return -EACCES;
        int result=status_(live_,ep,id,marker);
        if(!permits(ep)){cancel_(live_,ep,id);*marker=0;return -EACCES;}return result;
    }
    void cancel(uint64_t ep,uint64_t id){if(owner()&&ep==epoch_&&id==id_)cancel_(live_,ep,id);}
    void detach(){invalidate();if(!owner())return;if(id_)cancel_(live_,epoch_,id_);live_=nullptr;request_=nullptr;status_=nullptr;cancel_=nullptr;}
};
}

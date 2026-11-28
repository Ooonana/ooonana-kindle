// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// Candidate private PanelOps lifecycle. No public transport or active authorization.
// Caller must hold the existing compositor/framebuffer serialization lock.
// Sole driver waiter remains the framebuffer settle thread.
#pragma once
#include <cstdint>
#include <limits>
namespace ooonana {
enum class RefreshState { Idle, Queued, Submitted, Complete, Failed };
class RefreshTicket {
    RefreshState state_ = RefreshState::Idle;
    uint64_t epoch_=0, id_=0, deadline_=0,last_=0;
    uint32_t marker_=0;
    bool pending() const { return state_==RefreshState::Queued || state_==RefreshState::Submitted; }
public:
    RefreshState state() const {return state_;}
    uint64_t epochValue() const {return epoch_;}
    uint64_t request() const {return id_;}
    uint32_t marker() const {return marker_;}
    // New process/boot/power epoch invalidates all requests. No old ack replay.
    bool epoch(uint64_t next) {
        if(!next || next<=epoch_)return false;
        if(pending())state_=RefreshState::Failed;
        epoch_=next;id_=0;marker_=0;deadline_=0;
        return true;
    }
    bool enqueue(uint64_t ep,uint64_t id,uint64_t now,bool awake,bool stopping,bool authorized) {
        if(!ep||ep!=epoch_||!id||id<=id_||pending()||!awake||stopping||!authorized||
           now>std::numeric_limits<uint64_t>::max()-10000)return false;
        id_=id;last_=now;deadline_=now+10000;marker_=0;state_=RefreshState::Queued;return true;
    }
    void expire(uint64_t now) {if((pending()||state_==RefreshState::Complete)&&(!now||now<last_||now>=deadline_))state_=RefreshState::Failed;else if(pending())last_=now;}
    // Called ONLY after exact full-screen GC16 send accepted by driver, with
    // old queue drained, current known canvas and normal frame scheduling paused.
    bool accepted(uint64_t ep,uint64_t id,uint32_t marker,uint64_t now,bool drained,bool canvas,
                  bool fullGc16,bool awake) {
        expire(now);
        if(state_!=RefreshState::Queued||ep!=epoch_||id!=id_)return false;
        if(!marker||!drained||!canvas||!fullGc16||!awake){state_=RefreshState::Failed;return false;}
        marker_=marker;state_=RefreshState::Submitted;return true;
    }
    // A successful wait for another marker or a higher finished watermark
    // is not proof of this exact update. Collision/failure must fail closed.
    bool finished(uint64_t ep,uint64_t id,uint32_t marker,uint64_t now,bool success,bool collision) {
        expire(now);
        if(state_!=RefreshState::Submitted||ep!=epoch_||id!=id_||marker!=marker_)return false;
        state_=success&&!collision?RefreshState::Complete:RefreshState::Failed;
        return true;
    }
    void cancel() {if(pending()||state_==RefreshState::Complete)state_=RefreshState::Failed;}
};
}

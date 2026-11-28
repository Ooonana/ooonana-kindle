// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
#include "refresh_ticket.h"
#include <cassert>
using namespace ooonana;
int main(){
    RefreshTicket t;
    assert(!t.enqueue(1,1,0,true,false,true));
    assert(t.epoch(1));
    assert(!t.enqueue(1,1,0,false,false,true));
    assert(!t.enqueue(1,1,0,true,false,false));
    assert(t.enqueue(1,1,0,true,false,true));
    assert(!t.enqueue(1,2,1,true,false,true));
    assert(t.accepted(1,1,0xffffffffu,1,true,true,true,true));
    assert(!t.finished(1,1,1,2,true,false));
    assert(t.finished(1,1,0xffffffffu,3,true,false));
    assert(t.state()==RefreshState::Complete);
    assert(!t.enqueue(1,1,4,true,false,true));
    assert(t.enqueue(1,2,4,true,false,true));
    assert(!t.accepted(1,2,0,5,true,true,true,true));
    assert(t.state()==RefreshState::Failed);
    assert(t.enqueue(1,3,6,true,false,true));
    assert(!t.accepted(1,3,1,7,false,true,true,true));
    assert(t.enqueue(1,4,8,true,false,true));
    assert(t.accepted(1,4,1,9,true,true,true,true));
    assert(t.finished(1,4,1,10,true,true));
    assert(t.state()==RefreshState::Failed);
    assert(t.enqueue(1,5,11,true,false,true));
    t.expire(10011);
    assert(!t.accepted(1,5,2,10012,true,true,true,true));
    assert(t.enqueue(1,6,10013,true,false,true));
    assert(t.accepted(1,6,3,10014,true,true,true,true));
    assert(t.epoch(2));
    assert(!t.finished(1,6,3,10015,true,false));
    assert(t.enqueue(2,1,10016,true,false,true));
    t.cancel();
    assert(t.state()==RefreshState::Failed);
    assert(!t.epoch(1));
    assert(t.epoch(3));
    assert(t.enqueue(3,1,20000,true,false,true));
    assert(t.accepted(3,1,4,20001,true,true,true,true));
    assert(t.finished(3,1,4,20002,true,false));
    t.expire(30000);assert(t.state()==RefreshState::Failed);
    assert(t.enqueue(3,2,30001,true,false,true));
    assert(!t.accepted(3,2,5,0,true,true,true,true));
    assert(t.state()==RefreshState::Failed);
    assert(t.enqueue(3,3,30002,true,false,true));
    assert(!t.accepted(3,3,6,30001,true,true,true,true));
    assert(t.state()==RefreshState::Failed);
    assert(t.enqueue(3,4,30003,true,false,true));
    assert(t.accepted(3,4,7,30004,true,true,true,true));
    assert(t.finished(3,4,7,30005,true,false));t.cancel();assert(t.state()==RefreshState::Failed);
}

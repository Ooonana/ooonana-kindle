// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <stdbool.h>
/* Planning predicate, NOT called by the candidate PID1. All evidence fields
 * must come from a future independently authenticated authority, never FAT
 * records or a caller's claimed mode. No cache/skip path enabled. */
enum pw3_boot_mode { PW3_BOOT_DENY, PW3_BOOT_RESTORE_TRIAL, PW3_BOOT_ACCEPTED };
struct pw3_boot_requirements {
    bool authority,legacy_excluded,generation_bound,entry_bound,geometry_bound,
         one_use_release,checkpoint_verified,accepted_generation,restore_pending,
         fresh_boot_authorized,system_verified,data_format_uuid_verified;
};
static inline enum pw3_boot_mode pw3_boot_plan(struct pw3_boot_requirements r) {
    if(!r.authority||!r.legacy_excluded||!r.generation_bound||!r.entry_bound||
       !r.geometry_bound||!r.fresh_boot_authorized||!r.system_verified||!r.data_format_uuid_verified)
        return PW3_BOOT_DENY;
    if(r.restore_pending)
        return r.one_use_release&&r.checkpoint_verified&&!r.accepted_generation?PW3_BOOT_RESTORE_TRIAL:PW3_BOOT_DENY;
    return r.accepted_generation&&!r.one_use_release?PW3_BOOT_ACCEPTED:PW3_BOOT_DENY;
}

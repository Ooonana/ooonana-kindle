#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Pure review model for retained launcher rows; no SQLite/device access or deletion."""
PACKAGE="org.readom.wereadinstaller"
ACTIVITY=PACKAGE+".StatusActivity"

def review_rows(rows, profile, installer_presence):
    """List only ordinary exact-component candidates for review.

    Component package/class must come from Android's Intent.parseUri and
    ComponentName, not substring matching. Presence must come from the same
    user's PackageManager and be explicitly absent; unknown/disabled is not
    absent. Restored/promise rows and other profiles are left untouched.
    The result is advisory, never a database mutation or approval.
    """
    if installer_presence not in ("absent","present","disabled","unknown"):
        raise ValueError("unknown presence state")
    if not isinstance(profile,int) or isinstance(profile,bool) or profile<0:
        raise ValueError("invalid profile serial")
    seen=set()
    candidates=[]
    for row in rows:
        expected={"id","profile","item_type","component_package","component_class","restored"}
        if set(row)!=expected or type(row["id"]) is not int or row["id"]<0 or row["id"] in seen:
            raise ValueError("malformed/duplicate row")
        seen.add(row["id"])
        if (installer_presence=="absent" and type(row["profile"]) is int and
                row["profile"]==profile and type(row["item_type"]) is int and row["item_type"]==0 and
                type(row["restored"]) is int and row["restored"]==0 and
                row["component_package"]==PACKAGE and row["component_class"]==ACTIVITY):
            candidates.append(row["id"])
    return {"status":"review-only-no-deletion","profile":profile,
            "installer_presence":installer_presence,"exact_stale_candidates":sorted(candidates),
            "requires_platform_review":True}

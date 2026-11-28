// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <stdbool.h>
// These are fixed diagnostic strings, not repair triggers. Only a complete
// read followed by a mismatch establishes corruption. In managed recovery
// even proven corruption requires review, not ordinary installer repair.
static inline const char *pw3_managed_hash_failure(bool system,bool complete) {
    if(system)return complete?"managed recovery system SHA256 mismatch; review required":
                              "managed recovery system could not be read through; review required";
    return complete?"managed recovery data checkpoint SHA256 mismatch; review required":
                    "managed recovery data checkpoint could not be read through; review required";
}
static inline const char *pw3_managed_format_failure(bool read_complete) {
    return read_complete?"managed recovery system format rejected; review required":
                         "managed recovery system superblock could not be read; review required";
}

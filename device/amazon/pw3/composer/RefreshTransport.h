// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <hardware/hwcomposer.h>
#include <stdint.h>
// In-process SurfaceFlinger/HWC boundary. No public Binder endpoint, caller
// must own live HWC instance. These calls take Device::render internally.
extern "C" int pw3_composer_refresh(hwc_composer_device_1_t*,uint64_t,uint64_t);
extern "C" int pw3_composer_refresh_status(hwc_composer_device_1_t*,uint64_t,uint64_t,uint32_t*);
extern "C" void pw3_composer_refresh_cancel(hwc_composer_device_1_t*,uint64_t,uint64_t);

# SPDX-License-Identifier: Apache-2.0
LOCAL_PATH := $(call my-dir)
include $(CLEAR_VARS)
LOCAL_MODULE := pw3-boottime-probe
LOCAL_SRC_FILES := boottime_probe.c
LOCAL_CFLAGS := -Wall -Wextra -Werror
LOCAL_MODULE_TAGS := optional
include $(BUILD_EXECUTABLE)

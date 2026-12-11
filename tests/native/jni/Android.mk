LOCAL_PATH := $(call my-dir)

include $(CLEAR_VARS)
LOCAL_MODULE := prop_remap_test
LOCAL_SRC_FILES := prop_remap_test.cpp
# the same prop_remap.hpp the Zygisk module builds with, byte-identical
LOCAL_C_INCLUDES += $(LOCAL_PATH)/../../../zygisk/jni
LOCAL_CPPFLAGS := -std=c++17 -O2 -Wall -Wextra -Werror -fvisibility=hidden -fvisibility-inlines-hidden -fno-exceptions -fno-rtti -fno-threadsafe-statics
include $(BUILD_EXECUTABLE)

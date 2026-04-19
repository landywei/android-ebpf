LOCAL_PATH := $(call my-dir)

include $(CLEAR_VARS)
LOCAL_MODULE := monitor
LOCAL_SRC_FILES := monitor.cpp
LOCAL_LDFLAGS := -pie
include $(BUILD_EXECUTABLE)

include $(CLEAR_VARS)
LOCAL_MODULE := monitor_file_ops
LOCAL_SRC_FILES := monitor_file_ops.cpp
LOCAL_LDFLAGS := -pie
include $(BUILD_EXECUTABLE)

include $(CLEAR_VARS)
LOCAL_MODULE := monitor_page_order
LOCAL_SRC_FILES := monitor_page_order.cpp
LOCAL_LDFLAGS := -pie
include $(BUILD_EXECUTABLE)

include $(CLEAR_VARS)
LOCAL_MODULE := monitor_page_latency
LOCAL_SRC_FILES := monitor_page_latency.cpp
LOCAL_LDFLAGS := -pie
include $(BUILD_EXECUTABLE)

include $(CLEAR_VARS)
LOCAL_MODULE := monitor_net_bg
LOCAL_SRC_FILES := monitor_net_bg.cpp
LOCAL_LDFLAGS := -pie
include $(BUILD_EXECUTABLE)

include $(CLEAR_VARS)
LOCAL_MODULE := monitor_net_ip
LOCAL_SRC_FILES := monitor_net_ip.cpp
LOCAL_LDFLAGS := -pie
include $(BUILD_EXECUTABLE)

include $(CLEAR_VARS)
LOCAL_MODULE := monitor_coalesce
LOCAL_SRC_FILES := monitor_coalesce.cpp
LOCAL_LDFLAGS := -pie
include $(BUILD_EXECUTABLE)

include $(CLEAR_VARS)
LOCAL_MODULE := monitor_coalesce_syscall
LOCAL_SRC_FILES := monitor_coalesce_syscall.cpp
LOCAL_LDFLAGS := -pie
include $(BUILD_EXECUTABLE)

// Shared helpers for the Phase 2 monitor binaries: bpf() syscall wrappers and
// a tracepoint-perf-event attach helper that is used by every monitor.
#pragma once

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <linux/bpf.h>
#include <linux/perf_event.h>

#ifndef offsetofend
#define offsetofend(TYPE, MEMBER) (offsetof(TYPE, MEMBER) + sizeof(((TYPE*)0)->MEMBER))
#endif

namespace bpfutil {

inline __u64 ptr_to_u64(const void* p) {
    return static_cast<__u64>(reinterpret_cast<uintptr_t>(p));
}

inline int bpf_obj_get(const char* path, __u32 flags = 0) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.pathname = ptr_to_u64(path);
    attr.file_flags = flags;
    return (int)syscall(__NR_bpf, BPF_OBJ_GET, &attr,
                        offsetofend(union bpf_attr, file_flags));
}

inline int bpf_lookup_elem(int fd, const void* key, void* value) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd = (__u32)fd;
    attr.key = ptr_to_u64(key);
    attr.value = ptr_to_u64(value);
    return (int)syscall(__NR_bpf, BPF_MAP_LOOKUP_ELEM, &attr,
                        offsetofend(union bpf_attr, flags));
}

inline int bpf_get_next_key(int fd, const void* key, void* next_key) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd = (__u32)fd;
    attr.key = ptr_to_u64(key);
    attr.next_key = ptr_to_u64(next_key);
    return (int)syscall(__NR_bpf, BPF_MAP_GET_NEXT_KEY, &attr,
                        offsetofend(union bpf_attr, next_key));
}

inline int bpf_update_elem(int fd, const void* key, const void* value,
                           __u64 flags = 0 /*BPF_ANY*/) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd = (__u32)fd;
    attr.key = ptr_to_u64(key);
    attr.value = ptr_to_u64(value);
    attr.flags = flags;
    return (int)syscall(__NR_bpf, BPF_MAP_UPDATE_ELEM, &attr,
                        offsetofend(union bpf_attr, flags));
}

inline int bpf_delete_elem(int fd, const void* key) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd = (__u32)fd;
    attr.key = ptr_to_u64(key);
    return (int)syscall(__NR_bpf, BPF_MAP_DELETE_ELEM, &attr,
                        offsetofend(union bpf_attr, flags));
}

// Attach a pinned cgroup_skb/egress program to a cgroup-v2 directory.
// Uses BPF_F_ALLOW_MULTI so we coexist with netd's existing attachment.
inline int bpf_prog_attach_cgroup(int prog_fd, int cgroup_fd,
                                  __u32 attach_type /* BPF_CGROUP_INET_EGRESS */,
                                  __u32 attach_flags = 0x2 /* BPF_F_ALLOW_MULTI */) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.target_fd    = (__u32)cgroup_fd;
    attr.attach_bpf_fd = (__u32)prog_fd;
    attr.attach_type   = attach_type;
    attr.attach_flags  = attach_flags;
    return (int)syscall(__NR_bpf, BPF_PROG_ATTACH, &attr,
                        offsetofend(union bpf_attr, attach_flags));
}

inline int bpf_prog_detach_cgroup(int prog_fd, int cgroup_fd,
                                  __u32 attach_type /* BPF_CGROUP_INET_EGRESS */) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.target_fd     = (__u32)cgroup_fd;
    attr.attach_bpf_fd = (__u32)prog_fd;
    attr.attach_type   = attach_type;
    return (int)syscall(__NR_bpf, BPF_PROG_DETACH, &attr,
                        offsetofend(union bpf_attr, attach_type));
}

// Preferred attach path on Android 13+: netd / Tethering use
// BPF_LINK_CREATE for cgroup_skb programs. Open the cgroup directory
// with O_RDONLY | O_DIRECTORY — Linux rejects O_RDWR on directories
// (EISDIR).
inline int bpf_link_create(int prog_fd, int target_fd,
                           __u32 attach_type /* e.g. BPF_CGROUP_INET_EGRESS */,
                           __u32 flags = 0) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.link_create.prog_fd       = (__u32)prog_fd;
    attr.link_create.target_fd     = (__u32)target_fd;
    attr.link_create.attach_type   = attach_type;
    attr.link_create.flags         = flags;
    // Kernels 5.8+ grow the minimum expected size for BPF_LINK_CREATE;
    // using the full struct size matches libbpf / bpftool and avoids
    // spurious -EINVAL on some GKI builds.
    return (int)syscall(__NR_bpf, BPF_LINK_CREATE, &attr, sizeof(attr));
}

inline int read_int_file(const char* path, int* err_out = nullptr) {
    std::ifstream f(path);
    if (!f.is_open()) {
        if (err_out) *err_out = errno ? errno : ENOENT;
        return -1;
    }
    int v = -1;
    f >> v;
    if (f.fail() && !f.eof()) {
        if (err_out) *err_out = EIO;
        return -1;
    }
    return v;
}

// Return the tracefs root that exists (if any).
inline const char* find_tracefs_root() {
    static const char* cached = nullptr;
    if (cached) return cached;
    static const char* candidates[] = {
        "/sys/kernel/tracing",
        "/sys/kernel/debug/tracing",
        nullptr,
    };
    for (int i = 0; candidates[i]; ++i) {
        std::string p = std::string(candidates[i]) + "/events";
        if (access(p.c_str(), F_OK) == 0) {
            cached = candidates[i];
            return cached;
        }
    }
    return nullptr;
}

// Read a tracepoint id. On failure, prints which path was tried and why.
inline int read_tp_id(const std::string& category, const std::string& event) {
    const std::string roots[] = {
        "/sys/kernel/tracing/events/",
        "/sys/kernel/debug/tracing/events/",
    };
    int last_err = 0;
    std::string last_path;
    for (const auto& r : roots) {
        std::string p = r + category + "/" + event + "/id";
        int err = 0;
        int id = read_int_file(p.c_str(), &err);
        if (id >= 0) return id;
        last_err = err;
        last_path = p;
    }
    if (!last_path.empty()) {
        std::fprintf(stderr, "  [%s/%s] open %s failed: %s%s\n",
                     category.c_str(), event.c_str(),
                     last_path.c_str(), strerror(last_err),
                     (last_err == EACCES || last_err == EPERM)
                         ? "  -- run as root (adb root / su 0)"
                         : "");
    }
    return -1;
}

// Print a one-line reminder if the binary is running without the access it
// needs to reach tracefs / bpf pins. Returns true if we believe everything
// looks OK; returns false (but does not abort) if we hit obvious problems
// so callers can print a friendlier header.
inline bool check_environment() {
    bool ok = true;
    if (geteuid() != 0) {
        std::fprintf(stderr,
                     "warning: running as uid=%u, not root.\n"
                     "         On Android you usually need `adb root` or wrap with `su 0 ...`.\n",
                     (unsigned)geteuid());
        ok = false;
    }
    const char* root = find_tracefs_root();
    if (!root) {
        std::fprintf(stderr,
                     "warning: tracefs not found at /sys/kernel/tracing or /sys/kernel/debug/tracing.\n"
                     "         Try: `adb shell su 0 mount -t tracefs nodev /sys/kernel/tracing`.\n");
        ok = false;
    } else if (access((std::string(root) + "/events").c_str(), R_OK | X_OK) != 0) {
        std::fprintf(stderr,
                     "warning: tracefs at %s exists but is not readable by this process (errno=%d: %s).\n"
                     "         Re-run as root (adb root, or `adb shell su 0 <binary>`).\n",
                     root, errno, strerror(errno));
        ok = false;
    }
    return ok;
}

inline int perf_event_open_tp(int tp_id, int cpu) {
    struct perf_event_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_TRACEPOINT;
    attr.size = sizeof(attr);
    attr.config = (uint64_t)tp_id;
    attr.sample_period = 1;
    attr.wakeup_events = 1;
    return (int)syscall(__NR_perf_event_open, &attr,
                        /*pid=*/-1, /*cpu=*/cpu,
                        /*group_fd=*/-1, /*flags=*/0UL);
}

// Attach the pinned BPF program at prog_path to the tracepoint with the given
// id. Returns the perf_event fd that must be kept open to hold the attachment
// (one global attachment is sufficient since the kernel shares prog_array
// across all CPUs), or -1 on failure.
inline int attach_tp_prog(const char* prog_path, int tp_id) {
    int prog_fd = bpf_obj_get(prog_path);
    if (prog_fd < 0) {
        std::fprintf(stderr, "BPF_OBJ_GET %s: %s\n", prog_path, strerror(errno));
        return -1;
    }

    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    if (ncpu < 1) ncpu = 8;

    int kept = -1;
    for (long cpu = 0; cpu < ncpu; ++cpu) {
        int pfd = perf_event_open_tp(tp_id, (int)cpu);
        if (pfd < 0) continue;
        int rc = ioctl(pfd, PERF_EVENT_IOC_SET_BPF, prog_fd);
        if (rc < 0 && errno == EEXIST) {
            if (ioctl(pfd, PERF_EVENT_IOC_ENABLE, 0) == 0) {
                kept = pfd;
            } else {
                close(pfd);
            }
            break;
        }
        if (rc < 0) {
            std::fprintf(stderr, "PERF_EVENT_IOC_SET_BPF cpu %ld: %s\n", cpu, strerror(errno));
            close(pfd);
            continue;
        }
        if (ioctl(pfd, PERF_EVENT_IOC_ENABLE, 0) < 0) {
            close(pfd);
            continue;
        }
        kept = pfd;
        break;
    }

    close(prog_fd);
    if (kept < 0) {
        std::fprintf(stderr, "could not attach %s to tp id %d\n", prog_path, tp_id);
    }
    return kept;
}

inline void close_pfd(int pfd) {
    if (pfd < 0) return;
    ioctl(pfd, PERF_EVENT_IOC_DISABLE, 0);
    close(pfd);
}

}  // namespace bpfutil

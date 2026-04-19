// Register/unregister kprobes via tracefs so they expose a tracepoint id
// that can then be consumed by perf_event_open(PERF_TYPE_TRACEPOINT, ...).
//
// This keeps the monitor-side attach path identical to the tracepoint case:
// the kernel presents the dynamically created kprobe as a tracepoint event
// under /sys/kernel/tracing/events/kprobes/<name>/, and the BPF program
// (loaded with a kprobe/ section prefix) can be attached to that event with
// PERF_EVENT_IOC_SET_BPF.
#pragma once

#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>

namespace bpfutil {

inline const char* tracing_root() {
    static const char* cached = nullptr;
    if (cached) return cached;
    if (access("/sys/kernel/tracing/kprobe_events", F_OK) == 0) {
        cached = "/sys/kernel/tracing";
    } else if (access("/sys/kernel/debug/tracing/kprobe_events", F_OK) == 0) {
        cached = "/sys/kernel/debug/tracing";
    } else {
        cached = "/sys/kernel/tracing";  // last-resort default
    }
    return cached;
}

// Register a kprobe (or kretprobe) under the given unique name. Returns the
// tracepoint id on success, -1 on failure.
//
//   register_kprobe_event("alloc_pages_in", "__alloc_pages", false)
//   register_kprobe_event("alloc_pages_out","__alloc_pages", true)
//
// Safe to call even if the probe already exists: we try to register and
// then fall back to reading the id regardless of the write result.
inline int register_kprobe_event(const std::string& name,
                                 const std::string& symbol,
                                 bool retprobe) {
    const std::string root = tracing_root();
    const std::string cfg = root + "/kprobe_events";

    {
        std::ofstream f(cfg, std::ios::app);
        if (f.is_open()) {
            f << (retprobe ? "r:" : "p:") << name << " " << symbol << "\n";
            f.flush();
        } else {
            std::fprintf(stderr, "open %s for write: %s\n", cfg.c_str(), strerror(errno));
        }
    }

    const std::string id_path = root + "/events/kprobes/" + name + "/id";
    std::ifstream idf(id_path);
    if (!idf.is_open()) {
        std::fprintf(stderr, "open %s: %s\n", id_path.c_str(), strerror(errno));
        return -1;
    }
    int id = -1;
    idf >> id;
    return id;
}

// Unregister a previously created kprobe (ignores errors).
inline void unregister_kprobe_event(const std::string& name) {
    const std::string cfg = std::string(tracing_root()) + "/kprobe_events";
    std::ofstream f(cfg, std::ios::app);
    if (!f.is_open()) return;
    f << "-:" << name << "\n";
}

}  // namespace bpfutil

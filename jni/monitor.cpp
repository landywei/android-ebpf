// Attaches the pinned tracepoint BPF program to sched_switch on every CPU,
// waits 500 ms for the map to fill, then reads per-CPU last-PID entries.
//
// Android bpfloader only *loads + pins* programs; it never attaches tracepoint
// programs.  We must do perf_event_open + PERF_EVENT_IOC_SET_BPF ourselves.

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <vector>

#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <linux/bpf.h>
#include <linux/perf_event.h>

namespace {

// Map pin: map_<objName>_<mapName>
const char* kMapPath  = "/sys/fs/bpf/map_example_cpu_pid_map";

// Prog pin: prog_<objName>_<sectionName-with-/-replaced-by-_>
// section = "tracepoint/sched/sched_switch"  →  tracepoint_sched_sched_switch
const char* kProgPath = "/sys/fs/bpf/prog_example_tracepoint_sched_sched_switch";

// Tracepoint ID file (tracefs, falling back to debugfs)
const char* kTpIdPaths[] = {
    "/sys/kernel/tracing/events/sched/sched_switch/id",
    "/sys/kernel/debug/tracing/events/sched/sched_switch/id",
    nullptr,
};

#ifndef offsetofend
#define offsetofend(TYPE, MEMBER) (offsetof(TYPE, MEMBER) + sizeof(((TYPE*)0)->MEMBER))
#endif

static __u64 ptr_to_u64(const void* p) {
    return static_cast<__u64>(reinterpret_cast<uintptr_t>(p));
}

int bpf_obj_get(const char* path, __u32 flags = 0) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.pathname   = ptr_to_u64(path);
    attr.file_flags = flags;
    return (int)syscall(__NR_bpf, BPF_OBJ_GET, &attr,
                        offsetofend(union bpf_attr, file_flags));
}

int bpf_lookup_elem(int fd, const void* key, void* value) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd = (__u32)fd;
    attr.key    = ptr_to_u64(key);
    attr.value  = ptr_to_u64(value);
    return (int)syscall(__NR_bpf, BPF_MAP_LOOKUP_ELEM, &attr,
                        offsetofend(union bpf_attr, flags));
}

int perf_event_open_tp(int tp_id, int cpu) {
    struct perf_event_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.type         = PERF_TYPE_TRACEPOINT;
    attr.size         = sizeof(attr);
    attr.config       = (uint64_t)tp_id;
    attr.sample_period = 1;
    attr.wakeup_events = 1;
    // pid=-1, cpu=N, group_fd=-1 → monitor all pids on this CPU
    return (int)syscall(__NR_perf_event_open, &attr,
                        /*pid=*/-1, /*cpu=*/cpu,
                        /*group_fd=*/-1, /*flags=*/0UL);
}

int read_tp_id() {
    for (int i = 0; kTpIdPaths[i]; ++i) {
        std::ifstream f(kTpIdPaths[i]);
        if (!f.is_open()) continue;
        int id = -1;
        f >> id;
        return id;
    }
    return -1;
}

}  // namespace

int main() {
    // --- step 1: tracepoint ID ---
    int tp_id = read_tp_id();
    if (tp_id < 0) {
        std::cerr << "Error: cannot read sched_switch tracepoint id.\n"
                  << "Make sure tracefs/debugfs is mounted and adb root is active.\n";
        return 1;
    }
    std::cout << "sched_switch tracepoint id: " << tp_id << "\n";

    // --- step 2: get pinned BPF program fd ---
    int prog_fd = bpf_obj_get(kProgPath);
    if (prog_fd < 0) {
        std::cerr << "Error: BPF_OBJ_GET prog \"" << kProgPath << "\": "
                  << strerror(errno) << "\n"
                  << "Hint: run:  adb shell ls /sys/fs/bpf/ | grep example\n"
                  << "to find the actual pin name.\n";
        return 1;
    }

    // --- step 3: attach BPF prog to tracepoint on every CPU ---
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    if (ncpu < 1) ncpu = 8;

    std::vector<int> pfds;
    for (long cpu = 0; cpu < ncpu; ++cpu) {
        int pfd = perf_event_open_tp(tp_id, (int)cpu);
        if (pfd < 0) {
            std::cerr << "Warning: perf_event_open cpu " << cpu
                      << ": " << strerror(errno) << "\n";
            continue;
        }
        int rc = ioctl(pfd, PERF_EVENT_IOC_SET_BPF, prog_fd);
        if (rc < 0 && errno == EEXIST) {
            // Program already in the tracepoint's shared prog_array from a
            // previous perf fd (one attachment covers all CPUs). Keep this fd
            // open so the kernel does not detach the program, then stop looping.
            if (ioctl(pfd, PERF_EVENT_IOC_ENABLE, 0) == 0)
                pfds.push_back(pfd);
            else
                close(pfd);
            break;  // already globally attached
        }
        if (rc < 0) {
            std::cerr << "Warning: PERF_EVENT_IOC_SET_BPF cpu " << cpu
                      << ": " << strerror(errno) << "\n";
            close(pfd);
            continue;
        }
        if (ioctl(pfd, PERF_EVENT_IOC_ENABLE, 0) < 0) {
            std::cerr << "Warning: PERF_EVENT_IOC_ENABLE cpu " << cpu
                      << ": " << strerror(errno) << "\n";
            close(pfd);
            continue;
        }
        pfds.push_back(pfd);
        break;  // one attachment is enough; prog_array is shared across all CPUs
    }
    close(prog_fd);

    if (pfds.empty()) {
        std::cerr << "Error: could not attach to any CPU.\n";
        return 1;
    }
    std::cout << "BPF program attached (global tracepoint, covers all CPUs). "
                 "Collecting for 500 ms...\n";

    // --- step 4: wait so the tracepoint fires ---
    usleep(500 * 1000);

    // --- step 5: read map ---
    int map_fd = bpf_obj_get(kMapPath, BPF_F_RDONLY);
    if (map_fd < 0) {
        std::cerr << "Error: BPF_OBJ_GET map: " << strerror(errno) << "\n";
        for (int p : pfds) close(p);
        return 1;
    }

    std::cout << "\nCPU core | last next_pid\n"
              << "------------------------------\n";
    for (long cpu = 0; cpu < ncpu; ++cpu) {
        int      key = (int)cpu;
        uint32_t pid = 0;
        if (bpf_lookup_elem(map_fd, &key, &pid) == 0)
            std::printf("CPU %-6ld | %-10u\n", cpu, pid);
        else
            std::cout << "CPU " << cpu << " | (lookup failed: " << strerror(errno) << ")\n";
    }

    // --- step 6: detach & cleanup ---
    for (int p : pfds) {
        ioctl(p, PERF_EVENT_IOC_DISABLE, 0);
        close(p);
    }
    close(map_fd);
    return 0;
}

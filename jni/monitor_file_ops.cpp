// Task A: sample per-syscall file-operation counts from a shared pinned
// array map populated by the single raw_syscalls/sys_enter program in
// src/file_ops.c.

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "bpf_util.h"

namespace {

struct Op {
    const char* label;
    uint32_t    slot;
};

const Op kOps[] = {
    {"openat",  0},
    {"read",    1},
    {"write",   2},
    {"close",   3},
    {"lseek",   4},
    {"fsync",   5},
    {"pread64", 6},
    {"pwrite64",7},
};

// Android bpfloader pin name: prog_<obj>_<sec-with-'/'->'_'>
// section "tracepoint/raw_syscalls/sys_enter" -> ...tracepoint_raw_syscalls_sys_enter
const char* kProgPath = "/sys/fs/bpf/prog_file_ops_tracepoint_raw_syscalls_sys_enter";
const char* kMapPath  = "/sys/fs/bpf/map_file_ops_file_op_counts";

}  // namespace

int main(int argc, char** argv) {
    unsigned window_s = 10;
    if (argc > 1) window_s = (unsigned)std::strtoul(argv[1], nullptr, 10);
    if (window_s == 0) window_s = 10;

    bpfutil::check_environment();

    int tp_id = bpfutil::read_tp_id("raw_syscalls", "sys_enter");
    if (tp_id < 0) {
        std::fprintf(stderr, "Error: cannot read raw_syscalls:sys_enter tracepoint id.\n");
        return 1;
    }

    int pfd = bpfutil::attach_tp_prog(kProgPath, tp_id);
    if (pfd < 0) return 1;

    std::printf("Attached raw_syscalls/sys_enter. Sampling for %u s...\n", window_s);
    sleep(window_s);

    int map_fd = bpfutil::bpf_obj_get(kMapPath, BPF_F_RDONLY);
    if (map_fd < 0) {
        std::fprintf(stderr, "BPF_OBJ_GET %s: %s\n", kMapPath, strerror(errno));
        bpfutil::close_pfd(pfd);
        return 1;
    }

    std::printf("\nFile operation   | count         | rate (ops/s)\n");
    std::printf("-----------------+---------------+-------------\n");

    uint64_t total = 0;
    for (const auto& op : kOps) {
        uint32_t key = op.slot;
        uint64_t count = 0;
        if (bpfutil::bpf_lookup_elem(map_fd, &key, &count) != 0) count = 0;
        double rate = (double)count / (double)window_s;
        std::printf("%-16s | %-13llu | %10.2f\n",
                    op.label, (unsigned long long)count, rate);
        total += count;
    }
    std::printf("-----------------+---------------+-------------\n");
    std::printf("%-16s | %-13llu | %10.2f\n",
                "TOTAL", (unsigned long long)total,
                (double)total / (double)window_s);

    close(map_fd);
    bpfutil::close_pfd(pfd);
    return 0;
}

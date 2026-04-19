// Loader for src/coalesce_syscall.c: same policy as monitor_coalesce
// (UID set, window, enable) but attaches to raw_syscalls/sys_enter via
// perf (no cgroup, no user-space ELF load). The platform bpfloader must
// have pinned the program and maps from coalesce_syscall.o
// (see /sys/fs/bpf/prog_coalesce_syscall_tracepoint_raw_syscalls_sys_enter).
//
// Use this on devices where cgroup.controllers never lists "bpf" and
// monitor_coalesce cannot attach (report §7.3.4, §7.6).
//
//   monitor_coalesce_syscall [--uids UID[,UID]...] [--window-ns NS]
//                            [--enabled 0|1] [--no-clear] [duration_s]

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unordered_map>
#include <vector>

#include "bpf_util.h"

namespace {

const char* kProgPath = "/sys/fs/bpf/prog_coalesce_syscall_tracepoint_raw_syscalls_sys_enter";

struct MapSpec {
    const char* sym;
    const char* path;
};
const MapSpec kMapSpecs[] = {
    {"sc_uids", "/sys/fs/bpf/map_coalesce_syscall_sc_uids"},
    {"sc_cfg", "/sys/fs/bpf/map_coalesce_syscall_sc_cfg"},
    {"sc_next_allowed", "/sys/fs/bpf/map_coalesce_syscall_sc_next_allowed"},
    {"sc_stats_passed", "/sys/fs/bpf/map_coalesce_syscall_sc_stats_passed"},
    {"sc_stats_dropped", "/sys/fs/bpf/map_coalesce_syscall_sc_stats_dropped"},
    {"sc_bytes_passed", "/sys/fs/bpf/map_coalesce_syscall_sc_bytes_passed"},
    {"sc_bytes_dropped", "/sys/fs/bpf/map_coalesce_syscall_sc_bytes_dropped"},
};

struct Args {
    std::vector<uint32_t> uids;
    uint64_t     window_ns  = 30ULL * 1000000000ULL;
    int          enabled    = 0;
    unsigned     duration_s = 120;
    bool         no_clear   = false;
};

bool parse_uids(const char* arg, std::vector<uint32_t>& out) {
    std::string s(arg);
    size_t i = 0;
    while (i < s.size()) {
        size_t j = s.find(',', i);
        if (j == std::string::npos) j = s.size();
        std::string tok = s.substr(i, j - i);
        if (!tok.empty()) {
            char* end = nullptr;
            unsigned long v = std::strtoul(tok.c_str(), &end, 10);
            if (!end || *end != '\0') return false;
            out.push_back((uint32_t)v);
        }
        i = j + 1;
    }
    return true;
}

void usage(const char* p) {
    std::fprintf(stderr,
                 "usage: %s [--uids UID[,UID]...] [--window-ns NS]\n"
                 "           [--enabled 0|1] [--no-clear] [duration_s]\n",
                 p);
}

bool parse_args(int argc, char** argv, Args& a) {
    for (int i = 1; i < argc; ++i) {
        std::string k = argv[i];
        auto take = [&](const char* name) -> const char* {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "missing value for %s\n", name);
                return nullptr;
            }
            return argv[++i];
        };
        if (k == "--uids") {
            const char* v = take("--uids");
            if (!v || !parse_uids(v, a.uids)) return false;
        } else if (k == "--window-ns") {
            const char* v = take("--window-ns");
            if (!v) return false;
            a.window_ns = (uint64_t)std::strtoull(v, nullptr, 10);
        } else if (k == "--enabled") {
            const char* v = take("--enabled");
            if (!v) return false;
            a.enabled = std::atoi(v) ? 1 : 0;
        } else if (k == "--no-clear") {
            a.no_clear = true;
        } else if (k == "-h" || k == "--help") {
            usage(argv[0]);
            return false;
        } else {
            a.duration_s = (unsigned)std::strtoul(k.c_str(), nullptr, 10);
            if (a.duration_s == 0) a.duration_s = 120;
        }
    }
    return true;
}

void drain_u64_hash(int fd, std::unordered_map<uint32_t, uint64_t>& out,
                    bool clear) {
    std::vector<uint32_t> keys_to_del;
    uint32_t prev = 0, next = 0;
    bool have_prev = false;
    while (true) {
        int rc = bpfutil::bpf_get_next_key(fd, have_prev ? &prev : nullptr,
                                           &next);
        if (rc != 0) break;
        uint64_t v = 0;
        if (bpfutil::bpf_lookup_elem(fd, &next, &v) == 0) {
            out[next] += v;
        }
        if (clear) keys_to_del.push_back(next);
        prev = next;
        have_prev = true;
    }
    for (uint32_t k : keys_to_del) bpfutil::bpf_delete_elem(fd, &k);
}

int clear_hash_map_by_path(const char* path) {
    int fd = bpfutil::bpf_obj_get(path, 0);
    if (fd < 0) {
        std::fprintf(stderr, "bpf_obj_get %s: %s\n", path, strerror(errno));
        return -1;
    }
    std::unordered_map<uint32_t, uint64_t> discard;
    drain_u64_hash(fd, discard, /*clear=*/true);
    close(fd);
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    Args a;
    if (!parse_args(argc, argv, a)) return 1;

    bpfutil::check_environment();

    std::unordered_map<std::string, int> map_fds;
    for (const auto& ms : kMapSpecs) {
        int fd = bpfutil::bpf_obj_get(ms.path, 0);
        if (fd < 0) {
            std::fprintf(stderr, "bpf_obj_get %s: %s\n"
                                 "Hint: push coalesce_syscall.o to "
                                 "/system/etc/bpf/ and reboot.\n",
                         ms.path, strerror(errno));
            for (auto& kv : map_fds) close(kv.second);
            return 1;
        }
        map_fds.emplace(ms.sym, fd);
    }

    int tp_id = bpfutil::read_tp_id("raw_syscalls", "sys_enter");
    if (tp_id < 0) {
        for (auto& kv : map_fds) close(kv.second);
        return 1;
    }

    int pfd = bpfutil::attach_tp_prog(kProgPath, tp_id);
    if (pfd < 0) {
        for (auto& kv : map_fds) close(kv.second);
        return 1;
    }

    int fd_cfg  = map_fds["sc_cfg"];
    int fd_uids = map_fds["sc_uids"];

    uint32_t idx;
    uint64_t val;
    idx = 0;
    val = a.window_ns;
    bpfutil::bpf_update_elem(fd_cfg, &idx, &val);
    idx = 1;
    val = (uint64_t)a.enabled;
    bpfutil::bpf_update_elem(fd_cfg, &idx, &val);

    if (!a.no_clear) {
        std::unordered_map<uint32_t, uint64_t> discard;
        drain_u64_hash(fd_uids, discard, /*clear=*/true);
        clear_hash_map_by_path("/sys/fs/bpf/map_coalesce_syscall_sc_next_allowed");
        clear_hash_map_by_path("/sys/fs/bpf/map_coalesce_syscall_sc_stats_passed");
        clear_hash_map_by_path("/sys/fs/bpf/map_coalesce_syscall_sc_stats_dropped");
        clear_hash_map_by_path("/sys/fs/bpf/map_coalesce_syscall_sc_bytes_passed");
        clear_hash_map_by_path("/sys/fs/bpf/map_coalesce_syscall_sc_bytes_dropped");
    }

    uint8_t one8 = 1;
    for (uint32_t u : a.uids) {
        bpfutil::bpf_update_elem(fd_uids, &u, &one8);
    }

    std::fprintf(stderr,
                 "syscall coalescer attached (tracepoint=sys_enter)\n");
    std::printf("config: window_ns=%llu enabled=%d uids={",
                (unsigned long long)a.window_ns, a.enabled);
    for (size_t i = 0; i < a.uids.size(); ++i) {
        std::printf("%s%u", i ? "," : "", a.uids[i]);
    }
    std::printf("}\n");
    std::printf("sampling for %u s...\n", a.duration_s);
    std::fflush(stdout);

    sleep(a.duration_s);

    int fd_pass = bpfutil::bpf_obj_get(
        "/sys/fs/bpf/map_coalesce_syscall_sc_stats_passed", BPF_F_RDONLY);
    int fd_drop = bpfutil::bpf_obj_get(
        "/sys/fs/bpf/map_coalesce_syscall_sc_stats_dropped", BPF_F_RDONLY);
    int fd_bp = bpfutil::bpf_obj_get(
        "/sys/fs/bpf/map_coalesce_syscall_sc_bytes_passed", BPF_F_RDONLY);
    int fd_bd = bpfutil::bpf_obj_get(
        "/sys/fs/bpf/map_coalesce_syscall_sc_bytes_dropped", BPF_F_RDONLY);

    std::unordered_map<uint32_t, uint64_t> pass, drop, bp, bd;
    if (fd_pass >= 0) drain_u64_hash(fd_pass, pass, false);
    if (fd_drop >= 0) drain_u64_hash(fd_drop, drop, false);
    if (fd_bp >= 0) drain_u64_hash(fd_bp, bp, false);
    if (fd_bd >= 0) drain_u64_hash(fd_bd, bd, false);

    /* Same banner as monitor_coalesce so analyze_mitigation_data.py parses it. */
    std::printf("\ncoalescer results "
                "(window_ns=%llu, enabled=%d, window=%us)\n",
                (unsigned long long)a.window_ns, a.enabled, a.duration_s);
    std::printf("UID    | passed     | dropped    | bytes_pass   | "
                "bytes_drop   | attempted  | drop_ratio\n");
    std::printf("-------+------------+------------+--------------+"
                "--------------+------------+-----------\n");

    std::vector<uint32_t> keys;
    keys.reserve(a.uids.size() + pass.size() + drop.size());
    for (uint32_t u : a.uids) keys.push_back(u);
    for (const auto& kv : pass) keys.push_back(kv.first);
    for (const auto& kv : drop) keys.push_back(kv.first);
    std::sort(keys.begin(), keys.end());
    keys.erase(std::unique(keys.begin(), keys.end()), keys.end());

    uint64_t total_pass = 0, total_drop = 0, total_bp = 0, total_bd = 0;
    for (uint32_t u : keys) {
        uint64_t p = pass[u], d = drop[u];
        uint64_t bpv = bp[u], bdv = bd[u];
        total_pass += p;
        total_drop += d;
        total_bp += bpv;
        total_bd += bdv;
        uint64_t att = p + d;
        double ratio = att ? (double)d / (double)att : 0.0;
        std::printf("%-6u | %-10llu | %-10llu | %-12llu | %-12llu | "
                    "%-10llu | %7.2f%%\n",
                    u, (unsigned long long)p, (unsigned long long)d,
                    (unsigned long long)bpv, (unsigned long long)bdv,
                    (unsigned long long)att, 100.0 * ratio);
    }
    std::printf("-------+------------+------------+--------------+"
                "--------------+------------+-----------\n");
    uint64_t att_total = total_pass + total_drop;
    double ratio_total =
        att_total ? (double)total_drop / (double)att_total : 0.0;
    std::printf("TOTALS : passed=%llu dropped=%llu bytes_pass=%llu "
                "bytes_drop=%llu attempted=%llu drop_ratio=%.2f%%\n",
                (unsigned long long)total_pass,
                (unsigned long long)total_drop,
                (unsigned long long)total_bp,
                (unsigned long long)total_bd,
                (unsigned long long)att_total, 100.0 * ratio_total);

    if (fd_pass >= 0) close(fd_pass);
    if (fd_drop >= 0) close(fd_drop);
    if (fd_bp >= 0) close(fd_bp);
    if (fd_bd >= 0) close(fd_bd);

    bpfutil::close_pfd(pfd);
    for (auto& kv : map_fds) close(kv.second);
    return 0;
}

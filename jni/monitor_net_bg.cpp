// Task IV.A.2: attach the single raw_syscalls/sys_enter program in
// src/net_bg.c, sample per-UID event/byte counts, then print a leaderboard
// joined against /data/system/packages.list.

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

#include "bpf_util.h"

namespace {

const char* kProgPath  = "/sys/fs/bpf/prog_net_bg_tracepoint_raw_syscalls_sys_enter";
const char* kMapEvents = "/sys/fs/bpf/map_net_bg_uid_syscalls";
const char* kMapBytes  = "/sys/fs/bpf/map_net_bg_uid_bytes";

// Load /data/system/packages.list - each line is:
//   <package> <uid> <debug?> <dataDir> <seinfo> <gids> ...
// We only need the first two columns.
std::unordered_map<uint32_t, std::string> load_packages_list() {
    std::unordered_map<uint32_t, std::string> out;
    std::ifstream f("/data/system/packages.list");
    if (!f.is_open()) return out;
    std::string line;
    while (std::getline(f, line)) {
        std::istringstream iss(line);
        std::string pkg; uint32_t uid = 0;
        if (!(iss >> pkg >> uid)) continue;
        if (out.find(uid) == out.end()) out[uid] = pkg;
    }
    return out;
}

const char* known_uid_label(uint32_t uid) {
    switch (uid) {
        case 0:    return "root";
        case 1000: return "system";
        case 1001: return "radio";
        case 1002: return "bluetooth";
        case 1010: return "wifi";
        case 1013: return "mediaserver";
        case 1014: return "dhcp";
        case 1019: return "drm";
        case 1021: return "gps";
        case 1036: return "logd";
        case 1053: return "webview_zygote";
        case 1066: return "statsd";
        case 1069: return "incidentd";
        case 2000: return "shell";
        case 9999: return "nobody";
    }
    return nullptr;
}

std::string resolve_uid(uint32_t uid,
                        const std::unordered_map<uint32_t, std::string>& pkgs) {
    const char* known = known_uid_label(uid);
    if (known) return known;
    auto it = pkgs.find(uid);
    if (it != pkgs.end()) return it->second;
    if (uid >= 10000 && uid < 20000) return "(app)";
    if (uid >= 99000)                return "(isolated)";
    return "(unknown)";
}

struct Row {
    uint32_t uid;
    uint64_t events;
    uint64_t bytes;
};

}  // namespace

int main(int argc, char** argv) {
    unsigned window_s = 60;
    if (argc > 1) window_s = (unsigned)std::strtoul(argv[1], nullptr, 10);
    if (window_s == 0) window_s = 60;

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

    int ev_fd = bpfutil::bpf_obj_get(kMapEvents, BPF_F_RDONLY);
    int by_fd = bpfutil::bpf_obj_get(kMapBytes,  BPF_F_RDONLY);
    if (ev_fd < 0 || by_fd < 0) {
        std::fprintf(stderr, "BPF_OBJ_GET maps failed: %s\n", strerror(errno));
        bpfutil::close_pfd(pfd);
        return 1;
    }

    std::vector<Row> rows;
    uint32_t prev = 0;
    bool have_prev = false;
    while (true) {
        uint32_t next = 0;
        int rc = bpfutil::bpf_get_next_key(ev_fd,
                                           have_prev ? &prev : nullptr,
                                           &next);
        if (rc != 0) break;
        Row r{};
        r.uid = next;
        if (bpfutil::bpf_lookup_elem(ev_fd, &next, &r.events) != 0) r.events = 0;
        if (bpfutil::bpf_lookup_elem(by_fd, &next, &r.bytes)  != 0) r.bytes  = 0;
        rows.push_back(r);
        prev = next;
        have_prev = true;
    }

    std::sort(rows.begin(), rows.end(), [](const Row& a, const Row& b) {
        return a.events > b.events;
    });

    auto pkgs = load_packages_list();

    uint64_t total_events = 0, total_bytes = 0;
    for (const auto& r : rows) { total_events += r.events; total_bytes += r.bytes; }

    std::printf("\nBackground network syscall leaderboard (window = %u s)\n", window_s);
    std::printf("%-6s | %-30s | %-10s | %-11s | %-11s\n",
                "UID", "package / label", "events", "events/s", "bytes");
    std::printf("-------+--------------------------------+------------+-------------+-------------\n");

    size_t shown = 0;
    constexpr size_t kMaxRows = 40;
    for (const auto& r : rows) {
        if (shown++ >= kMaxRows) break;
        std::string label = resolve_uid(r.uid, pkgs);
        if (label.size() > 30) label = label.substr(0, 27) + "...";
        std::printf("%-6u | %-30s | %-10llu | %10.2f  | %-11llu\n",
                    r.uid, label.c_str(),
                    (unsigned long long)r.events,
                    (double)r.events / (double)window_s,
                    (unsigned long long)r.bytes);
    }
    std::printf("-------+--------------------------------+------------+-------------+-------------\n");
    std::printf("TOTALS : events=%llu  bytes=%llu  unique UIDs=%zu  (%.2f events/s overall)\n",
                (unsigned long long)total_events,
                (unsigned long long)total_bytes,
                rows.size(),
                (double)total_events / (double)window_s);

    close(ev_fd);
    close(by_fd);
    bpfutil::close_pfd(pfd);
    return 0;
}

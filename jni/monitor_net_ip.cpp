// Exploration Part II: user-space driver for src/net_ip.c.
//
// Registers kprobes on the protocol-layer send/recv entry points
// (tcp_sendmsg, tcp_recvmsg, udp_sendmsg, udpv6_sendmsg, udp_recvmsg,
// udpv6_recvmsg), attaches the pinned BPF programs, samples for the
// configured window, then dumps a per-UID leaderboard of IP-only
// egress and ingress activity.
//
// We hook at the protocol layer — not at inet_sendmsg/inet_recvmsg —
// because on Pixel 9's GKI 6.x kernel the socket-ops vtable is dispatched
// through LLVM-CFI `.cfi_jt` jump tables, so kprobes on the canonical
// inet_*msg symbols attach but never fire. The tcp_*/udp_* entry points
// are called by name from the kernel and are therefore CFI-immune.
//
// Output format deliberately mirrors monitor_net_bg so a single analyzer
// can handle both (distinguishes the two by directory / filename).

#include <algorithm>
#include <array>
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
#include "kprobe_attach.h"

namespace {

// One hook row per kprobe. Ingress flag is only used for logging; the
// actual attribution is baked into the BPF program (it already writes
// into the eg vs ig maps directly).
struct Hook {
    const char* symbol;        // kernel symbol we kprobe
    const char* probe_name;    // unique tracefs kprobe name
    const char* pin_path;      // pinned program path
    bool        ingress;       // for the startup banner only
};

// Pin-name convention: prog_<obj>_<section-with-'/'->'_'>.
// Section "kprobe/tcp_sendmsg" -> "kprobe_tcp_sendmsg".
constexpr std::array<Hook, 6> kHooks = {{
    {"tcp_sendmsg",   "op_tcp_sendmsg_in",
     "/sys/fs/bpf/prog_net_ip_kprobe_tcp_sendmsg",   false},
    {"udp_sendmsg",   "op_udp_sendmsg_in",
     "/sys/fs/bpf/prog_net_ip_kprobe_udp_sendmsg",   false},
    {"udpv6_sendmsg", "op_udpv6_sendmsg_in",
     "/sys/fs/bpf/prog_net_ip_kprobe_udpv6_sendmsg", false},
    {"tcp_recvmsg",   "op_tcp_recvmsg_in",
     "/sys/fs/bpf/prog_net_ip_kprobe_tcp_recvmsg",   true },
    {"udp_recvmsg",   "op_udp_recvmsg_in",
     "/sys/fs/bpf/prog_net_ip_kprobe_udp_recvmsg",   true },
    {"udpv6_recvmsg", "op_udpv6_recvmsg_in",
     "/sys/fs/bpf/prog_net_ip_kprobe_udpv6_recvmsg", true },
}};

const char* kMapEgEv = "/sys/fs/bpf/map_net_ip_ip_eg_events";
const char* kMapEgBy = "/sys/fs/bpf/map_net_ip_ip_eg_bytes";
const char* kMapIgEv = "/sys/fs/bpf/map_net_ip_ip_ig_events";
const char* kMapIgBy = "/sys/fs/bpf/map_net_ip_ip_ig_bytes";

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
    if (uid == (uint32_t)-1)         return "(kernel)";
    if (uid >= 99000)                return "(isolated)";
    return "(unknown)";
}

struct Row {
    uint32_t uid;
    uint64_t eg_events, eg_bytes;
    uint64_t ig_events, ig_bytes;
};

void drain_map(int fd, std::unordered_map<uint32_t, uint64_t>& into) {
    uint32_t prev = 0, next = 0;
    bool have_prev = false;
    while (true) {
        int rc = bpfutil::bpf_get_next_key(fd,
                                           have_prev ? &prev : nullptr,
                                           &next);
        if (rc != 0) break;
        uint64_t v = 0;
        if (bpfutil::bpf_lookup_elem(fd, &next, &v) == 0) {
            into[next] += v;
        }
        prev = next;
        have_prev = true;
    }
}

}  // namespace

int main(int argc, char** argv) {
    unsigned window_s = 60;
    if (argc > 1) window_s = (unsigned)std::strtoul(argv[1], nullptr, 10);
    if (window_s == 0) window_s = 60;

    bpfutil::check_environment();

    // Register each kprobe. A probe that fails to register (e.g., the
    // kernel was built without IPv6 UDP) is simply skipped; we continue
    // with the ones that work so the monitor is robust across kernels.
    std::vector<const Hook*> live_hooks;
    std::vector<int>         live_pfds;
    live_hooks.reserve(kHooks.size());
    live_pfds.reserve(kHooks.size());

    std::printf("kprobe attach report:\n");
    for (const auto& h : kHooks) {
        int id = bpfutil::register_kprobe_event(h.probe_name, h.symbol, false);
        if (id < 0) {
            std::printf("  %-14s  SKIP  (register failed; not in kallsyms?)\n",
                        h.symbol);
            continue;
        }
        int pfd = bpfutil::attach_tp_prog(h.pin_path, id);
        if (pfd < 0) {
            std::printf("  %-14s  SKIP  (attach failed: pin=%s)\n",
                        h.symbol, h.pin_path);
            bpfutil::unregister_kprobe_event(h.probe_name);
            continue;
        }
        std::printf("  %-14s  OK    id=%d  dir=%s\n",
                    h.symbol, id, h.ingress ? "ingress" : "egress");
        live_hooks.push_back(&h);
        live_pfds.push_back(pfd);
    }

    if (live_hooks.empty()) {
        std::fprintf(stderr,
                     "Error: no protocol-layer kprobes could be attached. "
                     "Make sure bpfloader has pinned prog_net_ip_* under "
                     "/sys/fs/bpf and that tracefs is writable (adb root).\n");
        return 1;
    }

    std::printf("Attached %zu/%zu hooks. Sampling for %u s...\n",
                live_hooks.size(), kHooks.size(), window_s);
    sleep(window_s);

    int fd_eg_ev = bpfutil::bpf_obj_get(kMapEgEv, BPF_F_RDONLY);
    int fd_eg_by = bpfutil::bpf_obj_get(kMapEgBy, BPF_F_RDONLY);
    int fd_ig_ev = bpfutil::bpf_obj_get(kMapIgEv, BPF_F_RDONLY);
    int fd_ig_by = bpfutil::bpf_obj_get(kMapIgBy, BPF_F_RDONLY);
    if (fd_eg_ev < 0 || fd_eg_by < 0 || fd_ig_ev < 0 || fd_ig_by < 0) {
        std::fprintf(stderr, "BPF_OBJ_GET maps failed: %s\n", strerror(errno));
        for (int pfd : live_pfds) bpfutil::close_pfd(pfd);
        for (const Hook* h : live_hooks)
            bpfutil::unregister_kprobe_event(h->probe_name);
        return 1;
    }

    std::unordered_map<uint32_t, uint64_t> eg_ev, eg_by, ig_ev, ig_by;
    drain_map(fd_eg_ev, eg_ev);
    drain_map(fd_eg_by, eg_by);
    drain_map(fd_ig_ev, ig_ev);
    drain_map(fd_ig_by, ig_by);

    std::unordered_map<uint32_t, Row> rows;
    auto touch = [&](uint32_t uid) -> Row& {
        auto it = rows.find(uid);
        if (it != rows.end()) return it->second;
        Row r{}; r.uid = uid;
        return rows.emplace(uid, r).first->second;
    };
    for (const auto& kv : eg_ev) touch(kv.first).eg_events = kv.second;
    for (const auto& kv : eg_by) touch(kv.first).eg_bytes  = kv.second;
    for (const auto& kv : ig_ev) touch(kv.first).ig_events = kv.second;
    for (const auto& kv : ig_by) touch(kv.first).ig_bytes  = kv.second;

    std::vector<Row> sorted;
    sorted.reserve(rows.size());
    uint64_t total_events = 0, total_bytes = 0;
    for (const auto& kv : rows) {
        sorted.push_back(kv.second);
        total_events += kv.second.eg_events + kv.second.ig_events;
        total_bytes  += kv.second.eg_bytes  + kv.second.ig_bytes;
    }
    std::sort(sorted.begin(), sorted.end(), [](const Row& a, const Row& b) {
        return (a.eg_events + a.ig_events) > (b.eg_events + b.ig_events);
    });

    auto pkgs = load_packages_list();

    std::printf("\nBackground IP socket leaderboard "
                "(tcp+udp send/recv, window = %u s)\n", window_s);
    std::printf("%-6s | %-30s | %-10s | %-11s | %-11s\n",
                "UID", "package / label", "events", "events/s", "bytes");
    std::printf("-------+--------------------------------+------------+"
                "-------------+-------------\n");

    size_t shown = 0;
    constexpr size_t kMaxRows = 40;
    for (const auto& r : sorted) {
        if (shown++ >= kMaxRows) break;
        std::string label = resolve_uid(r.uid, pkgs);
        if (label.size() > 30) label = label.substr(0, 27) + "...";
        uint64_t ev = r.eg_events + r.ig_events;
        uint64_t by = r.eg_bytes  + r.ig_bytes;
        std::printf("%-6u | %-30s | %-10llu |     %7.2f | %-11llu\n",
                    r.uid, label.c_str(),
                    (unsigned long long)ev,
                    (double)ev / (double)window_s,
                    (unsigned long long)by);
    }
    std::printf("-------+--------------------------------+------------+"
                "-------------+-------------\n");
    std::printf("TOTALS : events=%llu  bytes=%llu  unique UIDs=%zu  "
                "(%.2f events/s overall)\n",
                (unsigned long long)total_events,
                (unsigned long long)total_bytes,
                sorted.size(),
                (double)total_events / (double)window_s);

    uint64_t t_ege = 0, t_ige = 0, t_egb = 0, t_igb = 0;
    for (const auto& r : sorted) {
        t_ege += r.eg_events; t_ige += r.ig_events;
        t_egb += r.eg_bytes;  t_igb += r.ig_bytes;
    }
    std::printf("SPLIT  : egress_events=%llu ingress_events=%llu "
                "egress_bytes=%llu ingress_bytes=%llu\n",
                (unsigned long long)t_ege,
                (unsigned long long)t_ige,
                (unsigned long long)t_egb,
                (unsigned long long)t_igb);

    close(fd_eg_ev); close(fd_eg_by);
    close(fd_ig_ev); close(fd_ig_by);
    for (int pfd : live_pfds) bpfutil::close_pfd(pfd);
    for (const Hook* h : live_hooks)
        bpfutil::unregister_kprobe_event(h->probe_name);
    return 0;
}

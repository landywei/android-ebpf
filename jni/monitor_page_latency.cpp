// Task C: dynamically create a kprobe + kretprobe on __alloc_pages via
// tracefs, attach the pinned BPF programs from src/page_latency.c, sample
// for a window, then dump the log2(ns) latency histogram.

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "bpf_util.h"
#include "kprobe_attach.h"

namespace {
// Pin name convention: prog_<obj>_<section-with-'/'->'_'>.
// Section "kprobe/__alloc_pages" -> "kprobe___alloc_pages" (the single '/'
// becomes '_', and __alloc_pages already contributes two underscores).
const char* kProgEnter = "/sys/fs/bpf/prog_page_latency_kprobe___alloc_pages";
const char* kProgExit  = "/sys/fs/bpf/prog_page_latency_kretprobe___alloc_pages";
const char* kMapPath   = "/sys/fs/bpf/map_page_latency_lat_hist";
const char* kInName    = "op_alloc_pages_in";
const char* kOutName   = "op_alloc_pages_out";
constexpr uint32_t kSlots = 32;
}  // namespace

static void print_bar(uint64_t count, uint64_t max_count) {
    constexpr int kBarWidth = 40;
    int fill = 0;
    if (max_count > 0) {
        fill = (int)((double)count / (double)max_count * kBarWidth);
        if (fill > kBarWidth) fill = kBarWidth;
    }
    for (int i = 0; i < fill; ++i) std::fputc('#', stdout);
}

// Build a human-readable range string "[2^k ns, 2^(k+1) ns)".
static std::string range_label(uint32_t k) {
    auto humanize = [](double ns) {
        char buf[32];
        if (ns < 1e3)           std::snprintf(buf, sizeof(buf), "%6.0f ns", ns);
        else if (ns < 1e6)      std::snprintf(buf, sizeof(buf), "%6.2f us", ns / 1e3);
        else if (ns < 1e9)      std::snprintf(buf, sizeof(buf), "%6.2f ms", ns / 1e6);
        else                    std::snprintf(buf, sizeof(buf), "%6.2f s",  ns / 1e9);
        return std::string(buf);
    };
    double lo = std::pow(2.0, (double)k);
    double hi = std::pow(2.0, (double)(k + 1));
    return "[" + humanize(lo) + ", " + humanize(hi) + ")";
}

int main(int argc, char** argv) {
    unsigned window_s = 10;
    if (argc > 1) window_s = (unsigned)std::strtoul(argv[1], nullptr, 10);
    if (window_s == 0) window_s = 10;

    bpfutil::check_environment();

    int id_in  = bpfutil::register_kprobe_event(kInName,  "__alloc_pages", false);
    int id_out = bpfutil::register_kprobe_event(kOutName, "__alloc_pages", true);
    if (id_in < 0 || id_out < 0) {
        std::fprintf(stderr, "Error: could not register kprobes on __alloc_pages\n"
                             "Hint: need adb root + writable tracefs.\n");
        if (id_in  >= 0) bpfutil::unregister_kprobe_event(kInName);
        if (id_out >= 0) bpfutil::unregister_kprobe_event(kOutName);
        return 1;
    }
    std::printf("kprobe ids: enter=%d exit=%d\n", id_in, id_out);

    int pfd_in  = bpfutil::attach_tp_prog(kProgEnter, id_in);
    int pfd_out = bpfutil::attach_tp_prog(kProgExit,  id_out);
    if (pfd_in < 0 || pfd_out < 0) {
        if (pfd_in  >= 0) bpfutil::close_pfd(pfd_in);
        if (pfd_out >= 0) bpfutil::close_pfd(pfd_out);
        bpfutil::unregister_kprobe_event(kInName);
        bpfutil::unregister_kprobe_event(kOutName);
        return 1;
    }

    std::printf("Attached. Sampling __alloc_pages latency for %u s...\n", window_s);
    sleep(window_s);

    int map_fd = bpfutil::bpf_obj_get(kMapPath, BPF_F_RDONLY);
    if (map_fd < 0) {
        std::fprintf(stderr, "BPF_OBJ_GET %s: %s\n", kMapPath, strerror(errno));
        bpfutil::close_pfd(pfd_in);
        bpfutil::close_pfd(pfd_out);
        bpfutil::unregister_kprobe_event(kInName);
        bpfutil::unregister_kprobe_event(kOutName);
        return 1;
    }

    uint64_t counts[kSlots] = {0};
    uint64_t total = 0, maxc = 0;
    for (uint32_t k = 0; k < kSlots; ++k) {
        uint64_t c = 0;
        if (bpfutil::bpf_lookup_elem(map_fd, &k, &c) == 0) {
            counts[k] = c;
            total += c;
            if (c > maxc) maxc = c;
        }
    }

    std::printf("\n__alloc_pages latency histogram (window = %u s)\n", window_s);
    std::printf("bucket | range                         | count      |   %%    | histogram\n");
    std::printf("-------+-------------------------------+------------+--------+----------------------------------------\n");

    // p50/p99 by cumulative count across buckets.
    uint64_t cum = 0;
    uint32_t p50_bucket = 0, p99_bucket = 0;
    bool p50_set = false, p99_set = false;
    for (uint32_t k = 0; k < kSlots; ++k) {
        cum += counts[k];
        if (!p50_set && total && cum * 2 >= total) { p50_bucket = k; p50_set = true; }
        if (!p99_set && total && cum * 100 >= total * 99) { p99_bucket = k; p99_set = true; }
    }

    for (uint32_t k = 0; k < kSlots; ++k) {
        double pct = total ? 100.0 * counts[k] / (double)total : 0.0;
        if (counts[k] == 0 && total > 0 && k < p99_bucket - 2) continue;  // trim leading zeros
        std::printf("%-6u | %-29s | %-10llu | %5.2f%% | ",
                    k, range_label(k).c_str(),
                    (unsigned long long)counts[k], pct);
        print_bar(counts[k], maxc);
        std::printf("\n");
    }
    std::printf("-------+-------------------------------+------------+--------+\n");
    std::printf("TOTAL samples: %llu  (%.1f /s)\n",
                (unsigned long long)total, (double)total / (double)window_s);
    if (p50_set) std::printf("p50 bucket: %u  %s\n", p50_bucket, range_label(p50_bucket).c_str());
    if (p99_set) std::printf("p99 bucket: %u  %s\n", p99_bucket, range_label(p99_bucket).c_str());

    close(map_fd);
    bpfutil::close_pfd(pfd_in);
    bpfutil::close_pfd(pfd_out);
    bpfutil::unregister_kprobe_event(kInName);
    bpfutil::unregister_kprobe_event(kOutName);
    return 0;
}

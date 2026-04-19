#include <linux/bpf.h>
#include <stdbool.h>
#include <stdint.h>
#include <bpf_helpers.h>

struct pt_regs;  // opaque to silence -Wvisibility; context is not dereferenced.

/*
 * Task C: per-page-allocation latency, measured with kprobe + kretprobe on
 * __alloc_pages(). Entry stashes bpf_ktime_get_ns() keyed by pid_tgid; exit
 * subtracts and bumps a log2(ns) histogram.
 *
 * Section names kprobe/ and kretprobe/ are honoured by Android's bpfloader
 * (see android-ebpf-deps/system/bpf/loader/Loader.cpp, sectionNameTypes[]).
 * Android bpfloader only *loads + pins* these; the monitor must dynamically
 * create the kprobe via tracefs and then attach using PERF_TYPE_TRACEPOINT.
 */

#define LAT_BUCKETS 32

DEFINE_BPF_MAP(start_ns, HASH, uint64_t, uint64_t, 10240);
DEFINE_BPF_MAP(lat_hist, ARRAY, uint32_t, uint64_t, LAT_BUCKETS);

static __always_inline uint32_t log2_bucket(uint64_t ns) {
    // Clamp small values into bucket 0 and find floor(log2(ns)) otherwise.
    if (ns <= 1) return 0;
    uint32_t b = 0;
    // Unrolled so the verifier sees a bounded loop.
    #pragma unroll
    for (uint32_t i = 1; i < LAT_BUCKETS; ++i) {
        if (ns >> i) b = i;
    }
    if (b >= LAT_BUCKETS) b = LAT_BUCKETS - 1;
    return b;
}

DEFINE_BPF_PROG("kprobe/__alloc_pages", AID_ROOT, AID_SYSTEM, kp_enter)
(struct pt_regs *ctx) {
    uint64_t key = bpf_get_current_pid_tgid();
    uint64_t ts  = bpf_ktime_get_ns();
    bpf_start_ns_update_elem(&key, &ts, BPF_ANY);
    return 1;
}

DEFINE_BPF_PROG("kretprobe/__alloc_pages", AID_ROOT, AID_SYSTEM, kp_exit)
(struct pt_regs *ctx) {
    uint64_t key = bpf_get_current_pid_tgid();
    uint64_t *startp = bpf_start_ns_lookup_elem(&key);
    if (!startp) return 1;
    uint64_t delta = bpf_ktime_get_ns() - *startp;
    bpf_start_ns_delete_elem(&key);

    uint32_t slot = log2_bucket(delta);
    uint64_t *hp = bpf_lat_hist_lookup_elem(&slot);
    if (hp) __sync_fetch_and_add(hp, 1);
    return 1;
}

LICENSE("GPL");

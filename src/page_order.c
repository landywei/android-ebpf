#include <linux/bpf.h>
#include <stdbool.h>
#include <stdint.h>
#include <bpf_helpers.h>

/*
 * Task B: histogram of the `order` argument of every successful page
 * allocation, sampled via the kmem/mm_page_alloc tracepoint.
 *
 * The 12 slots cover orders 0..10 (single 4K page up to ~4MiB on a
 * 4K-page arm64 kernel). Slot 11 captures anything larger (shouldn't
 * happen under normal workloads).
 */

#define ORDER_SLOTS 12

DEFINE_BPF_MAP(order_hist, ARRAY, uint32_t, uint64_t, ORDER_SLOTS);

/*
 * kmem:mm_page_alloc tracepoint format (kernel/events/trace_events_kmem.h):
 *   struct trace_entry ent;       // 8 bytes, inaccessible from BPF
 *   unsigned long pfn;
 *   unsigned int  order;
 *   gfp_t         gfp_flags;      // unsigned int
 *   int           migratetype;
 */
struct mm_page_alloc_args {
    char          __bpf_unused_tp_head[8];
    unsigned long pfn;
    unsigned int  order;
    unsigned int  gfp_flags;
    int           migratetype;
};

DEFINE_BPF_PROG("tracepoint/kmem/mm_page_alloc", AID_ROOT, AID_SYSTEM, tp_page_alloc)
(struct mm_page_alloc_args *args) {
    uint32_t slot = args->order;
    if (slot >= ORDER_SLOTS) slot = ORDER_SLOTS - 1;
    uint64_t *val = bpf_order_hist_lookup_elem(&slot);
    if (val) __sync_fetch_and_add(val, 1);
    return 1;
}

LICENSE("GPL");

#include <linux/bpf.h>
#include <stdbool.h>
#include <stdint.h>
#include <bpf_helpers.h>

/*
 * Mitigation: per-UID egress coalescer.
 *
 * Runs as a cgroup_skb/egress BPF program, attached by the user-space
 * loader (monitor_coalesce) to the cgroup-v2 root. For each egress
 * packet:
 *
 *   1. Read the socket's UID via bpf_get_socket_uid().
 *   2. Look up the UID in `coalesce_uids`. If absent  => pass (we do
 *      not govern this UID; bookkeeping stays off the critical path).
 *   3. Read `coalesce_cfg[1]` (the "enabled" flag). If zero  => pass,
 *      but still bump the per-UID passed counter so Arm A (gate off)
 *      and Arm B (gate on) are measured on the same ruler.
 *   4. Gate on: compare bpf_ktime_get_ns() against `next_allowed[uid]`.
 *      If the UID is still in its suppression window  => drop and
 *      bump `stats_dropped[uid]` / `bytes_dropped[uid]`. Otherwise,
 *      allow the packet, set `next_allowed[uid] = now + window_ns`,
 *      and bump `stats_passed[uid]` / `bytes_passed[uid]`.
 *
 * This is the simplest possible coalescer: one egress per window per
 * UID. It is a rate-limiter, not a packet-queue, because the Android
 * bpfloader ecosystem does not expose a packet-queuing mechanism we
 * could reach from a program loaded this way. The choice is defensible
 * for this experiment because (a) TCP retransmits will naturally
 * re-drive a dropped SYN / data segment on the next window, and
 * (b) the "wakeup-second" metric we care about is bounded by the
 * pass rate anyway: at most one wakeup per window per UID.
 *
 * Report framing:
 *   - Section 7.5: "Mitigation: per-UID egress coalescing".
 *   - Section 7.6: "Results", reporting passed/dropped reductions,
 *     wakeup-second proxy, and the sched_ext-style programmability
 *     argument (the same mechanism can express any per-UID policy).
 */

/* bpf_get_socket_uid lives in bpf_net_helpers.h, which is not on our
 * include path; inline just the one declaration we need rather than
 * adding a new -I to the Makefile. */
static uint32_t (*bpf_get_socket_uid)(struct __sk_buff *skb)
    = (void *)BPF_FUNC_get_socket_uid;

#define COALESCE_MAX_UIDS 256
#define DEFAULT_WINDOW_NS  (30ULL * 1000000000ULL)  /* 30 s */

/* Configuration — written by monitor_coalesce. */
DEFINE_BPF_MAP(coalesce_uids, HASH,  uint32_t, uint8_t,  COALESCE_MAX_UIDS);
/* ARRAY of two u64s: [0]=window_ns, [1]=enabled (0/1). */
DEFINE_BPF_MAP(coalesce_cfg,  ARRAY, uint32_t, uint64_t, 2);

/* Per-UID state. */
DEFINE_BPF_MAP(next_allowed,  HASH, uint32_t, uint64_t, COALESCE_MAX_UIDS);
DEFINE_BPF_MAP(stats_passed,  HASH, uint32_t, uint64_t, COALESCE_MAX_UIDS);
DEFINE_BPF_MAP(stats_dropped, HASH, uint32_t, uint64_t, COALESCE_MAX_UIDS);
DEFINE_BPF_MAP(bytes_passed,  HASH, uint32_t, uint64_t, COALESCE_MAX_UIDS);
DEFINE_BPF_MAP(bytes_dropped, HASH, uint32_t, uint64_t, COALESCE_MAX_UIDS);

/* Small helper: counter += delta, creating the entry if missing. The
 * typed map wrappers emitted by DEFINE_BPF_MAP are macro-generated, so
 * we inline one helper per map rather than trying to pass a map handle. */
#define BUMP(MAP, uid_p, delta) do {                                   \
    uint64_t __d = (delta);                                            \
    uint64_t *__v = bpf_##MAP##_lookup_elem((uid_p));                  \
    if (__v) {                                                         \
        __sync_fetch_and_add(__v, __d);                                \
    } else {                                                           \
        bpf_##MAP##_update_elem((uid_p), &__d, BPF_NOEXIST);           \
    }                                                                  \
} while (0)

DEFINE_BPF_PROG_EXT("cgroupskb/egress/coalesce",
                    AID_ROOT, AID_SYSTEM, egress_coalesce,
                    KVER_NONE, KVER_INF,
                    BPFLOADER_MIN_VER, BPFLOADER_MAX_VER,
                    MANDATORY, "", "",
                    LOAD_ON_ENG, LOAD_ON_USER, LOAD_ON_USERDEBUG)
(struct __sk_buff *skb) {
    uint32_t uid = bpf_get_socket_uid(skb);

    /* (2) Only govern UIDs explicitly placed in the coalesce set. */
    uint8_t *in_set = bpf_coalesce_uids_lookup_elem(&uid);
    if (!in_set) {
        return 1;  /* pass, no bookkeeping */
    }

    /* Always record what we saw for UIDs in our set, so Arm A
     * (enabled=0) still produces a ground-truth "attempted" count that
     * is directly comparable to Arm B's passed+dropped. */
    uint64_t len = (uint64_t)skb->len;

    uint32_t idx_enabled = 1;
    uint64_t *enabled_p = bpf_coalesce_cfg_lookup_elem(&idx_enabled);
    uint64_t enabled = enabled_p ? *enabled_p : 0;

    if (enabled == 0) {
        /* Gate off: count and pass. */
        BUMP(stats_passed, &uid, 1);
        BUMP(bytes_passed, &uid, len);
        return 1;
    }

    /* (4) Gate on: per-UID token-bucket-of-one. */
    uint32_t idx_window = 0;
    uint64_t *window_p = bpf_coalesce_cfg_lookup_elem(&idx_window);
    uint64_t window = window_p && *window_p ? *window_p : DEFAULT_WINDOW_NS;

    uint64_t now  = bpf_ktime_get_ns();
    uint64_t *next_p = bpf_next_allowed_lookup_elem(&uid);

    if (next_p && now < *next_p) {
        BUMP(stats_dropped, &uid, 1);
        BUMP(bytes_dropped, &uid, len);
        return 0;  /* drop */
    }

    uint64_t new_next = now + window;
    bpf_next_allowed_update_elem(&uid, &new_next, BPF_ANY);
    BUMP(stats_passed, &uid, 1);
    BUMP(bytes_passed, &uid, len);
    return 1;
}

LICENSE("GPL");

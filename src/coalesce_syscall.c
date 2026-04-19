#include <linux/bpf.h>
#include <stdbool.h>
#include <stdint.h>
#include <bpf_helpers.h>

/*
 * Syscall-layer fallback for the per-UID coalescer (report §7.3.4).
 *
 * Stock Pixel-class Android often lacks cgroup-BPF delegation (empty
 * cgroup.controllers), so cgroup_skb/egress attach is impossible
 * (monitor_coalesce exits before loading). This program applies the
 * same policy as src/coalesce.c but at raw_syscalls/sys_enter for
 * egress sends only: sendto (206) and sendmsg (211), arm64 ABI.
 *
 * Semantics differ from cgroup_skb:
 *   - Counts syscall attempts, not IP packets (ncHandshake uses several
 *     syscalls per connection).
 *   - Includes AF_UNIX / AF_NETLINK sends for the monitored UID; place
 *     only the chatter workload under test and scope UIDs narrowly.
 * Byte accounting uses sendto's len argument; sendmsg carries no simple
 * len here, so bytes for sendmsg are counted as 0 (events still count).
 */

#define NR_SENDTO   206
#define NR_SENDMSG  211

#define COALESCE_MAX_UIDS 256
#define DEFAULT_WINDOW_NS  (30ULL * 1000000000ULL)

DEFINE_BPF_MAP(sc_uids, HASH, uint32_t, uint8_t, COALESCE_MAX_UIDS);
DEFINE_BPF_MAP(sc_cfg, ARRAY, uint32_t, uint64_t, 2);
DEFINE_BPF_MAP(sc_next_allowed, HASH, uint32_t, uint64_t, COALESCE_MAX_UIDS);
DEFINE_BPF_MAP(sc_stats_passed, HASH, uint32_t, uint64_t, COALESCE_MAX_UIDS);
DEFINE_BPF_MAP(sc_stats_dropped, HASH, uint32_t, uint64_t, COALESCE_MAX_UIDS);
DEFINE_BPF_MAP(sc_bytes_passed, HASH, uint32_t, uint64_t, COALESCE_MAX_UIDS);
DEFINE_BPF_MAP(sc_bytes_dropped, HASH, uint32_t, uint64_t, COALESCE_MAX_UIDS);

struct sys_enter_args {
    char          __bpf_unused_tp_head[8];
    long          id;
    unsigned long args[6];
};

static __always_inline uint32_t current_uid(void) {
    return (uint32_t)(bpf_get_current_uid_gid() & 0xffffffff);
}

#define BUMP(MAP, uid_p, delta) do {                                   \
    uint64_t __d = (delta);                                            \
    uint64_t *__v = bpf_##MAP##_lookup_elem((uid_p));                  \
    if (__v) {                                                         \
        __sync_fetch_and_add(__v, __d);                                \
    } else {                                                           \
        bpf_##MAP##_update_elem((uid_p), &__d, BPF_NOEXIST);           \
    }                                                                  \
} while (0)

DEFINE_BPF_PROG("tracepoint/raw_syscalls/sys_enter", AID_ROOT, AID_SYSTEM,
                tp_coalesce_sc)
(struct sys_enter_args *args) {
    long id = args->id;
    if (id != NR_SENDTO && id != NR_SENDMSG) {
        return 1;
    }

    uint32_t uid = current_uid();
    uint8_t *in_set = bpf_sc_uids_lookup_elem(&uid);
    if (!in_set) {
        return 1;
    }

    uint64_t len = 0;
    if (id == NR_SENDTO) {
        len = (uint64_t)args->args[2];
    }

    uint32_t idx_enabled = 1;
    uint64_t *enabled_p = bpf_sc_cfg_lookup_elem(&idx_enabled);
    uint64_t enabled = enabled_p ? *enabled_p : 0;

    if (enabled == 0) {
        BUMP(sc_stats_passed, &uid, 1);
        BUMP(sc_bytes_passed, &uid, len);
        return 1;
    }

    uint32_t idx_window = 0;
    uint64_t *window_p = bpf_sc_cfg_lookup_elem(&idx_window);
    uint64_t window = window_p && *window_p ? *window_p : DEFAULT_WINDOW_NS;

    uint64_t now = bpf_ktime_get_ns();
    uint64_t *next_p = bpf_sc_next_allowed_lookup_elem(&uid);

    if (next_p && now < *next_p) {
        BUMP(sc_stats_dropped, &uid, 1);
        BUMP(sc_bytes_dropped, &uid, len);
        return 1;
    }

    uint64_t new_next = now + window;
    bpf_sc_next_allowed_update_elem(&uid, &new_next, BPF_ANY);
    BUMP(sc_stats_passed, &uid, 1);
    BUMP(sc_bytes_passed, &uid, len);
    return 1;
}

LICENSE("GPL");

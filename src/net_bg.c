#include <linux/bpf.h>
#include <stdbool.h>
#include <stdint.h>
#include <bpf_helpers.h>

/*
 * Task IV.A.2: background network polling on Android.
 *
 * Per-UID counters for sendXX / recvXX syscall invocations plus a "bytes"
 * estimate extracted from the `len` argument where the syscall has one
 * (sendto / recvfrom). sendmsg / recvmsg carry no simple len, so they
 * contribute only to the event counter.
 *
 * Like Task A, this uses the single `raw_syscalls/sys_enter` tracepoint so
 * we do not depend on CONFIG_FTRACE_SYSCALLS.
 */

#define NR_SENDTO   206
#define NR_RECVFROM 207
#define NR_SENDMSG  211
#define NR_RECVMSG  212

DEFINE_BPF_MAP(uid_syscalls, HASH, uint32_t, uint64_t, 4096);
DEFINE_BPF_MAP(uid_bytes,    HASH, uint32_t, uint64_t, 4096);

struct sys_enter_args {
    char          __bpf_unused_tp_head[8];
    long          id;
    unsigned long args[6];
};

static __always_inline uint32_t current_uid(void) {
    return (uint32_t)(bpf_get_current_uid_gid() & 0xffffffff);
}

static __always_inline void bump_events(uint32_t uid) {
    uint64_t *v = bpf_uid_syscalls_lookup_elem(&uid);
    if (v) {
        __sync_fetch_and_add(v, 1);
    } else {
        uint64_t init = 1;
        bpf_uid_syscalls_update_elem(&uid, &init, BPF_NOEXIST);
    }
}

static __always_inline void bump_bytes(uint32_t uid, uint64_t n) {
    if (!n) return;
    uint64_t *v = bpf_uid_bytes_lookup_elem(&uid);
    if (v) {
        __sync_fetch_and_add(v, n);
    } else {
        bpf_uid_bytes_update_elem(&uid, &n, BPF_NOEXIST);
    }
}

DEFINE_BPF_PROG("tracepoint/raw_syscalls/sys_enter", AID_ROOT, AID_SYSTEM, tp_sys_enter)
(struct sys_enter_args *args) {
    long id = args->id;
    if (id != NR_SENDTO && id != NR_RECVFROM &&
        id != NR_SENDMSG && id != NR_RECVMSG) {
        return 1;
    }
    uint32_t uid = current_uid();
    bump_events(uid);
    if (id == NR_SENDTO || id == NR_RECVFROM) {
        // sendto / recvfrom arg[2] is `size_t len`.
        bump_bytes(uid, args->args[2]);
    }
    return 1;
}

LICENSE("GPL");

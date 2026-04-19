#include <linux/bpf.h>
#include <stdbool.h>
#include <stdint.h>
#include <bpf_helpers.h>

/*
 * Exploration Part II: protocol-layer counterpart to src/net_bg.c.
 *
 * Section 7.4.1 shows that a raw send/recv syscall counter is dominated
 * by AF_UNIX / AF_NETLINK local IPC (logd & friends) and therefore a
 * poor proxy for Wi-Fi / cellular activity.
 *
 * The first attempt at an IP-layer instrument hooked inet_sendmsg and
 * inet_recvmsg. On Pixel 9's GKI 6.x kernel those symbols exist in
 * kallsyms (so the kprobes attach) but are only reached through the
 * socket-ops vtable, and Android's LLVM-CFI build rewrites every indirect
 * call to go through a `.cfi_jt` jump-table shim. The canonical symbol
 * is therefore never executed, so the probes attach but never fire
 * (TOTALS: events=0 in every one of the 30 trials in runs_net_20260418_141951).
 *
 * The fix used here is to hook below the socket layer, at the protocol
 * implementation itself, where the kernel calls happen by name (not
 * through a function pointer) and CFI is not in the way:
 *
 *     int tcp_sendmsg   (struct sock *sk, struct msghdr *msg, size_t size);
 *     int tcp_recvmsg   (struct sock *sk, struct msghdr *msg, size_t len,
 *                        int flags, int *addr_len);
 *     int udp_sendmsg   (struct sock *sk, struct msghdr *msg, size_t len);
 *     int udpv6_sendmsg (struct sock *sk, struct msghdr *msg, size_t len);
 *     int udp_recvmsg   (struct sock *sk, struct msghdr *msg, size_t len,
 *                        int flags, int *addr_len);
 *     int udpv6_recvmsg (struct sock *sk, struct msghdr *msg, size_t len,
 *                        int flags, int *addr_len);
 *
 * All six carry the byte count in register x2 (AAPCS64), so ctx->regs[2]
 * gives us the amount directly. On recv paths `size` is the caller-
 * requested buffer length (not bytes actually received); that matches
 * the book-keeping in monitor_net_bg so the numbers are comparable.
 *
 * The Android bpfloader only loads + pins these programs; the
 * user-space monitor (jni/monitor_net_ip.cpp) dynamically creates the
 * kprobe events via tracefs and attaches them with PERF_EVENT_IOC_SET_BPF.
 */

// linux/bpf.h already forward-declares struct pt_regs as opaque; we keep
// it opaque here and cast the ctx pointer to our own arm64-layout struct
// when we need to read a register.
struct pt_regs;

struct arm64_pt_regs {
    __u64 regs[31];
    __u64 sp;
    __u64 pc;
    __u64 pstate;
};

#define KPARM3(ctx) (((const struct arm64_pt_regs *)(ctx))->regs[2])

DEFINE_BPF_MAP(ip_eg_events, HASH, uint32_t, uint64_t, 4096);
DEFINE_BPF_MAP(ip_eg_bytes,  HASH, uint32_t, uint64_t, 4096);
DEFINE_BPF_MAP(ip_ig_events, HASH, uint32_t, uint64_t, 4096);
DEFINE_BPF_MAP(ip_ig_bytes,  HASH, uint32_t, uint64_t, 4096);

static __always_inline uint32_t current_uid(void) {
    return (uint32_t)(bpf_get_current_uid_gid() & 0xffffffffULL);
}

static __always_inline void bump_eg_events(uint32_t uid) {
    uint64_t *v = bpf_ip_eg_events_lookup_elem(&uid);
    if (v) {
        __sync_fetch_and_add(v, 1);
    } else {
        uint64_t one = 1;
        bpf_ip_eg_events_update_elem(&uid, &one, BPF_NOEXIST);
    }
}

static __always_inline void bump_eg_bytes(uint32_t uid, uint64_t n) {
    if (!n) return;
    uint64_t *v = bpf_ip_eg_bytes_lookup_elem(&uid);
    if (v) {
        __sync_fetch_and_add(v, n);
    } else {
        bpf_ip_eg_bytes_update_elem(&uid, &n, BPF_NOEXIST);
    }
}

static __always_inline void bump_ig_events(uint32_t uid) {
    uint64_t *v = bpf_ip_ig_events_lookup_elem(&uid);
    if (v) {
        __sync_fetch_and_add(v, 1);
    } else {
        uint64_t one = 1;
        bpf_ip_ig_events_update_elem(&uid, &one, BPF_NOEXIST);
    }
}

static __always_inline void bump_ig_bytes(uint32_t uid, uint64_t n) {
    if (!n) return;
    uint64_t *v = bpf_ip_ig_bytes_lookup_elem(&uid);
    if (v) {
        __sync_fetch_and_add(v, n);
    } else {
        bpf_ip_ig_bytes_update_elem(&uid, &n, BPF_NOEXIST);
    }
}

/*
 * DEFINE_BPF_PROG expands to a function body that re-declares `struct
 * pt_regs` at its own scope, so we can't hand `ctx` off to a shared
 * helper without hitting -Wincompatible-pointer-types. Use macros to
 * open-code the two tiny bodies instead.
 */
#define DO_EG(ctx) do {                                     \
    uint32_t __uid = current_uid();                         \
    bump_eg_events(__uid);                                  \
    bump_eg_bytes(__uid, (uint64_t)KPARM3(ctx));            \
} while (0)

#define DO_IG(ctx) do {                                     \
    uint32_t __uid = current_uid();                         \
    bump_ig_events(__uid);                                  \
    bump_ig_bytes(__uid, (uint64_t)KPARM3(ctx));            \
} while (0)

DEFINE_BPF_PROG("kprobe/tcp_sendmsg",   AID_ROOT, AID_SYSTEM, kp_tcp_eg)
(struct pt_regs *ctx) { DO_EG(ctx); return 0; }

DEFINE_BPF_PROG("kprobe/tcp_recvmsg",   AID_ROOT, AID_SYSTEM, kp_tcp_ig)
(struct pt_regs *ctx) { DO_IG(ctx); return 0; }

DEFINE_BPF_PROG("kprobe/udp_sendmsg",   AID_ROOT, AID_SYSTEM, kp_udp_eg)
(struct pt_regs *ctx) { DO_EG(ctx); return 0; }

DEFINE_BPF_PROG("kprobe/udpv6_sendmsg", AID_ROOT, AID_SYSTEM, kp_udpv6_eg)
(struct pt_regs *ctx) { DO_EG(ctx); return 0; }

DEFINE_BPF_PROG("kprobe/udp_recvmsg",   AID_ROOT, AID_SYSTEM, kp_udp_ig)
(struct pt_regs *ctx) { DO_IG(ctx); return 0; }

DEFINE_BPF_PROG("kprobe/udpv6_recvmsg", AID_ROOT, AID_SYSTEM, kp_udpv6_ig)
(struct pt_regs *ctx) { DO_IG(ctx); return 0; }

LICENSE("GPL");

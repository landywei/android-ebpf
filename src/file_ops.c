#include <linux/bpf.h>
#include <stdbool.h>
#include <stdint.h>
#include <bpf_helpers.h>

/*
 * Task A: file operation statistics.
 *
 * We attach to the single `raw_syscalls/sys_enter` tracepoint (which is
 * always available when kernel tracepoints are compiled in) and dispatch
 * on the syscall number in `args->id`. This avoids depending on
 * CONFIG_FTRACE_SYSCALLS (which is off on the Phase 1 Pixel 9 kernel and
 * therefore omits the `syscalls/sys_enter_<name>` per-syscall tracepoints).
 *
 * arm64 syscall numbers are the "generic" unistd ABI; the constants below
 * match <asm-generic/unistd.h> (via bionic's kernel uapi).
 */

#define OP_OPENAT   0
#define OP_READ     1
#define OP_WRITE    2
#define OP_CLOSE    3
#define OP_LSEEK    4
#define OP_FSYNC    5
#define OP_PREAD    6
#define OP_PWRITE   7
#define OP_SLOTS    8

// arm64 / generic syscall numbers.
#define NR_OPENAT   56
#define NR_CLOSE    57
#define NR_LSEEK    62
#define NR_READ     63
#define NR_WRITE    64
#define NR_PREAD64  67
#define NR_PWRITE64 68
#define NR_FSYNC    82

DEFINE_BPF_MAP(file_op_counts, ARRAY, uint32_t, uint64_t, OP_SLOTS);

/*
 * raw_syscalls/sys_enter tracepoint payload:
 *   struct trace_entry ent;       // 8 bytes, inaccessible from BPF
 *   long          id;             // syscall number
 *   unsigned long args[6];
 */
struct sys_enter_args {
    char          __bpf_unused_tp_head[8];
    long          id;
    unsigned long args[6];
};

static __always_inline int nr_to_slot(long id) {
    switch (id) {
        case NR_OPENAT:   return OP_OPENAT;
        case NR_READ:     return OP_READ;
        case NR_WRITE:    return OP_WRITE;
        case NR_CLOSE:    return OP_CLOSE;
        case NR_LSEEK:    return OP_LSEEK;
        case NR_FSYNC:    return OP_FSYNC;
        case NR_PREAD64:  return OP_PREAD;
        case NR_PWRITE64: return OP_PWRITE;
    }
    return -1;
}

DEFINE_BPF_PROG("tracepoint/raw_syscalls/sys_enter", AID_ROOT, AID_SYSTEM, tp_sys_enter)
(struct sys_enter_args *args) {
    int slot = nr_to_slot(args->id);
    if (slot < 0) return 1;
    uint32_t key = (uint32_t)slot;
    uint64_t *val = bpf_file_op_counts_lookup_elem(&key);
    if (val) __sync_fetch_and_add(val, 1);
    return 1;
}

LICENSE("GPL");

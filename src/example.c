#include <linux/bpf.h>
#include <stdbool.h>
#include <stdint.h>
#include <bpf_helpers.h>

DEFINE_BPF_MAP(cpu_pid_map, ARRAY, int, uint32_t, 1024);

/*
 * BPF tracepoint ctx is a perf raw buffer, layout == struct trace_event_raw_sched_switch
 * (see vmlinux.h / generated headers): starts with struct trace_entry (8 bytes).
 * Before BPF runs, the kernel overwrites those 8 bytes with struct pt_regs *
 * (kernel/events/core.c: perf_trace_run_bpf_submit). The verifier disallows reading
 * offsets < 8, so never touch the first word — only fields below.
 *
 * After the hidden header: same field order as TP_STRUCT__entry in trace/events/sched.h.
 */
struct switch_args {
    char __bpf_unused_tp_head[8];
    char prev_comm[16];
    int prev_pid;
    int prev_prio;
    long prev_state;
    char next_comm[16];
    int next_pid;
    int next_prio;
};

DEFINE_BPF_PROG("tracepoint/sched/sched_switch", AID_ROOT, AID_SYSTEM, tp_sched_switch)
(struct switch_args *args) {
    int key;
    uint32_t val;
    key = bpf_get_smp_processor_id();
    val = (uint32_t)args->next_pid;
    bpf_cpu_pid_map_update_elem(&key, &val, BPF_ANY); 
    return 1; // return 1 to avoid blocking simpleperf from receiving events
}
LICENSE("GPL");
#!/usr/bin/env bash
# collect_mitigation_syscall.sh
#
# Same A/B protocol as collect_mitigation_data.sh (report §7.5) but uses
# the syscall-layer coalescer (§7.3.4): monitor_coalesce_syscall +
# coalesce_syscall.o maps — no cgroup, no cgroup_skb attach.
#
# Use when monitor_coalesce fails preflight (empty cgroup.controllers).
#
# Device requirements:
#   - coalesce_syscall.o installed under /system/etc/bpf/ and bpfloader run
#     (reboot) so pins exist under /sys/fs/bpf/map_coalesce_syscall_* and
#     prog_coalesce_syscall_tracepoint_raw_syscalls_sys_enter
#   - /data/local/tmp/monitor_coalesce_syscall pushed
#   - adb root
#
# Environment (same as collect_mitigation_data.sh except CGROUP is unused):
#   TRIALS, WINDOW, WINDOW_NS, CHATTER_S, UIDS, CHATTER_SU_UID, OUTDIR, ADB

set -euo pipefail

TRIALS="${TRIALS:-10}"
WINDOW="${WINDOW:-120}"
WINDOW_NS="${WINDOW_NS:-30000000000}"
CHATTER_S="${CHATTER_S:-5}"
UIDS="${UIDS:-0}"
CHATTER_SU_UID="${CHATTER_SU_UID:-0}"
OUTDIR="${OUTDIR:-runs_mit_sc_$(date +%Y%m%d_%H%M%S)}"
ADB="${ADB:-adb}"

CHATTER_HOST="${CHATTER_HOST:-8.8.8.8}"
CHATTER_PORT="${CHATTER_PORT:-443}"
CHATTER_PIDFILE="/data/local/tmp/mit_chatter_sc.pid"
CHATTER_LOG="/data/local/tmp/mit_chatter_sc.log"

mkdir -p "$OUTDIR"
log()         { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
adb_sh()      { $ADB shell "$@"; }
adb_shsu()    { $ADB shell "su 0 $*"; }
adb_chatter() { $ADB shell "su $CHATTER_SU_UID $*"; }

ensure_device() {
    $ADB wait-for-device
    $ADB root >/dev/null 2>&1 || true
    $ADB wait-for-device
    if ! adb_sh "ls /data/local/tmp/monitor_coalesce_syscall" >/dev/null 2>&1; then
        echo "error: /data/local/tmp/monitor_coalesce_syscall missing" >&2
        exit 1
    fi
    for m in sc_uids sc_cfg sc_next_allowed sc_stats_passed sc_stats_dropped \
             sc_bytes_passed sc_bytes_dropped; do
        if ! adb_shsu "ls /sys/fs/bpf/map_coalesce_syscall_$m" >/dev/null 2>&1; then
            echo "error: /sys/fs/bpf/map_coalesce_syscall_$m missing" >&2
            echo "       push coalesce_syscall.o to /system/etc/bpf/ and reboot" >&2
            exit 1
        fi
    done
    if ! adb_shsu "ls /sys/fs/bpf/prog_coalesce_syscall_tracepoint_raw_syscalls_sys_enter" \
        >/dev/null 2>&1; then
        echo "error: pinned prog_coalesce_syscall_* missing (bpfloader did not load .o?)" >&2
        exit 1
    fi
}

start_chatter() {
    local probe
    probe=$(adb_chatter "sh -c 'echo | toybox nc -w 3 $CHATTER_HOST $CHATTER_PORT; echo rc=\$?'" \
            | tr -d '\r' | grep -oE 'rc=[0-9]+' | head -1)
    if [[ "$probe" != "rc=0" ]]; then
        echo "error: chatter endpoint $CHATTER_HOST:$CHATTER_PORT unreachable ($probe)" >&2
        exit 1
    fi
    log "chatter endpoint OK (nc $CHATTER_HOST:$CHATTER_PORT -> $probe)"

    adb_shsu "rm -f $CHATTER_PIDFILE $CHATTER_LOG"
    adb_chatter "nohup sh -c 'echo \$\$ > $CHATTER_PIDFILE; \
        while :; do echo | toybox nc -w 2 $CHATTER_HOST $CHATTER_PORT \
        > /dev/null 2>&1; sleep $CHATTER_S; done' \
        > $CHATTER_LOG 2>&1 < /dev/null &"
    sleep 1
    local pid
    pid=$(adb_shsu "cat $CHATTER_PIDFILE 2>/dev/null" | tr -d '\r')
    if [[ -z "$pid" ]]; then
        echo "error: failed to start chatter loop" >&2
        exit 1
    fi

    local actual_uid
    actual_uid=$(adb_shsu "sh -c 'grep ^Uid: /proc/$pid/status | awk \"{print \\\$2}\"'" \
                 | tr -d '\r')
    log "chatter loop started (pid=$pid uid=$actual_uid), interval=${CHATTER_S}s -> $CHATTER_HOST:$CHATTER_PORT"
    if [[ -n "$actual_uid" && "$actual_uid" != "$UIDS" ]]; then
        log "note: overriding UIDS=$actual_uid"
        UIDS="$actual_uid"
    fi
}

stop_chatter() {
    local pid
    pid=$(adb_shsu "cat $CHATTER_PIDFILE 2>/dev/null" | tr -d '\r')
    if [[ -n "$pid" ]]; then
        adb_shsu "kill -TERM $pid" >/dev/null 2>&1 || true
        sleep 1
        adb_shsu "kill -KILL $pid" >/dev/null 2>&1 || true
    fi
    adb_shsu "pkill -f 'toybox nc'" >/dev/null 2>&1 || true
    adb_shsu "rm -f $CHATTER_PIDFILE"
    log "chatter loop stopped"
}

trap 'stop_chatter' EXIT

record_metadata() {
    local f="$OUTDIR/metadata.txt"
    {
        echo "date                  : $(date)"
        echo "mitigation_mode       : syscall-layer (§7.3.4)"
        echo "device model          : $(adb_sh getprop ro.product.model | tr -d '\r')"
        echo "kernel version        : $(adb_sh uname -r | tr -d '\r')"
        echo "trials_per_arm        : $TRIALS"
        echo "window_s              : $WINDOW"
        echo "window_ns             : $WINDOW_NS"
        echo "uids                  : $UIDS"
        echo "bpf_object            : coalesce_syscall.o -> map_coalesce_syscall_*"
    } > "$f"
    log "metadata: $f"
}

run_arm() {
    local arm="$1" enabled="$2" trial="$3"
    local td="$OUTDIR/arm_${arm}/trial_${trial}"
    mkdir -p "$td"
    log "trial=$trial arm=$arm (enabled=$enabled) window=${WINDOW}s"
    adb_shsu "/data/local/tmp/monitor_coalesce_syscall \
        --uids $UIDS \
        --window-ns $WINDOW_NS \
        --enabled $enabled \
        $WINDOW" \
        > "$td/coalesce.txt" 2>&1
}

ensure_device
log "output         : $OUTDIR"
log "syscall-layer mitigation (no cgroup)"

record_metadata
start_chatter

log "warming up for 30 s..."
sleep 30

for t in $(seq -f "%02g" 1 "$TRIALS"); do
    run_arm A_baseline  0 "$t"
    sleep 5
    run_arm B_coalesced 1 "$t"
    sleep 5
done

stop_chatter
trap - EXIT

log "done. data at: $OUTDIR"
echo "$OUTDIR"

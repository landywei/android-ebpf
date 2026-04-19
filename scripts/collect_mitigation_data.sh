#!/usr/bin/env bash
# collect_mitigation_data.sh
#
# Drives the egress-coalescing mitigation experiment (report §7.5-7.6):
# two arms × N trials × WINDOW seconds, with a synthetic chatter loop as
# the workload.
#
#   Arm A  "baseline"   : monitor_coalesce --enabled 0  (gate off; we
#                          still count attempts so passed+0 is directly
#                          comparable to Arm B's passed+dropped).
#   Arm B  "coalesced"  : monitor_coalesce --enabled 1  (gate on).
#
# Trials alternate A B A B ... so any slow drift in the test environment
# (battery temp, radio tail, cellular handover) hits both arms equally.
#
# Workload: one persistent `nc` loop running from the device, opening
# a TCP connection to 8.8.8.8:443 every 5 s. Each iteration produces
# SYN + SYN-ACK + ACK + FIN (~4 egress packets), so a 120 s trial with
# a 5 s cadence has ~24 chatter events and ~96-100 raw egress packets.
# We chose `nc` over `curl` / `wget` because Pixel's stock toybox does
# not include those, but does include nc; we picked a raw IP
# (8.8.8.8:443) so the chatter is independent of DNS and does not
# depend on the TLS handshake succeeding (the SYN going out is all the
# cgroup_skb/egress hook needs to count).
#
# Scoping:
#   We create a dedicated child cgroup at /sys/fs/cgroup/coalesce_experiment
#   and write the chatter loop's PID into its cgroup.procs. The coalescer
#   is then attached *to that child cgroup*, not to the cgroup-v2 root.
#   This avoids the well-known BPF_PROG_ATTACH EPERM that happens at the
#   root cgroup on stock Android, where netd / Tethering have already
#   attached incompatible cgroup_skb programs (often via BPF_LINK_CREATE).
#   It also means the gate only sees traffic from the chatter process —
#   the UID map in the BPF program is defense in depth, not the primary
#   filter.
#
# Chatter UID:
#   With `adb root` active, `su 0 <cmd>` runs the chatter as UID 0. Since
#   the child-cgroup scoping already restricts the gate to the chatter
#   itself, UID=0 is fine here — the report's programmability claim is
#   about the mechanism, not about this particular UID. If you want the
#   chatter to run as shell (UID 2000) instead, set CHATTER_SU_UID=2000
#   and UIDS=2000 when invoking this script (some `su` implementations
#   support numeric-UID arguments).
#
# The chatter is started ONCE at the beginning of the batch and killed
# at the end, so there is no warm-up asymmetry between arms.
#
# Host requirements: bash 3.2+, adb on $PATH.
# Device requirements:
#   - /data/local/tmp/monitor_coalesce pushed
#   - /data/local/tmp/coalesce.o pushed (user-space loader reads this)
#   - /system/etc/bpf/coalesce.o pushed + loaded by bpfloader so that the
#     maps are pre-pinned under /sys/fs/bpf/map_coalesce_* (reboot or
#     reload of bpfloader after pushing the .o). The platform bpfloader
#     does NOT load the cgroup_skb program itself on stock Android; that
#     is done in user space by monitor_coalesce, which is why we also
#     need the .o in /data/local/tmp/.
#   - adb root available
#
# Usage:
#   bash collect_mitigation_data.sh
#   TRIALS=10 WINDOW=120 WINDOW_NS=30000000000 \
#     bash collect_mitigation_data.sh
#
# Environment variables:
#   TRIALS         (default 10)     trials per arm
#   WINDOW         (default 120)    sample seconds per trial
#   WINDOW_NS      (default 30e9)   coalescer suppression window (ns)
#   CHATTER_S      (default 5)      seconds between nc handshakes
#   UIDS           (default 0)      UID set for the coalescer
#   CGROUP         (default /sys/fs/cgroup/coalesce_experiment)
#                                   child cgroup we create and attach to
#   CHATTER_SU_UID (default 0)      `su <uid>` used to launch the chatter
#   OUTDIR         (default runs_mit_<timestamp>)
#   ADB            (default adb)
#
# Output layout:
#   <OUTDIR>/metadata.txt
#   <OUTDIR>/arm_A_baseline/trial_NN/coalesce.txt
#   <OUTDIR>/arm_B_coalesced/trial_NN/coalesce.txt

set -euo pipefail

TRIALS="${TRIALS:-10}"
WINDOW="${WINDOW:-120}"
WINDOW_NS="${WINDOW_NS:-30000000000}"  # 30 s suppression
CHATTER_S="${CHATTER_S:-5}"
UIDS="${UIDS:-0}"
CGROUP="${CGROUP:-/sys/fs/cgroup/coalesce_experiment}"
CHATTER_SU_UID="${CHATTER_SU_UID:-0}"
OUTDIR="${OUTDIR:-runs_mit_$(date +%Y%m%d_%H%M%S)}"
ADB="${ADB:-adb}"

CHATTER_HOST="${CHATTER_HOST:-8.8.8.8}"
CHATTER_PORT="${CHATTER_PORT:-443}"
CHATTER_PIDFILE="/data/local/tmp/mit_chatter.pid"
CHATTER_LOG="/data/local/tmp/mit_chatter.log"

mkdir -p "$OUTDIR"
log()         { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
adb_sh()      { $ADB shell "$@"; }
adb_shsu()    { $ADB shell "su 0 $*"; }
# Run a command as uid $CHATTER_SU_UID on the device, regardless of
# whether that's 0 or some non-root UID. `su 0 <cmd>` and `su 2000 <cmd>`
# are both supported by Android's userdebug su and by Magisk su.
adb_chatter() { $ADB shell "su $CHATTER_SU_UID $*"; }

ensure_device() {
    $ADB wait-for-device
    $ADB root >/dev/null 2>&1 || true
    $ADB wait-for-device
    for f in monitor_coalesce coalesce.o; do
        if ! adb_sh "ls /data/local/tmp/$f" >/dev/null 2>&1; then
            echo "error: /data/local/tmp/$f missing on device" >&2
            echo "       push it with: adb push $f /data/local/tmp/" >&2
            exit 1
        fi
    done
    # The platform bpfloader only pins the maps from coalesce.o (not the
    # cgroup_skb program). Presence of these pins is what we actually
    # need; the program is loaded from /data/local/tmp/coalesce.o by
    # monitor_coalesce itself.
    for m in coalesce_uids coalesce_cfg next_allowed \
             stats_passed stats_dropped bytes_passed bytes_dropped; do
        if ! adb_shsu "ls /sys/fs/bpf/map_coalesce_$m" >/dev/null 2>&1; then
            echo "error: /sys/fs/bpf/map_coalesce_$m missing" >&2
            echo "       push coalesce.o to /system/etc/bpf/ and reboot" >&2
            echo "       so the platform bpfloader pins the maps." >&2
            exit 1
        fi
    done
    # Make sure the dedicated experiment cgroup exists. mkdir at the
    # first call is idempotent; monitor_coalesce also does this as a
    # safety net, but we create it here too so start_chatter can move
    # the chatter PID in immediately.
    adb_shsu "mkdir -p $CGROUP"
    if ! adb_shsu "test -d $CGROUP" >/dev/null 2>&1; then
        echo "error: failed to create experiment cgroup $CGROUP" >&2
        exit 1
    fi
}

start_chatter() {
    # Sanity-check connectivity before we commit the batch. We just
    # need the TCP SYN to complete; `echo |` gives nc a stdin that
    # closes promptly, which triggers the FIN after the handshake.
    local probe
    probe=$(adb_chatter "sh -c 'echo | toybox nc -w 3 $CHATTER_HOST $CHATTER_PORT; echo rc=\$?'" \
            | tr -d '\r' | grep -oE 'rc=[0-9]+' | head -1)
    if [[ "$probe" != "rc=0" ]]; then
        echo "error: chatter endpoint $CHATTER_HOST:$CHATTER_PORT unreachable ($probe)" >&2
        echo "       check Wi-Fi / data connectivity on the device" >&2
        exit 1
    fi
    log "chatter endpoint OK (nc $CHATTER_HOST:$CHATTER_PORT -> $probe)"

    adb_shsu "rm -f $CHATTER_PIDFILE $CHATTER_LOG"
    # nohup so the loop survives adb shell disconnect. We write the
    # PID before the loop so we can kill it cleanly later. `echo |`
    # gives nc a 1-byte stdin so it tears the connection down after
    # the handshake instead of waiting -w seconds on every iteration.
    # The launcher runs under `su $CHATTER_SU_UID` (default 0) so the
    # child nc processes inherit that UID.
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

    # Move the chatter loop's PID into our experiment cgroup, so the
    # cgroup_skb/egress program (attached to that cgroup) sees its
    # packets. Children spawned by the loop inherit this cgroup.
    # Writing to cgroup.procs requires root regardless of the process
    # being moved, so we use adb_shsu here.
    if ! adb_shsu "sh -c 'echo $pid > $CGROUP/cgroup.procs'" >/dev/null 2>&1; then
        echo "error: failed to move chatter pid=$pid into $CGROUP" >&2
        exit 1
    fi

    # Read back the chatter's actual effective UID so we can give the
    # coalescer's UID map exactly the right key. On userdebug Pixel 9
    # this is whatever $CHATTER_SU_UID resolved to.
    local actual_uid
    actual_uid=$(adb_shsu "sh -c 'grep ^Uid: /proc/$pid/status | awk \"{print \\\$2}\"'" \
                 | tr -d '\r')
    log "chatter loop started (pid=$pid uid=$actual_uid) in $CGROUP, " \
        "interval=${CHATTER_S}s target=$CHATTER_HOST:$CHATTER_PORT"
    if [[ -n "$actual_uid" && "$actual_uid" != "$UIDS" ]]; then
        log "note: chatter uid=$actual_uid but UIDS=$UIDS — overriding to " \
            "UIDS=$actual_uid so the coalescer's UID map matches."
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
    # Belt-and-braces cleanup in case the pidfile was lost.
    adb_shsu "pkill -f 'toybox nc'" >/dev/null 2>&1 || true
    adb_shsu "rm -f $CHATTER_PIDFILE"
    # Try to remove the experiment cgroup. rmdir is only allowed once
    # every task has left, which happens automatically after we killed
    # the chatter above. If it fails (another task is still in it),
    # leave it — it's harmless and the next run will reuse it.
    adb_shsu "rmdir $CGROUP" >/dev/null 2>&1 || true
    log "chatter loop stopped"
}

# On exit: stop the chatter loop. The loaded cgroup_skb program is
# attached by each monitor_coalesce trial and detached in its own exit
# path, so we do NOT try to re-run monitor_coalesce here — if a trial
# crashed mid-flight the leftover attachment will either be detached by
# the next run or (worst case) reset on reboot. Attempting a cleanup
# run here would cost a full WINDOW seconds because monitor_coalesce's
# sampling duration defaults to 120 s.
trap 'stop_chatter' EXIT

record_metadata() {
    local f="$OUTDIR/metadata.txt"
    {
        echo "date                  : $(date)"
        echo "host                  : $(uname -a)"
        echo "adb version           : $($ADB version 2>/dev/null | head -1)"
        echo "device model          : $(adb_sh getprop ro.product.model | tr -d '\r')"
        echo "android version       : $(adb_sh getprop ro.build.version.release | tr -d '\r')"
        echo "kernel version        : $(adb_sh uname -r | tr -d '\r')"
        echo "trials_per_arm        : $TRIALS"
        echo "window_s              : $WINDOW"
        echo "window_ns             : $WINDOW_NS"
        echo "chatter_interval_s    : $CHATTER_S"
        echo "chatter_target        : $CHATTER_HOST:$CHATTER_PORT"
        echo "chatter_tool          : toybox nc (tcp)"
        echo "uids                  : $UIDS"
        echo "chatter_su_uid        : $CHATTER_SU_UID"
        echo "experiment_cgroup     : $CGROUP"
        echo "coalesce_obj_path     : /data/local/tmp/coalesce.o (userspace-loaded)"
        echo "coalesce_map_pins     : /sys/fs/bpf/map_coalesce_* (bpfloader-pinned)"
    } > "$f"
    log "metadata: $f"
}

run_arm() {
    local arm="$1" enabled="$2" trial="$3"
    local td="$OUTDIR/arm_${arm}/trial_${trial}"
    mkdir -p "$td"
    log "trial=$trial arm=$arm (enabled=$enabled) window=${WINDOW}s"
    adb_shsu "/data/local/tmp/monitor_coalesce \
        --cgroup $CGROUP \
        --uids $UIDS \
        --window-ns $WINDOW_NS \
        --enabled $enabled \
        $WINDOW" \
        > "$td/coalesce.txt" 2>&1
}

ensure_device
log "output         : $OUTDIR"
log "trials/arm     : $TRIALS"
log "window         : ${WINDOW}s"
log "suppression_ns : $WINDOW_NS"
log "cgroup         : $CGROUP (child of /sys/fs/cgroup)"
log "chatter        : ${CHATTER_S}s interval  -> ~$((60/CHATTER_S)) req/min (su $CHATTER_SU_UID)"

record_metadata
start_chatter

# Let the chatter loop warm up the RRC / DNS caches so we aren't
# measuring a one-shot cold path in the first trial.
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

#!/usr/bin/env bash
# collect_phase2_data.sh
#
# Drive N trials of every characterization workload on a connected Android
# device and capture the raw monitor output into a timestamped directory.
#
# Host requirements: bash 4+, adb on $PATH.
# Device requirements: adb root available; monitor_* binaries in
#     /data/local/tmp/; *.o BPF objects loaded by bpfloader at boot.
#
# Usage:
#     bash collect_phase2_data.sh
#     TRIALS=10 OUTDIR=runs_foo bash collect_phase2_data.sh
#     SKIP_WORKLOADS="W6_camera W2_screen_off" bash collect_phase2_data.sh
#
# Output layout:
#     <OUTDIR>/<workload>/trial_NN/<monitor>.txt

set -euo pipefail

TRIALS="${TRIALS:-10}"
OUTDIR="${OUTDIR:-runs_$(date +%Y%m%d_%H%M%S)}"
ADB="${ADB:-adb}"
# Workloads that require physical user presence (e.g. camera) are skipped
# by default. Override with SKIP_WORKLOADS="" to include them.
SKIP_WORKLOADS="${SKIP_WORKLOADS:-W6_camera}"

DUR_IDLE=30
DUR_SCROFF=60
DUR_COLD=15
DUR_SCROLL=30
DUR_DD=20
DUR_CAM=15
DUR_MEM=30

mkdir -p "$OUTDIR"
log()      { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
adb_sh()   { $ADB shell "$@"; }
adb_shsu() { $ADB shell "su 0 $*"; }

ensure_device() {
    $ADB wait-for-device
    $ADB root >/dev/null 2>&1 || true
    $ADB wait-for-device
    # Sanity-check that the monitor binaries exist
    for m in monitor_file_ops monitor_page_order monitor_page_latency; do
        if ! adb_sh "ls /data/local/tmp/$m" >/dev/null 2>&1; then
            echo "error: /data/local/tmp/$m missing on device" >&2
            exit 1
        fi
    done
}

run_monitor() {
    local mon="$1" dur="$2" out="$3"
    adb_shsu "/data/local/tmp/monitor_${mon} ${dur}" > "$out" 2>&1
}

wake_unlock() {
    adb_sh input keyevent KEYCODE_WAKEUP  >/dev/null 2>&1 || true
    adb_sh wm   dismiss-keyguard          >/dev/null 2>&1 || true
    adb_sh input keyevent KEYCODE_HOME    >/dev/null 2>&1 || true
    sleep 2
}

screen_off() {
    local wake
    wake=$(adb_sh dumpsys power \
           | awk -F= '/mWakefulness=/{print $2; exit}' \
           | tr -d '\r\n ')
    if [[ "$wake" != "Asleep" && "$wake" != "Dozing" ]]; then
        adb_sh input keyevent KEYCODE_POWER >/dev/null 2>&1 || true
    fi
    sleep 4
}

drop_caches() {
    adb_shsu "sh -c 'sync && echo 3 > /proc/sys/vm/drop_caches'" >/dev/null
}

#---------- workload wrappers ----------#
# Each wrapper: $1 = trial_dir, $2 = monitor name, $3 = duration (s)

workload_idle() {
    local td="$1" mon="$2" dur="$3"
    wake_unlock
    sleep 3
    run_monitor "$mon" "$dur" "$td/${mon}.txt"
}

workload_screen_off() {
    local td="$1" mon="$2" dur="$3"
    screen_off
    sleep 3
    run_monitor "$mon" "$dur" "$td/${mon}.txt"
    wake_unlock
}

workload_cold_launch() {
    local td="$1" mon="$2" dur="$3"
    wake_unlock
    adb_shsu "am force-stop com.android.settings" >/dev/null
    drop_caches
    sleep 2
    # Kick Settings ~1s into the sampling window.
    ( sleep 1; adb_sh am start -n com.android.settings/.Settings >/dev/null 2>&1 ) &
    local bg=$!
    run_monitor "$mon" "$dur" "$td/${mon}.txt"
    wait "$bg" 2>/dev/null || true
}

workload_scroll() {
    local td="$1" mon="$2" dur="$3"
    wake_unlock
    adb_sh am start -n com.android.settings/.Settings >/dev/null 2>&1 || true
    sleep 3
    (
        end=$(( $(date +%s) + dur + 2 ))
        while [[ $(date +%s) -lt $end ]]; do
            adb_sh input swipe 540 1800 540 400 150 >/dev/null 2>&1 || break
            adb_sh input swipe 540 400 540 1800 150 >/dev/null 2>&1 || break
        done
    ) &
    local swipe=$!
    run_monitor "$mon" "$dur" "$td/${mon}.txt"
    kill "$swipe" 2>/dev/null || true
    wait "$swipe" 2>/dev/null || true
}

workload_dd() {
    local td="$1" mon="$2" dur="$3"
    adb_shsu "rm -f /data/local/tmp/phase2_dd.bin" >/dev/null
    (
        adb_shsu "sh -c 'cd /data/local/tmp && \
            dd if=/dev/zero of=phase2_dd.bin bs=1M count=512 conv=fsync 2>/dev/null && \
            dd if=phase2_dd.bin of=/dev/null bs=1M 2>/dev/null; \
            rm -f phase2_dd.bin'"
    ) &
    local dd_pid=$!
    run_monitor "$mon" "$dur" "$td/${mon}.txt"
    wait "$dd_pid" 2>/dev/null || true
}

workload_memory_pressure() {
    local td="$1" mon="$2" dur="$3"
    wake_unlock
    local pkgs=(
        com.android.settings com.android.deskclock com.android.documentsui
        com.android.contacts com.android.dialer   com.android.calendar
        com.android.messaging com.android.email   com.android.calculator2
        com.android.gallery3d com.android.music   com.android.soundrecorder
        com.android.providers.downloads.ui com.android.traceur
        com.android.launcher3
    )
    (
        for p in "${pkgs[@]}"; do
            adb_sh "monkey -p $p -c android.intent.category.LAUNCHER 1" \
                >/dev/null 2>&1 || true
            sleep 1.5
        done
    ) &
    local mp=$!
    run_monitor "$mon" "$dur" "$td/${mon}.txt"
    kill "$mp" 2>/dev/null || true
    wait "$mp" 2>/dev/null || true
}

#---------- driver ----------#
# We avoid bash 4 associative arrays so this runs on macOS's stock
# /bin/bash 3.2.  Each lookup is a small case statement.

workload_mons() {
    case "$1" in
        W1_idle)             echo "file_ops page_order page_latency" ;;
        W2_screen_off)       echo "file_ops" ;;
        W3_cold_launch)      echo "file_ops page_order page_latency" ;;
        W4_scroll)           echo "file_ops" ;;
        W5_dd)               echo "file_ops" ;;
        W6_camera)           echo "page_order" ;;
        W8_memory_pressure)  echo "page_order page_latency" ;;
        *)                   echo "" ;;
    esac
}

workload_dur() {
    case "$1" in
        W1_idle)             echo "$DUR_IDLE" ;;
        W2_screen_off)       echo "$DUR_SCROFF" ;;
        W3_cold_launch)      echo "$DUR_COLD" ;;
        W4_scroll)           echo "$DUR_SCROLL" ;;
        W5_dd)               echo "$DUR_DD" ;;
        W6_camera)           echo "$DUR_CAM" ;;
        W8_memory_pressure)  echo "$DUR_MEM" ;;
        *)                   echo 0 ;;
    esac
}

workload_fn() {
    case "$1" in
        W1_idle)             echo "workload_idle" ;;
        W2_screen_off)       echo "workload_screen_off" ;;
        W3_cold_launch)      echo "workload_cold_launch" ;;
        W4_scroll)           echo "workload_scroll" ;;
        W5_dd)               echo "workload_dd" ;;
        W6_camera)           echo "workload_idle" ;;
        W8_memory_pressure)  echo "workload_memory_pressure" ;;
        *)                   echo "true" ;;
    esac
}

ORDER="W1_idle W2_screen_off W3_cold_launch W4_scroll W5_dd W6_camera W8_memory_pressure"

ensure_device
log "output: $OUTDIR"
log "trials: $TRIALS"
log "skipping: ${SKIP_WORKLOADS:-<none>}"

for t in $(seq -f "%02g" 1 "$TRIALS"); do
    for w in $ORDER; do
        if [[ " $SKIP_WORKLOADS " == *" $w "* ]]; then
            log "trial=$t skip $w"
            continue
        fi
        dur=$(workload_dur "$w")
        fn=$(workload_fn "$w")
        for mon in $(workload_mons "$w"); do
            td="$OUTDIR/$w/trial_${t}"
            mkdir -p "$td"
            log "trial=$t  $w  $mon  (${dur}s)"
            "$fn" "$td" "$mon" "$dur"
        done
    done
done

log "done. data at: $OUTDIR"
echo "$OUTDIR"

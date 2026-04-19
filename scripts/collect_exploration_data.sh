#!/usr/bin/env bash
# collect_exploration_data.sh
#
# Task IV.A.2: drive N trials of monitor_net_bg under three network
# configurations (screen-on baseline, screen-off, airplane-mode) and
# save raw per-UID leaderboards into a timestamped directory.
#
# Host requirements: /bin/bash 3.2+ (macOS ok), adb on $PATH.
# Device requirements: adb root available; /data/local/tmp/monitor_net_bg
#                      deployed; net_bg.o loaded by bpfloader.
#
# Usage:
#     bash collect_exploration_data.sh
#     TRIALS=10 WINDOW=120 OUTDIR=runs_net bash collect_exploration_data.sh
#     SKIP_COND="C3_airplane" bash collect_exploration_data.sh
#
# Output layout:
#     <OUTDIR>/<condition>/trial_NN/net_bg.txt
#
# Conditions:
#     C1_baseline : screen on, launcher, no interaction
#     C2_screen_off : power-button off, no interaction
#     C3_airplane  : airplane mode on (negative control)
#
# Notes on cumulative counters:
#     The BPF HASH maps used by net_bg are pinned and persist across
#     invocations, so each monitor run reports cumulative totals since
#     the maps were first populated. The analyzer deltas consecutive
#     runs in chronological order to recover per-window values; it is
#     therefore OK (and in fact desirable) to interleave conditions
#     inside a single trial.

set -euo pipefail

TRIALS="${TRIALS:-10}"
WINDOW="${WINDOW:-120}"                  # seconds per monitor run
SETTLE="${SETTLE:-15}"                   # seconds between condition changes
OUTDIR="${OUTDIR:-runs_net_$(date +%Y%m%d_%H%M%S)}"
ADB="${ADB:-adb}"
SKIP_COND="${SKIP_COND:-}"

mkdir -p "$OUTDIR"
log()      { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
adb_sh()   { $ADB shell "$@"; }
adb_shsu() { $ADB shell "su 0 $*"; }

ensure_device() {
    $ADB wait-for-device
    $ADB root >/dev/null 2>&1 || true
    $ADB wait-for-device
    for m in monitor_net_bg monitor_net_ip; do
        if ! adb_sh "ls /data/local/tmp/$m" >/dev/null 2>&1; then
            echo "error: /data/local/tmp/$m missing on device" >&2
            exit 1
        fi
    done
}

run_net_bg() {
    local dur="$1" out="$2"
    adb_shsu "/data/local/tmp/monitor_net_bg ${dur}" > "$out" 2>&1
}

run_net_ip() {
    local dur="$1" out="$2"
    adb_shsu "/data/local/tmp/monitor_net_ip ${dur}" > "$out" 2>&1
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
}

airplane_on() {
    adb_shsu "cmd connectivity airplane-mode enable" >/dev/null 2>&1 || \
        adb_sh  "cmd connectivity airplane-mode enable" >/dev/null 2>&1 || \
        adb_shsu "settings put global airplane_mode_on 1"
    adb_shsu "am broadcast -a android.intent.action.AIRPLANE_MODE --ez state true" \
        >/dev/null 2>&1 || true
}

airplane_off() {
    adb_shsu "cmd connectivity airplane-mode disable" >/dev/null 2>&1 || \
        adb_sh  "cmd connectivity airplane-mode disable" >/dev/null 2>&1 || \
        adb_shsu "settings put global airplane_mode_on 0"
    adb_shsu "am broadcast -a android.intent.action.AIRPLANE_MODE --ez state false" \
        >/dev/null 2>&1 || true
}

# Ensure radio state matches the requested condition. Called before each
# run so an interrupted trial doesn't leak into the next one.
set_condition() {
    case "$1" in
        C1_baseline)
            airplane_off
            wake_unlock
            ;;
        C2_screen_off)
            airplane_off
            wake_unlock              # wake first so we can confirm unlock
            sleep 1
            screen_off
            ;;
        C3_airplane)
            airplane_on
            wake_unlock
            ;;
    esac
    sleep "$SETTLE"
}

# Conditions executed in a fixed order per trial.
ORDER="C1_baseline C2_screen_off C3_airplane"

ensure_device
log "output : $OUTDIR"
log "trials : $TRIALS"
log "window : ${WINDOW}s per monitor run"
log "settle : ${SETTLE}s between conditions"
[[ -n "$SKIP_COND" ]] && log "skipping: $SKIP_COND"

for t in $(seq -f "%02g" 1 "$TRIALS"); do
    for c in $ORDER; do
        if [[ " $SKIP_COND " == *" $c "* ]]; then
            log "trial=$t skip $c"
            continue
        fi
        td="$OUTDIR/$c/trial_${t}"
        mkdir -p "$td"
        log "trial=$t  $c  net_bg  (window=${WINDOW}s)"
        set_condition "$c"
        run_net_bg "$WINDOW" "$td/net_bg.txt"
        # Short gap then re-set the condition (screen may have woken during
        # the monitor's map drain + startup) before the second monitor.
        sleep 3
        log "trial=$t  $c  net_ip  (window=${WINDOW}s)"
        set_condition "$c"
        run_net_ip "$WINDOW" "$td/net_ip.txt"
    done
done

# Restore radio + screen so the device is usable after the run.
airplane_off  >/dev/null 2>&1 || true
wake_unlock   >/dev/null 2>&1 || true

log "done. data at: $OUTDIR"
echo "$OUTDIR"

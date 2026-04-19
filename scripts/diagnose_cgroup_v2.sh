#!/usr/bin/env bash
# diagnose_cgroup_v2.sh — run ON THE DEVICE (adb shell su 0 sh < diagnose_cgroup_v2.sh)
# or: adb shell su 0 sh /data/local/tmp/diagnose_cgroup_v2.sh
#
# Helps interpret empty /sys/fs/cgroup/cgroup.controllers and EPERM on
# cgroup_skb attach. On Pixel-class Android, cgroup2 is mounted at
# /sys/fs/cgroup but cgroup.controllers is often EMPTY everywhere while
# cpu/blkio/memory live under cgroup v1 mounts (/dev/cpuctl, …). Then the
# "bpf" cgroup controller never appears and cgroup_skb BPF cannot attach.

set -eu
echo "=== mounts (cgroup) ==="
grep -E ' cgroup2 | cgroup |tmpfs.*cgroup' /proc/mounts 2>/dev/null || cat /proc/mounts | grep cgroup || true

echo "=== findmnt cgroup ==="
command -v findmnt >/dev/null && findmnt -r | grep -i cgroup || echo "(no findmnt)"

echo "=== /sys/fs/cgroup listing (first 25) ==="
ls -la /sys/fs/cgroup 2>/dev/null | head -25 || echo "missing"

for f in cgroup.controllers cgroup.subtree_control cgroup.freeze cgroup.stat; do
    p="/sys/fs/cgroup/$f"
    if [[ -r "$p" ]]; then
        printf "%-40s[%s bytes] :: " "$p" "$(wc -c <"$p")"
        cat "$p"; echo
    else
        echo "$p : missing or unreadable"
    fi
done

echo "=== cgroup.type (must be cgroup2 for BPF cgroup programs) ==="
[[ -r /sys/fs/cgroup/cgroup.type ]] && cat /sys/fs/cgroup/cgroup.type || echo "(no cgroup.type)"

echo "=== KERNEL CGROUP_BPF / BPF (best effort) ==="
for z in /proc/config.gz /boot/config-$(uname -r); do
    [[ -r "$z" ]] || continue
    echo "--- from $z ---"
    zgrep -E 'CONFIG_CGROUP_BPF|CONFIG_BPF_SYSCALL|CONFIG_CGROUPS' "$z" 2>/dev/null || true
done

echo "=== deeper: any cgroup.controllers mentioning bpf ==="
find /sys/fs/cgroup -maxdepth 4 -name cgroup.controllers -readable 2>/dev/null |
    while read -r c; do
        line=$(cat "$c" 2>/dev/null | tr '\n' ' ')
        [[ -z "$line" ]] && echo "$c :: (empty)"
        [[ -n "$line" ]] && echo "$c :: $line"
        echo "$line" | grep -q bpf && echo "    ^^^ contains bpf"
    done | head -40

echo "=== done ==="

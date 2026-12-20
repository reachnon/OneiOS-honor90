#!/usr/bin/env bash
# Opt-in Android Takeover launcher for HONOR 90 (REA-NX9 / HNREA, Android 15 / MagicOS 9.0, temporary KernelSU root).
#
# Stops MagicOS userspace (zygote / zygote_secondary) while iOS 27 runs so iOS gets:
#   - 100% of CPU clocks (eliminating MagicOS's ~300% background CPU & thermal throttling)
#   - +2-3 GiB extra MemAvailable (zero-swap locked guest RAM via ram=auto or explicit --ram)
#   - Exclusive EVIOCGRAB on /dev/input/event6 (input_mt_wrapper) so zero touches leak to MagicOS
# Keeps adbd, surfaceflinger (for oneios-display), audioserver, cameraserver, vibrator, wifi HALs,
# and temporary KernelSU root alive; stopping restarts MagicOS in place without rebooting.
#
# Usage:
#   scripts/phone/honor90-takeover.sh dry-run
#   scripts/phone/honor90-takeover.sh start [--gpu auto|2d] [--cpus 6] [--ram auto|3072M] [--conf FILE]
#   scripts/phone/honor90-takeover.sh stop
#   scripts/phone/honor90-takeover.sh status
#   scripts/phone/honor90-takeover.sh log [-f]
set -euo pipefail

STAGE=/data/local/tmp/oneios
CMD=${1:-}
[ -n "$CMD" ] || { echo "usage: $0 dry-run|start|stop|status|log [options]" >&2; exit 2; }
shift

root_sh() {
    adb shell "su -c 'sh -s'"
}

case "$CMD" in
dry-run)
    root_sh <<'EOF'
set -eu
mem_avail_mib() { awk '/^MemAvailable:/{printf "%d", $2/1024}' /proc/meminfo; }
zram_mib() { awk '{printf "%d", $3/1048576}' /sys/block/zram0/mm_stat 2>/dev/null || echo "?"; }
up_before=$(awk '{print int($1)}' /proc/uptime)
echo "=== Honor 90 Takeover Dry-Run (before) ==="
echo "uptime=${up_before}s MemAvailable=$(mem_avail_mib) MiB zram_ram=$(zram_mib) MiB"
echo "zygote=$(getprop init.svc.zygote) zygote_secondary=$(getprop init.svc.zygote_secondary) sf=$(getprop init.svc.surfaceflinger) adbd=$(getprop init.svc.adbd)"

echo "-> stopping zygote_secondary and zygote via ctl.stop..."
setprop ctl.stop zygote_secondary
setprop ctl.stop zygote
for _ in 1 2 3 4 5 6 7 8 9 10; do
    [ "$(getprop init.svc.zygote)" = "stopped" ] && [ "$(getprop init.svc.zygote_secondary)" = "stopped" ] && break
    sleep 1
done
sync 2>/dev/null || true
echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || true
echo 1 > /sys/block/zram0/compact 2>/dev/null || true
sleep 2

echo "=== During Takeover (MagicOS stopped) ==="
echo "uptime=$(awk '{print int($1)}' /proc/uptime)s MemAvailable=$(mem_avail_mib) MiB zram_ram=$(zram_mib) MiB"
echo "zygote=$(getprop init.svc.zygote) zygote_secondary=$(getprop init.svc.zygote_secondary) sf=$(getprop init.svc.surfaceflinger) adbd=$(getprop init.svc.adbd)"
ps -A | grep -E "system_server|zygote" || echo "(no zygote or system_server running)"

echo "-> restarting zygote and zygote_secondary via ctl.start..."
setprop ctl.start zygote
setprop ctl.start zygote_secondary
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
    [ "$(getprop init.svc.zygote)" = "running" ] && break
    sleep 1
done
up_after=$(awk '{print int($1)}' /proc/uptime)
echo "=== After Return ==="
echo "uptime=${up_after}s (delta=$((up_after - up_before))s, no reboot!) MemAvailable=$(mem_avail_mib) MiB"
echo "zygote=$(getprop init.svc.zygote) zygote_secondary=$(getprop init.svc.zygote_secondary) id=$(id -u)"
EOF
    ;;

status)
    root_sh <<EOF
echo "=== Honor 90 Takeover status ==="
ps -A | grep -E "[x]nuhost|[o]neios-display|[z]ygote" || true
echo "zygote=\$(getprop init.svc.zygote) zygote_secondary=\$(getprop init.svc.zygote_secondary) sf=\$(getprop init.svc.surfaceflinger)"
[ -f "$STAGE/session/ready" ] && echo "ready: \$(cat "$STAGE/session/ready")" || echo "ready: not yet"
grep -E "^(MemTotal|MemAvailable|Mlocked):" /proc/meminfo || true
EOF
    ;;

log)
    if [ "${1:-}" = "-f" ] || [ "${1:-}" = "--follow" ]; then
        adb shell "su -c 'tail -n 60 -f $STAGE/logs/xnuhost.log'"
    else
        adb shell "su -c 'tail -n 100 $STAGE/logs/xnuhost.log 2>/dev/null || echo no xnuhost.log'"
    fi
    ;;

stop)
    root_sh <<EOF
set -eu
echo "honor90-takeover: requesting clean return to MagicOS..."
echo "host-stop" > "$STAGE/session/return.request" 2>/dev/null || true

# Stop the zygote keep-stopped loop first so ctl.start succeeds immediately.
if spid=\$(cat "$STAGE/session/stoploop.pid" 2>/dev/null) && [ -n "\$spid" ] && kill -0 "\$spid" 2>/dev/null; then
    kill -TERM "\$spid" 2>/dev/null || true
fi
rm -f "$STAGE/session/stoploop.pid"

if pid=\$(cat "$STAGE/session/xnuhost.pid" 2>/dev/null) && [ -n "\$pid" ] && kill -0 "\$pid" 2>/dev/null; then
    kill -TERM "\$pid" 2>/dev/null || true
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do
        kill -0 "\$pid" 2>/dev/null || break
        sleep 1
    done
    kill -0 "\$pid" 2>/dev/null && kill -KILL "\$pid" 2>/dev/null || true
else
    pkill -TERM -x xnuhost 2>/dev/null || true
fi

if dpid=\$(cat "$STAGE/session/display.pid" 2>/dev/null) && [ -n "\$dpid" ] && kill -0 "\$dpid" 2>/dev/null; then
    kill -TERM "\$dpid" 2>/dev/null || true
    sleep 1
    kill -0 "\$dpid" 2>/dev/null && kill -KILL "\$dpid" 2>/dev/null || true
fi
pkill -TERM -x oneios-display 2>/dev/null || true

rm -f "$STAGE/session/xnuhost.pid" "$STAGE/session/display.pid" "$STAGE/session/ready" "$STAGE/session/return.request" "$STAGE/session/display.sock"

# Restore automatic SurfaceFlinger refresh-rate selection before restarting MagicOS.
service call SurfaceFlinger 1035 i32 -1 >/dev/null 2>&1 || true
# Restart any services stopped for takeover, then MagicOS zygote.
if [ -f "$STAGE/session/takeover.stopped" ]; then
    for svc in \$(cat "$STAGE/session/takeover.stopped"); do
        setprop ctl.start "\$svc" 2>/dev/null || true
    done
    rm -f "$STAGE/session/takeover.stopped"
fi
setprop ctl.start zygote 2>/dev/null || true
setprop ctl.start zygote_secondary 2>/dev/null || true
for _ in 1 2 3 4 5 6 7 8 9 10; do
    [ "\$(getprop init.svc.zygote)" = "running" ] && break
    sleep 1
done
# Re-enable Honor kernel userspace watchdogs once MagicOS zygote is back up.
[ -w /sys/kernel/hungtask/enable ] && echo on > /sys/kernel/hungtask/enable 2>/dev/null || true
[ -w /proc/hangdetect/userpet_disable ] && echo 0 > /proc/hangdetect/userpet_disable 2>/dev/null || true
# Restore transparent hugepage shmem_enabled and Qualcomm core_ctl defaults.
if [ -f "$STAGE/session/prev_shmem_enabled" ]; then
    prev_sh=\$(cat "$STAGE/session/prev_shmem_enabled" 2>/dev/null || true)
    [ -n "\$prev_sh" ] && [ -w /sys/kernel/mm/transparent_hugepage/shmem_enabled ] && echo "\$prev_sh" > /sys/kernel/mm/transparent_hugepage/shmem_enabled 2>/dev/null || true
    rm -f "$STAGE/session/prev_shmem_enabled"
fi
if [ -f "$STAGE/session/prev_core_ctl" ]; then
    while read -r c oe om; do
        p="/sys/devices/system/cpu/cpu\$c/core_ctl"
        [ -w "\$p/min_cpus" ] && echo "\$om" > "\$p/min_cpus" 2>/dev/null || true
        [ -w "\$p/enable" ] && echo "\$oe" > "\$p/enable" 2>/dev/null || true
    done < "$STAGE/session/prev_core_ctl"
    rm -f "$STAGE/session/prev_core_ctl"
fi
echo "honor90-takeover: stopped cleanly; zygote=\$(getprop init.svc.zygote) (MagicOS restoring)"
EOF
    ;;

start)
    GPU="auto"
    CPUS="6"
    RAM="auto"
    CONF="$STAGE/config/xnuhost.conf"
    while [ $# -gt 0 ]; do
        case "$1" in
        --gpu) GPU=${2:?--gpu needs a value}; shift 2 ;;
        --cpus) CPUS=${2:?--cpus needs a value}; shift 2 ;;
        --ram) RAM=${2:?--ram needs a value}; shift 2 ;;
        --conf) CONF=${2:?--conf needs a value}; shift 2 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
        esac
    done

    root_sh <<EOF
set -eu
GPU="$GPU"
CPUS="$CPUS"
RAM="$RAM"
CONF="$CONF"

[ -x "$STAGE/runtime/bin/xnuhost" ] || { echo "missing $STAGE/runtime/bin/xnuhost" >&2; exit 1; }
[ -x "$STAGE/runtime/bin/oneios-display" ] || { echo "missing $STAGE/runtime/bin/oneios-display" >&2; exit 1; }
[ -f "$STAGE/image/manifest.json" ] || { echo "missing $STAGE/image/manifest.json" >&2; exit 1; }

if pid=\$(cat "$STAGE/session/xnuhost.pid" 2>/dev/null) && [ -n "\$pid" ] && kill -0 "\$pid" 2>/dev/null; then
    echo "xnuhost already running (pid \$pid); run stop first" >&2
    exit 1
fi

mkdir -p "$STAGE/data" "$STAGE/session" "$STAGE/config" "$STAGE/logs"
rm -f "$STAGE/session/xnuhost.pid" "$STAGE/session/display.pid" "$STAGE/session/stoploop.pid" \
      "$STAGE/session/ready" "$STAGE/session/return.request" "$STAGE/session/display.sock"
[ -f "$STAGE/logs/xnuhost.log" ] && mv -f "$STAGE/logs/xnuhost.log" "$STAGE/logs/xnuhost.prev.log" || true
[ -f "$STAGE/logs/display.log" ] && mv -f "$STAGE/logs/display.log" "$STAGE/logs/display.prev.log" || true

mem_before=\$(awk '/^MemAvailable:/{printf "%d", \$2/1024}' /proc/meminfo)

# Keep display awake before stopping system_server so panel stays lit.
input keyevent KEYCODE_WAKEUP >/dev/null 2>&1 || true
echo 4500 > /sys/class/backlight/panel0-backlight/brightness 2>/dev/null || true

# Disable Honor's system_server userspace watchdogs while zygote/system_server are intentionally stopped.
# Without userpet_disable=1, hangdetect_userpet.ko triggers AP_S_PANIC (reason [userpet]) ~110-120s after stop.
if [ -w /proc/hangdetect/userpet_disable ]; then
    echo 1 > /proc/hangdetect/userpet_disable 2>/dev/null || true
fi
if [ -w /sys/kernel/hungtask/enable ]; then
    echo off > /sys/kernel/hungtask/enable 2>/dev/null || true
fi
echo "honor90-takeover: watchdogs paused (userpet_disable=\$(cat /proc/hangdetect/userpet_disable 2>/dev/null || echo ?), hungtask=\$(cat /sys/kernel/hungtask/enable 2>/dev/null || echo ?))"

# Stop MagicOS userspace and non-essential media daemons (keep surfaceflinger, audioserver, cameraserver, adbd, wifi/vibrator HALs).
stopped=""
for svc in mediaextractor media.tuner; do
    if [ "\$(getprop init.svc.\$svc)" = "running" ]; then
        setprop ctl.stop "\$svc" 2>/dev/null || true
        stopped="\$stopped \$svc"
    fi
done
printf '%s\n' "\$stopped" > "$STAGE/session/takeover.stopped"
setprop ctl.stop zygote_secondary 2>/dev/null || true
setprop ctl.stop zygote 2>/dev/null || true
for _ in 1 2 3 4 5 6 7 8 9 10; do
    [ "\$(getprop init.svc.zygote)" = "stopped" ] && [ "\$(getprop init.svc.zygote_secondary)" = "stopped" ] && break
    sleep 1
done

# Reclaim caches and compact zram0 so ram=auto sees the full freed memory.
sync 2>/dev/null || true
echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || true
echo 1 > /sys/block/zram0/compact 2>/dev/null || true
sleep 1
mem_after=\$(awk '/^MemAvailable:/{printf "%d", \$2/1024}' /proc/meminfo)
echo "honor90-takeover: MagicOS stopped; host MemAvailable \${mem_before} -> \${mem_after} MiB"

# Enable 2 MiB shmem transparent hugepages for guest RAM memfd (512x fewer TLB misses, ~300 MiB less page tables).
if [ -w /sys/kernel/mm/transparent_hugepage/shmem_enabled ]; then
    orig_sh=\$(sed -n 's/.*\[\([^]]*\)\].*/\1/p' /sys/kernel/mm/transparent_hugepage/shmem_enabled 2>/dev/null || echo never)
    printf '%s\n' "\$orig_sh" > "$STAGE/session/prev_shmem_enabled"
    echo advise > /sys/kernel/mm/transparent_hugepage/shmem_enabled 2>/dev/null || true
fi

# Pause Qualcomm core_ctl isolation on P/prime clusters (cpu4, cpu7) so xnuhost unlocks 1:1 dedicated per-vCPU pins.
: > "$STAGE/session/prev_core_ctl"
for c in 4 7; do
    p="/sys/devices/system/cpu/cpu\$c/core_ctl"
    if [ -w "\$p/enable" ] && [ -w "\$p/min_cpus" ]; then
        oe=\$(cat "\$p/enable" 2>/dev/null || echo 1)
        om=\$(cat "\$p/min_cpus" 2>/dev/null || echo 0)
        ox=\$(cat "\$p/max_cpus" 2>/dev/null || echo 1)
        printf '%s %s %s\n' "\$c" "\$oe" "\$om" >> "$STAGE/session/prev_core_ctl"
        echo "\$ox" > "\$p/min_cpus" 2>/dev/null || true
        echo 0 > "\$p/enable" 2>/dev/null || true
    fi
done
echo "honor90-takeover: perf tuned (shmem_enabled=advise, core_ctl paused on cpu4+cpu7 for 1:1 P-core pins)"

# Zero-polling stop-loop using xnuhost --prop-wait so init does not silently revive zygote mid-session.
(
    trap '' HUP
    (
        while [ -f "$STAGE/session/stoploop.pid" ]; do
            out=\$("$STAGE/runtime/bin/xnuhost" --prop-wait 60 init.svc.zygote=running init.svc.zygote_secondary=running init.svc.bootanim=running 2>/dev/null || true)
            for item in \$out; do
                name=\${item#init.svc.}
                name=\${name%=running}
                [ -n "\$name" ] && setprop ctl.stop "\$name" 2>/dev/null || true
            done
        done
    ) </dev/null >/dev/null 2>&1 &
    printf '%s\n' "\$!" > "$STAGE/session/stoploop.pid"
) </dev/null >/dev/null 2>&1 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&-

# Lock SurfaceFlinger to HONOR 90's native 120 Hz mode (id=1: 1200x2664 @ 120.00 Hz) while iOS runs,
# and restore automatic mode selection (i32 -1) cleanly on stop.
service call SurfaceFlinger 1035 i32 1 >/dev/null 2>&1 || true

# Launch SurfaceControl display overlay before xnuhost so display.sock connects on startup.
# Pass --takeover so oneios-display sets SurfaceFlinger's display projection to the active native
# 1200x2664 panel mode, --hz 120 for 120 Hz frame pacing, and nice -10 so display reads never starve
# behind iOS vCPUs.
(
    trap '' HUP
    (
        if [ -x /data/adb/ksu/bin/busybox ]; then
            exec /data/adb/ksu/bin/busybox setsid nice -n -10 "$STAGE/runtime/bin/oneios-display" --session "$STAGE/session" --takeover --hz 120 --wait 60
        else
            exec nohup nice -n -10 "$STAGE/runtime/bin/oneios-display" --session "$STAGE/session" --takeover --hz 120 --wait 60
        fi
    ) </dev/null >"$STAGE/logs/display.log" 2>&1 &
    printf '%s\n' "\$!" > "$STAGE/session/display.pid"
) </dev/null >/dev/null 2>&1 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&-
sleep 1

set -- \
    --mode takeover \
    --image "$STAGE/image" \
    --data "$STAGE/data" \
    --session "$STAGE/session" \
    --runtime "$STAGE/runtime" \
    --display shm \
    --cpus "\$CPUS" \
    --set session-mode=takeover \
    --set encoder=auto
[ -n "\$GPU" ] && set -- "\$@" --gpu "\$GPU"
[ -n "\$RAM" ] && set -- "\$@" --ram "\$RAM"
[ -f "\$CONF" ] && set -- "\$@" --config "\$CONF"

(
    trap '' HUP
    (
        if [ -x /data/adb/ksu/bin/busybox ]; then
            exec /data/adb/ksu/bin/busybox setsid "$STAGE/runtime/bin/xnuhost" "\$@"
        else
            exec nohup "$STAGE/runtime/bin/xnuhost" "\$@"
        fi
    ) </dev/null >"$STAGE/logs/xnuhost.log" 2>&1 &
    printf '%s\n' "\$!" > "$STAGE/session/xnuhost.pid"
) </dev/null >/dev/null 2>&1 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&-

sleep 1
XP=\$(cat "$STAGE/session/xnuhost.pid" 2>/dev/null || true)
DP=\$(cat "$STAGE/session/display.pid" 2>/dev/null || true)
echo "honor90-takeover: launched xnuhost (pid=\$XP, cpus=\$CPUS, ram=\$RAM, gpu=\$GPU, EVIOCGRAB on input_mt_wrapper) + oneios-display (pid=\$DP)"
echo "  logs: $STAGE/logs/xnuhost.log and $STAGE/logs/display.log"
EOF
    ;;

*)
    echo "unknown command: $CMD (expected dry-run|start|stop|status|log)" >&2
    exit 2
    ;;
esac

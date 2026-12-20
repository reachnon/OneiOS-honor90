#!/usr/bin/env bash
# Safe hosted OneiOS launcher for HONOR 90 (REA-NX9 / HNREA, Android 15 / MagicOS 9.0, temporary KernelSU root).
#
# Runs xnuhost + oneios-display (SurfaceControl overlay) beside MagicOS without stopping zygote, system_server,
# surfaceflinger, or HWC, and without grabbing hardware side keys (Power / Vol+ / Vol-).
# Stopping restores MagicOS immediately with zero risk to temporary root or user data.
#
# Usage:
#   scripts/phone/honor90-hosted.sh start [--gpu 2d|auto|3d] [--cpus N] [--ram SIZE] [--conf FILE]
#   scripts/phone/honor90-hosted.sh stop
#   scripts/phone/honor90-hosted.sh status
#   scripts/phone/honor90-hosted.sh log [-f]
set -euo pipefail

STAGE=/data/local/tmp/oneios
CMD=${1:-}
[ -n "$CMD" ] || { echo "usage: $0 start|stop|status|log [options]" >&2; exit 2; }
shift

root_sh() {
    adb shell "su -c 'sh -s'"
}

case "$CMD" in
status)
    root_sh <<EOF
echo "=== Honor 90 hosted OneiOS status ==="
ps -A | grep -E "[x]nuhost|[o]neios-display" || echo "xnuhost: stopped"
[ -f "$STAGE/session/ready" ] && echo "ready: \$(cat "$STAGE/session/ready")" || echo "ready: not yet"
grep -E "^(MemTotal|MemAvailable|Mlocked):" /proc/meminfo || true
[ -f "$STAGE/logs/xnuhost.log" ] && echo "xnuhost.log: \$(wc -l < "$STAGE/logs/xnuhost.log") lines" || true
[ -f "$STAGE/logs/display.log" ] && echo "display.log: \$(wc -l < "$STAGE/logs/display.log") lines" || true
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
echo "honor90-hosted: requesting clean return..."
echo "host-stop" > "$STAGE/session/return.request" 2>/dev/null || true
if pid=\$(cat "$STAGE/session/xnuhost.pid" 2>/dev/null) && [ -n "\$pid" ] && kill -0 "\$pid" 2>/dev/null; then
    kill -TERM "\$pid" 2>/dev/null || true
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do
        kill -0 "\$pid" 2>/dev/null || break
        sleep 1
    done
    if kill -0 "\$pid" 2>/dev/null; then
        kill -KILL "\$pid" 2>/dev/null || true
    fi
else
    pkill -TERM xnuhost 2>/dev/null || true
fi
if dpid=\$(cat "$STAGE/session/display.pid" 2>/dev/null) && [ -n "\$dpid" ] && kill -0 "\$dpid" 2>/dev/null; then
    kill -TERM "\$dpid" 2>/dev/null || true
    sleep 1
    kill -KILL "\$dpid" 2>/dev/null || true
fi
pkill -TERM -x oneios-display 2>/dev/null || true
svc power stayon false >/dev/null 2>&1 || true
if [ -f "$STAGE/session/prev_brightness_mode" ]; then
    prev_bm=\$(cat "$STAGE/session/prev_brightness_mode" 2>/dev/null || true)
    [ -n "\$prev_bm" ] && settings put system screen_brightness_mode "\$prev_bm" >/dev/null 2>&1 || true
    rm -f "$STAGE/session/prev_brightness_mode"
fi
rm -f "$STAGE/session/xnuhost.pid" "$STAGE/session/display.pid" "$STAGE/session/ready" "$STAGE/session/return.request" "$STAGE/session/display.sock"
echo "honor90-hosted: stopped cleanly (MagicOS active)"
EOF
    ;;

start)
    GPU="auto"
    CPUS="6"
    RAM="2048M"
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
rm -f "$STAGE/session/xnuhost.pid" "$STAGE/session/display.pid" "$STAGE/session/ready" "$STAGE/session/return.request" "$STAGE/session/display.sock"
[ -f "$STAGE/logs/xnuhost.log" ] && mv -f "$STAGE/logs/xnuhost.log" "$STAGE/logs/xnuhost.prev.log" || true
[ -f "$STAGE/logs/display.log" ] && mv -f "$STAGE/logs/display.log" "$STAGE/logs/display.prev.log" || true

# Keep MagicOS screen awake over USB and disable Android auto-brightness while hosted iOS owns the overlay.
prev_bm=\$(settings get system screen_brightness_mode 2>/dev/null || true)
[ -n "\$prev_bm" ] && [ "\$prev_bm" != "null" ] && printf '%s\n' "\$prev_bm" > "$STAGE/session/prev_brightness_mode" || true
svc power stayon usb >/dev/null 2>&1 || true
settings put system screen_brightness_mode 0 >/dev/null 2>&1 || true
input keyevent KEYCODE_WAKEUP >/dev/null 2>&1 || true
echo 4500 > /sys/class/backlight/panel0-backlight/brightness 2>/dev/null || true

# Launch SurfaceControl display overlay before xnuhost so display.sock connects on startup.
(
    trap '' HUP
    (
        if [ -x /data/adb/ksu/bin/busybox ]; then
            exec /data/adb/ksu/bin/busybox setsid "$STAGE/runtime/bin/oneios-display" --session "$STAGE/session" --wait 60
        else
            exec nohup "$STAGE/runtime/bin/oneios-display" --session "$STAGE/session" --wait 60
        fi
    ) </dev/null >"$STAGE/logs/display.log" 2>&1 &
    printf '%s\n' "\$!" > "$STAGE/session/display.pid"
) </dev/null >/dev/null 2>&1 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&-
sleep 1

set -- \
    --image "$STAGE/image" \
    --data "$STAGE/data" \
    --session "$STAGE/session" \
    --runtime "$STAGE/runtime" \
    --display shm \
    --cpus "\$CPUS" \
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
echo "honor90-hosted: launched xnuhost (pid=\$XP, cpus=\$CPUS, ram=\$RAM\${GPU:+, gpu=\$GPU}) + oneios-display (pid=\$DP)"
echo "  logs: $STAGE/logs/xnuhost.log and $STAGE/logs/display.log"
EOF
    ;;

*)
    echo "unknown command: $CMD (expected start|stop|status|log)" >&2
    exit 2
    ;;
esac

#!/usr/bin/env bash
# Host-side ADB wrapper for the HONOR 90 (REA-NX9 / HNREA, SM7450-AB) native iKernel switcher & hardware button monitor.
#
# Stages scripts/phone/honor90-switch.sh onto the phone at /data/local/tmp/oneios/bin/honor90_switch.sh
# and delegates all commands there so PC control, the Android app, and the Vol Up + Vol Down hardware
# button monitor share one single source of truth.
#
# Usage:
#   scripts/phone/honor90-ikernel.sh stage
#   scripts/phone/honor90-ikernel.sh start
#   scripts/phone/honor90-ikernel.sh stop
#   scripts/phone/honor90-ikernel.sh status
#   scripts/phone/honor90-ikernel.sh monitor start|stop|status
#   scripts/phone/honor90-ikernel.sh config [hz=60|120] [scale=2|3]
#   scripts/phone/honor90-ikernel.sh log [-f]
set -euo pipefail

STAGE=/data/local/tmp/oneios
REMOTE_SWITCH="$STAGE/bin/honor90_switch.sh"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOCAL_SWITCH="$SCRIPT_DIR/honor90-switch.sh"

CMD=${1:-}
[ -n "$CMD" ] || { echo "usage: $0 stage|start|stop|status|monitor|config|log" >&2; exit 2; }
shift

stage_switch() {
    [ -f "$LOCAL_SWITCH" ] || { echo "missing $LOCAL_SWITCH" >&2; exit 1; }
    adb shell "su -c 'mkdir -p $STAGE/bin'"
    tr -d '\r' < "$LOCAL_SWITCH" | adb shell "su -c 'cat > $REMOTE_SWITCH.tmp && chmod 755 $REMOTE_SWITCH.tmp && mv -f $REMOTE_SWITCH.tmp $REMOTE_SWITCH'"
}

ensure_staged() {
    if ! adb shell "su -c '[ -x $REMOTE_SWITCH ]'" >/dev/null 2>&1; then
        stage_switch
    fi
}

case "$CMD" in
stage)
    stage_switch
    echo "staged $REMOTE_SWITCH"
    ;;
log)
    if [ "${1:-}" = "-f" ] || [ "${1:-}" = "--follow" ]; then
        adb shell "su -c 'tail -n 80 -f $STAGE/logs/xnuhost.log'"
    else
        adb shell "su -c 'tail -n 100 $STAGE/logs/xnuhost.log 2>/dev/null || echo no xnuhost.log'"
    fi
    ;;
start)
    stage_switch
    env_args=""
    [ -n "${HONOR90_HZ:-}" ] && env_args="$env_args HONOR90_HZ=$HONOR90_HZ"
    [ -n "${HONOR90_RENDER_SCALE:-}" ] && env_args="$env_args HONOR90_RENDER_SCALE=$HONOR90_RENDER_SCALE"
    [ -n "${HONOR90_SCANOUT_UBWC:-}" ] && env_args="$env_args HONOR90_SCANOUT_UBWC=$HONOR90_SCANOUT_UBWC"
    [ -n "${HONOR90_A6XX_FEEDBACK_PRIM_MODE:-}" ] && env_args="$env_args HONOR90_A6XX_FEEDBACK_PRIM_MODE=$HONOR90_A6XX_FEEDBACK_PRIM_MODE"
    adb shell "su -c '$env_args /system/bin/sh $REMOTE_SWITCH start'"
    ;;
stop|status|monitor|config)
    ensure_staged
    adb shell "su -c '/system/bin/sh $REMOTE_SWITCH $CMD $*'"
    ;;
*)
    echo "unknown command: $CMD (expected stage|start|stop|status|monitor|config|log)" >&2
    exit 2
    ;;
esac

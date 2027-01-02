#!/system/bin/sh
# On-device Honor 90 (REA-NX9 / HNREA, SM7450-AB) iOS <-> MagicOS switcher and hardware button monitor.
#
# Runs directly on the phone as root (temporary KernelSU) with zero PC/ADB dependency.
# Uses xnuhost's read-only EVIOCGKEY polling (`xnuhost --volume-hold`, never EVIOCGRAB, never pmic_pwrkey):
#   - In iOS:     hold Volume Up + Volume Down for 3.5 s -> cleanly stops iOS and returns to MagicOS.
#   - In Android: when the hardware monitor is enabled, hold Volume Up + Volume Down for 3.5 s -> switches to iOS.
#
# Usage (as root on device):
#   honor90_switch.sh launch         # detached start (safe to call from Android app)
#   honor90_switch.sh start          # foreground start
#   honor90_switch.sh stop
#   honor90_switch.sh status
#   honor90_switch.sh monitor start|stop|status
#   honor90_switch.sh config [hz=60|90|120] [scale=2|3] [ubwc=0|1] [fb_prim=overlap|no_flush|off]
#   honor90_switch.sh cache-labels [--force]
#   honor90_switch.sh log [lines]
set -eu

STAGE=/data/local/tmp/oneios
SELF="$STAGE/bin/honor90_switch.sh"
CONF="$STAGE/config/honor90-switch.conf"
SWITCH_LOG="$STAGE/logs/switch.log"
KEY_SESSION="$STAGE/control/keys/session"
LOCK_DIR="$STAGE/session/switch.lock"

mkdir -p "$STAGE/bin" "$STAGE/config" "$STAGE/session" "$STAGE/logs" "$STAGE/control/keys"

log_msg() {
    ts=$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo "-")
    printf '[%s] %s\n' "$ts" "$*" | tee -a "$SWITCH_LOG"
}

log_quiet() {
    ts=$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo "-")
    printf '[%s] %s\n' "$ts" "$*" >> "$SWITCH_LOG"
}

load_conf() {
    CFG_HZ=60
    CFG_SCALE=2
    CFG_UBWC=1
    CFG_FB_PRIM=overlap
    if [ -r "$CONF" ]; then
        while IFS='=' read -r k v; do
            case "$k" in
                HONOR90_HZ) [ -n "$v" ] && CFG_HZ="$v" ;;
                HONOR90_RENDER_SCALE) [ -n "$v" ] && CFG_SCALE="$v" ;;
                HONOR90_SCANOUT_UBWC) [ -n "$v" ] && CFG_UBWC="$v" ;;
                HONOR90_A6XX_FEEDBACK_PRIM_MODE) [ -n "$v" ] && CFG_FB_PRIM="$v" ;;
            esac
        done < "$CONF"
    fi
    PANEL_HZ="${HONOR90_HZ:-$CFG_HZ}"
    RENDER_SCALE="${HONOR90_RENDER_SCALE:-$CFG_SCALE}"
    SCANOUT_UBWC="${HONOR90_SCANOUT_UBWC:-$CFG_UBWC}"
    FB_PRIM_MODE="${HONOR90_A6XX_FEEDBACK_PRIM_MODE:-$CFG_FB_PRIM}"
}

save_conf() {
    cat > "$CONF.tmp" <<EOF
HONOR90_HZ=$PANEL_HZ
HONOR90_RENDER_SCALE=$RENDER_SCALE
HONOR90_SCANOUT_UBWC=$SCANOUT_UBWC
HONOR90_A6XX_FEEDBACK_PRIM_MODE=$FB_PRIM_MODE
EOF
    mv -f "$CONF.tmp" "$CONF"
}

prune_old_tracev3() {
    diag_dir="$STAGE/ikernel-root/private/var/db/diagnostics"
    [ -d "$diag_dir" ] || return 0
    pruned=0
    for sub in Persist Special Signpost; do
        d="$diag_dir/$sub"
        [ -d "$d" ] || continue
        idx=0
        for f in $(ls -t "$d"/*.tracev3 2>/dev/null || true); do
            [ -f "$f" ] || continue
            idx=$((idx + 1))
            if [ "$idx" -gt 3 ]; then
                rm -f "$f" 2>/dev/null && pruned=$((pruned + 1)) || true
            fi
        done
    done
    if [ "$pruned" -gt 0 ]; then
        log_quiet "diagnostics: pruned $pruned old .tracev3 archives (kept 3 newest per folder)"
    fi
}

is_xnuhost_running() {
    pid=$(cat "$STAGE/session/xnuhost.pid" 2>/dev/null || true)
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null && grep -qa xnuhost "/proc/$pid/cmdline" 2>/dev/null; then
        printf '%s' "$pid"
        return 0
    fi
    return 1
}

is_monitor_running() {
    mpid=$(cat "$STAGE/session/monitor.pid" 2>/dev/null || true)
    if [ -n "$mpid" ] && kill -0 "$mpid" 2>/dev/null && grep -qa honor90_switch "/proc/$mpid/cmdline" 2>/dev/null; then
        printf '%s' "$mpid"
        return 0
    fi
    return 1
}

find_vol_devs() {
    # Honor 90 (REA-NX9): event0 = gpio-keys (KEY_VOLUMEUP=115), event2 = pmic_resin (KEY_VOLUMEDOWN=114).
    # Auto-detect by device name / key bitmap (ignoring Headset/Button Jack) with safe fallback.
    devs=$(awk '
        /^N: Name=/ {
            name = $0
            sub(/^N: Name="/, "", name)
            sub(/"$/, "", name)
            ev = ""
            next
        }
        /^H: Handlers=/ {
            for (i = 2; i <= NF; i++) {
                tok = $i
                sub(/^Handlers=/, "", tok)
                if (tok ~ /^event[0-9]+$/) ev = tok
            }
            next
        }
        /^B: KEY=/ {
            if (ev == "" || name ~ /Jack|Headset|fingersense|fingerprint|mt_wrapper/) next
            if (name == "gpio-keys" || name == "pmic_resin" || name == "qpnp_pon") {
                print "/dev/input/" ev
            }
        }
    ' /proc/bus/input/devices 2>/dev/null | tr '\n' ' ' | sed 's/[[:space:]]*$//')
    if [ -n "$devs" ]; then
        printf '%s' "$devs"
    else
        printf '/dev/input/event0 /dev/input/event2'
    fi
}

acquire_lock() {
    if mkdir "$LOCK_DIR" 2>/dev/null; then
        printf '%s\n' "$$" > "$LOCK_DIR/pid"
        return 0
    fi
    lpid=$(cat "$LOCK_DIR/pid" 2>/dev/null || true)
    if [ -n "$lpid" ] && kill -0 "$lpid" 2>/dev/null; then
        return 1
    fi
    rm -rf "$LOCK_DIR"
    mkdir "$LOCK_DIR" 2>/dev/null || return 1
    printf '%s\n' "$$" > "$LOCK_DIR/pid"
    return 0
}

release_lock() {
    rm -rf "$LOCK_DIR" 2>/dev/null || true
}

escape_cgroup() {
    # Move out of any Android app uid_* cgroup into the root cgroup so stopping zygote
    # or closing the switcher app never kills the transition or hardware button monitor.
    [ -w /sys/fs/cgroup/cgroup.procs ] && printf '%s\n' "$$" > /sys/fs/cgroup/cgroup.procs 2>/dev/null || true
    [ -w /dev/cpuset/cgroup.procs ] && printf '%s\n' "$$" > /dev/cpuset/cgroup.procs 2>/dev/null || true
}

raise_oom_adj() {
    # KernelSU `su` shells inherit oom_score_adj=-1000 (unkillable); if xnuhost and
    # every iOS guest inherit -1000, any Linux OOM / order-3 failure triggers
    # AP_S_PANIC ("System is deadlocked on memory"). Raise only (never lower).
    target="${1:-500}"
    [ -r /proc/self/oom_score_adj ] && [ -w /proc/self/oom_score_adj ] || return 0
    cur=$(cat /proc/self/oom_score_adj 2>/dev/null || echo 0)
    case "$cur" in
        ''|*[!0-9-]*) return 0 ;;
    esac
    if [ "$cur" -lt "$target" ]; then
        printf '%s\n' "$target" > /proc/self/oom_score_adj 2>/dev/null || true
    fi
}

is_thp_awake() {
    # On Honor 90 (honor_thp), /sys/touchscreen/thp_status prints `status=0x...` where
    # bit 0 (0x1, THP_STATUS_POWER) is set to 1 in thp_after_resume_work_fn and cleared
    # to 0 on suspend. If the node is absent (non-THP device), treat as awake.
    [ -r /sys/touchscreen/thp_status ] || return 0
    raw=$(cat /sys/touchscreen/thp_status 2>/dev/null | tr -d '[:space:]')
    hex=${raw#status=}
    case "$hex" in
        0x*[0-9a-fA-F]|0X*[0-9a-fA-F])
            last=${hex#${hex%?}}
            case "$last" in
                1|3|5|7|9|b|d|f|B|D|F) return 0 ;;
                *) return 1 ;;
            esac
            ;;
    esac
    return 0
}

start_detached() {
    (
        trap '' HUP
        escape_cgroup
        if [ -x /data/adb/ksu/bin/busybox ]; then
            /data/adb/ksu/bin/busybox setsid "$@" </dev/null >/dev/null 2>&1 &
        else
            nohup "$@" </dev/null >/dev/null 2>&1 &
        fi
    ) </dev/null >/dev/null 2>&1
}

do_status() {
    load_conf
    xpid=$(is_xnuhost_running || true)
    mpid=$(is_monitor_running || true)
    mon_en=$(cat "$STAGE/config/monitor.enabled" 2>/dev/null || echo 0)
    ik_ready=0
    [ -d "$STAGE/ikernel-root/System" ] && ik_ready=1
    rt_ready=0
    [ -x "$STAGE/runtime/bin/xnuhost" ] && [ -x "$STAGE/runtime/bin/ikernel" ] && rt_ready=1
    mem_mib=$(awk '/^MemAvailable:/{printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 0)
    vdevs=$(find_vol_devs)
    last_ev=$(tail -n 1 "$SWITCH_LOG" 2>/dev/null || true)
    if [ -n "$xpid" ]; then
        mode=ios
    else
        mode=android
    fi
    printf 'mode=%s\n' "$mode"
    printf 'xnuhost_pid=%s\n' "$xpid"
    printf 'monitor_enabled=%s\n' "$mon_en"
    printf 'monitor_running=%s\n' "$([ -n "$mpid" ] && echo 1 || echo 0)"
    printf 'monitor_pid=%s\n' "$mpid"
    printf 'ikernel_ready=%s\n' "$ik_ready"
    printf 'runtime_ready=%s\n' "$rt_ready"
    printf 'panel_hz=%s\n' "$PANEL_HZ"
    printf 'render_scale=%s\n' "$RENDER_SCALE"
    printf 'scanout_ubwc=%s\n' "$SCANOUT_UBWC"
    printf 'vol_devs=%s\n' "$vdevs"
    printf 'zygote=%s\n' "$(getprop init.svc.zygote 2>/dev/null || true)"
    printf 'surfaceflinger=%s\n' "$(getprop init.svc.surfaceflinger 2>/dev/null || true)"
    printf 'mem_avail_mib=%s\n' "$mem_mib"
    printf 'last_event=%s\n' "$last_ev"
}

do_config() {
    load_conf
    for arg in "$@"; do
        case "$arg" in
            hz=60|hz=90|hz=120) PANEL_HZ="${arg#hz=}" ;;
            scale=2|scale=3) RENDER_SCALE="${arg#scale=}" ;;
            ubwc=0|ubwc=1) SCANOUT_UBWC="${arg#ubwc=}" ;;
            fb_prim=overlap|fb_prim=no_flush|fb_prim=off) FB_PRIM_MODE="${arg#fb_prim=}" ;;
            *) echo "invalid config arg: $arg" >&2; exit 2 ;;
        esac
    done
    save_conf
    log_quiet "config updated: hz=$PANEL_HZ scale=$RENDER_SCALE ubwc=$SCANOUT_UBWC fb_prim=$FB_PRIM_MODE"
    printf 'panel_hz=%s\nrender_scale=%s\nscanout_ubwc=%s\nfb_prim_mode=%s\n' "$PANEL_HZ" "$RENDER_SCALE" "$SCANOUT_UBWC" "$FB_PRIM_MODE"
}

do_stop() {
    if ! acquire_lock; then
        log_msg "stop: another switch transition is already running"
        exit 1
    fi
    trap 'release_lock' EXIT

    log_msg "stop: requesting clean return to MagicOS..."
    echo "switch-stop" > "$STAGE/session/return.request" 2>/dev/null || true

    # Disarm any active --volume-hold token first so readers exit cleanly.
    rm -f "$KEY_SESSION" "$STAGE/session/chord.triggered"

    # Stop session watcher if it is a different process than us.
    wpid=$(cat "$STAGE/session/watch.pid" 2>/dev/null || true)
    if [ -n "$wpid" ] && [ "$wpid" != "$$" ] && kill -0 "$wpid" 2>/dev/null; then
        kill -TERM "$wpid" 2>/dev/null || true
    fi
    rm -f "$STAGE/session/watch.pid"

    # Stop zero-polling zygote/SF stop-loop.
    spid=$(cat "$STAGE/session/stoploop.pid" 2>/dev/null || true)
    if [ -n "$spid" ] && kill -0 "$spid" 2>/dev/null; then
        kill -TERM "$spid" 2>/dev/null || true
    fi
    rm -f "$STAGE/session/stoploop.pid"

    # Stop xnuhost cleanly, then descendants.
    xpid=$(is_xnuhost_running || true)
    if [ -n "$xpid" ]; then
        kill -TERM "$xpid" 2>/dev/null || true
        for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do
            kill -0 "$xpid" 2>/dev/null || break
            sleep 1
        done
        kill -0 "$xpid" 2>/dev/null && kill -KILL "$xpid" 2>/dev/null || true
    else
        pkill -TERM -x xnuhost 2>/dev/null || true
    fi
    pkill -TERM -x ikernel-gpuhost 2>/dev/null || true
    pkill -TERM -x ikernel 2>/dev/null || true
    sleep 1
    # Guest processes rename comm via prctl(PR_SET_NAME) while keeping "ikernel --root ..." in cmdline.
    # Reap any stragglers that ignored SIGTERM so they never burn CPU or hold locks into the next boot.
    pkill -KILL -f "ikernel --root $STAGE" 2>/dev/null || true
    pkill -KILL -f "$STAGE/runtime/bin/ikernel-gpuhost" 2>/dev/null || true
    pkill -KILL -f "$STAGE/runtime/bin/oneios-audio" 2>/dev/null || true
    pkill -KILL -f "$STAGE/runtime/bin/oneios-camera" 2>/dev/null || true
    pkill -KILL -f "$STAGE/runtime/bin/oneios-encoder" 2>/dev/null || true

    rm -f "$STAGE/session/xnuhost.pid" "$STAGE/session/ready" "$STAGE/session/return.request"
    rm -rf "$STAGE/session/boot-status"

    # Prune older closed logd .tracev3 archives after iOS has stopped (keeping the 3 newest pe
    # folder) so Persist/Special/Signpost never grow past ~1-2 GiB on /data (opt-out: HONOR90_PRUNE_TRACEV3=0).
    if [ "${HONOR90_PRUNE_TRACEV3:-1}" != "0" ]; then
        prune_old_tracev3
    fi

    # Harvest any newly seen pipeline-trace keys into hot.list (prioritizing backboardd context=1
    # and highest first_use_wait_ns, capped at HONOR90_HOT_LIST_MAX=1536, max 4096) and backfill
    # remaining slots with newest recorded gpu-warmup/entries so Maps/Safari/Photos/Settings/CC/LS
    # shaders warm automatically in Phase 2 without FIFO eviction.
    if [ -d "$STAGE/data/.cache/gpu-warmup" ]; then
        HOT_MAX="${HONOR90_HOT_LIST_MAX:-1536}"
        case "$HOT_MAX" in
            ''|*[!0-9]*) HOT_MAX=1536 ;;
        esac
        [ "$HOT_MAX" -gt 4096 ] && HOT_MAX=4096
        [ "$HOT_MAX" -lt 64 ] && HOT_MAX=64
        : > "$STAGE/session/harvested.keys" 2>/dev/null || true
        if [ -s "$STAGE/logs/xnuhost.log" ]; then
            awk '
                /pipeline-trace/ && /key=[0-9a-f]{64}/ {
                    k = ""; w = 0; c = 99
                    for (i = 1; i <= NF; i++) {
                        if (index($i, "key=") == 1) k = substr($i, 5)
                        else if (index($i, "first_use_wait_ns=") == 1) w = substr($i, 19) + 0
                        else if (index($i, "context=") == 1) c = substr($i, 9) + 0
                    }
                    if (length(k) == 64) {
                        if (c == 1) ctx1[k] = 1
                        if (w > maxw[k]) maxw[k] = w
                        seen[k] = 1
                    }
                }
                END {
                    for (k in seen) {
                        printf "%d %015.0f %s\n", (ctx1[k] ? 1 : 0), maxw[k], k
                    }
                }
            ' "$STAGE/logs/xnuhost.log" 2>/dev/null \
                | sort -r \
                | awk '{print $3}' > "$STAGE/session/harvested.keys" 2>/dev/null || true
        fi
        {
            [ -s "$STAGE/session/harvested.keys" ] && cat "$STAGE/session/harvested.keys"
            [ -f "$STAGE/data/.cache/gpu-warmup/hot.list" ] && cat "$STAGE/data/.cache/gpu-warmup/hot.list"
            if [ -d "$STAGE/data/.cache/gpu-warmup/entries" ]; then
                ls -1t "$STAGE/data/.cache/gpu-warmup/entries" 2>/dev/null || true
            fi
        } | awk -v cap="$HOT_MAX" 'length($0)==64 && /^[0-9a-f]+$/ && !seen[$0]++ { print; if (++n >= cap) exit }' \
          > "$STAGE/data/.cache/gpu-warmup/hot.list.new" 2>/dev/null || true
        if [ -s "$STAGE/data/.cache/gpu-warmup/hot.list.new" ]; then
            mv -f "$STAGE/data/.cache/gpu-warmup/hot.list.new" "$STAGE/data/.cache/gpu-warmup/hot.list"
        else
            rm -f "$STAGE/data/.cache/gpu-warmup/hot.list.new"
        fi
        rm -f "$STAGE/session/harvested.keys"
        # Prune stale warmup progress.* markers (keep 5 newest).
        ls -1t "$STAGE/data/.cache/gpu-warmup"/progress.* 2>/dev/null | awk 'NR > 5' | while IFS= read -r pf; do
            rm -f "$pf" 2>/dev/null || true
        done
    fi
    # Prune dead old Turnip UUID pipeline blobs (keep 2 newest).
    if [ -d "$STAGE/data/.cache/reims-vgpu-rt" ]; then
        ls -1t "$STAGE/data/.cache/reims-vgpu-rt"/pipelines-* 2>/dev/null | awk 'NR > 2' | while IFS= read -r pb; do
            rm -f "$pb" 2>/dev/null || true
        done
    fi

    # Restore display composer + SurfaceFlinger first, then MagicOS zygote.
    # Wait directly for the composer HAL registration instead of a blind sleep (and avoid
    # full `lshal list` scans that can stall on unrelated vendor HALs).
    setprop ctl.start vendor.qti.hardware.display.composer 2>/dev/null || true
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
        [ "$(getprop init.svc.vendor.qti.hardware.display.composer 2>/dev/null || true)" = "running" ] && break
        sleep 0.5 2>/dev/null || sleep 1
    done
    if grep -rqs 'android.hardware.graphics.composer3' /vendor/etc/vintf/ 2>/dev/null; then
        for _ in 1 2 3 4 5 6 7 8 9 10; do
            service check android.hardware.graphics.composer3.IComposer/default 2>/dev/null | grep -q "found" \
                && ! service check android.hardware.graphics.composer3.IComposer/default 2>/dev/null | grep -q "not found" \
                && break
            sleep 0.5 2>/dev/null || sleep 1
        done
    else
        timeout 10 lshal wait android.hardware.graphics.composer@2.1::IComposer/default >/dev/null 2>&1 \
            || timeout 5 lshal list -i -S --types=b --neat 2>/dev/null \
                | grep -Eq '^[[:space:]]*android\.hardware\.graphics\.composer@2\.[0-9]+::IComposer/default[[:space:]]+alive[[:space:]]*$' \
            || true
    fi
    setprop ctl.start surfaceflinger 2>/dev/null || true
    sleep 1
    if [ -f "$STAGE/session/takeover.stopped" ]; then
        for svc in $(cat "$STAGE/session/takeover.stopped"); do
            setprop ctl.start "$svc" 2>/dev/null || true
        done
        rm -f "$STAGE/session/takeover.stopped"
    fi
    # Android init only runs zygote's `onrestart` list on ctl.restart, not ctl.stop+ctl.start.
    # Restart wificond and netd before starting zygote so netd drops stale pre-takeover NetIds
    # holding wlan0 (otherwise fresh system_server's NetId 100 gets EBUSY on wlan0, leaving
    # table wlan0 empty and MagicOS stuck on "Connected, no internet").
    # netd.rc has `onrestart restart zygote` + `zygote_secondary`, so wait briefly for it before
    # falling back to explicit ctl.start.
    setprop ctl.restart wificond 2>/dev/null || true
    netd_old=$(pidof netd 2>/dev/null || true)
    setprop ctl.restart netd 2>/dev/null || true
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        netd_new=$(pidof netd 2>/dev/null || true)
        if [ "$(getprop init.svc.netd 2>/dev/null || true)" = "running" ] \
            && [ -n "$netd_new" ] && [ "$netd_new" != "$netd_old" ]; then
            break
        fi
        sleep 0.5 2>/dev/null || sleep 1
    done
    for _ in 1 2 3 4 5 6; do
        [ "$(getprop init.svc.zygote 2>/dev/null || true)" = "running" ] && break
        sleep 0.5 2>/dev/null || sleep 1
    done
    [ "$(getprop init.svc.zygote 2>/dev/null || true)" = "running" ] || setprop ctl.start zygote 2>/dev/null || true
    [ "$(getprop init.svc.zygote_secondary 2>/dev/null || true)" = "running" ] || setprop ctl.start zygote_secondary 2>/dev/null || true
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
        if [ "$(getprop init.svc.zygote)" = "running" ] \
            && service check activity 2>/dev/null | grep -q "found" \
            && ! service check activity 2>/dev/null | grep -q "not found"; then
            break
        fi
        sleep 1
    done

    # Re-enable Honor kernel watchdogs and restore Qualcomm core_ctl, KGSL bus_split, aptouch_daemon, FAS, WALT.
    if [ -f "$STAGE/session/prev_hung_task_panic" ]; then
        prev_htp=$(cat "$STAGE/session/prev_hung_task_panic" 2>/dev/null || echo 1)
        [ -w /proc/sys/kernel/hung_task_panic ] && echo "$prev_htp" > /proc/sys/kernel/hung_task_panic 2>/dev/null || true
        rm -f "$STAGE/session/prev_hung_task_panic"
    fi
    if [ -f "$STAGE/session/prev_ctl_hung_panic" ]; then
        prev_chp=$(cat "$STAGE/session/prev_ctl_hung_panic" 2>/dev/null || echo on)
        [ -w /sys/kernel/hungtask/ctl_hung_task_panic ] && echo "$prev_chp" > /sys/kernel/hungtask/ctl_hung_task_panic 2>/dev/null || true
        rm -f "$STAGE/session/prev_ctl_hung_panic"
    fi
    [ -w /sys/kernel/hungtask/enable ] && echo on > /sys/kernel/hungtask/enable 2>/dev/null || true
    [ -w /proc/hangdetect/userpet_disable ] && echo 0 > /proc/hangdetect/userpet_disable 2>/dev/null || true
    if [ -f "$STAGE/session/prev_bus_split" ]; then
        prev_bs=$(cat "$STAGE/session/prev_bus_split" 2>/dev/null || echo 1)
        [ -w /sys/class/kgsl/kgsl-3d0/bus_split ] && echo "$prev_bs" > /sys/class/kgsl/kgsl-3d0/bus_split 2>/dev/null || true
        rm -f "$STAGE/session/prev_bus_split"
    fi
    if [ -f "$STAGE/session/prev_kgsl_extra" ]; then
        while read -r knode kval; do
            [ -w "/sys/class/kgsl/kgsl-3d0/$knode" ] && echo "$kval" > "/sys/class/kgsl/kgsl-3d0/$knode" 2>/dev/null || true
        done < "$STAGE/session/prev_kgsl_extra"
        rm -f "$STAGE/session/prev_kgsl_extra"
    fi
    if [ -f "$STAGE/session/prev_walt_hispeed" ]; then
        while IFS='=' read -r wpath wval; do
            [ -w "$wpath" ] && echo "$wval" > "$wpath" 2>/dev/null || true
        done < "$STAGE/session/prev_walt_hispeed"
        rm -f "$STAGE/session/prev_walt_hispeed"
    fi
    if [ -f "$STAGE/session/prev_memcg_swap" ]; then
        while IFS='=' read -r mpath mval; do
            [ -w "$mpath" ] && echo "$mval" > "$mpath" 2>/dev/null || true
        done < "$STAGE/session/prev_memcg_swap"
        rm -f "$STAGE/session/prev_memcg_swap"
    fi
    if [ -f "$STAGE/session/prev_hh_zswapd" ]; then
        prev_hh=$(cat "$STAGE/session/prev_hh_zswapd" 2>/dev/null || echo 1)
        [ -w /sys/block/zram0/hyperhold_zswapd_shrink_enable ] && echo "$prev_hh" > /sys/block/zram0/hyperhold_zswapd_shrink_enable 2>/dev/null || true
        rm -f "$STAGE/session/prev_hh_zswapd"
    fi
    if [ -f "$STAGE/session/prev_aptouch_mask" ]; then
        prev_am=$(cat "$STAGE/session/prev_aptouch_mask" 2>/dev/null || echo e)
        ap=$(pidof aptouch_daemon 2>/dev/null || true)
        [ -n "$ap" ] && taskset -ap "$prev_am" "$ap" >/dev/null 2>&1 || true
        rm -f "$STAGE/session/prev_aptouch_mask"
    fi
    if [ -f "$STAGE/session/prev_core_ctl" ]; then
        while read -r c oe om; do
            p="/sys/devices/system/cpu/cpu$c/core_ctl"
            [ -w "$p/min_cpus" ] && echo "$om" > "$p/min_cpus" 2>/dev/null || true
            [ -w "$p/enable" ] && echo "$oe" > "$p/enable" 2>/dev/null || true
        done < "$STAGE/session/prev_core_ctl"
        rm -f "$STAGE/session/prev_core_ctl"
    fi
    if [ -f "$STAGE/session/prev_fas_max" ]; then
        clocks_top="${HONOR90_CLOCKS_TOP:-hardware}"
        while read -r ci pol val; do
            target="$val"
            if [ "$clocks_top" = "hardware" ]; then
                hwmax="/sys/devices/system/cpu/cpufreq/policy$pol/cpuinfo_max_freq"
                if [ -r "$hwmax" ]; then
                    hw=$(cat "$hwmax" 2>/dev/null | tr -d '[:space:]')
                    [ -n "$hw" ] && target="$hw"
                fi
            fi
            [ -w "/sys/kernel/fas/boost/cluster$ci/frame_freq_max_cluster" ] && echo "$target" > "/sys/kernel/fas/boost/cluster$ci/frame_freq_max_cluster" 2>/dev/null || true
            [ -w "/sys/devices/system/cpu/cpufreq/policy$pol/scaling_max_freq" ] && echo "$target" > "/sys/devices/system/cpu/cpufreq/policy$pol/scaling_max_freq" 2>/dev/null || true
        done < "$STAGE/session/prev_fas_max"
        rm -f "$STAGE/session/prev_fas_max"
    fi
    if [ -f "$STAGE/session/prev_walt_uclamp" ]; then
        prev_wu=$(cat "$STAGE/session/prev_walt_uclamp" 2>/dev/null || echo 0)
        [ -w /proc/sys/walt/per_task_uclamp_enable ] && echo "$prev_wu" > /proc/sys/walt/per_task_uclamp_enable 2>/dev/null || true
        rm -f "$STAGE/session/prev_walt_uclamp"
    fi
    if [ -f "$STAGE/session/prev_walt_boost" ]; then
        while read -r pol val; do
            [ -w "/sys/devices/system/cpu/cpufreq/policy$pol/walt/boost" ] && echo "$val" > "/sys/devices/system/cpu/cpufreq/policy$pol/walt/boost" 2>/dev/null || true
        done < "$STAGE/session/prev_walt_boost"
        rm -f "$STAGE/session/prev_walt_boost"
    fi

    # Wake MagicOS display so user sees Android immediately on return.
    input keyevent KEYCODE_WAKEUP >/dev/null 2>&1 || true
    date +%s > "$STAGE/session/last_stop_ts" 2>/dev/null || true

    log_msg "stop: returned to MagicOS cleanly (sf=$(getprop init.svc.surfaceflinger) zygote=$(getprop init.svc.zygote))"
    release_lock
    trap - EXIT
}

do_launch() {
    [ -x "$STAGE/runtime/bin/xnuhost" ] || { echo "missing $STAGE/runtime/bin/xnuhost" >&2; exit 1; }
    [ -x "$STAGE/runtime/bin/ikernel" ] || { echo "missing $STAGE/runtime/bin/ikernel" >&2; exit 1; }
    [ -d "$STAGE/ikernel-root/System" ] || { echo "missing prepared $STAGE/ikernel-root" >&2; exit 1; }
    xpid=$(is_xnuhost_running || true)
    if [ -n "$xpid" ]; then
        echo "xnuhost already running (pid $xpid)" >&2
        exit 1
    fi
    log_quiet "launch: detached start requested (escaping app cgroup)"
    start_detached /system/bin/sh "$SELF" start
    echo "launching"
}

do_start() {
    escape_cgroup
    [ -x "$STAGE/runtime/bin/xnuhost" ] || { echo "missing $STAGE/runtime/bin/xnuhost" >&2; exit 1; }
    [ -x "$STAGE/runtime/bin/ikernel" ] || { echo "missing $STAGE/runtime/bin/ikernel" >&2; exit 1; }
    [ -d "$STAGE/ikernel-root/System" ] || { echo "missing prepared $STAGE/ikernel-root" >&2; exit 1; }

    if ! acquire_lock; then
        log_msg "start: another switch transition is already running"
        exit 1
    fi
    trap 'release_lock' EXIT

    xpid=$(is_xnuhost_running || true)
    if [ -n "$xpid" ]; then
        echo "xnuhost already running (pid $xpid); run stop first" >&2
        exit 1
    fi

    load_conf
    if [ -f "$STAGE/session/last_stop_ts" ]; then
        last_ts=$(cat "$STAGE/session/last_stop_ts" 2>/dev/null || echo 0)
        now_ts=$(date +%s 2>/dev/null || echo 9999999999)
        diff=$((now_ts - last_ts))
        if [ "$diff" -ge 0 ] && [ "$diff" -lt 15 ]; then
            wait_s=$((15 - diff))
            log_msg "start: waiting ${wait_s}s for MagicOS to finish settling after stop..."
            sleep "$wait_s"
        fi
    fi
    log_msg "start: switching to iOS (native iKernel @${RENDER_SCALE}x, DRM ${PANEL_HZ}Hz, UBWC=${SCANOUT_UBWC})..."

    # Disarm Android-side volume-hold monitor immediately so it yields control cleanly.
    printf 'switching-%s\n' "$$" > "$KEY_SESSION"

    mkdir -p "$STAGE/data/ikernel-scratch" "$STAGE/session" "$STAGE/session/boot-status" "$STAGE/config" "$STAGE/logs"
    rm -f "$STAGE/session/xnuhost.pid" "$STAGE/session/stoploop.pid" "$STAGE/session/watch.pid" \
          "$STAGE/session/ready" "$STAGE/session/return.request" "$STAGE/session/chord.triggered" \
          "$STAGE/session/boot-status/progress" "$STAGE/session/boot-status/status"
    printf '1 12 0.000\n' > "$STAGE/session/boot-status/progress"
    printf 'Starting iKernel\n' > "$STAGE/session/boot-status/status"
    [ -f "$STAGE/logs/xnuhost.log" ] && mv -f "$STAGE/logs/xnuhost.log" "$STAGE/logs/xnuhost.prev.log" || true

    # Prime AudioFlinger's FastMixer HAL write path while system_server (scheduling_policy) is still up.
    # A fresh audioserver has not yet called StreamOutHalHidl::prepareForWriting -> android::requestPriority();
    # if its first write happens after zygote stops, FastMixer loops forever in sleep(1) waiting fo
    # scheduling_policy, silencing speaker playback and breaking duplex recording (Voice Memos).
    if [ -x "$STAGE/runtime/bin/bridgectl" ] && [ -x "$STAGE/runtime/bin/oneios-audio" ]; then
        fm_written=$(dumpsys media.audio_flinger 2>/dev/null | awk '
            /FastMixer thread/ {
                for (i = 1; i <= NF; i++) {
                    if ($i ~ /^framesWritten=/) {
                        sub(/^framesWritten=/, "", $i)
                        if ($i + 0 > max) max = $i + 0
                    }
                }
            }
            END { print max + 0 }
        ')
        if [ "${fm_written:-0}" -le 0 ]; then
            log_quiet "start: priming AudioFlinger FastMixer (framesWritten=${fm_written:-0}) before stopping zygote..."
            ONEIOS_AUDIO_MMAP=off ONEIOS_AUDIO_PERF=none \
                "$STAGE/runtime/bin/bridgectl" audio "$STAGE/runtime/bin/oneios-audio" 1 >/dev/null 2>&1 || true
        fi
    fi

    # Wake display before releasing SurfaceFlinger so the panel stays powered.
    input keyevent KEYCODE_WAKEUP >/dev/null 2>&1 || true
    echo 2800 > /sys/class/backlight/panel0-backlight/brightness 2>/dev/null || true

    # Pause Honor kernel userspace watchdogs and Linux hung_task_panic (default 30s panic on Honor 90)
    # while zygote/system_server are stopped so a transient D-state wait cannot trigger AP_S_PANIC.
    [ -w /proc/hangdetect/userpet_disable ] && echo 1 > /proc/hangdetect/userpet_disable 2>/dev/null || true
    [ -w /sys/kernel/hungtask/enable ] && echo off > /sys/kernel/hungtask/enable 2>/dev/null || true
    if [ -w /sys/kernel/hungtask/ctl_hung_task_panic ]; then
        cat /sys/kernel/hungtask/ctl_hung_task_panic > "$STAGE/session/prev_ctl_hung_panic" 2>/dev/null || true
        echo off > /sys/kernel/hungtask/ctl_hung_task_panic 2>/dev/null || true
    fi
    if [ -w /proc/sys/kernel/hung_task_panic ]; then
        cat /proc/sys/kernel/hung_task_panic > "$STAGE/session/prev_hung_task_panic" 2>/dev/null || true
        echo 0 > /proc/sys/kernel/hung_task_panic 2>/dev/null || true
    fi

    # Ensure display + Honor THP0 touch IC are awake (not in AOD/sleep) before stopping MagicOS.
    # Checking mWakefulness=Awake alone is not enough: after returning from iOS or during
    # AOD/lockscreen transitions, MagicOS can report Awake while THP0 still has THP_STATUS_POWER
    # (bit 0 of /sys/touchscreen/thp_status) = 0, leaving touch dead for the entire iOS boot.
    if command -v input >/dev/null 2>&1; then
        thp_ok=0
        for attempt in 1 2 3 4 5 6; do
            awake=0
            dumpsys power 2>/dev/null | grep -q 'mWakefulness=Awake' && awake=1
            if [ "$awake" = "1" ] && is_thp_awake; then
                thp_ok=1
                break
            fi
            if [ "$awake" = "1" ] && [ "$attempt" -eq 3 ]; then
                # MagicOS already thinks it is Awake so KEYCODE_WAKEUP is ignored; force a
                # sleep->wake cycle so SurfaceFlinger/dsi_panel_enable runs thp_after_resume.
                log_quiet "start: mWakefulness=Awake but THP0 still asleep ($(cat /sys/touchscreen/thp_status 2>/dev/null || echo ?)); cycling sleep->wake..."
                input keyevent KEYCODE_SLEEP >/dev/null 2>&1 || true
                sleep 2
            fi
            input keyevent KEYCODE_WAKEUP >/dev/null 2>&1 || true
            sleep 1
        done
        log_quiet "start: pre-takeover display/THP state: ok=$thp_ok $(cat /sys/touchscreen/thp_status 2>/dev/null || echo none)"
        if [ "$thp_ok" = "1" ]; then
            # Give SurfaceFlinger / dsi_panel_enable / Honor THP0 touch resume time to settle.
            sleep 1
        fi
    fi

    # Stop MagicOS userspace, SurfaceFlinger, and QTI display composer so xnuhost acquires DRM master.
    stopped=""
    extra_stop="mediaextractor media.tuner"
    if [ "${HONOR90_BASEBAND:-1}" = "1" ]; then
        # Pause vendor IMS daemons during iOS cellular takeover so incoming and outgoing
        # voice calls fall back to CSFB (QMI_SVC_VOICE -> iOS CallKit) instead of silently
        # landing in Android's VoLTE stack while zygote is stopped. Both are restarted
        # automatically on clean return to MagicOS via takeover.stopped.
        extra_stop="$extra_stop vendor.ims_rtp_daemon vendor.imsdaemon"
    fi
    for svc in $extra_stop; do
        case "$(getprop init.svc.$svc)" in
            running|restarting)
                setprop ctl.stop "$svc" 2>/dev/null || true
                stopped="$stopped $svc"
                ;;
        esac
    done
    printf '%s\n' "$stopped" > "$STAGE/session/takeover.stopped"
    setprop ctl.stop zygote_secondary 2>/dev/null || true
    setprop ctl.stop zygote 2>/dev/null || true
    setprop ctl.stop surfaceflinger 2>/dev/null || true
    setprop ctl.stop vendor.qti.hardware.display.composer 2>/dev/null || true
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        if [ "$(getprop init.svc.zygote)" = "stopped" ] \
            && [ "$(getprop init.svc.surfaceflinger)" = "stopped" ] \
            && ! pidof vendor.qti.hardware.display.composer-service >/dev/null 2>&1; then
            break
        fi
        sleep 1
    done
    sync 2>/dev/null || true
    echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || true
    mem_after=$(awk '/^MemAvailable:/{printf "%d", $2/1024}' /proc/meminfo)
    log_msg "start: MagicOS + SF + composer stopped; MemAvailable=${mem_after} MiB"

    # Keep P/prime clusters online, widen aptouch_daemon to all CPUs, disable KGSL bus_split.
    : > "$STAGE/session/prev_core_ctl"
    for c in 4 7; do
        p="/sys/devices/system/cpu/cpu$c/core_ctl"
        if [ -w "$p/enable" ] && [ -w "$p/min_cpus" ]; then
            oe=$(cat "$p/enable" 2>/dev/null || echo 1)
            om=$(cat "$p/min_cpus" 2>/dev/null || echo 0)
            ox=$(cat "$p/max_cpus" 2>/dev/null || echo 1)
            printf '%s %s %s\n' "$c" "$oe" "$om" >> "$STAGE/session/prev_core_ctl"
            echo "$ox" > "$p/min_cpus" 2>/dev/null || true
            echo 0 > "$p/enable" 2>/dev/null || true
        fi
    done
    if [ -w /sys/class/kgsl/kgsl-3d0/bus_split ]; then
        cat /sys/class/kgsl/kgsl-3d0/bus_split > "$STAGE/session/prev_bus_split" 2>/dev/null || true
        echo 0 > /sys/class/kgsl/kgsl-3d0/bus_split 2>/dev/null || true
    fi
    : > "$STAGE/session/prev_kgsl_extra"
    KGSL_IDLE_TIMER="${HONOR90_KGSL_IDLE_TIMER:-400}"
    for kpair in "idle_timer:$KGSL_IDLE_TIMER" "l3_vote:1" "default_pwrlevel:0"; do
        knode=${kpair%%:*}
        ktarget=${kpair##*:}
        kpath="/sys/class/kgsl/kgsl-3d0/$knode"
        if [ -w "$kpath" ]; then
            korig=$(cat "$kpath" 2>/dev/null | tr -d '[:space:]')
            [ -n "$korig" ] && printf '%s %s\n' "$knode" "$korig" >> "$STAGE/session/prev_kgsl_extra"
            echo "$ktarget" > "$kpath" 2>/dev/null || true
        fi
    done
    : > "$STAGE/session/prev_walt_hispeed"
    # Keep mild zram swappiness (20, not 0) on 8 GB Honor 90: hyperhold_zswapd stays paused so
    # hot SpringBoard/backboardd pages are not paged out at idle, while heavy multi-app sessions
    # (Safari + Photos + App Store + Files) can offload cold anonymous pages instead of thrashing
    # dyld_shared_cache file pages in direct reclaim (300%+ sys CPU stalls).
    VM_SWAPPINESS="${HONOR90_SWAPPINESS:-20}"
    VM_VFS_PRESSURE="${HONOR90_VFS_CACHE_PRESSURE:-20}"
    DDR_BOOST_FREQ="${HONOR90_DDR_BOOST_FREQ:-}"
    for wpair in \
        "/sys/devices/system/cpu/cpufreq/policy4/walt/hispeed_freq=1804800" \
        "/sys/devices/system/cpu/cpufreq/policy4/walt/hispeed_load=65" \
        "/sys/devices/system/cpu/cpufreq/policy7/walt/hispeed_freq=1977600" \
        "/sys/devices/system/cpu/cpufreq/policy7/walt/hispeed_load=65" \
        "/proc/sys/walt/sched_min_task_util_for_uclamp=0" \
        "/proc/sys/walt/input_boost/input_boost_freq=1401600 0 0 0 1804800 0 0 1977600" \
        "/proc/sys/walt/input_boost/input_boost_ms=150" \
        "/proc/sys/vm/swappiness=$VM_SWAPPINESS"; do
        wpath=${wpair%%=*}
        wtarget=${wpair#*=}
        if [ -w "$wpath" ]; then
            worig=$(tr '\t' ' ' < "$wpath" 2>/dev/null | tr -s ' ' | sed 's/^ //; s/ $//')
            [ -n "$worig" ] && printf '%s=%s\n' "$wpath" "$worig" >> "$STAGE/session/prev_walt_hispeed"
            echo "$wtarget" > "$wpath" 2>/dev/null || true
        fi
    done
    # Leave DDR/boost_freq untouched by default so xnuhost's kgsl_boost dynamically bursts
    # DDR 547->2092 MHz on touch/animation and steps back down at idle or warm thermals.
    if [ -n "$DDR_BOOST_FREQ" ] && [ -w /sys/devices/system/cpu/bus_dcvs/DDR/boost_freq ]; then
        worig=$(cat /sys/devices/system/cpu/bus_dcvs/DDR/boost_freq 2>/dev/null | tr -d '[:space:]')
        [ -n "$worig" ] && printf '%s=%s\n' "/sys/devices/system/cpu/bus_dcvs/DDR/boost_freq" "$worig" >> "$STAGE/session/prev_walt_hispeed"
        echo "$DDR_BOOST_FREQ" > /sys/devices/system/cpu/bus_dcvs/DDR/boost_freq 2>/dev/null || true
    fi
    if [ -n "$VM_VFS_PRESSURE" ] && [ -w /proc/sys/vm/vfs_cache_pressure ]; then
        worig=$(cat /proc/sys/vm/vfs_cache_pressure 2>/dev/null | tr -d '[:space:]')
        [ -n "$worig" ] && printf '%s=%s\n' "/proc/sys/vm/vfs_cache_pressure" "$worig" >> "$STAGE/session/prev_walt_hispeed"
        echo "$VM_VFS_PRESSURE" > /proc/sys/vm/vfs_cache_pressure 2>/dev/null || true
    fi
    # Honor MagicOS enforces per-memcg swappiness (/dev/memcg/*/memory.swappiness = 60..100)
    # overriding /proc/sys/vm/swappiness, plus HyperHold hhgki_zswapd background shrinking;
    # pause both during iOS so compositor/Home pages are not paged out to zram mid-session.
    : > "$STAGE/session/prev_memcg_swap"
    for mpath in /dev/memcg/memory.swappiness /dev/memcg/*/memory.swappiness; do
        if [ -w "$mpath" ]; then
            morig=$(cat "$mpath" 2>/dev/null | tr -d '[:space:]')
            [ -n "$morig" ] && printf '%s=%s\n' "$mpath" "$morig" >> "$STAGE/session/prev_memcg_swap"
            echo "$VM_SWAPPINESS" > "$mpath" 2>/dev/null || true
        fi
    done
    if [ -w /sys/block/zram0/hyperhold_zswapd_shrink_enable ]; then
        if grep -q enable /sys/block/zram0/hyperhold_zswapd_shrink_enable 2>/dev/null; then
            echo 1 > "$STAGE/session/prev_hh_zswapd"
        else
            echo 0 > "$STAGE/session/prev_hh_zswapd"
        fi
        echo 0 > /sys/block/zram0/hyperhold_zswapd_shrink_enable 2>/dev/null || true
    fi
    ap=$(pidof aptouch_daemon 2>/dev/null || true)
    if [ -n "$ap" ]; then
        awk '/^Cpus_allowed:/{print $2}' "/proc/$ap/status" > "$STAGE/session/prev_aptouch_mask" 2>/dev/null || true
        taskset -ap ff "$ap" >/dev/null 2>&1 || true
    fi

    # Lift Honor FAS ceilings (kernel thermal cooling devices and thermal-daemon stay 100% active).
    : > "$STAGE/session/prev_fas_max"
    for pair in "0:0" "1:4" "2:7"; do
        ci=${pair%%:*}
        pol=${pair##*:}
        fnode="/sys/kernel/fas/boost/cluster$ci/frame_freq_max_cluster"
        pmax="/sys/devices/system/cpu/cpufreq/policy$pol/scaling_max_freq"
        hwmax="/sys/devices/system/cpu/cpufreq/policy$pol/cpuinfo_max_freq"
        if [ -w "$fnode" ] && [ -r "$hwmax" ]; then
            cur=$(cat "$fnode" 2>/dev/null | tr -d '[:space:]')
            hw=$(cat "$hwmax" 2>/dev/null | tr -d '[:space:]')
            [ -n "$cur" ] && printf '%s %s %s\n' "$ci" "$pol" "$cur" >> "$STAGE/session/prev_fas_max"
            if [ -n "$hw" ]; then
                echo "$hw" > "$fnode" 2>/dev/null || true
                [ -w "$pmax" ] && echo "$hw" > "$pmax" 2>/dev/null || true
            fi
        fi
    done
    if [ -w /proc/sys/walt/per_task_uclamp_enable ]; then
        cat /proc/sys/walt/per_task_uclamp_enable > "$STAGE/session/prev_walt_uclamp" 2>/dev/null || true
        echo 1 > /proc/sys/walt/per_task_uclamp_enable 2>/dev/null || true
    fi
    : > "$STAGE/session/prev_walt_boost"
    for pol in 4 7; do
        bnode="/sys/devices/system/cpu/cpufreq/policy$pol/walt/boost"
        if [ -w "$bnode" ]; then
            cur=$(cat "$bnode" 2>/dev/null | tr -d '[:space:]')
            [ -n "$cur" ] && printf '%s %s\n' "$pol" "$cur" >> "$STAGE/session/prev_walt_boost"
            echo 0 > "$bnode" 2>/dev/null || true
        fi
    done

    # Zero-polling stop-loop so init does not revive zygote or surfaceflinger mid-session.
    (
        trap '' HUP
        (
            while [ -f "$STAGE/session/stoploop.pid" ]; do
                out=$("$STAGE/runtime/bin/xnuhost" --prop-wait 60 init.svc.zygote=running init.svc.zygote_secondary=running init.svc.bootanim=running init.svc.surfaceflinger=running 2>/dev/null || true)
                for item in $out; do
                    name=${item#init.svc.}
                    name=${name%=running}
                    [ -n "$name" ] && setprop ctl.stop "$name" 2>/dev/null || true
                done
            done
        ) </dev/null >/dev/null 2>&1 &
        printf '%s\n' "$!" > "$STAGE/session/stoploop.pid"
    ) </dev/null >/dev/null 2>&1

    H90_GPU_LEVEL="${HONOR90_GPU_LEVEL:-deadline}"
    DISPLAY_SCALE_ENV=0
    if [ "$RENDER_SCALE" = "2" ]; then
        DISPLAY_SCALE_ENV=1
        W_RES="${HONOR90_WIDTH:-800}"
        H_RES="${HONOR90_HEIGHT:-1776}"
        PPI_RES="${HONOR90_PPI:-291}"
        set -- \
            --mode ikernel \
            --image "$STAGE/image" \
            --data "$STAGE/data" \
            --session "$STAGE/session" \
            --runtime "$STAGE/runtime" \
            --display drm \
            --set session-mode=takeover \
            --set ikernel-root="$STAGE/ikernel-root" \
            --set width="$W_RES" \
            --set height="$H_RES" \
            --set hz="$PANEL_HZ" \
            --set scale=2 \
            --set ikernel-ppi="$PPI_RES" \
            --set ikernel-display-scale=2 \
            --set ikernel-scanout-ubwc="$SCANOUT_UBWC" \
            --set gpu-level="$H90_GPU_LEVEL" \
            --set gpu-anim-hold-ms=2500
    else
        set -- \
            --mode ikernel \
            --image "$STAGE/image" \
            --data "$STAGE/data" \
            --session "$STAGE/session" \
            --runtime "$STAGE/runtime" \
            --display drm \
            --set session-mode=takeover \
            --set ikernel-root="$STAGE/ikernel-root" \
            --set hz="$PANEL_HZ" \
            --set ikernel-ppi=436 \
            --set ikernel-display-scale=3 \
            --set ikernel-scanout-ubwc="$SCANOUT_UBWC" \
            --set gpu-level="$H90_GPU_LEVEL" \
            --set gpu-anim-hold-ms=2500
    fi
    # Cluster isolation on 1+3+4 SM7450-AB (4x A710 P-cores + 4x A510 E-cores):
    # keep backboardd/SpringBoard/runningboardd on A710 P-cores (avoiding 15-50 ms synchronous
    # RBSAssertion XPC stalls on 956 MHz A510s during CC dismiss and app open/close) and quarantine
    # noisy background daemons onto A510 E-cores. Unlisted foreground apps retain all 8 cores plus
    # 1.5 s P-core launch boosts.
    H90_P_CORES="${HONOR90_P_CORES-backboardd,SpringBoard,runningboardd}"
    H90_E_CORES="${HONOR90_E_CORES-logd,bird,cloudd,fileproviderd,nsurlsessiond,apsd,mediaanalysisd,photoanalysisd,suggestd,biomed,spotlightknowledged,siriknowledged,duetexpertd,dasd,mobileassetd,searchd,trustd,symptomsd}"
    if [ -n "$H90_P_CORES" ] && [ "$H90_P_CORES" != "none" ]; then
        set -- "$@" --set ikernel-p-cores="$H90_P_CORES"
    fi
    if [ -n "$H90_E_CORES" ] && [ "$H90_E_CORES" != "none" ]; then
        set -- "$@" --set ikernel-e-cores="$H90_E_CORES"
    fi
    if [ -n "${HONOR90_DECODER_CODECS:-}" ]; then
        set -- "$@" --set decoder-codecs="$HONOR90_DECODER_CODECS"
    fi

    # Ensure wpa_supplicant (HIDL ISupplicant@1.4 on Honor 90) is running; keep audioserver untouched.
    setprop ctl.start wpa_supplicant 2>/dev/null || true

    if [ "${HONOR90_BOOT_SPLASH:-1}" != "0" ]; then
        rm -rf "$STAGE/session/boot-status"
        mkdir -p "$STAGE/session/boot-status"
        printf 'Starting iKernel\n' > "$STAGE/session/boot-status/status" 2>/dev/null || true
        printf '1 12 0.500\n' > "$STAGE/session/boot-status/progress" 2>/dev/null || true
    fi

    (
        trap '' HUP
        (
            export ONEIOS_MODE=ikernel
            export ONEIOS_NATIVE_SAPD_LOCAL=1
            export ONEIOS_NO_ALS="${HONOR90_NO_ALS:-0}"
            export ONEIOS_PASSCODE="${HONOR90_PASSCODE:-3}"
            export ONEIOS_PASSCODE_RESET="${HONOR90_PASSCODE_RESET:-0}"
            export ONEIOS_BRIGHT_MAX="${HONOR90_BRIGHT_MAX:-7227}"
            export ONEIOS_BRIGHT_NITS="${HONOR90_BRIGHT_NITS:-600}"
            export ONEIOS_BRIGHT_PANEL_GAMMA="${HONOR90_BRIGHT_PANEL_GAMMA:-1}"
            export ONEIOS_DISPLAY_SCALE="$DISPLAY_SCALE_ENV"
            export ONEIOS_AUDIO_MMAP="${HONOR90_AUDIO_MMAP:-off}"
            export ONEIOS_AUDIO_PERF="${HONOR90_AUDIO_PERF:-none}"
            export ONEIOS_AUDIO_LINGER_S="${HONOR90_AUDIO_LINGER_S:-600}"
            export TU_DEBUG="${HONOR90_TU_DEBUG:-nocb}"
            export TU_DEBUG_FILE="$STAGE/session/tu_debug"
            export TU_AUTOTUNE_ALGO="${HONOR90_TU_AUTOTUNE_ALGO:-prefer_gmem}"
            export TU_AUTOTUNE_FLAGS="${HONOR90_TU_AUTOTUNE_FLAGS:-tune_small}"
            export ONEIOS_A6XX_FEEDBACK_PRIM_MODE="$FB_PRIM_MODE"
            export REIMS_VGPU_POSTER_PACING="${HONOR90_POSTER_PACING:-1}"
            reims_log_filters=""
            if [ "${HONOR90_RT_GAUGES:-0}" = "1" ]; then
                reims_log_filters="${reims_log_filters},reims_vgpu::rt_gauges=debug"
            fi
            if [ "${HONOR90_RT_SUMMARY:-0}" = "1" ]; then
                reims_log_filters="${reims_log_filters},reims_vgpu::summary=debug"
            fi
            if [ -n "$reims_log_filters" ]; then
                export REIMS_VGPU_LOG="info${reims_log_filters}"
            fi
            # Note: CA_DISABLE_BACKDROP_COMPUTE / CA_DISABLE_LUMA_COMPUTE / CA_BACKDROP_SCALE=0.5
            # trigger a NULL vertex-buffer dereference in QuartzCore (0x18439cb7c) on iOS 27.2.1,
            # and CA_DISABLE_THROTTLE=1 without frame-info phase-lock causes swap-queue backlog
            # during Today View -> Home transitions plus 90 fps idle redraws.
            # Keep the verified crash-free 4x heap expansion (~45 MiB transient + persistent)
            # plus verified Liquid Glass compositor cuts (10 Hz luma compute while keeping
            # filtered luma enabled, and disabling Apple TBDR in-place/tile shaders that cause
            # GMEM render-pass restarts on Adreno 644 Turnip: -90% boot restarts, -44..62% active).
            CA_ENV_DEFAULT="CA_TRANSIENT_HEAP_FACTOR=4;CA_PERSISTENT_HEAP_FACTOR=4"
            if [ "${HONOR90_GLASS_OPT:-1}" != "0" ]; then
                CA_ENV_DEFAULT="${CA_ENV_DEFAULT};CA_BACKDROP_LUMA_RATE_OVERRIDE=0.10;CA_DISABLE_INPLACE_SHADERS=1;CA_DISABLE_TILE_SHADERS=1"
            fi
            CA_ENV_VAL="${HONOR90_CA_ENV-$CA_ENV_DEFAULT}"
            if [ -n "$CA_ENV_VAL" ] && [ "$CA_ENV_VAL" != "none" ]; then
                export IKERNEL_CA_ENV="$CA_ENV_VAL"
            fi
            # RenderBox overrides for SpringBoard & WidgetRenderer_Default stay opt-in (default off).
            # RB_SCHEDULER=7 alters RenderBox's async render queue and causes end-of-animation
            # Today View -> Home stalls (60-130 ms) and missing Control Centre Liquid Glass blobs
            # on Turnip/Vulkan reims-vgpu. Opt-in for testing: HONOR90_RB_ENV="RB_MAX_GLYPH_MASK_AREA=262144".
            RB_ENV_VAL="${HONOR90_RB_ENV:-}"
            if [ -n "$RB_ENV_VAL" ] && [ "$RB_ENV_VAL" != "none" ]; then
                export IKERNEL_RB_ENV="$RB_ENV_VAL"
            fi
            SKIP_RT_ZERO="${HONOR90_SKIP_PRIVATE_RT_ZERO:-2}"
            if [ -n "$SKIP_RT_ZERO" ] && [ "$SKIP_RT_ZERO" != "0" ]; then
                export M2V_SKIP_PRIVATE_RT_ZERO="$SKIP_RT_ZERO"
            fi
            # Compile away unused XR/pixel-coord texture branches via specialization
            # constants (551->131 insts on 9-tap blur) and CSE [[color(n)]] reads.
            if [ "${HONOR90_PLAIN_TEXTURES:-1}" != "0" ]; then
                export METAL2VULKAN_PLAIN_TEXTURES=1
            fi
            if [ "${HONOR90_FETCH_ONCE:-1}" != "0" ]; then
                export METAL2VULKAN_FETCH_ONCE=1
            fi
            if [ "${HONOR90_DISCARD_PRIVATE_TRANSIENT:-1}" != "0" ]; then
                export M2V_DISCARD_PRIVATE_TRANSIENT=1
            fi
            if [ -n "${HONOR90_TRACE_PASSES:-}" ] && [ "${HONOR90_TRACE_PASSES:-0}" != "0" ]; then
                export M2V_TRACE_PASSES="$HONOR90_TRACE_PASSES"
            fi
            if [ -n "${HONOR90_HOME_CACHE:-}" ]; then
                export IKERNEL_HOME_CACHE="$HONOR90_HOME_CACHE"
            fi
            if [ -n "${HONOR90_HOME_CACHE_MODE:-}" ]; then
                export ONEIOS_HOME_CACHE_MODE="$HONOR90_HOME_CACHE_MODE"
            fi
            if [ "${HONOR90_HOME_CACHE_LOG:-0}" = "1" ]; then
                export ONEIOS_HOME_CACHE_LOG=1
            fi
            for hc_sub in CC CC_LIST CC_BG CC_BD_GROUP CC_BARS BLUR POD_BLUR LB_FREEZE LB_SLIDE HOME_OCC HS_BG GLASS_KEEP IDLE TODAY_WARM TODAY_KEEP TODAY_VC APPLIB_KEEP TORCH; do
                eval "hc_val=\${HONOR90_HOME_CACHE_${hc_sub}:-}"
                if [ -n "$hc_val" ]; then
                    export "ONEIOS_HOME_CACHE_${hc_sub}=$hc_val"
                fi
            done
            if [ -n "${HONOR90_KB_CACHE:-}" ]; then
                export IKERNEL_KB_CACHE="$HONOR90_KB_CACHE"
            fi
            if [ "${HONOR90_KB_CACHE_LOG:-0}" = "1" ]; then
                export ONEIOS_KB_CACHE_LOG=1
            fi
            if [ -n "${HONOR90_HEIC_VT:-}" ]; then
                export IKERNEL_HEIC_VT="$HONOR90_HEIC_VT"
                export ONEIOS_HEIC_VT="$HONOR90_HEIC_VT"
            fi
            if [ -n "${HONOR90_GLASS_OPT:-}" ]; then
                export IKERNEL_GLASS_OPT="$HONOR90_GLASS_OPT"
                export ONEIOS_GLASS_OPT="$HONOR90_GLASS_OPT"
            fi
            if [ "${HONOR90_GLASS_LOG:-0}" = "1" ]; then
                export ONEIOS_GLASS_LOG=1
            fi
            for gl_sub in SCALE MIP_CUT RADIUS MAX_BLUR GROUP_OP BLUR NO_ABERR NO_BLEED; do
                eval "gl_val=\${HONOR90_GLASS_${gl_sub}:-}"
                if [ -n "$gl_val" ]; then
                    export "ONEIOS_GLASS_${gl_sub}=$gl_val"
                fi
            done
            if [ "${HONOR90_GPU_WARMUP:-auto}" != "0" ]; then
                if [ -n "${HONOR90_GPU_WARMUP_DIR:-}" ]; then
                    mkdir -p "$HONOR90_GPU_WARMUP_DIR" 2>/dev/null || true
                    export REIMS_VGPU_PRECOMPILE="$HONOR90_GPU_WARMUP_DIR"
                else
                    # Export the warmup dir even on cold bootstrap (before hot.list exists)
                    # so Boot 1 immediately records pipeline journal entries for subsequent boots.
                    mkdir -p "$STAGE/data/.cache/gpu-warmup" 2>/dev/null || true
                    export REIMS_VGPU_PRECOMPILE="$STAGE/data/.cache/gpu-warmup"
                fi
            fi
            if [ "${HONOR90_GPU_WARMUP_TRACE:-1}" != "0" ]; then
                export REIMS_VGPU_PIPELINE_TRACE=1
            fi
            if [ -n "${HONOR90_IR3_SCHED_PRESSURE:-}" ]; then
                export ONEIOS_IR3_SCHED_PRESSURE="$HONOR90_IR3_SCHED_PRESSURE"
            fi
            if [ -n "${HONOR90_IR3_RA_RETRY:-}" ]; then
                export ONEIOS_IR3_RA_RETRY="$HONOR90_IR3_RA_RETRY"
            fi
            if [ -n "${HONOR90_IR3_TEX_BURST:-}" ]; then
                export ONEIOS_IR3_TEX_BURST="$HONOR90_IR3_TEX_BURST"
            fi
            if [ -n "${HONOR90_GPU_WARMUP_MAX_MS:-}" ]; then
                export REIMS_VGPU_PRECOMPILE_MAX_MS="$HONOR90_GPU_WARMUP_MAX_MS"
            fi
            if [ "${HONOR90_BOOT_SPLASH:-1}" != "0" ]; then
                export ONEIOS_BOOT_STATUS_DIR="$STAGE/session/boot-status"
            fi
            if [ "${HONOR90_ULTRA_MODEL:-REA-NX9}" != "off" ]; then
                export ONEIOS_ULTRA_MODEL="${HONOR90_ULTRA_MODEL:-REA-NX9}"
            fi
            if [ "${HONOR90_APPLEID_COMPAT:-1}" = "0" ]; then
                export ONEIOS_IKERNEL_APPLEID_COMPAT=0
            fi
            if [ "${HONOR90_FAIRPLAY:-1}" = "0" ]; then
                export ONEIOS_IKERNEL_FAIRPLAY=0
            fi
            if [ "${HONOR90_STORE_DOWNLOAD:-1}" = "0" ]; then
                export ONEIOS_IKERNEL_STORE_DOWNLOAD=0
            fi
            if [ "${HONOR90_BASEBAND:-1}" = "1" ]; then
                export ONEIOS_IKERNEL_BASEBAND=1
                # Seed missing SMS notification migration marker (#580) without clobbering existing guest prefs.
                # A freshly created empty bplist00 dictionary is 42 bytes (zero keys).
                sms_plist="$STAGE/ikernel-root/private/var/mobile/Library/Preferences/com.apple.imdsmsrecordstore.plist"
                sms_size=0
                [ -f "$sms_plist" ] && sms_size=$(wc -c < "$sms_plist" 2>/dev/null || echo 999)
                if [ ! -L "$sms_plist" ] && { [ ! -e "$sms_plist" ] || [ "$sms_size" -le 42 ]; }; then
                    mkdir -p "$(dirname "$sms_plist")" 2>/dev/null || true
                    cat > "$sms_plist.tmp" <<'SMSPLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>kIMDPersistenceLastBuild</key>
	<string>24B156</string>
</dict>
</plist>
SMSPLIST
                    chmod 600 "$sms_plist.tmp" 2>/dev/null || true
                    mv -f "$sms_plist.tmp" "$sms_plist" 2>/dev/null || rm -f "$sms_plist.tmp"
                fi
            fi
            raise_oom_adj 500
            if [ -x /data/adb/ksu/bin/busybox ]; then
                exec /data/adb/ksu/bin/busybox setsid "$STAGE/runtime/bin/xnuhost" "$@"
            else
                exec nohup "$STAGE/runtime/bin/xnuhost" "$@"
            fi
        ) </dev/null >"$STAGE/logs/xnuhost.log" 2>&1 &
        printf '%s\n' "$!" > "$STAGE/session/xnuhost.pid"
    ) </dev/null >/dev/null 2>&1

    sleep 1
    xp=$(cat "$STAGE/session/xnuhost.pid" 2>/dev/null || true)
    log_msg "start: launched xnuhost (pid=$xp, @${RENDER_SCALE}x, DRM ${PANEL_HZ}Hz); arming Vol Up + Vol Down return chord"

    release_lock
    trap - EXIT

    # Start detached session watcher (handles Vol Up + Vol Down 3.5s return chord, return.request, and crash auto-recovery).
    if [ -n "$xp" ]; then
        start_detached /system/bin/sh "$SELF" _session-watch "$xp"
        if [ "${HONOR90_BOOT_SPLASH:-1}" != "0" ]; then
            start_detached /system/bin/sh "$SELF" _boot-splash-feed "$xp"
        fi
    fi
}

do_boot_splash_feed() {
    escape_cgroup
    raise_oom_adj 0
    xp="$1"
    bdir="$STAGE/session/boot-status"
    logf="$STAGE/logs/xnuhost.log"
    [ -d "$bdir" ] || exit 0
    write_stage() {
        printf '%s\n' "$2" > "$bdir/.status.tmp" 2>/dev/null && mv -f "$bdir/.status.tmp" "$bdir/status" 2>/dev/null || true
        printf '%s 12 %s\n' "$1" "$3" > "$bdir/.progress.tmp" 2>/dev/null && mv -f "$bdir/.progress.tmp" "$bdir/progress" 2>/dev/null || true
    }
    step=1
    i=0
    while [ "$i" -lt 120 ] && kill -0 "$xp" 2>/dev/null; do
        if grep -Eq 'guest ready: first frame|the guest.s first frame|frames flipped|frames to the panel' "$logf" 2>/dev/null; then
            write_stage 12 "iOS Ready" "1.000"
            break
        elif [ "$step" -lt 11 ] && grep -Eq 'display vsync: backboardd starts|panel power on' "$logf" 2>/dev/null; then
            step=11; write_stage 11 "Starting WindowServer" "0.900"
        elif [ "$step" -lt 9 ] && grep -Eq 'home-cache: injecting|wifi: connected to control' "$logf" 2>/dev/null; then
            step=9; write_stage 9 "Starting SpringBoard" "0.750"
        elif [ "$step" -lt 7 ] && grep -Eq 'display timing: IOMFBDisplayRefresh|sapd-compat: injecting' "$logf" 2>/dev/null; then
            step=7; write_stage 7 "Starting Services" "0.550"
        elif [ "$step" -lt 5 ] && grep -Eq 'ikernel: started, pid' "$logf" 2>/dev/null; then
            step=5; write_stage 5 "Booting iOS 27" "0.400"
        elif [ "$step" -lt 3 ] && grep -Eq 'ikernel: gpu host:' "$logf" 2>/dev/null; then
            step=3; write_stage 3 "Starting GPU Host" "0.200"
        fi
        sleep 0.3 2>/dev/null || sleep 1
        i=$((i + 1))
    done
}

do_session_watch() {
    escape_cgroup
    raise_oom_adj 0
    xp="${1:-}"
    [ -n "$xp" ] || exit 2
    printf '%s\n' "$$" > "$STAGE/session/watch.pid"
    vdevs=$(find_vol_devs)
    token="ios-$xp"

    # Cooldown so holding Vol Up + Vol Down slightly past an Android->iOS trigger cannot cancel boot.
    sleep 5
    printf '%s\n' "$token" > "$KEY_SESSION"
    log_quiet "session-watch: armed Vol Up + Vol Down (3.5s) return chord on $vdevs for xnuhost pid=$xp"

    rm -f "$STAGE/session/chord.triggered"
    spawn_chord() {
        (
            set +e
            # shellcheck disable=SC2086
            "$STAGE/runtime/bin/xnuhost" --volume-hold "$token" $vdevs
            rc=$?
            if [ "$rc" -eq 42 ]; then
                printf 'chord\n' > "$STAGE/session/chord.triggered"
            fi
        ) </dev/null >/dev/null 2>&1 &
        CHORD_PID=$!
    }
    spawn_chord

    while true; do
        if [ -f "$STAGE/session/chord.triggered" ]; then
            log_quiet "session-watch: Vol Up + Vol Down held 3.5s in iOS -> returning to MagicOS"
            rm -f "$STAGE/session/watch.pid"
            exec /system/bin/sh "$SELF" stop
        fi
        if [ -f "$STAGE/session/return.request" ]; then
            log_quiet "session-watch: return.request detected -> returning to MagicOS"
            rm -f "$STAGE/session/watch.pid"
            exec /system/bin/sh "$SELF" stop
        fi
        if ! kill -0 "$xp" 2>/dev/null || ! grep -qa xnuhost "/proc/$xp/cmdline" 2>/dev/null; then
            log_quiet "session-watch: xnuhost (pid=$xp) exited -> auto-returning to MagicOS"
            rm -f "$STAGE/session/watch.pid"
            exec /system/bin/sh "$SELF" stop
        fi
        if ! kill -0 "$CHORD_PID" 2>/dev/null; then
            # Re-arm if --volume-hold exited unexpectedly without chord.triggered while session is still active.
            cur_tok=$(cat "$KEY_SESSION" 2>/dev/null || true)
            if [ "$cur_tok" = "$token" ] && [ ! -f "$STAGE/session/chord.triggered" ]; then
                sleep 1
                spawn_chord
            fi
        fi
        sleep 1
    done
}

do_monitor_loop() {
    escape_cgroup
    raise_oom_adj 0
    printf '%s\n' "$$" > "$STAGE/session/monitor.pid"
    vdevs=$(find_vol_devs)
    log_quiet "monitor: started bidirectional hardware button monitor (pid=$$, Vol Up + Vol Down 3.5s on $vdevs)"

    while [ "$(cat "$STAGE/config/monitor.enabled" 2>/dev/null || echo 0)" = "1" ]; do
        # While iOS is running or a switch is in flight, yield control to _session-watch.
        if is_xnuhost_running >/dev/null 2>&1 || [ -d "$LOCK_DIR" ]; then
            sleep 2
            continue
        fi

        # Wait until MagicOS is fully back before arming Android->iOS chord.
        if [ "$(getprop init.svc.zygote 2>/dev/null || true)" != "running" ]; then
            sleep 2
            continue
        fi

        # Cooldown after returning from iOS so holding the return chord slightly longer never re-triggers start.
        if [ -f "$STAGE/session/last_stop_ts" ]; then
            last_ts=$(cat "$STAGE/session/last_stop_ts" 2>/dev/null || echo 0)
            now_ts=$(date +%s 2>/dev/null || echo 9999999999)
            diff=$((now_ts - last_ts))
            if [ "$diff" -ge 0 ] && [ "$diff" -lt 6 ]; then
                sleep 2
                continue
            fi
        fi

        token="android-$$"
        printf '%s\n' "$token" > "$KEY_SESSION"
        set +e
        # shellcheck disable=SC2086
        "$STAGE/runtime/bin/xnuhost" --volume-hold "$token" $vdevs
        rc=$?
        set -e

        if [ "$rc" -eq 42 ]; then
            if [ "$(cat "$STAGE/config/monitor.enabled" 2>/dev/null || echo 0)" = "1" ] \
                && ! is_xnuhost_running >/dev/null 2>&1 \
                && [ ! -d "$LOCK_DIR" ]; then
                log_quiet "monitor: Vol Up + Vol Down held 3.5s in Android -> switching to iOS"
                /system/bin/sh "$SELF" start >> "$SWITCH_LOG" 2>&1 || true
                sleep 6
            fi
        else
            # Token changed (e.g., app triggered start or monitor stop) or transient error: pause briefly.
            sleep 2
        fi
    done

    log_quiet "monitor: stopped (pid=$$)"
    rm -f "$STAGE/session/monitor.pid"
}

do_monitor() {
    sub="${1:-status}"
    case "$sub" in
        start)
            printf '1\n' > "$STAGE/config/monitor.enabled"
            mpid=$(is_monitor_running || true)
            if [ -n "$mpid" ]; then
                echo "monitor already running (pid=$mpid)"
                return 0
            fi
            start_detached /system/bin/sh "$SELF" _monitor-loop
            sleep 1
            mpid=$(is_monitor_running || true)
            echo "monitor started (pid=${mpid:-starting})"
            ;;
        stop)
            printf '0\n' > "$STAGE/config/monitor.enabled"
            if ! is_xnuhost_running >/dev/null 2>&1; then
                rm -f "$KEY_SESSION"
            fi
            mpid=$(is_monitor_running || true)
            if [ -n "$mpid" ]; then
                kill -TERM "$mpid" 2>/dev/null || true
                sleep 1
                kill -0 "$mpid" 2>/dev/null && kill -KILL "$mpid" 2>/dev/null || true
            fi
            rm -f "$STAGE/session/monitor.pid"
            echo "monitor stopped"
            ;;
        status)
            mpid=$(is_monitor_running || true)
            en=$(cat "$STAGE/config/monitor.enabled" 2>/dev/null || echo 0)
            printf 'monitor_enabled=%s\nmonitor_running=%s\nmonitor_pid=%s\nvol_devs=%s\n' \
                "$en" "$([ -n "$mpid" ] && echo 1 || echo 0)" "$mpid" "$(find_vol_devs)"
            ;;
        *)
            echo "usage: $0 monitor start|stop|status" >&2
            exit 2
            ;;
    esac
}

do_cache_labels() {
    force=0
    if [ "${1:-}" = "--force" ]; then
        force=1
    fi
    if is_xnuhost_running >/dev/null 2>&1; then
        log_msg "cache-labels: stop iOS before running restorecon on ikernel-root"
        exit 1
    fi
    root="$STAGE/ikernel-root"
    record="$STAGE/.oneios-restorecon"
    if [ ! -d "$root" ] || [ -L "$root" ]; then
        log_msg "cache-labels: missing or unsafe $root"
        exit 1
    fi
    if [ ! -x /system/bin/restorecon ]; then
        log_msg "cache-labels: /system/bin/restorecon unavailable"
        exit 1
    fi
    fp=$(getprop ro.build.fingerprint 2>/dev/null || true)
    ino=$(stat -c %i "$root" 2>/dev/null || echo 0)
    key="${fp}:${ino}"
    if [ "$force" = "0" ] && [ -f "$record" ]; then
        prev=$(cat "$record" 2>/dev/null || true)
        if [ "$prev" = "present $key" ] && getfattr -n security.sehash "$root" >/dev/null 2>&1; then
            log_msg "cache-labels: security.sehash already cached for current build and root inode"
            exit 0
        fi
    fi
    log_msg "cache-labels: running restorecon -R on $root (may take several minutes)..."
    rc=0
    /system/bin/restorecon -R "$root" >/dev/null 2>&1 || rc=$?
    if [ "$rc" -ne 0 ]; then
        log_msg "cache-labels: restorecon exited with status $rc (SELinux context: $(ls -ldZ "$root" 2>/dev/null | awk '{print $4}' || echo ?))"
        exit "$rc"
    fi
    if getfattr -n security.sehash "$root" 2>/dev/null | grep -q 'security.sehash'; then
        printf 'present %s\n' "$key" > "$record.tmp" && mv -f "$record.tmp" "$record"
        chmod 600 "$record" 2>/dev/null || true
        log_msg "cache-labels: security.sehash present for $root"
    else
        ctx=$(ls -ldZ "$root" 2>/dev/null | awk '{print $4}' || echo "?")
        log_msg "cache-labels: restorecon succeeded (no security.sehash xattr reported; context=$ctx)"
    fi
}

CMD="${1:-}"
[ -n "$CMD" ] || { echo "usage: $0 start|stop|status|monitor|config|cache-labels|log" >&2; exit 2; }
shift

case "$CMD" in
    launch) do_launch "$@" ;;
    start) do_start "$@" ;;
    stop) do_stop "$@" ;;
    status) do_status "$@" ;;
    monitor) do_monitor "$@" ;;
    config) do_config "$@" ;;
    cache-labels) do_cache_labels "$@" ;;
    log)
        n="${1:-80}"
        tail -n "$n" "$SWITCH_LOG" 2>/dev/null || echo "no switch.log yet"
        ;;
    _session-watch) do_session_watch "$@" ;;
    _boot-splash-feed) do_boot_splash_feed "$@" ;;
    _monitor-loop) do_monitor_loop "$@" ;;
    *)
        echo "unknown command: $CMD (expected launch|start|stop|status|monitor|config|cache-labels|log)" >&2
        exit 2
        ;;
esac

#!/bin/sh
# Exercise the real Android-takeover CPU-cap loop against a private fake sysfs tree.
set -eu

SELF=$(cd "$(dirname "$0")" && pwd)/$(basename "$0")
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$SCRIPT_DIR/../.." && pwd)
SWITCH="$ROOT/runtime/scripts/oneios_switch.sh"
TEST_SH=${ONEIOS_TEST_SH:-/bin/sh}
[ -x "$TEST_SH" ] || { echo "thermal-cap test: shell is not executable: $TEST_SH" >&2; exit 1; }

# The production script refuses ONEIOS_TEST_ROOT when run as root. Keep that safeguard intact in root-run CI too;
# map only this test process to an unprivileged uid in a user namespace (the host suite already requires userns).
if [ "$(id -u)" = 0 ]; then
    command -v unshare >/dev/null 2>&1 || { echo "thermal-cap test: unshare is required to run safely as an unprivileged user" >&2; exit 1; }
    exec unshare --user --map-user=65534 --map-group=65534 -- "$TEST_SH" "$SELF"
fi

TMP_CANDIDATE=${TMPDIR:-/tmp}
[ -d "$TMP_CANDIDATE" ] && [ -w "$TMP_CANDIDATE" ] || TMP_CANDIDATE=/tmp
TMP_BASE=$(cd "$TMP_CANDIDATE" && pwd)
FIXTURE=
cleanup() {
    if [ -n "$FIXTURE" ]; then
        case "$FIXTURE" in
            "$TMP_BASE"/oneios-cpu-cap.*) rm -rf "$FIXTURE" ;;
            *) echo "thermal-cap test: refusing to remove unexpected fixture path: $FIXTURE" >&2; exit 1 ;;
        esac
        FIXTURE=
    fi
}
trap cleanup EXIT

fail() { echo "thermal-cap test: FAIL: $*" >&2; exit 1; }
contains() {
    printf '%s\n' "$OUTPUT" | grep -F "$1" >/dev/null || fail "missing output: $1"
}
equals_file() {
    value=$(cat "$1")
    [ "$value" = "$2" ] || fail "$1: expected '$2', got '$value'"
}

new_fixture() { # <case-tenths-C> <battery-tenths-C>
    FIXTURE=$(mktemp -d "$TMP_BASE/oneios-cpu-cap.XXXXXX")
    case "$FIXTURE" in "$TMP_BASE"/oneios-cpu-cap.*) ;; *) fail "mktemp returned unexpected path: $FIXTURE" ;; esac
    stage="$FIXTURE/data/local/tmp/oneios"
    mkdir -p "$stage/control/base" "$stage/session" "$FIXTURE/bin" \
        "$FIXTURE/sys/devices/system/cpu/cpufreq/policy0" "$FIXTURE/sys/class/power_supply/battery"
    printf 'running\n' > "$stage/control/state"
    printf 'takeover\n' > "$stage/control/base/mode"
    printf '/sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq 300000 3000000\n' > "$stage/control/base/clocks"
    printf '300000\n' > "$FIXTURE/sys/devices/system/cpu/cpufreq/policy0/cpuinfo_min_freq"
    printf '3000000\n' > "$FIXTURE/sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq"
    printf '%s\n' "$1" > "$FIXTURE/sys/class/power_supply/battery/lrp"
    printf '%s\n' "$2" > "$FIXTURE/sys/class/power_supply/battery/temp"
    printf '0\n' > "$FIXTURE/thermal-step"
    cat > "$FIXTURE/bin/sleep" <<'FAKE_SLEEP'
#!/bin/sh
t=$ONEIOS_TEST_ROOT
s=$(cat "$t/thermal-step")
s=$((s + 1))
echo "$s" > "$t/thermal-step"
line=$(sed -n "${s}p" "$t/thermal-next")
if [ -n "$line" ]; then
    set -- $line
    if [ "$1" = missing ]; then
        rm -f "$t/sys/class/power_supply/battery/lrp"
    else
        echo "$1" > "$t/sys/class/power_supply/battery/lrp"
    fi
    echo "$2" > "$t/sys/class/power_supply/battery/temp"
else
    echo returned > "$t/data/local/tmp/oneios/control/state"
fi
if [ -f "$t/soc-next" ]; then
    soc=$(sed -n "${s}p" "$t/soc-next")
    if [ -n "$soc" ]; then
        for z in "$t"/sys/class/thermal/thermal_zone*; do
            [ -d "$z" ] && echo "$soc" > "$z/temp"
        done
    fi
fi
FAKE_SLEEP
    chmod 700 "$FIXTURE/bin/sleep"
}

run_cap() {
    if OUTPUT=$(ONEIOS_TEST_ROOT="$FIXTURE" "$TEST_SH" "$SWITCH" --cpu-cap 2>&1); then
        return 0
    else
        rc=$?
        printf '%s\n' "$OUTPUT" >&2
        return "$rc"
    fi
}

add_soc_zones() { # <count> <millidegrees>
    i=0
    while [ "$i" -lt "$1" ]; do
        if [ "$i" -lt 20 ]; then name="cpu-0-$i"; else name="gpuss-$((i - 20))"; fi
        d="$FIXTURE/sys/class/thermal/thermal_zone$i"
        mkdir -p "$d"
        printf '%s\n' "$name" > "$d/type"
        printf '%s\n' "$2" > "$d/temp"
        i=$((i + 1))
    done
}

# Case-only level 3 at 50 C must cool one step after three readings below 48 C, without asking for return.
new_fixture 500 300
printf '479 300\n479 300\n479 300\n' > "$FIXTURE/thermal-next"
run_cap || fail "case-only CPU cap loop exited unsuccessfully"
contains "level 3 (50 % of each policy's top; stricter cap from case"
contains "level 2 (65 % of each policy's top; stricter cap from case"
equals_file "$FIXTURE/data/local/tmp/oneios/control/cpu-cap.level" 2
equals_file "$FIXTURE/sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq" 1950000
[ ! -e "$FIXTURE/data/local/tmp/oneios/session/return.request" ] || fail "case-only level 3 requested return"
cleanup
echo "thermal-cap test: pass (case level 3 cools to level 2 without return)"

# Either a malformed sample or a missing file breaks the streak. One cool read after it cannot lower the cap.
for bad_case in invalid missing; do
    new_fixture 500 300
    printf '479 300\n479 300\n%s 300\n479 300\n' "$bad_case" > "$FIXTURE/thermal-next"
    run_cap || fail "interrupted CPU cap loop exited unsuccessfully"
    equals_file "$FIXTURE/data/local/tmp/oneios/control/cpu-cap.level" 3
    equals_file "$FIXTURE/sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq" 1500000
    cleanup
done
echo "thermal-cap test: pass (invalid and missing samples break the cooling streak)"

# Battery level 3 at 55 C must request return even with the case at 35 C, preserving its 60% cap.
new_fixture 350 549
printf '350 549\n' > "$FIXTURE/thermal-next"
run_cap || fail "below-limit battery CPU cap loop exited unsuccessfully"
[ ! -e "$FIXTURE/data/local/tmp/oneios/session/return.request" ] || fail "54.9 C unexpectedly requested return"
equals_file "$FIXTURE/data/local/tmp/oneios/control/cpu-cap.level" 2
cleanup

new_fixture 350 550
# Even after more than the normal recovery dwell, a pending return must keep level 3.
printf '350 500\n350 500\n350 500\n350 500\n' > "$FIXTURE/thermal-next"
run_cap || fail "battery CPU cap loop exited unsuccessfully"
contains "level 3 (60 % of each policy's top; stricter cap from battery"
contains "battery level 3: a return to One UI is asked"
equals_file "$FIXTURE/data/local/tmp/oneios/control/cpu-cap.level" 3
equals_file "$FIXTURE/sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq" 1800000
grep -F "battery limit: cell 55.0 C" "$FIXTURE/data/local/tmp/oneios/session/return.request" >/dev/null ||
    fail "battery level 3 did not record the return reason"
cleanup
echo "thermal-cap test: pass (battery return starts at 55 C and holds its cap even after cooling)"

s25_fixture() {
    cat > "$FIXTURE/bin/getprop" <<'GETPROP'
#!/bin/sh
case "$1" in
    ro.product.model) echo SM-S931B ;;
    ro.product.device) echo pa1q ;;
    ro.soc.model) echo SM8750 ;;
esac
GETPROP
    chmod 700 "$FIXTURE/bin/getprop"
    mkdir -p "$stage/config"
}

new_fixture 510 300
s25_fixture
: > "$FIXTURE/thermal-next"
run_cap
contains 'policy=off'
equals_file "$stage/control/cpu-cap.level" 0
equals_file "$FIXTURE/sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq" 3000000
cleanup
echo 'thermal-cap test: pass (S25 case cap off by default)'

new_fixture 450 300
s25_fixture
printf 's25-case-cpu-cap=1\n' > "$stage/config/xnuhost.conf"
printf '470 300\n510 300\n' > "$FIXTURE/thermal-next"
run_cap
contains 'policy=s25-lrp'
contains 'level 1 (80 % of each policy'
contains 'level 2 (60 % of each policy'
equals_file "$stage/control/cpu-cap.level" 2
[ ! -e "$stage/session/return.request" ] || fail 'S25 case heat alone requested return'
cleanup
echo 'thermal-cap test: pass (S25 opt-in selects the 80/60% cap)'

new_fixture 510 550
s25_fixture
printf 's25-case-cpu-cap=0\n' > "$stage/config/xnuhost.conf"
: > "$FIXTURE/thermal-next"
run_cap
contains 'policy=off'
contains 'battery level 3: a return to One UI is asked'
equals_file "$FIXTURE/sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq" 1800000
cleanup
echo 'thermal-cap test: pass (S25 opt-out still caps battery heat and requests return)'

new_fixture 510 300
s25_fixture
rm "$FIXTURE/sys/class/power_supply/battery/lrp"
mkdir -p "$FIXTURE/sys/class/sec/sec-ap-thermistor"
printf '510\n' > "$FIXTURE/sys/class/sec/sec-ap-thermistor/temperature"
printf 's25-case-cpu-cap=1\n' > "$stage/config/xnuhost.conf"
: > "$FIXTURE/thermal-next"
run_cap
contains 'policy=off'
equals_file "$stage/control/cpu-cap.level" 0
cleanup
echo 'thermal-cap test: pass (S25 opt-in does not act on an unverified fallback sensor)'

# The real switch can only pick DRM when a matching runtime opts in and a card
# exists. A user config or a hosted session must never be switched out from
# under Android's display service.
new_fixture 350 300
mkdir -p "$stage/config" "$FIXTURE/dev/dri"
touch "$FIXTURE/sys/devices/system/cpu/cpufreq/policy0/cpuinfo_max_freq"
cat > "$FIXTURE/bin/xnuhost" <<'HOST_INFO'
#!/bin/sh
cat "$ONEIOS_TEST_ROOT/host-info"
HOST_INFO
chmod 700 "$FIXTURE/bin/xnuhost"
printf 'host-info: device=galaxy-s24-ultra takeover=yes takeover-display=drm (matched)\n' > "$FIXTURE/host-info"
mode_check() {
    ONEIOS_TEST_ROOT="$FIXTURE" ONEIOS_TEST_XNUHOST="$FIXTURE/bin/xnuhost" ONEIOS_SESSION_MODE="$1" \
        "$TEST_SH" "$SWITCH" --mode-check
}
no_drm_default() {
    if printf '%s\n' "$OUTPUT" | grep -q 'Display backend: drm (S24 Ultra Takeover profile)'; then
        fail 'DRM profile selected unexpectedly'
    fi
}
OUTPUT=$(mode_check takeover)
contains 'MODE OK takeover'
no_drm_default
touch "$FIXTURE/dev/dri/card0"
OUTPUT=$(mode_check takeover)
contains 'Display backend: drm (S24 Ultra Takeover profile)'
printf 'display=shm\n' > "$stage/config/xnuhost.conf"
OUTPUT=$(mode_check takeover)
no_drm_default
rm "$stage/config/xnuhost.conf"
OUTPUT=$(mode_check hosted)
contains 'MODE OK hosted'
no_drm_default
printf 'host-info: device=galaxy-s24-ultra takeover=yes (old runtime)\n' > "$FIXTURE/host-info"
OUTPUT=$(mode_check takeover)
no_drm_default
cleanup
echo 'takeover preflight test: pass (DRM profile requires matching runtime and card, respects overrides)'

# A hosted image on its own passed the old native check. Exercise the same
# read-only decision as the app without ever invoking a real phone session.
new_fixture 350 300
mkdir -p "$stage/runtime/bin" "$FIXTURE/dev/dri"
touch "$FIXTURE/sys/devices/system/cpu/cpufreq/policy0/cpuinfo_max_freq"
cat > "$FIXTURE/bin/xnuhost" <<'HOST_INFO'
#!/bin/sh
echo 'host-info: device=galaxy-s25-ultra takeover=yes (matched)'
HOST_INFO
chmod 700 "$FIXTURE/bin/xnuhost"
touch "$stage/runtime/bin/ikernel"
chmod 700 "$stage/runtime/bin/ikernel"
cat > "$stage/runtime/bin/oneios-tool" <<'NATIVE_CHECK'
#!/bin/sh
[ "$*" = "phone ikernel prepare-v54 --local $ONEIOS_TEST_ROOT/data/local/tmp/oneios --check" ] || exit 1
[ ! -f "$ONEIOS_TEST_ROOT/native-warning" ] || echo 'WARNING: linker: diagnostic from linker64' >&2
cat "$ONEIOS_TEST_ROOT/native-result"
test ! -f "$ONEIOS_TEST_ROOT/invalid-root"
NATIVE_CHECK
chmod 700 "$stage/runtime/bin/oneios-tool"
echo 'iKernel root needs preparation before takeover (local image)' > "$FIXTURE/native-result"
OUTPUT=$(ONEIOS_ENGINE=ikernel mode_check takeover)
contains 'iKernel root needs preparation'
contains 'MODE OK takeover'
echo 'iKernel root ready' > "$FIXTURE/native-result"
OUTPUT=$(ONEIOS_ENGINE=ikernel mode_check takeover)
contains 'MODE OK takeover'
touch "$FIXTURE/native-warning"
OUTPUT=$(ONEIOS_ENGINE=ikernel mode_check takeover) || fail 'linker warning hid ready status'
contains 'MODE OK takeover'
printf '%s\n' 'iKernel root needs preparation before takeover (local image)' 'unexpected second line' > "$FIXTURE/native-result"
if OUTPUT=$(ONEIOS_ENGINE=ikernel mode_check takeover); then fail 'ambiguous preparation response passed'; fi
contains 'PREFLIGHT REFUSED: iKernel root check returned an unexpected result'
echo 'dyld cache missing' > "$FIXTURE/native-result"
touch "$FIXTURE/invalid-root"
if OUTPUT=$(ONEIOS_ENGINE=ikernel mode_check takeover); then fail 'incomplete root passed'; fi
contains 'PREFLIGHT REFUSED: dyld cache missing'
printf '%s\n' 'oneios-tool phone ikernel: incomplete root' 'dyld cache missing' 'Keep existing data' > "$FIXTURE/native-result"
if OUTPUT=$(ONEIOS_ENGINE=ikernel mode_check takeover); then fail 'multiline failure passed'; fi
contains 'PREFLIGHT REFUSED: oneios-tool phone ikernel: incomplete root dyld cache missing Keep existing data'
: > "$FIXTURE/native-result"
if OUTPUT=$(ONEIOS_ENGINE=ikernel mode_check takeover); then fail 'missing status passed'; fi
contains 'PREFLIGHT REFUSED: iKernel root check failed (oneios-tool exit 1)'
OUTPUT=$(ONEIOS_ENGINE=xnu mode_check hosted)
contains 'MODE OK hosted'
cleanup
echo 'native preflight test: pass (first install, prepared, incomplete, hosted)'

# S26 thermal B1: the clock policy is picked only for an SM-S948B iKernel takeover; the boot ceilings and their
# One UI rollback values are written, verified, and restored through the return script's own clocks_restore path.
new_fixture 350 300
mkdir -p "$FIXTURE/proc" "$FIXTURE/sys/fs/cgroup"
cat > "$FIXTURE/bin/xnuhost" <<'HOST_INFO'
#!/bin/sh
cat "$ONEIOS_TEST_ROOT/host-info"
HOST_INFO
cat > "$FIXTURE/bin/getprop" <<'GETPROP'
#!/bin/sh
case "$1" in
    ro.product.model) cat "$ONEIOS_TEST_ROOT/product-model" ;;
esac
GETPROP
chmod 700 "$FIXTURE/bin/xnuhost" "$FIXTURE/bin/getprop"
pick_clocks() { # <engine> <host-info> <model>
    printf '%s\n' "$2" > "$FIXTURE/host-info"
    printf '%s\n' "$3" > "$FIXTURE/product-model"
    if OUTPUT=$(ONEIOS_TEST_ROOT="$FIXTURE" ONEIOS_TEST_ENGINE="$1" ONEIOS_TEST_XNUHOST="$FIXTURE/bin/xnuhost" \
        "$TEST_SH" "$SWITCH" --clocks-pick 2>&1); then
        return 0
    else
        rc=$?
        printf '%s\n' "$OUTPUT" >&2
        return "$rc"
    fi
}
pick_clocks ikernel 'host-info: device=galaxy-s26-ultra takeover=yes clocks-top=oneui (matched by ro.product.model=SM-S948B)' SM-S948B ||
    fail 'SM-S948B iKernel host-info failed'
contains 'CPU clock ceiling: clocks-top=oneui'
contains 'S26_SOC_POLICY=1'
pick_clocks ikernel 'host-info: device=galaxy-s26-ultra takeover=yes clocks-top=oneui (matched by ro.product.model=SM-S948B)' SM-S948U ||
    fail 'non-SM-S948B S26 host-info failed'
contains 'CPU clock ceiling: clocks-top=oneui'
contains 'S26_SOC_POLICY=0'
pick_clocks ikernel 'host-info: device=galaxy-s25-ultra takeover=yes clocks-top=oneui (matched by ro.product.model=SM-S938B)' SM-S938B ||
    fail 'S25 iKernel host-info failed'
contains 'CPU clock ceiling: clocks-top=hardware'
contains 'S26_SOC_POLICY=0'
pick_clocks hosted 'host-info: device=galaxy-s26-ultra takeover=yes clocks-top=oneui (matched by ro.product.model=SM-S948B)' SM-S948B ||
    fail 'hosted S26 host-info failed'
contains 'CPU clock ceiling: clocks-top=oneui'
contains 'S26_SOC_POLICY=0'
cleanup
echo 'S26 thermal test: pass (clock policy is scoped to SM-S948B iKernel)'

add_gpu_nodes() {
    mkdir -p "$FIXTURE/sys/kernel/gpu" "$FIXTURE/sys/class/kgsl/kgsl-3d0"
    printf '/sys/kernel/gpu/gpu_max_clock 1200000000 1200000000\n' >> "$stage/control/base/clocks"
    printf '300000000 600000000 900000000 1200000000\n' > "$FIXTURE/sys/kernel/gpu/gpu_freq_table"
    printf '1200000000\n' > "$FIXTURE/sys/kernel/gpu/gpu_max_clock"
    printf '/sys/class/kgsl/kgsl-3d0/max_gpuclk 1200000000 1200000000\n' >> "$stage/control/base/clocks"
    printf '300000000 600000000 900000000 1200000000\n' > "$FIXTURE/sys/class/kgsl/kgsl-3d0/gpu_available_frequencies"
    printf '1200000000\n' > "$FIXTURE/sys/class/kgsl/kgsl-3d0/max_gpuclk"
}

# A stable 86 C must retry the same target after a failed write, even without a level transition.
gpu_failure_fixture() {
    new_fixture 350 300
    add_soc_zones 27 86000
    printf '1\n' > "$stage/control/base/s26-soc-policy"
    printf '350 300\n350 300\n' > "$FIXTURE/thermal-next"
    add_gpu_nodes
}

expect_gpu_return() {
    run_cap || fail 'S26 GPU failure loop exited unsuccessfully'
    [ ! -e "$stage/control/cpu-cap.soc-ready" ] || fail 'S26 declared ready without both GPU ceilings'
    grep -F 'S26_SOC: GPU cap verification failed' "$stage/session/return.request" >/dev/null ||
        fail 'S26 missing return request after three failed GPU ticks'
}
# A successful write with no readable ceiling is not evidence of an applied cap.
gpu_failure_fixture
ln -sf /dev/null "$FIXTURE/sys/kernel/gpu/gpu_max_clock"
expect_gpu_return
cleanup

# The battery guard must still request return when the junction cap already wins.
gpu_failure_fixture
echo 550 > "$FIXTURE/sys/class/power_supply/battery/temp"
run_cap || fail 'S26 battery guard failed'
grep -F 'battery limit: cell 55.0 C' "$stage/session/return.request" >/dev/null ||
    fail 'S26 junction cap masked the battery return'
equals_file "$FIXTURE/sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq" 1500000
cleanup


gpu_failure_fixture
chmod 400 "$FIXTURE/sys/kernel/gpu/gpu_max_clock" "$FIXTURE/sys/class/kgsl/kgsl-3d0/max_gpuclk"
expect_gpu_return
equals_file "$FIXTURE/sys/kernel/gpu/gpu_max_clock" 1200000000
equals_file "$FIXTURE/sys/class/kgsl/kgsl-3d0/max_gpuclk" 1200000000
cleanup

gpu_failure_fixture
sed '/max_gpuclk/d' "$stage/control/base/clocks" > "$FIXTURE/incomplete"
mv "$FIXTURE/incomplete" "$stage/control/base/clocks"
expect_gpu_return
cleanup

gpu_failure_fixture
chmod 400 "$FIXTURE/sys/kernel/gpu/gpu_max_clock"
cat >> "$FIXTURE/bin/sleep" <<'RESTORE_GPU'
if [ "$s" = 1 ]; then
    if [ -e "$t/data/local/tmp/oneios/control/cpu-cap.soc-ready" ]; then
        touch "$t/early-ready"
    fi
    chmod 600 "$t/sys/kernel/gpu/gpu_max_clock"
fi
RESTORE_GPU
run_cap || fail 'S26 GPU retry loop exited unsuccessfully'
[ ! -e "$FIXTURE/early-ready" ] || fail 'S26 marked ready before GPU retry'
equals_file "$stage/control/cpu-cap.soc-ready" 1
equals_file "$FIXTURE/sys/kernel/gpu/gpu_max_clock" 600000000
equals_file "$FIXTURE/sys/class/kgsl/kgsl-3d0/max_gpuclk" 600000000
[ ! -e "$stage/session/return.request" ] || fail 'S26 transient GPU failure requested return'
cleanup
echo 'S26 thermal test: pass (missing, denied and transient GPU ceilings)'

new_fixture 350 300
mkdir -p "$FIXTURE/proc" "$FIXTURE/sys/fs/cgroup"
add_soc_zones 26 30000
printf '1\n' > "$stage/control/base/s26-soc-policy"
add_gpu_nodes
: > "$FIXTURE/thermal-next"
run_cap || fail 'S26 sensor-unavailable loop exited unsuccessfully'
contains 'S26_SOC: sensor_unavailable'
contains 'S26_SOC_READY: 26 sensors, 30000 mC'
equals_file "$stage/control/cpu-cap.level" 3
equals_file "$FIXTURE/sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq" 1500000
[ ! -e "$stage/session/return.request" ] || fail 'S26 sensor-unavailable requested return'
cleanup
echo 'S26 thermal test: pass (fewer than 27 sensors cap at 50% without return)'

new_fixture 350 300
mkdir -p "$FIXTURE/proc" "$FIXTURE/sys/fs/cgroup"
add_soc_zones 27 30000
printf '1\n' > "$stage/control/base/s26-soc-policy"
add_gpu_nodes
: > "$FIXTURE/thermal-next"
run_cap || fail 'S26 sensor-ready loop exited unsuccessfully'
contains 'S26_SOC_READY: 27 sensors, 30000 mC'
equals_file "$stage/control/cpu-cap.soc-ready" 1
equals_file "$FIXTURE/sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq" 3000000
[ ! -e "$stage/session/return.request" ] || fail 'cool S26 sensors requested return'
cleanup
echo 'S26 thermal test: pass (27 valid sensors report ready without capping)'

new_fixture 350 300
mkdir -p "$FIXTURE/proc" "$FIXTURE/sys/fs/cgroup"
add_soc_zones 27 71000
printf '1\n' > "$stage/control/base/s26-soc-policy"
add_gpu_nodes
printf '350 300\n350 300\n350 300\n350 300\n' > "$FIXTURE/thermal-next"
printf '79000\n86000\n30000\n30000\n' > "$FIXTURE/soc-next"
run_cap || fail 'S26 threshold loop exited unsuccessfully'
contains 'S26_SOC: 71000 mC (cpu-0-0), cap=80%'
contains 'S26_SOC: 79000 mC (cpu-0-0), cap=60%'
contains 'S26_SOC: 86000 mC (cpu-0-0), cap=50%'
contains 'S26_SOC_GPU: 80% of top: /sys/kernel/gpu/gpu_max_clock=900000000 /sys/class/kgsl/kgsl-3d0/max_gpuclk=900000000'
contains 'S26_SOC_GPU: 60% of top: /sys/kernel/gpu/gpu_max_clock=600000000 /sys/class/kgsl/kgsl-3d0/max_gpuclk=600000000'
contains 'S26_SOC_GPU: 50% of top: /sys/kernel/gpu/gpu_max_clock=600000000 /sys/class/kgsl/kgsl-3d0/max_gpuclk=600000000'
equals_file "$stage/control/cpu-cap.level" 3
equals_file "$FIXTURE/sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq" 1500000
equals_file "$FIXTURE/sys/kernel/gpu/gpu_max_clock" 600000000
equals_file "$FIXTURE/sys/class/kgsl/kgsl-3d0/max_gpuclk" 600000000
[ ! -e "$stage/session/return.request" ] || fail 'S26 thermal limit requested return instead of capping'
cleanup
echo 'S26 thermal test: pass (80/60/50% thresholds cap CPU/GPU without return)'

# A hot SoC that cools goes back up one cap level after 24 quarter-second ticks (3 x 2 s readings):
# 50 % -> 60 % at <=83 C, 60 % -> 80 % at <=76 C, and 80 % -> 100 % at <=68 C, with GPU clocks restored.
new_fixture 350 300
mkdir -p "$FIXTURE/proc" "$FIXTURE/sys/fs/cgroup"
add_soc_zones 27 86000
printf '1\n' > "$stage/control/base/s26-soc-policy"
add_gpu_nodes
i=0
while [ "$i" -lt 72 ]; do
    printf '350 300\n' >> "$FIXTURE/thermal-next"
    printf '30000\n' >> "$FIXTURE/soc-next"
    i=$((i + 1))
done
run_cap || fail 'S26 recovery loop exited unsuccessfully'
contains 'S26_SOC: 86000 mC (cpu-0-0), cap=50%'
contains 'S26_SOC: 30000 mC (cpu-0-0), cap=60%'
contains 'S26_SOC: 30000 mC (cpu-0-0), cap=80%'
contains 'S26_SOC: 30000 mC (cpu-0-0), cap=100%'
contains 'S26_SOC_GPU: 50% of top: /sys/kernel/gpu/gpu_max_clock=600000000 /sys/class/kgsl/kgsl-3d0/max_gpuclk=600000000'
contains 'S26_SOC_GPU: 60% of top: /sys/kernel/gpu/gpu_max_clock=600000000 /sys/class/kgsl/kgsl-3d0/max_gpuclk=600000000'
contains 'S26_SOC_GPU: 80% of top: /sys/kernel/gpu/gpu_max_clock=900000000 /sys/class/kgsl/kgsl-3d0/max_gpuclk=900000000'
contains 'S26_SOC_GPU: 100% of top: /sys/kernel/gpu/gpu_max_clock=1200000000 /sys/class/kgsl/kgsl-3d0/max_gpuclk=1200000000'
equals_file "$stage/control/cpu-cap.level" 0
equals_file "$FIXTURE/sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq" 3000000
equals_file "$FIXTURE/sys/kernel/gpu/gpu_max_clock" 1200000000
equals_file "$FIXTURE/sys/class/kgsl/kgsl-3d0/max_gpuclk" 1200000000
[ ! -e "$stage/session/return.request" ] || fail 'S26 recovery requested return'
cleanup
echo 'S26 thermal test: pass (50/60/80% caps recover to 100% CPU/GPU after cooling)'

# 84 C is above the 2 C hysteresis release threshold (83 C): 50 % holds even after 30 hotter samples.
new_fixture 350 300
mkdir -p "$FIXTURE/proc" "$FIXTURE/sys/fs/cgroup"
add_soc_zones 27 86000
printf '1\n' > "$stage/control/base/s26-soc-policy"
add_gpu_nodes
i=0
while [ "$i" -lt 30 ]; do
    printf '350 300\n' >> "$FIXTURE/thermal-next"
    printf '84000\n' >> "$FIXTURE/soc-next"
    i=$((i + 1))
done
run_cap || fail 'S26 hysteresis loop exited unsuccessfully'
contains 'S26_SOC: 86000 mC (cpu-0-0), cap=50%'
equals_file "$stage/control/cpu-cap.level" 3
equals_file "$FIXTURE/sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq" 1500000
equals_file "$FIXTURE/sys/kernel/gpu/gpu_max_clock" 600000000
equals_file "$FIXTURE/sys/class/kgsl/kgsl-3d0/max_gpuclk" 600000000
[ ! -e "$stage/session/return.request" ] || fail 'S26 hysteresis test requested return'
cleanup
echo 'S26 thermal test: pass (84 C does not release the 83 C hysteresis)'

new_fixture 350 300
mkdir -p "$FIXTURE/proc" "$FIXTURE/sys/fs/cgroup"
for spec in '0 300000 3000000 3000000' '6 500000 3200000 3200000' '7 400000 2600000 2600000'; do
    set -- $spec
    d="$FIXTURE/sys/devices/system/cpu/cpufreq/policy$1"
    mkdir -p "$d"
    echo "$2" > "$d/cpuinfo_min_freq"
    echo "$3" > "$d/cpuinfo_max_freq"
    echo "$2" > "$d/scaling_min_freq"
    echo "$4" > "$d/scaling_max_freq"
done
clocks_field() { # <node> <2=old|3=new>
    awk -v n="$1" -v c="$2" '$1 == n { print $c; exit }' "$stage/control/base/clocks"
}
ONEIOS_TEST_ROOT="$FIXTURE" ONEIOS_TEST_CLOCKS_TOP=hardware S26_SOC_POLICY=0 "$TEST_SH" "$SWITCH" --clocks-save \
    > "$FIXTURE/clocks-save-hw.log" 2>&1 || fail 'S26 clocks_save (hardware) failed'
[ ! -e "$stage/control/base/s26-soc-policy" ] || fail 'non-S26 clocks_save wrote the S26 policy marker'
[ "$(clocks_field /sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq 3)" = 3000000 ] ||
    fail 'non-S26 clocks_save changed policy0 top'
[ "$(clocks_field /sys/devices/system/cpu/cpufreq/policy6/scaling_max_freq 3)" = 3200000 ] ||
    fail 'non-S26 clocks_save changed policy6 top'
ONEIOS_TEST_ROOT="$FIXTURE" ONEIOS_TEST_CLOCKS_TOP=hardware S26_SOC_POLICY=1 "$TEST_SH" "$SWITCH" --clocks-save \
    > "$FIXTURE/clocks-save-s26.log" 2>&1 || fail 'S26 clocks_save (S26) failed'
equals_file "$stage/control/base/s26-soc-policy" 1
[ "$(clocks_field /sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq 3)" = 2112000 ] ||
    fail 'S26 clocks_save did not cap policy0 at 2112000'
[ "$(clocks_field /sys/devices/system/cpu/cpufreq/policy6/scaling_max_freq 3)" = 2438400 ] ||
    fail 'S26 clocks_save did not cap policy6 at 2438400'
[ "$(clocks_field /sys/devices/system/cpu/cpufreq/policy7/scaling_max_freq 3)" = 2600000 ] ||
    fail 'S26 clocks_save changed an unrelated policy'
[ "$(clocks_field /sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq 2)" = 3000000 ] ||
    fail 'S26 clocks_save did not preserve policy0 One UI value'
ONEIOS_TEST_ROOT="$FIXTURE" "$TEST_SH" "$SWITCH" --clocks-tops > "$FIXTURE/clocks-tops.log" 2>&1 ||
    fail 'S26 clocks_tops failed'
equals_file "$FIXTURE/sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq" 2112000
equals_file "$FIXTURE/sys/devices/system/cpu/cpufreq/policy6/scaling_max_freq" 2438400
equals_file "$FIXTURE/sys/devices/system/cpu/cpufreq/policy7/scaling_max_freq" 2600000
[ -e "$stage/control/clocks.set" ] || fail 'clocks_tops did not mark clocks.set'
OUTPUT=$(ONEIOS_TEST_ROOT="$FIXTURE" "$TEST_SH" "$SWITCH" --s26-verify-clocks 2>&1) ||
    fail 'S26 boot ceiling readback verification failed'
contains 'S26_SOC_BOOT_CLOCKS=VERIFIED'
echo 2500000 > "$FIXTURE/sys/devices/system/cpu/cpufreq/policy6/scaling_max_freq"
if OUTPUT=$(ONEIOS_TEST_ROOT="$FIXTURE" "$TEST_SH" "$SWITCH" --s26-verify-clocks 2>&1); then
    fail 'S26 boot ceiling readback accepted an over-limit policy6 clock'
fi
echo 2438400 > "$FIXTURE/sys/devices/system/cpu/cpufreq/policy6/scaling_max_freq"
OUTPUT=$(ONEIOS_TEST_ROOT="$FIXTURE" "$TEST_SH" "$ROOT/runtime/scripts/oneios_return.sh" --clocks-restore 2>&1) ||
    fail 'return clocks restore failed'
equals_file "$FIXTURE/sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq" 3000000
equals_file "$FIXTURE/sys/devices/system/cpu/cpufreq/policy6/scaling_max_freq" 3200000
equals_file "$FIXTURE/sys/devices/system/cpu/cpufreq/policy7/scaling_max_freq" 2600000
[ ! -e "$stage/control/clocks.set" ] || fail 'return clocks restore left clocks.set'
grep -F 'policy0/scaling_max_freq' "$FIXTURE/data/local/tmp/oneios/return.log" >/dev/null ||
    fail 'return clocks restore did not log the restored policy0'
cleanup
echo 'S26 thermal test: pass (boot ceilings verify and the return restores One UI values)'

# A throttle or a boost of the moment in the baseline must not become One UI's limit after the return (#683):
# floors are always released, ceilings with clocks-top=hardware.
return_after_throttled_switch() { # <hardware|oneui>
    new_fixture 350 300
    mkdir -p "$FIXTURE/proc" "$FIXTURE/sys/fs/cgroup"
    cpu="$FIXTURE/sys/devices/system/cpu"
    gpu="$FIXTURE/sys/kernel/gpu"
    kgsl="$FIXTURE/sys/class/kgsl/kgsl-3d0"
    mkdir -p "$cpu/cpufreq/policy7" "$cpu/cpufreq_limit" "$gpu" "$kgsl"
    for spec in '0 307200 2016000 1555200' '7 595200 3360000 1593600'; do
        set -- "$1" $spec
        echo "$3" > "$cpu/cpufreq/policy$2/cpuinfo_min_freq"
        echo "$4" > "$cpu/cpufreq/policy$2/cpuinfo_max_freq"
        echo "$5" > "$cpu/cpufreq/policy$2/scaling_min_freq"
        echo "$5" > "$cpu/cpufreq/policy$2/scaling_max_freq"
    done
    echo 1593600 > "$cpu/cpufreq_limit/cpufreq_max_limit"
    echo 3360000 > "$cpu/cpufreq_limit/cpufreq_min_limit"
    echo 295 > "$gpu/gpu_max_clock"
    echo '719 680 295 220' > "$gpu/gpu_freq_table"
    echo 295000000 > "$kgsl/max_gpuclk"
    echo '719000000 680000000 295000000 220000000' > "$kgsl/gpu_available_frequencies"
    for step in --clocks-save --clocks-tops; do
        ONEIOS_TEST_ROOT="$FIXTURE" ONEIOS_TEST_CLOCKS_TOP="$1" "$TEST_SH" "$SWITCH" "$step" \
            > "$FIXTURE/throttled.log" 2>&1 || fail "$step ($1) failed on a throttled baseline"
    done
    echo 1209600 > "$cpu/cpufreq/policy0/scaling_max_freq"
    echo 2016000 > "$cpu/cpufreq/policy7/scaling_max_freq"
    echo 960000 > "$cpu/cpufreq/policy0/scaling_min_freq"
    echo 1190400 > "$cpu/cpufreq/policy7/scaling_min_freq"
    echo 1843200 > "$cpu/cpufreq_limit/cpufreq_max_limit"
    echo 1190400 > "$cpu/cpufreq_limit/cpufreq_min_limit"
    echo 420 > "$gpu/gpu_max_clock"
    echo 420000000 > "$kgsl/max_gpuclk"
    OUTPUT=$(ONEIOS_TEST_ROOT="$FIXTURE" "$TEST_SH" "$ROOT/runtime/scripts/oneios_return.sh" --clocks-restore 2>&1) ||
        fail "return clocks_restore ($1) failed on a throttled baseline"
    equals_file "$cpu/cpufreq/policy0/scaling_min_freq" 307200
    equals_file "$cpu/cpufreq/policy7/scaling_min_freq" 595200
    equals_file "$cpu/cpufreq_limit/cpufreq_min_limit" -1
}
return_after_throttled_switch hardware
equals_file "$cpu/cpufreq/policy0/scaling_max_freq" 2016000
equals_file "$cpu/cpufreq/policy7/scaling_max_freq" 3360000
equals_file "$cpu/cpufreq_limit/cpufreq_max_limit" -1
equals_file "$gpu/gpu_max_clock" 719
equals_file "$kgsl/max_gpuclk" 719000000
contains "policy7/scaling_max_freq 2016000 -> 3360000 (released; One UI's read 1593600)"
cleanup
return_after_throttled_switch oneui
equals_file "$cpu/cpufreq/policy0/scaling_max_freq" 1555200
equals_file "$cpu/cpufreq/policy7/scaling_max_freq" 1593600
equals_file "$cpu/cpufreq_limit/cpufreq_max_limit" 1593600
equals_file "$gpu/gpu_max_clock" 295
equals_file "$kgsl/max_gpuclk" 295000000
cleanup
echo 'return clocks-release test: pass'

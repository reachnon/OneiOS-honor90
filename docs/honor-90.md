# HONOR 90 (`REA-NX9` / `HNREA`, Qualcomm `SM7450-AB`) — OneiOS Native `iKernel` Port

> **Status (2026-12-22): Boots iOS 27.2.1 (`24B156`, `arm64e`) natively via OneiOS `iKernel` takeover on real hardware with locked 60 Hz DRM/UBWC Adreno 644 GPU acceleration, 2.4 GHz & 5 GHz Wi-Fi (including WPA/WPA2-PSK CCMP+TKIP routers, Safari + Location), Bluetooth, Audio (with MagicOS speaker volume handoff), Haptics, Sensors (auto-rotate, 6-DOF `DeviceMotion`, and 9-DOF Compass), HIDL Camera (rear wide + front photo, panorama, and hardware H.264 video encode), Android 15 Codec2 HEVC/H.264 encode (including 96×96 HEIC tiles), and bidirectional Android ↔ iOS switching (Android Switcher app, Quick Settings tile, `Vol Up + Vol Down` 3.5 s hardware button monitor, and `OneiOS.app` "Return to MagicOS").**

The **HONOR 90** (`REA-NX9`, codename `HNREA`, Snapdragon 7 Gen 1 Accelerated Edition `SM7450-AB` / `diwali`) runs
Android 15 / MagicOS 9.0 (`9.0.0.211(C431E9R2P1)`) on GKI Linux `5.10.236-android12-9` with a locked bootloader and
temporary KernelSU root. Nothing is flashed to any partition: iOS 27.2.1 (`24B156`, `arm64e`) runs from
`/data/local/tmp/oneios` alongside MagicOS and switches cleanly back and forth on demand.

## Verified Hardware & Live Session Telemetry (`[F]` 2026-12-18 – 2026-12-22)

| Subsystem | Live Measurement | Status & Implementation |
|---|---|---|
| **Identity** | `ro.product.model=REA-NX9`, `ro.product.device=HNREA`, `ro.soc.model=SM7450`, `ro.board.platform=taro` | **Works.** Matched by `honor-90` in `runtime/bridges/hw/host_device.rs` (`platforms` empty so bare `taro` stays separate from SM8450 devices). |
| **CPUs & ISA** | 4× Cortex-A510 (`1.80 GHz`) + 3× Cortex-A710 (`2.36 GHz`) + 1× Cortex-A710 prime (`2.52 GHz`), ARMv9 (`paca`, `pacg`, `atomics`, `fphp`, `lrcpc`, `bti`) | **Works.** Native `arm64e` execution without `non-pac-emu`. Honor FAS ceilings lifted during takeover (restored on return; kernel thermal cooling stays 100% active); `core_ctl` affinity-clip recovery in `runtime/bridges/cpu/topology.rs`. |
| **Memory** | 8 GB LPDDR5 (`MemTotal 7488076 kB`, `~5.7–6.2 GiB` available in takeover) | **Works.** Native `iKernel` shares host RAM directly (`ram=all`, zero locked VM pool). Hosted fallback uses `--ram 2048M`. |
| **GPU & Metal** | `Adreno644v1`, KGSL chip ID **`0x06060201`** (`gpu_id 662`, `iocoherent`), no `/dev/udmabuf` | **Works.** Native `ikernel-gpuhost` + `reims-vgpu` + `metal2vulkan` + Mesa Turnip `FD644` (`TU_DEBUG=nocb`, UBWC modifier `0x0500000000000001`). Locked **60.0 FPS** (`16.5–16.7 ms` commits, `0 > 20 ms`, `0` dropped, `0` unshown), cool thermals (`36.9 °C` CPU / `32.0 °C` battery), consistent colors including App Switcher. Hosted fallback uses pure-Rust KGSL-SVM (`gpu3d_kgsl_svm.rs`). |
| **Display & Backlight** | `1200×2664` AMOLED (`60/90/120 Hz`), `panel0-backlight` (`1..8191`) | **Works.** Direct atomic KMS/DRM takeover (`1200x2664x60cmd` via `kms::pick_mode_for_hz`) with `@2x` (`800×1776`, exact `400×888 pt` logical UI) upscaled in hardware by QSEED3 VIG split planes (`L=81 + R=110`). `ONEIOS_NO_ALS=1` prevents under-OLED `tsl2510` brightness flicker. |
| **Touchscreen** | `/dev/input/event6` `"input_mt_wrapper"` (`0..9599`, `0..21311`, 10 contacts, **Linux MT Protocol A**) | **Works.** Protocol A (`SYN_MT_REPORT`) → IDTM/IDTC & Protocol B translation in `runtime/xnuhost/src/ikernel_host/touch.rs` and `runtime/xnuhost/src/input.rs`; `aptouch_daemon` widened across CPUs 0–7 during takeover. |
| **Wi-Fi** | Qualcomm WCN6750 (`wlan0`, HIDL `ISupplicant@1.4` + Honor `@4.0` callback extension) | **Works.** Pure-Rust HIDL `ISupplicant@1.0..1.4` client (`runtime/bridges/wifi/supplicant_hidl.rs`) with `registerCallback_1_4`, Honor `@4.0` callback chain, `ISupplicantStaNetwork@1.3/@1.4` setters, PMF-required WPA2-PSK-SHA256 / WPA2-WPA3 transition joins, live `IOC_CARD_CAPABILITIES` (no false WEP label, TKIP/WPA1/WPA2 mixed-mode support), 64-hex PSK decoding, and `NL80211_BSS_BEACON_IES` fallback. Verified live on **5 GHz** (`468 Mb/s`), **2.4 GHz** hotspot, and **WPA/WPA2-PSK CCMP+TKIP** home routers with DHCP, Safari, and Location. |
| **Bluetooth** | Qualcomm WCN6750 (HIDL `android.hardware.bluetooth@1.0::IBluetoothHci/default`) | **Works.** Controller initializes cleanly (`bt: init ok`), discovers LE peripherals, and pairs/connects with another phone live. |
| **Audio** | AAudio `fastMixer` (`48000 Hz`, stereo PCM, `ONEIOS_AUDIO_MMAP=off`, `ONEIOS_AUDIO_PERF=none`, `ONEIOS_AUDIO_LINGER_S=600`) | **Works.** Audible speaker playback verified live; `FastMixer` pre-takeover prime + automatic MagicOS speaker volume handoff (pins media volume to `15/15` during takeover even if MagicOS was muted, restores exact index on exit); keeps existing `audioserver` running in takeover (`AudioPolicyService` blocks on `activity` if restarted while `system_server` is stopped). |
| **Haptics** | QTI AIDL `android.hardware.vibrator.IVibrator/default` v2 | **Works.** Verified live with `0` HAL failures. |
| **Sensors & Location** | QRTR SSC (`lsm6dso` accel/gyro 50 ms FIFO batched, `ak0991x` mag + `mag_cal`, proximity) | **Works.** Auto-rotate, 6-DOF `DeviceMotion` (`~1,180` motion frames/60 s, `0` dropped), **9-DOF Compass (`IDCM` + SSC `mag_cal`)**, and network Location services all verified live. |
| **Camera** | Qualcomm CamX HIDL `android.hardware.camera.provider@2.4::ICameraProvider/legacy/1` (`device@3.7`) | **Partial / Works (Photo, Panorama, Video Encode).** Pure-Rust HIDL camera backend (`runtime/bridges/camera/backend_hidl.rs`) using `ICameraDeviceSession@3.5::configureStreams_3_5` + 2-lens V54 `AVCaptureSession.plist` + `v0.1.114` `ISP.mediacapture`. Verified live in iOS Camera app: fast launch (`0` crashes), rear wide (`1920×1080@30`) & front (`1920×1080@30`) photos, Panorama (switches back cleanly), and hardware H.264 video encode (`1920×1440` front `121` frames / `1920×1080` rear `33` frames, bright pixels). Known limits: on-device video playback in Photos renders black because `v0.1.93` `metal2vulkan-runtime` refuses `newTextureWithDescriptor:iosurface:plane:` (`rt-unbuilt-iosurface-texture`), and live Photo ↔ Video preview switching on rear remains under investigation. |
| **Video Encode** | Qualcomm Codec2 HEVC & H.264 via `oneencoder` (`encoder-10bit=nv12`, Android 15 `fallback_coded_size`) | **Works.** Pads `< 128` frames (such as iOS 27's `96×96` HEIC warm-up / widget tiles) via 16-aligned edge-repeat to `128×128` when API 36 `AMediaCodecStore` is absent (`encctl hevc 96 96 -> ok`, live warm-up `153–271 ms` with `0` errors), and attaches MediaCodec output-format SPS/PPS/VPS headers (`csd-0`/`csd-1`) when not sent in-band. |
| **OS Switching** | Standalone Android app + Quick Settings tile + `Vol Up + Vol Down` 3.5 s chord + `OneiOS.app` "Return to MagicOS" | **Works.** Bidirectional hardware button monitor (`xnuhost --volume-hold` read-only `EVIOCGKEY`, dynamic `gpio-keys` + `pmic_resin` detection), `Honor 90 iOS` Android app (`tools/honor90-switcher`), and `OneiOS.app` "Return to MagicOS" all verified live with clean MagicOS restoration. |

## Honor 90-Specific Engineering Changes

1. **Host kernel panic (`AP_S_PANIC`) fix (`runtime/xnuhost/src/ramfix.rs`):** Honor's 5.10 `msm_kgsl.ko` NULL-dereferences (`get_mem_data+0x44`) when `/sys/class/kgsl/kgsl/proc/<pid>/gpumem_debug` is read. `kgsl_memory()` reads an explicit allowlist of safe KGSL proc counters only.
2. **Adreno 644 (`FD644`) exact chip ID & native 60 Hz DRM mode selection (`runtime/xnuhost/src/gpu3d_kgsl_svm/uapi.rs`, `runtime/xnuhost/src/display.rs`):** Preserves exact chip ID `0x06060201` (`FD644`) and adds `kms::pick_mode_for_hz()` so `--set hz=60` locks the panel natively to `1200x2664x60cmd`.
3. **Linux MT Protocol A → B / IDTM touch translation (`runtime/core/src/evdev.rs`, `runtime/xnuhost/src/input.rs`, `runtime/xnuhost/src/ikernel_host/touch.rs`):** Translates Honor 90's `"input_mt_wrapper"` (`SYN_MT_REPORT`, no `ABS_MT_SLOT`) cleanly for both hosted and native `iKernel` modes.
4. **Pure-Rust HIDL Wi-Fi `ISupplicant@1.0..1.4` + WPA/WPA2/TKIP/PMF (`runtime/bridges/wifi/{supplicant_hidl.rs,supplicant.rs}`, `runtime/ikernel/src/wifi.rs`, `runtime/xnuhost/src/ikernel_host/net_uplink.rs`):** Supports HIDL-only devices like Honor 90 (`registerCallback_1_4`, Honor `@4.0` callback inheritance chain, `ISupplicantStaNetwork@1.3/@1.4` setters), live `IOC_CARD_CAPABILITIES` (fixing the false WEP badge and enabling mixed WPA/WPA2-PSK CCMP+TKIP routers), PMF-required transition joins, 64-hex PSK decoding, directed scan probes, and `NL80211_BSS_BEACON_IES` fallback.
5. **Pure-Rust HIDL Camera `ICameraProvider@2.4` + Android 15 Codec2 Encoder (`runtime/bridges/camera/backend_hidl.rs`, `runtime/bridges/encoder/backend_ndk.rs`, `tools/oneios-tool/crates/oneios-fwprep/src/camera.rs`):** Direct `/dev/hwbinder` camera streaming (`configureStreams_3_5` with `sessionParams`), automatic HIDL inventory fallback, `fallback_coded_size` padding (`< 128 -> 128×128`) for Android 15 SM7450 HEVC tile encodes, and MediaCodec output-format SPS/PPS/VPS header injection (`csd-0`/`csd-1`).
6. **9-DOF Compass, Speaker Volume Handoff & Upstream `iKernel` Stability Cherry-Picks (`runtime/bridges/sensors/compass.rs`, `runtime/bridges/audio/speaker_handoff.rs`, `runtime/ikernel/src/{kevent.rs,iosurface.rs,proc.rs,loader.rs,vm.rs,gnss.rs}`):** Ports 9-DOF `CompassMotion` (`IDCM` + SSC `mag_cal: true` in `run.rs`), speaker media-volume handoff/restore during takeover, and targeted `iKernel` fixes (`kevent` `EVFILT_USER` `udata`/`data`, `iosurface` guest `seed*` bounds validation, `Wallpaper*.appex` / `PhotosPosterProvider.appex` tier-0 widget protection, sealed dyld offset reuse at `exec`, and GNSS fork/spawn lock guards) while keeping the fast `v0.1.93` GPU stack untouched.
7. **On-Device Bidirectional Switcher, Hardware Button Monitor & Android App (`scripts/phone/honor90-switch.sh`, `tools/honor90-switcher/`, `userland/OneiOSApp/LinuxUIKit/main.m`):**
   - `honor90-switch.sh` runs directly on the device as root, pauses Honor `hangdetect_userpet`/`hungtask` watchdogs while MagicOS is stopped, lifts/restores FAS/WALT/KGSL/core_ctl cleanly, primes `FastMixer` before `ctl.stop zygote`, reaps orphaned `ikernel`/helper processes by cmdline on stop, escapes the app cgroup on launch, and drives bidirectional `Vol Up + Vol Down` (3.5 s) switching via read-only `xnuhost --volume-hold`.
   - `tools/honor90-switcher/` builds a lightweight (`33 KB`) standalone Android app (**Honor 90 iOS**, `com.honor90.iosswitcher`) with one-tap **Switch to iOS**, a Quick Settings tile, a **Hardware Button Monitor** toggle, display/GPU profile toggles (`60/120 Hz`, `@2x/@3x`), and live switch/telemetry logs.
   - `userland/OneiOSApp/LinuxUIKit/main.m` dynamically displays **Return to MagicOS** on Honor devices.

## Quick Start

### From the Phone (Untethered)
1. Build and install the Android switcher app (`tools/honor90-switcher/build.sh` → `adb install -r out/honor90-switcher/honor90-ios-switcher.apk`).
2. Grant Superuser permission to **Honor 90 iOS** in KernelSU Manager.
3. Open **Honor 90 iOS** (or add the **Switch to iOS** Quick Settings tile) and toggle **Hardware Button Monitor** on.
4. Switch **Android → iOS** via the app button, Quick Settings tile, or holding **Vol Up + Vol Down for 3.5 s**.
5. Return **iOS → MagicOS** cleanly via **OneiOS.app → Return to MagicOS** or holding **Vol Up + Vol Down for 3.5 s**.

### Over ADB (PC)
```sh
# Stage on-device switcher and start native iKernel takeover (default: 60 Hz, @2x, UBWC, TU_DEBUG=nocb)
bash scripts/phone/honor90-ikernel.sh start

# Check status / follow live logs / return cleanly to MagicOS
bash scripts/phone/honor90-ikernel.sh status
bash scripts/phone/honor90-ikernel.sh log -f
bash scripts/phone/honor90-ikernel.sh stop

# Enable/disable the bidirectional Vol Up + Vol Down hardware button monitor
bash scripts/phone/honor90-ikernel.sh monitor start
bash scripts/phone/honor90-ikernel.sh monitor status
```

## Central Debug CLI (`tools/h90ios`)

All debugging goes through one Rust CLI wrapping `oneios-tool` (hosted/ikernel `adb` path) and `op10tool` (native USB path):

```sh
h90ios probe              # bridgectl host + bridgectl treble
h90ios phone status       # oneios-tool phone status
h90ios log --follow       # live xnuhost.log / dmesg over adb (or USB ctl log in native mode)
h90ios boot-log           # pull and analyze latest session log / bootlog
h90ios panic              # fetch and symbolize last kernel/userland panic
h90ios ctl <args...>      # pass through to op10tool ctl (native USB mode)
```

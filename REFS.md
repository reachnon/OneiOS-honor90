# Reference Repositories & Credits — Honor 90 (`REA-NX9` / `HNREA` / `SM7450`)

All code reuse respects upstream licenses. GPL Linux kernel drivers are used strictly as hardware reference (registers, clocks, firmware/power sequencing), never copied into MIT-licensed code.

## Base Project

| Role | Repository | Branch / Commit | License | Purpose |
|---|---|---|---|---|
| **Base (forked from)** | https://github.com/akshaynexus/OneiOS | `main` @ `1130744ac39801e6aed940411af2eedf65eed0fc` | MIT | Hosted XNU (`engine=xnu`) & native `ikernel` runtime, Project Treble backend (`hw-backend=treble`), KGSL-SVM 3D renderer (`gpu3d_kgsl_svm.rs`), `onebridges`, `oneencoder` HEVC tile-session paravirtualization, `oneios-tool`. |

## Reference Ports & Driver Sources

| Area | Repository | Branch / Ref | License | What We Follow / Reuse |
|---|---|---|---|---|
| **Project Treble non-Samsung host** | https://github.com/akshaynexus/OneiOS | `docs/treble.md`, `docs/laurel-sprout.md`, `profiles/host-xiaomi-mi-a3-sm6125.toml` | MIT | `hw-backend=treble`, `hw-backend-fallback=1`, `bridgectl treble`, `treble-standalone.sh`, KGSL-SVM RAM reserve (`ram-gpu-reserve=1024M`). |
| **Linux 5.10 without `/dev/udmabuf`** | https://github.com/akshaynexus/OneiOS | `docs/s22.md`, `profiles/host-galaxy-s22-plus-sm8450.toml` | MIT | `5.10.236-android12` `taro` platform behavior, KGSL-SVM fallback, watchdog/RCU stall precautions. |
| **HEVC encoder (white-widgets fix)** | https://github.com/akshaynexus/OneiOS | `kernel/patches/oneios-hosted/codec/README.md`, `runtime/bridges/encoder` | MIT | `AppleVideoToolboxParavirtualizationDriver` + iOS 27 tile session (`ests`/`epti`/`etil`/`ecti`) backed by Android MediaCodec (`c2.qti.hevc.encoder`). |
| **Hosted WCN6750 / Adreno 6xx reference** | https://github.com/22dbccz5fn-gif/OneiOS | `port-a52sxq-hosted` | MIT | SM7325 / Adreno 642L / WCN6750 hosted OneiOS bring-up notes. |
| **Non-Samsung Treble hosted reference** | https://github.com/QLEDAndroid/FuniOS | `main` (`docs/vivo-v27.md`) | — | Non-Samsung Treble bridge verification (AAudio, haptics, thermal clamping, Wi-Fi, boot-args `<1024 B`). |
| **Debug CLI & native USB bootlog/panic** | https://github.com/akshaynexus/iOSPlus10 | `main` (`op10tool`, `patches/xnu/0367-negroni-bootlog.patch`, `0360-negroni-panic-usb.patch`) | MIT | Wrapped by `tools/h90ios` alongside `oneios-tool` for unified debug workflows (`ctl`, `boot-log`, `panic`). |
| **Adreno 644 open GPU reference** | https://gitlab.freedesktop.org/mesa/mesa | `main` (Mesa 24.0+, `freedreno` / `turnip` `a644`, chipid `0x06040400`) | MIT | Open-source Vulkan/GLES hardware reference for Adreno 644 (closely derived from Adreno 660). |
| **Adreno 6xx Metal/Turnip bugfixes** | https://github.com/Jagaimozito/ios-vayu | commits `a9a21fa`, `eefa39a` | — | Known Metal/Turnip fixes (`WidgetRenderer_Default` `fmt 542`, `SWEET_MTL2_MAX_INFLIGHT=2`, IOSurface fence tracking). |
| **Adreno 6xx native Metal reference** | https://github.com/oosexgang/hakios-metal | `main` | — | Reference Adreno 642L/620 Metal compiler & command stream architecture. |
| **Adreno 620 / SM7250 reference** | https://github.com/DenialOfGravity/ios-redfin | `redfin-int` | — | Reference Venus HEVC, 2-way audio, and Adreno 6xx stability patterns. |
| **Adreno 660 / SM8350 reference** | https://github.com/popovluka/ios-lemonadep | `lemonadep` | — | Closest Adreno 6xx Gen 4 GPU architecture to Adreno 644. |

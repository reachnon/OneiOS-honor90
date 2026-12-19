# Reims overlays for Android

[iDroid PR 2242](https://github.com/tiann/iDroid/pull/2242) pins
[Reims 35ae0d81](https://github.com/steelbrain/reims-vgpu/commit/35ae0d81e4ed4563c852cbee201f7913cca32817).
The GPU builder rewrites 286 Linux configuration sites for Android, applies all 62 patches
in [iDroid manifest order](https://github.com/tiann/iDroid/blob/e74136f4065b5eaa88d6437d71b150d7ffc94325/gpu/patches/reims-vgpu/series),
then the 22 numbered patches here, then the three
[userland patches](../../../../userland/metal/ikernel-patches/reims-vgpu).
The gaps in the numbering keep earlier patch references stable.

| Previous OneiOS patch | Where the change now lives |
| --- | --- |
| [0008](https://github.com/akshaynexus/OneiOS/commit/94dbe309) | Manifest entry 20 tracks copied buffers in runs of sync chunks. It also preserves pending Managed range indices through a refused commit and retry. |
| [0009](https://github.com/akshaynexus/OneiOS/commit/28466cb0) | Manifest entry 21 delivers IOSurface shared-event notifications on the registered queue, including the listener tests. |
| [0010](https://github.com/akshaynexus/OneiOS/commit/217a6cfc) | Reims implements Main10 sampling and checks Metal's recorded bounds. The remaining local patch requires exactly two planes for format 505 and tests full-range BT.709 and malformed surfaces. |
| [0020](https://github.com/akshaynexus/OneiOS/commit/e3f99e25) | Reims already uses 64-bit allocation IDs throughout the pool and fault records, including an atomic 64-bit test allocator. It also uses the surface constructor and staging-region counters. |

Patches 0003 and 0013 retain KMS refresh and the per-draw transfer tag. Patches 0006 and
0007 preserve the guest queue count and the host's extra command-buffer slots for all priority
classes. Upstream thread initialization runs before OneiOS assigns `rgfx-*` names and CFS
priorities to Android control, queue and lane workers. The frame scheduler uses those names to
distinguish compositor work from shader compilation. Patches 0016 through 0019 and 0021
preserve Turnip heap reclamation and speculative compile limits alongside the new host memory
limit and wake-path scheduling hooks.

Patch [0022](0022-ios-preflight-private-xr-srgb-textures.patch) asks the host about
private, device-placed BGR10_XR_sRGB scratch images before allocating an object.
For a cached IOSurface that needs a storage image it checks both the backing
image and the alternate buffer view. Both must be refused before returning nil.
At this pin the heap query and standalone create share the same format conversion
gate. Revisit this check if dedicated images gain support independently of heaps.
Only explicit refusals are cached for creation. The key includes the descriptor
and the cache belongs to the device serializer.

Patch [0023](0023-ios-decode-xr-capture.patch) handles a refused single-plane
`w30r` wallpaper capture in SpringBoard. It reads the packed XR codes and
uses Metal2Vulkan's signed sRGB lookup values in a GPU compute pass, producing
a private half-float texture before filtering. The consumer's command buffer
orders this work after its earlier waits and writers. The shared surface is
still the source. A failed pipeline creation leaves the original refusal intact.

Patch [0024](0024-apply-queue-policy-after-decoder-hints.patch) keeps the
upstream decoder priority hint for untagged work. Tagged lanes apply the
queue priorities from 0007 after the hint, including on worker restart.

Patch [0025](0025-android-turn-the-direct-window.patch) turns the guest's
picture 90 or 270 degrees clockwise in the direct window's existing
full-viewport pass with turned texture coordinates, adding no pass, copy or CPU
work. The host sets the turn with `rvg_android_set_panel_turn` before it
creates the device, and the window's layout and the mode offered the guest
exchange their sides. Without a turn every path is as before.

Patch 0003 of the [userland patches](../../../../userland/metal/ikernel-patches/reims-vgpu) keeps one
OneiOS choice on top of [iDroid #3422](https://github.com/tiann/iDroid/pull/3422). Upstream shows a
present once its writers are submitted to the GPU on every device. On Android, OneiOS does so
only where xnuhost sets `IKERNEL_QUEUE_DISPLAY=1`, which it does for the S24 Ultra with swap
pacing. The upstream change replaces the earlier OneiOS 0003, which queued window reads behind
accepted GPU writers. The Rust GPU host sends no frame signal (`RgfxPresentSurfaceWait`), so
the new signal wait stays unused. Patches 0013, 0016 and 0018 were rebased onto the 19 new
manifest entries, and 0017 merges one import line. The others needed fresh context only.

Source preparation from the iDroid ab9709aa pin produced tree `360128a9dc36742aa85f364e3ad8c3daf0426d2a`
after the manifest and `da97ad8c9d8fab8f788aee65d82845512cf8026b` after all 78 patches.
The e74136f4 pin adds eight manifest entries. Our patches apply unchanged, and all 87 end at tree
`9682cce0678d011060a02c8fac348ed2b3dd61dc`.
The replay checks source preparation only. See [GPU validation](../../../../docs/gpu.md)
for device results.

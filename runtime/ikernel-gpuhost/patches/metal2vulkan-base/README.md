# Metal2Vulkan patch mapping

The native GPU build uses [Metal2Vulkan 13d88d6e](https://github.com/steelbrain/metal2vulkan/commit/13d88d6e636b3b8052906604d8ec29a11eb212ec)
with the 113 patches in [iDroid e74136f4 manifest order](https://github.com/tiann/iDroid/blob/e74136f4065b5eaa88d6437d71b150d7ffc94325/gpu/patches/metal2vulkan/series).
Every manifest entry applies in full. The builder then applies the individual
[runtime overlays](../metal2vulkan) and [rendering overlays](../../../../userland/metal/ikernel-patches/metal2vulkan)
in filename order within each directory. This directory records the migration only.

## Replaced Android patches

The old build adapted [iDroid 4bab8721](https://github.com/tiann/iDroid/tree/4bab87218827e9e350e56895a2470362c061c0e1/gpu/patches/metal2vulkan)
to [Metal2Vulkan a8ff2532](https://github.com/steelbrain/metal2vulkan/commit/a8ff253277bad736023ab2a0365fe148d4fb28c9)
with 23 local patch files and a list of excluded paths. Each file now has a
matching upstream patch with the same filename after removing the numeric
prefix. The table pairs old file numbers with one-based manifest positions.

| Old file numbers | New positions | Area |
| --- | --- | --- |
| 0001 | 1 | Android driver faults |
| 0006, 0007, 0009 | 5, 6, 8 | Own inputs, XR blends and alpha planes |
| 0011, 0014 | 10, 13 | Fetch ordering and first reads |
| 0015, 0017, 0018, 0019, 0020 | 14, 16, 17, 18, 19 | Device features, blending and formats |
| 0022, 0023, 0024, 0025 | 20, 21, 22, 23 | Texture descriptors, imports, coherence and optional blends |
| 0027, 0030 | 25, 28 | Single-colour subpasses and storage access |
| 0031, 0032, 0033, 0034 | 29, 30, 31, 32 | Timestamps, memoryless targets, array rebinding and render area |
| 0037, 0040 | 34, 36 | Adreno subpass deferral and tile-image blends |

## Retained OneiOS behavior

* Runtime 0000-1 and 0000-2 move the driver decisions from positions 21, 31, 34 and 47
  into Metal2Vulkan's driver table. Only Qualcomm's proprietary driver takes the
  two-subpass and array-rebinding workarounds. ARM's proprietary driver and
  [Mesa PanVK](https://github.com/tiann/iDroid/pull/2483) have separate rows
  for the non-coherent fallback on Android AArch64 with active coherence.
* Runtime 0000-3 reads `M2V_DUMP_SPIRV` once at device creation for positions 2
  and 27. Device diagnostics, pipeline descriptions and shader dumps share that
  setting. A change to the environment takes effect on the next device.
* Runtime 0006 keeps the 100 ms device-loss check on in-flight work, including
  position 39's sync-file wait. A timeout checks the timeline without consuming
  the fence. Idle queues retain their blocking wait.
* Runtime 0017 retains the cold Turnip compile gate and upstream pipeline
  descriptions. Runtime 0018 keeps the new texture-row symbols and gives
  render constants distinct cache versions. With the two additional
  upstream patches the cache version reaches 2478 before the local
  changes. At iDroid e74136f4, runtime 0018 sets the cache semantics version to 2492 and
  the artifact format to 638 over the upstream values.
* Rendering 0001 preserves the upstream ordered-subpass test for pipelines
  reading inputs and handles dynamic colour fetch. Rendering 0003 tracks
  cross-pixel barriers alongside position 38's split-fetch state.

## iDroid e74136f4 update (December 19)

The manifest grew from 98 to 113 entries. Every entry applies in full. Source preparation
produced tree `46c0925f096de79d9ea1f2f2592bff7e9a8fe7c9` after all 144 patches.

| OneiOS patch | Change at this pin |
| --- | --- |
| Runtime 0000-1, 0000-2 | Upstream's driver table now also reads `driverInfo`, to leave out the verified `v1.r49p1-03bet0` Mali builds. Our rows and tests take it. Those builds keep only `NonCoherentHostImports`. |
| Runtime 0018 | Rebased onto the new cache versions (2492 and 638). |
| Rendering 0001 | On Mali, upstream orders every pipeline of an ordered subpass. The dynamic-rendering blend flag follows the same rule. |
| Rendering 0005 | Upstream now allows the single-slice 1D view of a 1D array too. `view_type_check` replaces that inline rule and keeps it. |

The other patches applied unchanged.

## iDroid ab9709aa update (December 18)

The manifest grew from 47 to 98 entries. Every entry still applies in full.
Source preparation produced tree `979e71830a4a2a0dbde3b228b7f18751665f3289` after the
manifest and `89244936f8553e519bf6a01c3403b858cc84c2e2` after all 129 patches.

| OneiOS patch | Change at this pin |
| --- | --- |
| Runtime 0025 | Removed. Upstream "A site calls the extended-range decode in a branch" skips the inactive XR filter arithmetic. |
| Runtime 0000-1, 0000-2 | Kept beside the new upstream Mali rows. The Mali driver tests now expect `NonCoherentHostImports`. |
| Runtime 0004 | Rebased onto the upstream render-pass barrier changes. |
| Runtime 0005 | A command buffer with no GPU work that joins an open group defers its new upstream submitted handlers with its scheduled ones. |
| Runtime 0008 | Kept beside upstream's check that rejects a GPU calibration older than command submission. Its floor still bounds every placement. |
| Runtime 0009, 0015, 0019, 0021 | Rebased onto new imports, bindings and labels. |
| Runtime 0018 | Rebased onto the new cache versions (2490 and 637). |
| Rendering 0001 | Upstream now turns on rasterization order with the feedback loop. Only the dynamic-rendering blend flag remains. |
| Rendering 0003 | The pre-move runs before `begin()` walks the attachments. Upstream no longer defers in `Recording`. |
| Rendering 0005 | Upstream allows render-target usage with a swizzle. The swizzle check refuses shader writes only. |

The other patches applied with new context only.

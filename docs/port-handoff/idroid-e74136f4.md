# Native iKernel update to iDroid e74136f4

The [reference range](https://github.com/tiann/iDroid/compare/ab9709aa20dbaf95ee869b212f636d0078855cc0...e74136f4065b5eaa88d6437d71b150d7ffc94325)
has 136 commits. 99 of them touch `kernel/`, `gpu/`, `guest/` or `tools/fwprep`. The submodule
`external/ikernel-oneios` and `IDROID_COMMIT` both move to `e74136f4` (2026-12-19). It follows the
[ab9709aa update](idroid-ab9709aa.md). Nothing in this update ran on a phone.

## Backported to Rust

Each item follows the upstream behavior and has a host test where one is practical. Changes that
alter how running programs behave have a name in [`ikernel-features`](../booter.md#idroid-features),
which turns them off.

### Siri and app launch

* `AF_MULTIPATH` streams over one TCP connection, which Siri uses [#3466](https://github.com/tiann/iDroid/commit/d4ca9a4).
* `execve` and `posix_spawn` with `SETEXEC` end the other threads of the old image first
  [#3634](https://github.com/tiann/iDroid/commit/39e1b08). The Rust port could not end a thread before, so Mach `thread_terminate` came with it.
  Upstream ends the process when a thread does not stop within 4 s; ours logs it and goes on, since such a thread
  ends before it runs guest code again.
* Port queue limits, `MACH_SEND_TIMEOUT` and send-possible notifications [#3310](https://github.com/tiann/iDroid/commit/062f82c). Switch: `port-limit`.
* A program's own handler gets its faults [#3662](https://github.com/tiann/iDroid/commit/f8a2699). Switch: `fault-handlers`. A stack that ran into its
  guard page gets no frame, where upstream would fault again in the kernel. Only apps get the JVM option.

### Refusals and limits

* Descriptor and flag checks: `getentropy` [#3515](https://github.com/tiann/iDroid/commit/466fa53), `munmap` of length 0 [#3516](https://github.com/tiann/iDroid/commit/8f95ea9), `fsync` [#3517](https://github.com/tiann/iDroid/commit/9c9d7f5),
  `flock` [#3518](https://github.com/tiann/iDroid/commit/9461b2b), `renameatx_np` [#3519](https://github.com/tiann/iDroid/commit/1f07b69), `fcntl` hints [#3520](https://github.com/tiann/iDroid/commit/900b84d), `ioctl` [#3521](https://github.com/tiann/iDroid/commit/cc24e5e), `faccessat` [#3522](https://github.com/tiann/iDroid/commit/8f4ef22),
  the other `*at` calls [#3523](https://github.com/tiann/iDroid/commit/8e051d4) and `unlink` of a directory [#3524](https://github.com/tiann/iDroid/commit/d88e53e).
* `setrlimit` checks the limits XNU checks [#462](https://github.com/tiann/iDroid/commit/d9559d5). Every call answered success before.
* A full port table or name space is an error for the caller, not the end of the process [#3249](https://github.com/tiann/iDroid/commit/257a7a5).
* Message descriptors are checked against the bytes sent, from one copy [#3248](https://github.com/tiann/iDroid/commit/72d455f).
* A memory entry keeps and enforces its own protection [#3325](https://github.com/tiann/iDroid/commit/bb13aac).

### Calls that were missing or answered nothing

* `waitid`, with `WNOWAIT` [#3636](https://github.com/tiann/iDroid/commit/4eb11cc), and real `getrusage` and `wait4` usage [#3330](https://github.com/tiann/iDroid/commit/c9902c2).
* `mkdir_extended`, `mkfifo_extended` and `umask_extended`; a clone keeps its mode [#3607](https://github.com/tiann/iDroid/commit/28cbe87).
* Supplementary groups [#3661](https://github.com/tiann/iDroid/commit/003837b) and `issetugid` [#3617](https://github.com/tiann/iDroid/commit/f25cab1). The `/Applications` ownership half of #3661 is for macOS.
* Extended `getattrlist` attributes [#3351](https://github.com/tiann/iDroid/commit/10fa63b).
* `proc_info` flavor 31, the file mapped at an address [#3412](https://github.com/tiann/iDroid/commit/33b4872).
* `sysctl` `KERN_PROC` lists the processes [#3329](https://github.com/tiann/iDroid/commit/94d04c0).
* `FSEVENTS_GET_CURRENT_ID` [#3010](https://github.com/tiann/iDroid/commit/79847e1) and `mach_port_peek` [#3616](https://github.com/tiann/iDroid/commit/0b5933a).
* Exception ports are kept, swapped and inherited [#3314](https://github.com/tiann/iDroid/commit/4678265). Exceptions still become signals.
* The initial stack's strings are in XNU's order [#3657](https://github.com/tiann/iDroid/commit/e663a26).

### Performance and races

* A process event wakes only the watchers it concerns [#3421](https://github.com/tiann/iDroid/commit/518a256). Every fork, exec and exit used to
  wake the process watcher of every guest process.
* `poll` and `select` keep up to 64 descriptors on the stack, and a bad select timeout is refused [#3303](https://github.com/tiann/iDroid/commit/fb97072).
* An IOKit method's reply is allocated once, not a field at a time [#3174](https://github.com/tiann/iDroid/commit/0318f3a). Upstream writes it
  straight into the MIG reply; ours keeps one buffer.
* A fixed range is claimed under one hold of the allocator's lock [#3450](https://github.com/tiann/iDroid/commit/6b2ccb1), and large untagged
  mappings go to the heap range last [#3326](https://github.com/tiann/iDroid/commit/ef97290).

## Already in ours

* The sender of a `SIGKILL` is logged [#3535](https://github.com/tiann/iDroid/commit/8bf1cc5).
* The type of a datagram socket is cached [#3296](https://github.com/tiann/iDroid/commit/a59bfeb).
* An invalid parent on task creation [#3473](https://github.com/tiann/iDroid/commit/f5b8bdf): our callers always pass their own live task.

## Not applicable

* macOS guests only: home ownership [#3320](https://github.com/tiann/iDroid/commit/43c2882) and the parent device IDs [#3658](https://github.com/tiann/iDroid/commit/64fb039)
  for Dawn's macOS backend.
* Soft PACGA stubs [#3441](https://github.com/tiann/iDroid/commit/7165fcb): the Rust port has no soft PACGA.
* PanVK acquire fence [#3591](https://github.com/tiann/iDroid/commit/fb1db8d): our GPU host has no such branch.
* FrameHint ranking and session [#3081](https://github.com/tiann/iDroid/commit/f4af617) [#3623](https://github.com/tiann/iDroid/commit/48a73ff): our host runs with `--no-frame-hint`.
* Dynamic Island in place of the cutout [#3501](https://github.com/tiann/iDroid/commit/1782018): OneiOS has its own island library.
* Managed preferences [#3627](https://github.com/tiann/iDroid/commit/4dd8a9a): the Rust code writes none.
* Log lines only: [#3622](https://github.com/tiann/iDroid/commit/d3e4e6f) and [#3624](https://github.com/tiann/iDroid/commit/b4b3ea2).
* Faster cores before the first swap [#3668](https://github.com/tiann/iDroid/commit/def9b77): an upstream experiment, off by default.
* Wi-Fi switch [#3550](https://github.com/tiann/iDroid/commit/c5dd7fe): our `wifi.rs` has another design. The two were not compared in depth.

## Not ported

Worth a later pass, and compared with our code unless it says otherwise:

* [#2960](https://github.com/tiann/iDroid/commit/00624fe) earlier reclaim of unmapped shared files. A large change to the memory objects.
* [#3635](https://github.com/tiann/iDroid/commit/17b09ff) System V semaphore sets.
* [#3659](https://github.com/tiann/iDroid/commit/c0887a2) `TASK_SUPPRESSION_POLICY`.
* [#3177](https://github.com/tiann/iDroid/commit/c2b948e) QoS to Linux nice. It overlaps our scheduler tiers and needs a switch and a phone A/B run.
* [#3373](https://github.com/tiann/iDroid/commit/758238b) exec target checks in advance. It adds a helper process to each spawn.
* [#3380](https://github.com/tiann/iDroid/commit/3134c5b) Night Shift and True Tone. They need display work in the host and the app.
* [#3224](https://github.com/tiann/iDroid/commit/e462df8) the 16 KiB tail zero-fill, from the earlier list.
* [#3422](https://github.com/tiann/iDroid/commit/ab9709a)'s host and kernel swap changes. See the [ab9709aa notes](idroid-ab9709aa.md#gpu-patches).
* Not compared yet: [#3374](https://github.com/tiann/iDroid/commit/1f53050) (`mach_vm_remap_new`), [#2977](https://github.com/tiann/iDroid/commit/b684292) (shared pages on remap), [#3113](https://github.com/tiann/iDroid/commit/52d3126) (kevent
  Mach identity), [#3605](https://github.com/tiann/iDroid/commit/352a571) (TPIDRRO reads) and [#3638](https://github.com/tiann/iDroid/commit/afb60f0) (descriptor counts).

Not reviewed: the changes to upstream's Go `tools/fwprep` (cache, data, launchd, registry and Wi-Fi)
against our Rust `oneios-fwprep`. [#3549](https://github.com/tiann/iDroid/commit/2ab66ea) and [#3553](https://github.com/tiann/iDroid/commit/2a689aa), which start `healthd` and `deviceaccessd` on
demand, are the first to look at. The Home Screen clock library [#2808](https://github.com/tiann/iDroid/commit/e2aa236) is built by upstream's
`build-gpu.sh`; our bundle build does not include it.

## GPU patches

The [patch inventory](gpu-patches.md#gpu-compatibility-at-the-december-19-idroid-update) has the
counts and trees. The upstream bases did not change. Five Metal2Vulkan overlays were rebased; the
Reims and Mesa overlays apply as they are.

## Guest sources

Two upstream guest files changed.

* Speaker [#3446](https://github.com/tiann/iDroid/commit/ff03ee2): upstream's iPhone speaker stream is now Float32. Our host plays 16-bit PCM only and
  drops anything else, so moving the pin alone would have silenced the speaker. The guest patch keeps the stream
  and its header 16-bit, as before.
* Camera [#3170](https://github.com/tiann/iDroid/commit/7b1d5dc): upstream reads a frame's time once, before its outputs. The OneiOS pump already did,
  so only the text our patch looks for moved.

## Verification

* `runtime/ikernel/test-host.sh`: 486 unit tests passed (5 ignored) and 6 root checks. It was 462 before.
  Two tests fail now and then, on unmodified `main` too:
  `skywalk_epollet_bluetoothd_startup_sequence_and_burst` (1 of 200 parallel runs there) and
  `a_watchdog_kill_asks_the_hung_main_thread_before_it_ends_it` (2 of 60 sequential runs there).
* `runtime` workspace: 1386 tests passed, 13 ignored.
* `oneios-tool build_ikernel`: 42 passed.
* `cargo check --target aarch64-linux-android` passes for the iKernel.
* Built with `oneios-tool build ikernel`: the iKernel, the GPU host, all GPU parts with the signed graphics
  bundle, and every guest part except `tests`.
* Guest `tests` do not build here: `kqclear.c` calls `dup3`, which this machine's iOS 26.5 SDK does
  not declare. The file called it at the previous pin too.
* Metal2Vulkan runtime tests: 366 passed, 2 failed. Translator tests: 2786 passed, 1 failed.
  `the_product_sources_take_one_path_for_every_device` and `golden_hashes_match_the_table` also fail
  on upstream's series without our patches. `sampled_view_tests::swizzled_render_target...` also failed
  with our patches at the previous pin; its cause is not known.

## Needs a phone

* Speaker output, and camera preview, video and stills.
* App launch, Settings and SpringBoard with the process watcher, exception port and memory entry changes.
* Frame times with the new Reims and Metal2Vulkan series, and with the single reply allocation.
* App Store games and Chromium apps, which use `proc_info` 31 and `mach_port_peek`.

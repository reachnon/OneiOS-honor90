// SPDX-License-Identifier: MIT
//
// OneiOS: a per-process compile deadline for Metal clients. Appended to the Metal plug-in's
// NativeAdrenoMetalPlugin.mm by build_metal stage, as DisplayWide.inc is; both metal2vulkan-rt
// (userland/metal/rt/patches/0076-compile-deadline-from-env.patch) and legacy 624bab3
// (userland/metal/m2v-compile-deadline.patch) read METAL2VULKAN_COMPILE_DEADLINE_S in
// Budget::standard().
//
// Why (docs/s24-fps-heat-camera.md, issue #485): with the Camera app open, cameracaptured's compute
// pipelines failed `oneios-gpu-text: cameracaptured[62] problem compute pipeline ...: Compile(Budget(Time))`
// at metal2vulkan's 20 s deadline on a busy phone; on slower GPUs (Adreno 730, Galaxy S22+ SM-S906U1),
// backboardd itself can also hit Compile(Budget(Time)) at 20 s. By default non-compositor clients get 120 s
// while backboardd keeps 20 s (preserving S24 Ultra's default frame-path behavior). When
// `oneios-compile-s=SECONDS` (1-600) is explicitly passed in boot-args, it applies to backboardd as well.
//
// Switch: boot argument oneios-compile-s=SECONDS (boot-args-add=oneios-compile-s=S in xnuhost.conf):
// unset -> 120 s for non-backboardd clients and 20 s for backboardd; 1-600 -> S seconds for all Metal
// clients including backboardd; 0 -> 20 s everywhere (docs/switches.md).
//
// What it logs: nothing of its own; the proof is no `Compile(Budget(Time))` among the oneios-gpu-text lines.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>

__attribute__((constructor)) static void oneiosCompileDeadline() {
    const char *prog = getprogname();
    const bool isRenderServer = prog && !strcmp(prog, "backboardd");
    bool explicitSwitch = false;
    unsigned seconds = 120;
    char args[1024] = {};
    size_t size = sizeof(args) - 1;
    if (!sysctlbyname("kern.bootargs", args, &size, nullptr, 0)) {
        static const char key[] = "oneios-compile-s=";
        const size_t keyLen = sizeof(key) - 1;
        for (const char *at = strstr(args, key); at; at = strstr(at + 1, key)) {
            if (at != args && at[-1] != ' ') continue;
            const char *val = at + keyLen;
            if (*val < '0' || *val > '9') continue;
            char *end = nullptr;
            const unsigned long parsed = strtoul(val, &end, 10);
            if (end != val && (*end == 0 || *end == ' ')) {
                explicitSwitch = true;
                seconds = parsed <= 600 ? (unsigned)parsed : 0;
                break;
            }
        }
    }
    if (isRenderServer && !explicitSwitch) return;
    if (!seconds || seconds > 600) return;
    char text[16];
    snprintf(text, sizeof text, "%u", seconds);
    setenv("METAL2VULKAN_COMPILE_DEADLINE_S", text, 0);
}

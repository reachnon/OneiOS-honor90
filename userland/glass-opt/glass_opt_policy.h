/* SPDX-License-Identifier: MIT */
/*
 * glass_opt_policy.h — Pure-C decision helpers for Honor 90 Liquid Glass optimization (v5).
 *
 * Host-unit-tested in test_glass_opt_policy.c and compiled directly into
 * liboneios-glass-opt.dylib (GlassOptTweak.m).
 */
#ifndef ONEIOS_GLASS_OPT_POLICY_H
#define ONEIOS_GLASS_OPT_POLICY_H

#include <math.h>
#include <stddef.h>
#include <string.h>

/*
 * Computes the safe maximum CABackdropLayer capture scale for a PURE frosted-blur
 * (non-Liquid-Glass, non-captureOnly) backdrop of size (width x height) in points:
 *   - Full-screen sheets/overlays (>= 300x500 or >= 500x300): <= 0.25 (16x fewer pixels)
 *   - Wide scroll-edge / header / footer / keyboard blur strips (>= 240x44 or >= 44x240,
 *     e.g. iOS 27 UIKit.ScrollEdgeEffectView variableBlur 400x54..400x162, SBFFeatherBlurView
 *     400x59..400x152, Spotlight keyboard bar 560x104): <= 0.25 (4x-16x fewer pixels)
 *   - Medium pods/cards/popovers (>= 120x120): <= 0.50 (4x fewer pixels)
 * Never scales UP, and leaves unlaid-out (< 1pt) or small layers untouched.
 */
static inline double glass_opt_pure_blur_scale_cap(double width, double height, double current_scale)
{
    if (!isfinite(current_scale) || current_scale <= 0.0)
        return current_scale;
    if (!isfinite(width) || !isfinite(height) || width < 1.0 || height < 1.0)
        return current_scale;

    double cap = current_scale;
    if ((width >= 300.0 && height >= 500.0) || (width >= 500.0 && height >= 300.0) ||
        (width >= 240.0 && height >= 44.0) || (width >= 44.0 && height >= 240.0)) {
        cap = 0.25;
    } else if (width >= 120.0 && height >= 120.0) {
        cap = 0.50;
    }
    return (current_scale > cap) ? cap : current_scale;
}

/*
 * Computes the safe maximum CABackdropLayer capture scale for a Liquid Glass
 * (`glassBackground`) backdrop.
 *   - Frosted glass (`blur_radius >= 2.0`, e.g. Control Centre, Folders, Notifications,
 *     Popovers, Tab Bars): clamp >= 44x32 to <= 0.25 (Apple's native CC scale).
 *   - UIKit SDF group glass (`is_sdf_backdrop != 0`, `0.5 <= blur_radius < 2.0`, e.g.
 *     Home Screen / Today View / App Library `GlassGroupLayerView` at 400x888, 400x400,
 *     400x152): clamp >= 120x60 (or 60x120) to <= `sdf_scale_cap` (default 0.25, matching
 *     Apple's App Library `UISDFBackdropView` scale) while leaving small clear icon buttons
 *     untouched.
 *   - Unprotected non-SDF clear glass (`blur_radius < 2.0`): leave scale untouched.
 */
static inline double glass_opt_glass_scale_cap_ex(double width,
                                                  double height,
                                                  double current_scale,
                                                  double blur_radius,
                                                  int is_sdf_backdrop,
                                                  double sdf_scale_cap)
{
    if (!isfinite(current_scale) || current_scale <= 0.0)
        return current_scale;
    if (!isfinite(width) || !isfinite(height) || width < 1.0 || height < 1.0)
        return current_scale;
    if (!isfinite(blur_radius))
        return current_scale;

    if (blur_radius >= 2.0) {
        if ((width >= 44.0 && height >= 32.0) || (width >= 32.0 && height >= 44.0)) {
            return (current_scale > 0.25) ? 0.25 : current_scale;
        }
        return current_scale;
    }

    if (is_sdf_backdrop && blur_radius >= 0.5 && isfinite(sdf_scale_cap) &&
        sdf_scale_cap > 0.0 && sdf_scale_cap < current_scale) {
        /* is_sdf_backdrop == 2: Control Centre SDF tiles (>= 56x56, e.g. 70x70 circular toggles)
         * sitting over a heavily Gaussian-blurred CC backdrop.
         * is_sdf_backdrop == 1: Home / Today / App Library SDF group layers (>= 120x60), leaving
         * small sharp Home icon buttons untouched. */
        if (is_sdf_backdrop >= 2 && width >= 56.0 && height >= 56.0) {
            return sdf_scale_cap;
        }
        if ((width >= 120.0 && height >= 60.0) || (width >= 60.0 && height >= 120.0)) {
            return sdf_scale_cap;
        }
    }
    return current_scale;
}

static inline double glass_opt_glass_scale_cap(double width,
                                               double height,
                                               double current_scale,
                                               double blur_radius)
{
    return glass_opt_glass_scale_cap_ex(width, height, current_scale, blur_radius, 0, 0.25);
}

/*
 * Returns 1 when a glassBackground filter is frosted enough (`blur_radius >= 2.0`) fo
 * multi-mip blur collapse without introducing visible pixelization in clear refracted glass.
 */
static inline int glass_opt_is_frosted_glass(double blur_radius)
{
    return isfinite(blur_radius) && blur_radius >= 2.0;
}

/*
 * Returns 1 when a non-protected glassBackground filter should collapse blur mips
 * (inputBlurOpacity1..4 -> 0):
 *   - Any frosted glass (`blur_radius >= 2.0`).
 *   - Any UIKit SDF backdrop (`is_sdf_backdrop != 0`, `blur_radius >= 0.5`, e.g. Home Screen /
 *     Today View / App Library `UISDFBackdropView` which ships with op0=1.0, op1=0.5, op2=0.5).
 */
static inline int glass_opt_should_collapse_glass_mips(double blur_radius, int is_sdf_backdrop)
{
    if (!isfinite(blur_radius))
        return 0;
    if (blur_radius >= 2.0)
        return 1;
    return is_sdf_backdrop && blur_radius >= 0.5;
}

/*
 * Returns 1 when an owner class name belongs to Lock Screen prominent clock/poster glass
 * that must stay 100% Apple-native (never scale-clamped, mip-collapsed, or radius-capped).
 */
static inline int glass_opt_is_protected_owner_class(const char *cls_name)
{
    if (!cls_name || !cls_name[0])
        return 0;
    return strstr(cls_name, "CSProminent") != NULL ||
           strstr(cls_name, "TitleLabelView") != NULL ||
           strstr(cls_name, "PRRendering") != NULL ||
           strstr(cls_name, "Poster") != NULL;
}

/*
 * Returns 1 when an owner view class name belongs to UIKit/Chrono Solarium SDF Liquid Glass
 * group backdrops (`UIKit.UISDFBackdropView` / `GlassGroupLayerView` / `CHUISSolariumEffectView`).
 */
static inline int glass_opt_is_sdf_backdrop_class(const char *cls_name)
{
    if (!cls_name || !cls_name[0])
        return 0;
    return strstr(cls_name, "UISDFBackdropView") != NULL ||
           strstr(cls_name, "GlassGroupLayerView") != NULL ||
           strstr(cls_name, "CHUISSolariumEffectView") != NULL;
}

/*
 * Caps glassBackground `inputBlurRadius` to `max_radius` (default 3.0) so QuartzCore
 * selects smaller separable blur kernels (narrow_blur_7/11 instead of 15/23/27 taps).
 */
static inline double glass_opt_cap_blur_radius(double radius, double max_radius)
{
    if (!isfinite(radius) || !isfinite(max_radius) || max_radius <= 0.0)
        return radius;
    return (radius > max_radius) ? max_radius : radius;
}

/*
 * Collapses glassBackground's multi-mip blur pyramid (inputBlurOpacity0..4) to eliminate
 * redundant downsample + blur render passes per glass surface:
 *   mip_cut == 0: disabled (keep all mip levels)
 *   mip_cut == 1: zero inputBlurOpacity2..4 (keep levels 0 and 1)
 *   mip_cut >= 2: zero inputBlurOpacity1..4 (single blur mip level)
 */
static inline int glass_opt_should_zero_blur_mip(const char *key, int mip_cut)
{
    if (!key || mip_cut <= 0)
        return 0;
    if (strncmp(key, "inputBlurOpacity", 16) != 0)
        return 0;
    char d = key[16];
    if (key[17] != '\0')
        return 0;
    if (mip_cut >= 2 && d >= '1' && d <= '4')
        return 1;
    if (mip_cut == 1 && d >= '2' && d <= '4')
        return 1;
    return 0;
}

/*
 * Computes the folded inputBlurOpacity0 when collapsing inputBlurOpacity1 into level 0,
 * preserving perceived frosted density without running the second blur mip pass.
 */
static inline double glass_opt_folded_blur_opacity0(double op0, double op1)
{
    if (!isfinite(op0))
        op0 = 0.0;
    if (!isfinite(op1) || op1 <= 0.0)
        return op0;
    double folded = op0 + 0.5 * op1;
    if (folded > 1.0)
        folded = 1.0;
    return (folded > op0) ? folded : op0;
}

/*
 * Fast-path check for CAFilter input keys that drive extra multi-fetch / offscreen blu
 * sub-passes inside QuartzCore's glassBackground shader.
 */
static inline int glass_opt_is_glass_trim_key(const char *key, int no_aberr, int no_bleed)
{
    if (!key || strncmp(key, "input", 5) != 0)
        return 0;
    if (no_aberr &&
        (strcmp(key, "inputAberrationAmount") == 0 ||
         strcmp(key, "inputAberrationHeight") == 0 ||
         strcmp(key, "inputAberrationOffset") == 0)) {
        return 1;
    }
    if (no_bleed &&
        (strcmp(key, "inputBleedAmount") == 0 ||
         strcmp(key, "inputBleedOpacity") == 0 ||
         strcmp(key, "inputBleedBlurRadius") == 0 ||
         strcmp(key, "inputBleedHeight") == 0)) {
        return 1;
    }
    return 0;
}

static inline int glass_opt_should_zero_filter_key(const char *filter_type,
                                                   const char *key,
                                                   int no_aberr,
                                                   int no_bleed)
{
    if (!filter_type || strcmp(filter_type, "glassBackground") != 0)
        return 0;
    return glass_opt_is_glass_trim_key(key, no_aberr, no_bleed);
}

static inline int glass_opt_is_layer_filter_trim_keypath(const char *key_path,
                                                         int no_aberr,
                                                         int no_bleed)
{
    if (!key_path || strncmp(key_path, "filters.", 8) != 0)
        return 0;
    const char *last_dot = strrchr(key_path + 8, '.');
    if (!last_dot || last_dot[1] == '\0')
        return 0;
    return glass_opt_is_glass_trim_key(last_dot + 1, no_aberr, no_bleed);
}

#endif /* ONEIOS_GLASS_OPT_POLICY_H */

/* SPDX-License-Identifier: MIT */
#include "glass_opt_policy.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>

static int approx(double a, double b)
{
    return fabs(a - b) < 1e-6;
}

int main(void)
{
    /* Pure-blur scale caps: full-screen & wide scroll-edge/feather/keyboard strips -> 0.25,
     * medium square pods -> 0.50, small untouched. */
    assert(approx(glass_opt_pure_blur_scale_cap(400.0, 888.0, 1.0), 0.25));
    assert(approx(glass_opt_pure_blur_scale_cap(888.0, 400.0, 1.0), 0.25));
    assert(approx(glass_opt_pure_blur_scale_cap(324.0, 577.0, 1.0), 0.25));
    assert(approx(glass_opt_pure_blur_scale_cap(400.0, 888.0, 0.15), 0.15));
    assert(approx(glass_opt_pure_blur_scale_cap(400.0, 59.0, 1.0), 0.25));
    assert(approx(glass_opt_pure_blur_scale_cap(400.0, 54.0, 1.0), 0.25));
    assert(approx(glass_opt_pure_blur_scale_cap(400.0, 113.0, 0.50), 0.25));
    assert(approx(glass_opt_pure_blur_scale_cap(400.0, 162.0, 0.50), 0.25));
    assert(approx(glass_opt_pure_blur_scale_cap(560.0, 104.0, 0.40), 0.25));
    assert(approx(glass_opt_pure_blur_scale_cap(400.0, 59.0, 0.10), 0.10));
    assert(approx(glass_opt_pure_blur_scale_cap(160.0, 160.0, 1.0), 0.50));
    assert(approx(glass_opt_pure_blur_scale_cap(154.0, 154.0, 1.0), 0.50));
    assert(approx(glass_opt_pure_blur_scale_cap(160.0, 160.0, 0.35), 0.35));
    assert(approx(glass_opt_pure_blur_scale_cap(200.0, 40.0, 1.0), 1.0));
    assert(approx(glass_opt_pure_blur_scale_cap(44.0, 44.0, 1.0), 1.0));
    assert(approx(glass_opt_pure_blur_scale_cap(0.0, 0.0, 1.0), 1.0));

    /* Liquid Glass (glassBackground) scale caps:
     * frosted (blur >= 2.0) >= 44x32 -> 0.25; ultra-clear (blur < 2.0, e.g. Lock Screen clock) untouched. */
    assert(approx(glass_opt_glass_scale_cap(400.0, 888.0, 0.50, 7.75), 0.25));
    assert(approx(glass_opt_glass_scale_cap(400.0, 400.0, 0.50, 3.0), 0.25));
    assert(approx(glass_opt_glass_scale_cap(60.0, 60.0, 0.50, 3.0), 0.25));
    assert(approx(glass_opt_glass_scale_cap(44.0, 32.0, 0.50, 2.0), 0.25));
    assert(approx(glass_opt_glass_scale_cap(400.0, 400.0, 0.50, 0.75), 0.50));
    assert(approx(glass_opt_glass_scale_cap(400.0, 400.0, 1.0, 0.75), 1.0));
    assert(approx(glass_opt_glass_scale_cap(28.0, 28.0, 0.50, 3.0), 0.50));
    assert(approx(glass_opt_glass_scale_cap(0.0, 0.0, 0.50, 3.0), 0.50));
    assert(approx(glass_opt_glass_scale_cap(400.0, 400.0, 0.0, 3.0), 0.0));
    assert(glass_opt_is_frosted_glass(7.75) == 1);
    assert(glass_opt_is_frosted_glass(2.0) == 1);
    assert(glass_opt_is_frosted_glass(0.75) == 0);
    assert(glass_opt_is_frosted_glass(0.0) == 0);

    /* UIKit.UISDFBackdropView / GlassGroupLayerView (Home/Today/App Library):
     * >= 120x60 with br >= 0.5 clamps 0.50 -> sdf_scale_cap (0.25); small buttons stay untouched. */
    assert(approx(glass_opt_glass_scale_cap_ex(400.0, 888.0, 0.50, 0.75, 1, 0.25), 0.25));
    assert(approx(glass_opt_glass_scale_cap_ex(400.0, 400.0, 0.50, 0.75, 1, 0.25), 0.25));
    assert(approx(glass_opt_glass_scale_cap_ex(400.0, 152.0, 0.50, 0.75, 1, 0.25), 0.25));
    assert(approx(glass_opt_glass_scale_cap_ex(400.0, 400.0, 0.50, 0.75, 1, 0.33), 0.33));
    assert(approx(glass_opt_glass_scale_cap_ex(400.0, 400.0, 0.25, 1.00, 1, 0.25), 0.25));
    assert(approx(glass_opt_glass_scale_cap_ex(44.0, 44.0, 0.50, 0.75, 1, 0.25), 0.50));
    assert(approx(glass_opt_glass_scale_cap_ex(70.0, 70.0, 0.50, 0.50, 1, 0.25), 0.50));
    assert(approx(glass_opt_glass_scale_cap_ex(70.0, 70.0, 0.50, 0.50, 2, 0.25), 0.25));
    assert(approx(glass_opt_glass_scale_cap_ex(44.0, 44.0, 0.50, 0.50, 2, 0.25), 0.50));
    assert(approx(glass_opt_glass_scale_cap_ex(400.0, 400.0, 0.50, 0.25, 1, 0.25), 0.50));
    assert(approx(glass_opt_glass_scale_cap_ex(400.0, 888.0, 0.50, 0.75, 0, 0.25), 0.50));
    assert(glass_opt_should_collapse_glass_mips(0.75, 1) == 1);
    assert(glass_opt_should_collapse_glass_mips(1.00, 1) == 1);
    assert(glass_opt_should_collapse_glass_mips(0.25, 1) == 0);
    assert(glass_opt_should_collapse_glass_mips(0.75, 0) == 0);
    assert(glass_opt_should_collapse_glass_mips(3.00, 0) == 1);

    /* Protected Lock Screen clock / poster owners vs UIKit SDF group backdrops. */
    assert(glass_opt_is_protected_owner_class("CSProminentTimeView") == 1);
    assert(glass_opt_is_protected_owner_class("_TtGC7SwiftUI14_UIHostingViewV13CoverSheetKit14TitleLabelView_") == 1);
    assert(glass_opt_is_protected_owner_class("PRRenderingView") == 1);
    assert(glass_opt_is_protected_owner_class("SBHomeScreenWindow") == 0);
    assert(glass_opt_is_protected_owner_class("UIKit.UISDFBackdropView") == 0);
    assert(glass_opt_is_sdf_backdrop_class("UIKit.UISDFBackdropView") == 1);
    assert(glass_opt_is_sdf_backdrop_class("_TtC5UIKitP33_0A8B4DB961B57EBA158E8356A5AC0B1F19GlassGroupLayerView") == 1);
    assert(glass_opt_is_sdf_backdrop_class("ChronoUIServices.CHUISSolariumEffectView") == 1);
    assert(glass_opt_is_sdf_backdrop_class("CSProminentTimeView") == 0);

    /* Blur radius cap. */
    assert(approx(glass_opt_cap_blur_radius(7.75, 3.0), 3.0));
    assert(approx(glass_opt_cap_blur_radius(2.5, 3.0), 2.5));
    assert(approx(glass_opt_cap_blur_radius(0.75, 3.0), 0.75));
    assert(approx(glass_opt_cap_blur_radius(7.75, 0.0), 7.75));

    /* Multi-mip blur collapse policy. */
    assert(glass_opt_should_zero_blur_mip("inputBlurOpacity0", 2) == 0);
    assert(glass_opt_should_zero_blur_mip("inputBlurOpacity1", 2) == 1);
    assert(glass_opt_should_zero_blur_mip("inputBlurOpacity2", 2) == 1);
    assert(glass_opt_should_zero_blur_mip("inputBlurOpacity3", 2) == 1);
    assert(glass_opt_should_zero_blur_mip("inputBlurOpacity4", 2) == 1);
    assert(glass_opt_should_zero_blur_mip("inputBlurOpacity1", 1) == 0);
    assert(glass_opt_should_zero_blur_mip("inputBlurOpacity2", 1) == 1);
    assert(glass_opt_should_zero_blur_mip("inputBlurOpacity2", 0) == 0);
    assert(glass_opt_should_zero_blur_mip("inputBlurRadius", 2) == 0);
    assert(approx(glass_opt_folded_blur_opacity0(0.375, 0.875), 0.8125));
    assert(approx(glass_opt_folded_blur_opacity0(1.0, 0.5), 1.0));
    assert(approx(glass_opt_folded_blur_opacity0(0.5, 0.0), 0.5));

    /* glassBackground aberration & bleed trim policy. */
    assert(glass_opt_should_zero_filter_key("glassBackground", "inputAberrationAmount", 1, 1) == 1);
    assert(glass_opt_should_zero_filter_key("glassBackground", "inputAberrationHeight", 1, 1) == 1);
    assert(glass_opt_should_zero_filter_key("glassBackground", "inputBleedAmount", 1, 1) == 1);
    assert(glass_opt_should_zero_filter_key("glassBackground", "inputBleedBlurRadius", 1, 0) == 0);
    assert(glass_opt_should_zero_filter_key("glassBackground", "inputRefractionAmount", 1, 1) == 0);
    assert(glass_opt_should_zero_filter_key("glassForeground", "inputAberrationAmount", 1, 1) == 0);

    /* CALayer filter keyPath matching. */
    assert(glass_opt_is_layer_filter_trim_keypath("filters.glassBackground.inputAberrationAmount", 1, 1) == 1);
    assert(glass_opt_is_layer_filter_trim_keypath("filters.glass.inputBleedBlurRadius", 1, 1) == 1);
    assert(glass_opt_is_layer_filter_trim_keypath("filters.glass.inputRefractionAmount", 1, 1) == 0);
    assert(glass_opt_is_layer_filter_trim_keypath("position.y", 1, 1) == 0);

    printf("test_glass_opt_policy: all assertions passed\n");
    return 0;
}

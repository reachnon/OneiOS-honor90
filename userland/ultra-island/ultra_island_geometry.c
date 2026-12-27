/* SPDX-License-Identifier: MIT */
#include "ultra_island_geometry.h"

#include <math.h>
#include <string.h>

static double clamp(double value, double lo, double hi)
{
    return fmax(lo, fmin(value, hi));
}

bool ultra_island_is_honor90_model(const char *model)
{
    return model && (strncmp(model, "REA-", 4) == 0 || strncmp(model, "HNREA", 5) == 0);
}

bool ultra_island_supported_model(const char *model)
{
    return (model && (strncmp(model, "SM-S928", 7) == 0 ||
        strncmp(model, "SM-S938", 7) == 0 || strncmp(model, "SM-S948", 7) == 0)) ||
        ultra_island_is_honor90_model(model);
}

static bool is_honor90_viewport(double width, double height)
{
    return fabs(width - 400.0) <= 2.0 && fabs(height - 888.0) <= 2.0;
}

bool ultra_home_grid_enabled(const char *model, const char *enabled)
{
    return model && strncmp(model, "SM-S928", 7) == 0 && enabled && !strcmp(enabled, "1");
}

double ultra_home_grid_expansion(double width, double height, unsigned long columns,
    unsigned long rows, double icon_width, double spacing, double left, double right)
{
    if (width != 480 || height != 1040 || columns != 4 || (rows != 6 && rows != 7))
        return 0;
    /* At 3x the S24 Ultra's normal first and last centers are 69 and
     * 411 points. Only recover the centered compact layout measured at
     * ~89 and ~391 points. Leave custom, inset and expanded pages alone. */
    const double pitch = icon_width + spacing;
    /* SpringBoard may center a 440 pt page on the 480 pt display. The
     * other 20 pt on either side then belongs to the parent view, not to
     * iconInsets. Never apply this to a real 440 pt display. */
    const double page = left + 3 * pitch + icon_width + right;
    if (!(icon_width > 0 && spacing > 0 && pitch >= 98 && pitch <= 103 &&
          fabs(left - right) <= 1 && (fabs(page - width) <= 2 || fabs(page - 440) <= 2)))
        return 0;
    const double expansion = (114 - pitch) * 1.5;
    return fmin(left, right) > expansion ? expansion : 0;
}

ultra_island_rect ultra_island_cutout(double width, double height)
{
    /* HONOR 90 (REA-NX9 / HNREA): 1200x2664 panel with firmware cutout
     * msc.config.notch_size = [72, 127, 564, 51] (x=564..636, y=51..127 px).
     * Both @2x (800x1776 hardware-upscaled) and @3x (1200x2664) expose
     * 400x888 logical points (3.0 physical px/pt), placing the lens at
     * x=188..212 pt, y=17.0..42.333 pt (center 200.0, 29.667 pt). */
    if (is_honor90_viewport(width, height)) {
        const double lens_w = 72.0 / 3.0;
        const double lens_h = 76.0 / 3.0;
        return (ultra_island_rect){(width - lens_w) * 0.5, 51.0 / 3.0, lens_w, lens_h};
    }

    /* SM-S938U survey in s25u-ui, with the same QHD+ geometry on SM-S928.
     * Smaller tiers scale the physical lens. SM-S948 uses this family profile. */
    double ratio;
    if (fabs(width - 480.0) <= 2.0 && fabs(height - 1040.0) <= 2.0)
        ratio = 1.0;
    else if (fabs(width - 440.0) <= 2.0 &&
        (fabs(height - 2860.0 / 3.0) <= 2.5 || fabs(height - 956.0) <= 2.0))
        ratio = 440.0 / 480.0;
    else if (fabs(width - 360.0) <= 2.0 && fabs(height - 780.0) <= 2.0)
        ratio = 0.75;
    else
        return (ultra_island_rect){0};

    double diameter = 23.0 * ratio;
    return (ultra_island_rect){(width - diameter) * 0.5, 6.7 * ratio, diameter, diameter};
}

ultra_island_layout ultra_island_compute(double width, double height, ultra_island_rect stock,
    double alpha, bool active, ultra_island_preferences preferences)
{
    ultra_island_layout result = {stock, alpha};
    ultra_island_rect lens = ultra_island_cutout(width, height);
    if (lens.width == 0.0 || preferences.mode == ULTRA_ISLAND_STANDARD)
        return result;

    if (preferences.mode == ULTRA_ISLAND_OFF) {
        if (!active || preferences.hide_active)
            result.alpha = 0.0;
        return result;
    }

    if (preferences.mode != ULTRA_ISLAND_PUNCH_DOT || (active && !preferences.hide_active) ||
        !isfinite(stock.y) || !isfinite(stock.width) || !isfinite(stock.height) ||
        stock.width <= 0.0 || stock.height <= 0.0)
        return result;

    const bool honor90 = is_honor90_viewport(width, height);
    const double default_scale = honor90 ? ULTRA_ISLAND_HONOR90_DEFAULT_SCALE : ULTRA_ISLAND_DEFAULT_SCALE;
    const double default_offset = honor90 ? ULTRA_ISLAND_HONOR90_DEFAULT_OFFSET : ULTRA_ISLAND_DEFAULT_OFFSET;
    const double min_scale = honor90 ? 0.22 : 0.30;

    double scale = isfinite(preferences.compact_scale) ? preferences.compact_scale : default_scale;
    double offset = isfinite(preferences.top_offset_pt) ? preferences.top_offset_pt : default_offset;
    scale = clamp(scale, min_scale, 1.0);
    // Use the same reference top for both curtains and the activity container. A
    // 24 pt pill over a 23 pt lens used to leave just 1 pt of slider travel.
    double top = clamp(11.0 + offset, 0.0, lens.y);
    // On Honor 90, mirror the top bezel (up to 2.5 pt) below the lens so the
    // compact pill centers symmetrically around the physical camera cutout.
    double bottom_bezel = honor90 ? fmin(lens.y - top, 2.5) : 0.0;
    double pill_height = clamp(stock.height * scale, fmax(24.0, lens.y + lens.height + bottom_bezel - top), height);
    double pill_width = clamp(stock.width * scale, pill_height, width);
    result.frame = (ultra_island_rect){(width - pill_width) * 0.5, top, pill_width, pill_height};
    return result;
}

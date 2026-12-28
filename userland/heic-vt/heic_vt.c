/* SPDX-License-Identifier: MIT */
/*
 * heic_vt.c — Route CMPhoto HEIC decoding through VideoToolbox software decompression instead of
 * VideoToolbox's tile decoder on iOS 27 (Honor 90 / non-AppleAVD devices).
 *
 * Adapted from HakiOS `darwin/userland/heic_vt.c` (OOSEX GANG,
 * https://github.com/oosexgang/hakios-xnu-kernel) and NamiOS `phone/fps/heic_vt.c`
 * (DenialOfGravity/NamiOS).
 *
 * Why this exists:
 *   Without AppleAVD hardware HEVC tile decode, CMPhoto takes its software path through
 *   VideoToolbox's tile decompression session, which fails with -12902 (kVTParameterErr),
 *   leaving ImageIO returning blank all-zero CGImages for HEIC artwork/photos (Photos, Safari,
 *   Messages, Notes, Mail, App Store). Setting kCMPhotoDecompressionOption_UseVTDecompression
 *   ("UseVTDecompression" = kCFBooleanTrue) switches CMPhoto to plain VTDecompressionSession
 *   software decode, producing full pixels system-wide.
 *
 * Rollback switches:
 *   IKERNEL_HEIC_VT=0            skip injection in ikernel
 *   ONEIOS_HEIC_VT=0             pass options through unchanged at runtime
 *   /private/var/db/heic-vt.off  pass options through unchanged at runtime
 *
 * CMPhoto is weak-linked via CMPhoto.tbd so processes without CMPhoto loaded still start cleanly.
 */
#include <CoreFoundation/CoreFoundation.h>
#include <dispatch/dispatch.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CMPHOTO_DECL(name) \
	extern long name(void *, void *, void *, void *, void *, void *, void *, void *) \
	    __attribute__((weak_import))

CMPHOTO_DECL(CMPhotoDecompressionContainerCreateImageForIndex);
CMPHOTO_DECL(CMPhotoDecompressionContainerDecodeImageForIndexAsync);
CMPHOTO_DECL(CMPhotoDecompressionContainerDecodeImageForIndexAsyncF);
CMPHOTO_DECL(CMPhotoDecompressionContainerCreateThumbnailImageForIndex);
CMPHOTO_DECL(CMPhotoDecompressionContainerDecodeThumbnailForIndexAsync);
CMPHOTO_DECL(CMPhotoDecompressionContainerDecodeThumbnailForIndexAsyncF);
CMPHOTO_DECL(CMPhotoDecompressionContainerCreateAuxiliaryImageForIndex);
CMPHOTO_DECL(CMPhotoDecompressionContainerDecodeAuxiliaryImageForIndexAsync);
CMPHOTO_DECL(CMPhotoDecompressionContainerDecodeAuxiliaryImageForIndexAsyncF);

static int
heic_vt_enabled(void)
{
	static int enabled = 1;
	static dispatch_once_t once;
	dispatch_once(&once, ^{
		const char *env = getenv("ONEIOS_HEIC_VT");
		if ((env != NULL && strcmp(env, "0") == 0) ||
		    access("/private/var/db/heic-vt.off", F_OK) == 0) {
			enabled = 0;
		}
	});
	return enabled;
}

/* Returns a new dictionary with UseVTDecompression=true (caller must CFRelease), or NULL to pass options unchanged. */
static CFDictionaryRef
with_vt(void *options)
{
	CFMutableDictionaryRef o;

	if (!heic_vt_enabled()) {
		return NULL;
	}
	/* Guard against small integer values if a future iOS build shifts the options argument slot. */
	if (options != NULL && (uintptr_t)options < 0x10000u) {
		return NULL;
	}
	if (options != NULL && CFGetTypeID((CFTypeRef)options) != CFDictionaryGetTypeID()) {
		return NULL;
	}
	if (options != NULL && CFDictionaryContainsKey((CFDictionaryRef)options, CFSTR("UseVTDecompression"))) {
		return NULL;
	}
	o = options != NULL ? CFDictionaryCreateMutableCopy(NULL, 0, (CFDictionaryRef)options) :
	    CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	if (o != NULL) {
		CFDictionarySetValue(o, CFSTR("UseVTDecompression"), kCFBooleanTrue);
	}
	return o;
}

#define HEIC_VT_ARG3(name) \
static long \
vt_##name(void *a, void *b, void *c, void *d, void *e, void *f, void *g, void *h) \
{ \
	CFDictionaryRef o = with_vt(c); \
	long r = name(a, b, o != NULL ? (void *)o : c, d, e, f, g, h); \
	if (o != NULL) { \
		CFRelease(o); \
	} \
	return r; \
}

#define HEIC_VT_ARG4(name) \
static long \
vt_##name(void *a, void *b, void *c, void *d, void *e, void *f, void *g, void *h) \
{ \
	CFDictionaryRef o = with_vt(d); \
	long r = name(a, b, c, o != NULL ? (void *)o : d, e, f, g, h); \
	if (o != NULL) { \
		CFRelease(o); \
	} \
	return r; \
}

HEIC_VT_ARG3(CMPhotoDecompressionContainerCreateImageForIndex)
HEIC_VT_ARG3(CMPhotoDecompressionContainerDecodeImageForIndexAsync)
HEIC_VT_ARG3(CMPhotoDecompressionContainerDecodeImageForIndexAsyncF)

HEIC_VT_ARG4(CMPhotoDecompressionContainerCreateThumbnailImageForIndex)
HEIC_VT_ARG4(CMPhotoDecompressionContainerDecodeThumbnailForIndexAsync)
HEIC_VT_ARG4(CMPhotoDecompressionContainerDecodeThumbnailForIndexAsyncF)
HEIC_VT_ARG4(CMPhotoDecompressionContainerCreateAuxiliaryImageForIndex)
HEIC_VT_ARG4(CMPhotoDecompressionContainerDecodeAuxiliaryImageForIndexAsync)
HEIC_VT_ARG4(CMPhotoDecompressionContainerDecodeAuxiliaryImageForIndexAsyncF)

__attribute__((used)) static const struct {
	const void *replacement;
	const void *original;
} heic_vt_interposers[] __attribute__((section("__DATA,__interpose"))) = {
	{ (const void *)vt_CMPhotoDecompressionContainerCreateImageForIndex,
	  (const void *)CMPhotoDecompressionContainerCreateImageForIndex },
	{ (const void *)vt_CMPhotoDecompressionContainerDecodeImageForIndexAsync,
	  (const void *)CMPhotoDecompressionContainerDecodeImageForIndexAsync },
	{ (const void *)vt_CMPhotoDecompressionContainerDecodeImageForIndexAsyncF,
	  (const void *)CMPhotoDecompressionContainerDecodeImageForIndexAsyncF },
	{ (const void *)vt_CMPhotoDecompressionContainerCreateThumbnailImageForIndex,
	  (const void *)CMPhotoDecompressionContainerCreateThumbnailImageForIndex },
	{ (const void *)vt_CMPhotoDecompressionContainerDecodeThumbnailForIndexAsync,
	  (const void *)CMPhotoDecompressionContainerDecodeThumbnailForIndexAsync },
	{ (const void *)vt_CMPhotoDecompressionContainerDecodeThumbnailForIndexAsyncF,
	  (const void *)CMPhotoDecompressionContainerDecodeThumbnailForIndexAsyncF },
	{ (const void *)vt_CMPhotoDecompressionContainerCreateAuxiliaryImageForIndex,
	  (const void *)CMPhotoDecompressionContainerCreateAuxiliaryImageForIndex },
	{ (const void *)vt_CMPhotoDecompressionContainerDecodeAuxiliaryImageForIndexAsync,
	  (const void *)CMPhotoDecompressionContainerDecodeAuxiliaryImageForIndexAsync },
	{ (const void *)vt_CMPhotoDecompressionContainerDecodeAuxiliaryImageForIndexAsyncF,
	  (const void *)CMPhotoDecompressionContainerDecodeAuxiliaryImageForIndexAsyncF },
};

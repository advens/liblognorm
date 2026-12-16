/**
 * @file transform.h
 * @brief Value transforms shared by the standard parser and TurboVM.
 *
 * A transform turns the string value of a field into the value that is
 * stored: a decoder (RFC 2047 encoded words, quoted-printable, base64),
 * then an optional ASCII lowercase. A value a decoder cannot decode is
 * stored as it was read, so a transform never loses data.
 *
 * Copyright 2026 by Advens and Jeremie Jourdin.
 *
 * This file is part of liblognorm, released under ASL 2.0.
 */
#ifndef LIBLOGNORM_TRANSFORM_H_INCLUDED
#define LIBLOGNORM_TRANSFORM_H_INCLUDED

#include <stddef.h>
#include <stdint.h>

#define LN_XF_LOWER	0x01u	/**< ASCII lowercase, applied last */
#define LN_XF_MIME	0x02u	/**< RFC 2047 encoded words in a text */
#define LN_XF_QP	0x04u	/**< RFC 2045 quoted-printable */
#define LN_XF_BASE64	0x08u	/**< RFC 4648 base64 */
#define LN_XF_DECODERS	(LN_XF_MIME | LN_XF_QP | LN_XF_BASE64)

/**
 * Transform flag for a modifier name ("lower", "mime", "qp", "base64"),
 * compared without case. Returns 0 for an unknown name.
 */
unsigned ln_xf_from_name(const char *name, size_t len);

/**
 * Add the transform named by name/len to *xf. Fails on an unknown name
 * and on a second decoder.
 * @returns 0 on success, -1 on error; *err then names the reason.
 */
int ln_xf_add(uint8_t *xf, const char *name, size_t len, const char **err);

/**
 * Size of the output buffer ln_xf_apply() needs for an input of len
 * bytes, the terminating NUL included. Returns 0 when len is too large
 * to transform; the value is then stored as it was read.
 */
size_t ln_xf_bound(unsigned xf, size_t len);

/**
 * Cheap pre-check: 0 when ln_xf_apply() would certainly return 0, so the
 * caller can skip the output buffer.
 */
int ln_xf_may_change(unsigned xf, const char *in, size_t len);

/**
 * Apply the transforms in xf to in/len.
 * out must hold ln_xf_bound(xf, len) bytes; the result is NUL-terminated.
 * @returns 1 when out holds the transformed value (length in *out_len),
 *          0 when the value is stored unchanged (nothing to decode, or
 *          the input does not decode to valid UTF-8).
 */
int ln_xf_apply(unsigned xf, const char *in, size_t len,
		char *out, size_t cap, size_t *out_len);

#endif /* LIBLOGNORM_TRANSFORM_H_INCLUDED */

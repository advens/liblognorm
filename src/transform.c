/**
 * @file transform.c
 * @brief Value transforms shared by the standard parser and TurboVM.
 *
 * Every decoder writes into a caller buffer of ln_xf_bound() bytes and
 * checks each write against it. A decoded value must be valid UTF-8 with
 * no NUL byte; otherwise the value is stored as it was read.
 *
 * Copyright 2026 by Advens and Jeremie Jourdin.
 *
 * This file is part of liblognorm, released under ASL 2.0.
 */
#include "config.h"
#include <stdint.h>
#include <string.h>
#include <strings.h>

#include "transform.h"

/* RFC 2047 limits an encoded word to 75 characters. Longer words are
 * still decoded up to this size; a longer one is left as it was read. */
#define XF_WORD_MAX 1024

static const struct {
	const char *name;
	unsigned flag;
} xf_names[] = {
	{ "lower",  LN_XF_LOWER },
	{ "mime",   LN_XF_MIME },
	{ "qp",     LN_XF_QP },
	{ "base64", LN_XF_BASE64 },
};

unsigned
ln_xf_from_name(const char *const name, const size_t len)
{
	size_t k;

	for (k = 0; k < sizeof(xf_names) / sizeof(xf_names[0]); k++) {
		if (strlen(xf_names[k].name) == len
		    && strncasecmp(xf_names[k].name, name, len) == 0)
			return xf_names[k].flag;
	}
	return 0;
}

int
ln_xf_add(uint8_t *const xf, const char *const name, const size_t len,
	  const char **const err)
{
	const unsigned f = ln_xf_from_name(name, len);

	if (f == 0) {
		*err = "unknown transform (lower, mime, qp, base64)";
		return -1;
	}
	if ((f & LN_XF_DECODERS) && (*xf & LN_XF_DECODERS) && !(*xf & f)) {
		*err = "only one decoder per field";
		return -1;
	}
	*xf = (uint8_t)(*xf | f);
	return 0;
}

size_t
ln_xf_bound(const unsigned xf, const size_t len)
{
	/* A MIME word in a single-byte charset turns one byte into up to
	 * three UTF-8 bytes; the other transforms never grow the value. */
	const size_t mult = (xf & LN_XF_MIME) ? 3 : 1;

	if (len > (size_t)INT32_MAX / 3)
		return 0;
	return len * mult + 1;
}

/*--- helpers ---------------------------------------------------------------*/

static int
hexval(const unsigned char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

static int
b64val(const unsigned char c)
{
	if (c >= 'A' && c <= 'Z')
		return c - 'A';
	if (c >= 'a' && c <= 'z')
		return c - 'a' + 26;
	if (c >= '0' && c <= '9')
		return c - '0' + 52;
	if (c == '+')
		return 62;
	if (c == '/')
		return 63;
	return -1;
}

static int
is_lws(const unsigned char c)
{
	return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

/* Valid UTF-8, no NUL, no overlong form, no surrogate, at most U+10FFFF. */
static int
utf8_valid(const unsigned char *const s, const size_t n)
{
	size_t i = 0;

	while (i < n) {
		const unsigned char c = s[i];
		size_t need;
		uint32_t cp;

		if (c == 0)
			return 0;
		if (c < 0x80) {
			i++;
			continue;
		}
		if (c >= 0xC2 && c <= 0xDF) {
			need = 1;
			cp = c & 0x1F;
		} else if (c >= 0xE0 && c <= 0xEF) {
			need = 2;
			cp = c & 0x0F;
		} else if (c >= 0xF0 && c <= 0xF4) {
			need = 3;
			cp = c & 0x07;
		} else {
			return 0;
		}
		if (n - i - 1 < need)
			return 0;
		for (size_t k = 1; k <= need; k++) {
			if ((s[i + k] & 0xC0) != 0x80)
				return 0;
			cp = (cp << 6) | (s[i + k] & 0x3F);
		}
		if ((need == 2 && cp < 0x800) || (need == 3 && cp < 0x10000)
		    || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF))
			return 0;
		i += need + 1;
	}
	return 1;
}

static size_t
put_cp(char *const o, const uint32_t cp)
{
	if (cp < 0x80) {
		o[0] = (char)cp;
		return 1;
	}
	if (cp < 0x800) {
		o[0] = (char)(0xC0 | (cp >> 6));
		o[1] = (char)(0x80 | (cp & 0x3F));
		return 2;
	}
	o[0] = (char)(0xE0 | (cp >> 12));
	o[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
	o[2] = (char)(0x80 | (cp & 0x3F));
	return 3;
}

/*--- charsets --------------------------------------------------------------*/

enum xf_cs { CS_UNKNOWN, CS_UTF8, CS_ASCII, CS_LATIN1, CS_LATIN9, CS_CP1252 };

static enum xf_cs
charset_of(const char *const name, size_t len)
{
	static const struct {
		const char *name;
		enum xf_cs cs;
	} names[] = {
		{ "utf-8", CS_UTF8 }, { "utf8", CS_UTF8 },
		{ "us-ascii", CS_ASCII }, { "ascii", CS_ASCII },
		{ "iso-8859-1", CS_LATIN1 }, { "iso8859-1", CS_LATIN1 },
		{ "latin1", CS_LATIN1 },
		{ "iso-8859-15", CS_LATIN9 }, { "iso8859-15", CS_LATIN9 },
		{ "latin9", CS_LATIN9 },
		{ "windows-1252", CS_CP1252 }, { "cp1252", CS_CP1252 },
	};
	const char *const star = memchr(name, '*', len);
	size_t k;

	/* RFC 2231 adds "*language" to the charset. */
	if (star != NULL)
		len = (size_t)(star - name);
	for (k = 0; k < sizeof(names) / sizeof(names[0]); k++) {
		if (strlen(names[k].name) == len
		    && strncasecmp(names[k].name, name, len) == 0)
			return names[k].cs;
	}
	return CS_UNKNOWN;
}

/* windows-1252 0x80..0x9F; 0 keeps the C1 code point (unassigned bytes). */
static const uint16_t cp1252_c1[32] = {
	0x20AC, 0, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021,
	0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0, 0x017D, 0,
	0, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
	0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0, 0x017E, 0x0178,
};

static uint32_t
latin9_cp(const unsigned char b)
{
	switch (b) {
	case 0xA4: return 0x20AC;
	case 0xA6: return 0x0160;
	case 0xA8: return 0x0161;
	case 0xB4: return 0x017D;
	case 0xB8: return 0x017E;
	case 0xBC: return 0x0152;
	case 0xBD: return 0x0153;
	case 0xBE: return 0x0178;
	default:   return b;
	}
}

/* Can these bytes be converted to UTF-8 without a NUL? */
static int
charset_check(const enum xf_cs cs, const unsigned char *const b, const size_t n)
{
	size_t k;

	switch (cs) {
	case CS_UTF8:
		return utf8_valid(b, n);
	case CS_ASCII:
		for (k = 0; k < n; k++) {
			if (b[k] == 0 || b[k] >= 0x80)
				return 0;
		}
		return 1;
	case CS_LATIN1:
	case CS_LATIN9:
	case CS_CP1252:
		return memchr(b, 0, n) == NULL;
	case CS_UNKNOWN:
	default:
		return 0;
	}
}

/* Convert checked bytes; the caller made room for 3 bytes per input byte. */
static size_t
charset_put(const enum xf_cs cs, const unsigned char *const b, const size_t n,
	    char *const out)
{
	size_t o = 0, k;

	if (cs == CS_UTF8 || cs == CS_ASCII) {
		memcpy(out, b, n);
		return n;
	}
	for (k = 0; k < n; k++) {
		uint32_t cp = b[k];

		if (cs == CS_LATIN9)
			cp = latin9_cp(b[k]);
		else if (cs == CS_CP1252 && cp >= 0x80 && cp <= 0x9F
			 && cp1252_c1[cp - 0x80] != 0)
			cp = cp1252_c1[cp - 0x80];
		o += put_cp(out + o, cp);
	}
	return o;
}

/*--- decoders --------------------------------------------------------------*/

/* RFC 2047 "Q": '_' is a space, =XX a byte. Fails on a bare '='. */
static int
q_decode(const char *const in, const size_t n, unsigned char *const out,
	 size_t *const out_len)
{
	size_t i, o = 0;

	for (i = 0; i < n; i++) {
		const unsigned char c = (unsigned char)in[i];

		if (c == '_') {
			out[o++] = ' ';
		} else if (c == '=') {
			int hi, lo;

			if (n - i < 3)
				return -1;
			hi = hexval((unsigned char)in[i + 1]);
			lo = hexval((unsigned char)in[i + 2]);
			if (hi < 0 || lo < 0)
				return -1;
			out[o++] = (unsigned char)(hi << 4 | lo);
			i += 2;
		} else {
			out[o++] = c;
		}
	}
	*out_len = o;
	return 0;
}

/* Base64 with optional padding; with skip_ws, whitespace is ignored.
 * Output is at most 3/4 of the input. */
static int
b64_decode(const char *const in, const size_t n, const int skip_ws,
	   unsigned char *const out, size_t *const out_len)
{
	uint32_t acc = 0;
	size_t i, o = 0;
	int bits = 0, pad = 0;

	for (i = 0; i < n; i++) {
		const unsigned char c = (unsigned char)in[i];
		int v;

		if (skip_ws && is_lws(c))
			continue;
		if (c == '=') {
			pad++;
			continue;
		}
		if (pad)		/* data after padding */
			return -1;
		v = b64val(c);
		if (v < 0)
			return -1;
		acc = (acc << 6) | (uint32_t)v;
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			out[o++] = (unsigned char)(acc >> bits);
		}
	}
	/* A single leftover sextet carries no byte; more than two pads or
	 * nonzero leftover bits mean this was not base64. */
	if (bits >= 6 || pad > 2 || (acc & ((1u << bits) - 1)) != 0)
		return -1;
	*out_len = o;
	return 0;
}

/*
 * Parse an encoded word "=?charset?Q|B?text?=" at in[i]. On success the
 * decoded bytes are in buf, the charset in *cs and the end in *end.
 */
static int
mime_word(const char *const in, const size_t len, const size_t i,
	  unsigned char *const buf, size_t *const blen,
	  enum xf_cs *const cs, size_t *const end)
{
	size_t j = i + 2, cs_b, t_b;
	char enc;

	cs_b = j;
	while (j < len && in[j] != '?' && !is_lws((unsigned char)in[j]))
		j++;
	if (j == cs_b || j - cs_b > 64 || j + 2 >= len || in[j] != '?')
		return -1;
	*cs = charset_of(in + cs_b, j - cs_b);
	enc = in[j + 1];
	if (in[j + 2] != '?')
		return -1;
	t_b = j + 3;
	j = t_b;
	while (j < len && in[j] != '?' && !is_lws((unsigned char)in[j]))
		j++;
	if (j + 1 >= len || in[j] != '?' || in[j + 1] != '=')
		return -1;
	if (j - t_b > XF_WORD_MAX)
		return -1;
	if (enc == 'Q' || enc == 'q') {
		if (q_decode(in + t_b, j - t_b, buf, blen) != 0)
			return -1;
	} else if (enc == 'B' || enc == 'b') {
		if (b64_decode(in + t_b, j - t_b, 0, buf, blen) != 0)
			return -1;
	} else {
		return -1;
	}
	*end = j + 2;
	return 0;
}

static int
all_lws(const char *const s, const size_t n)
{
	size_t k;

	for (k = 0; k < n; k++) {
		if (!is_lws((unsigned char)s[k]))
			return 0;
	}
	return 1;
}

/*
 * RFC 2047 encoded words in a text. Text outside the words is copied as
 * is; whitespace between two adjacent words is dropped. A word that does
 * not parse, or whose charset is unknown or does not convert, is copied
 * as it was read. out holds 3 bytes per input byte.
 */
static int
mime_decode(const char *const in, const size_t len, char *const out,
	    size_t *const out_len)
{
	unsigned char buf[XF_WORD_MAX];
	size_t i = 0, o = 0, plain = 0;
	int any = 0;

	while (i + 1 < len) {
		size_t blen, end;
		enum xf_cs cs;

		if (in[i] != '=' || in[i + 1] != '?'
		    || mime_word(in, len, i, buf, &blen, &cs, &end) != 0
		    || !charset_check(cs, buf, blen)) {
			i++;
			continue;
		}
		if (!(any && plain > 0 && all_lws(in + plain, i - plain))) {
			memcpy(out + o, in + plain, i - plain);
			o += i - plain;
		}
		o += charset_put(cs, buf, blen, out + o);
		any = 1;
		i = plain = end;
	}
	if (!any)
		return 0;
	memcpy(out + o, in + plain, len - plain);
	o += len - plain;
	*out_len = o;
	return 1;
}

/* RFC 2045 quoted-printable, read as UTF-8. "=" at a line end is a soft
 * break; a '=' not followed by two hex digits is kept. */
static int
qp_decode(const char *const in, const size_t len, char *const out,
	  size_t *const out_len)
{
	size_t i, o = 0;
	int any = 0;

	for (i = 0; i < len; i++) {
		const unsigned char c = (unsigned char)in[i];

		if (c == '=' && len - i >= 3 && hexval((unsigned char)in[i + 1]) >= 0
		    && hexval((unsigned char)in[i + 2]) >= 0) {
			out[o++] = (char)(hexval((unsigned char)in[i + 1]) << 4
					  | hexval((unsigned char)in[i + 2]));
			i += 2;
			any = 1;
		} else if (c == '=') {
			size_t k = i + 1;

			while (k < len && (in[k] == ' ' || in[k] == '\t'))
				k++;
			if (k < len && in[k] == '\r' && k + 1 < len && in[k + 1] == '\n')
				k++;
			if (k < len && in[k] == '\n') {
				i = k;
				any = 1;
			} else {
				out[o++] = '=';
			}
		} else {
			out[o++] = (char)c;
		}
	}
	if (!any || !utf8_valid((const unsigned char *)out, o))
		return 0;
	*out_len = o;
	return 1;
}

static int
base64_decode(const char *const in, const size_t len, char *const out,
	      size_t *const out_len)
{
	size_t o;

	if (len == 0
	    || b64_decode(in, len, 1, (unsigned char *)out, &o) != 0
	    || !utf8_valid((const unsigned char *)out, o))
		return 0;
	*out_len = o;
	return 1;
}

int
ln_xf_may_change(const unsigned xf, const char *const in, const size_t len)
{
	if (len == 0)
		return 0;
	if (xf & (LN_XF_LOWER | LN_XF_BASE64))
		return 1;
	if (xf & LN_XF_MIME) {
		const char *p = in;
		const char *const end = in + len;

		while ((p = memchr(p, '=', (size_t)(end - p))) != NULL) {
			if (end - p >= 2 && p[1] == '?')
				return 1;
			p++;
		}
		return 0;
	}
	if (xf & LN_XF_QP)
		return memchr(in, '=', len) != NULL;
	return 0;
}

int
ln_xf_apply(const unsigned xf, const char *const in, const size_t len,
	    char *const out, const size_t cap, size_t *const out_len)
{
	const size_t need = ln_xf_bound(xf, len);
	size_t n = 0, k;
	int changed = 0;

	if (need == 0 || cap < need)
		return 0;
	if (xf & LN_XF_MIME)
		changed = mime_decode(in, len, out, &n);
	else if (xf & LN_XF_QP)
		changed = qp_decode(in, len, out, &n);
	else if (xf & LN_XF_BASE64)
		changed = base64_decode(in, len, out, &n);
	if (xf & LN_XF_LOWER) {
		if (!changed) {
			memcpy(out, in, len);
			n = len;
		}
		for (k = 0; k < n; k++) {
			if (out[k] >= 'A' && out[k] <= 'Z')
				out[k] = (char)(out[k] + 32);
		}
		changed = 1;
	}
	if (!changed)
		return 0;
	out[n] = '\0';
	*out_len = n;
	return 1;
}

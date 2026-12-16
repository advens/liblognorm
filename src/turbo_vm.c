/*
 * turbo_vm.c: Virtual machine for executing TurboVM bytecode
 *
 * Part of the TurboVM bytecode engine for high-performance log parsing.
 *
 * Copyright 2024-2026 by Advens and Jeremie Jourdin.
 * Copyright 2015-2026 by Rainer Gerhards and Adiscon GmbH.
 *
 * This file is part of liblognorm.
 *
 * Released under ASL 2.0.
 */
/* config.h MUST precede the system headers: it defines _GNU_SOURCE, which is what
 * makes glibc's <stdlib.h> declare strtod_l (modern glibc has no <xlocale.h>).
 * FreeBSD/macOS declare strtod_l in <xlocale.h>, included below. */
#include "config.h"
#include "turbo_vm.h"
#include "turbo_vm_opt.h"
#include "turbo_simd.h"
#include "rewrite.h"
#include "transform.h"
/* enum FMT_MODE value FMT_AS_TIMESTAMP_UX_MS; kept in lockstep with parser.c. */
#define FMT_MODE_TIMESTAMP_UX_MS 3
#include <string.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>
#include <time.h>
#include <locale.h>
#include <json.h>
#ifdef FEATURE_XML
#include "parser.h"
#endif
json_object *ln_turbo_field_json(const ln_fast_field_t *f);
#if defined(__has_include)
# if __has_include(<xlocale.h>)
#  include <xlocale.h>
# endif
#endif

/*============================================================================
 * Debug Tracing
 *============================================================================*/

#ifdef LN_VM_TRACE
static bool g_trace_enabled = true;
#define TRACE(...) do { if (g_trace_enabled) fprintf(stderr, __VA_ARGS__); } while(0)
#else
#define TRACE(...) ((void)0)
#endif

/*============================================================================
 * Helper macros
 *============================================================================*/

#define myisdigit(c) ((c) >= '0' && (c) <= '9')

/*============================================================================
 * Opcode Names
 *============================================================================*/

const char *
ln_opcode_name(ln_opcode_t op)
{
	switch (op) {
	case OP_HALT:           return "HALT";
	case OP_MATCH:          return "MATCH";
	case OP_JUMP:           return "JUMP";
	case OP_FORK:           return "FORK";
	case OP_FAIL:           return "FAIL";
	case OP_CALL:           return "CALL";
	case OP_RET:            return "RET";
	case OP_LITERAL:        return "LITERAL";
	case OP_LITERAL_EXT:    return "LITERAL_EXT";
	case OP_LITERAL_CI:     return "LITERAL_CI";
	case OP_CHAR:           return "CHAR";
	case OP_ANY:            return "ANY";
	case OP_CHARSET:        return "CHARSET";
	case OP_FIELD_WORD:     return "FIELD_WORD";
	case OP_FIELD_INT:      return "FIELD_INT";
	case OP_FIELD_UINT:     return "FIELD_UINT";
	case OP_FIELD_FLOAT:    return "FIELD_FLOAT";
	case OP_FIELD_IPV4:     return "FIELD_IPV4";
	case OP_FIELD_IPV6:     return "FIELD_IPV6";
	case OP_FIELD_HEX:      return "FIELD_HEX";
	case OP_FIELD_QUOTED:   return "FIELD_QUOTED";
	case OP_FIELD_CHAR_TO:  return "FIELD_CHAR_TO";
	case OP_FIELD_STR_TO:   return "FIELD_STR_TO";
	case OP_FIELD_REST:     return "FIELD_REST";
	case OP_FIELD_JSON:     return "FIELD_JSON";
	case OP_FIELD_XML:      return "FIELD_XML";
	case OP_BIND:           return "BIND";
	case OP_KEEP_LAST:      return "KEEP_LAST";
	case OP_FIELD_MAC:      return "FIELD_MAC";
	case OP_FIELD_DATE:     return "FIELD_DATE";
	case OP_FIELD_TIME:     return "FIELD_TIME";
	case OP_FIELD_KERNEL_TS: return "FIELD_KERNEL_TS";
	case OP_CISCO_IFACE:    return "CISCO_IFACE";
	case OP_REPEAT:         return "REPEAT";
	case OP_FIELD_REGEX:    return "FIELD_REGEX";
	case OP_FIELD_NAME_VALUE: return "FIELD_NAME_VALUE";
	case OP_FIELD_STRING:   return "FIELD_STRING";
	case OP_SKIP_SPACE:     return "SKIP_SPACE";
	case OP_SKIP_SPACE1:    return "SKIP_SPACE1";
	case OP_SKIP_N:         return "SKIP_N";
	case OP_SKIP_TO:        return "SKIP_TO";
	case OP_SKIP_PAST:      return "SKIP_PAST";
	case OP_SKIP_LINE:      return "SKIP_LINE";
	case OP_TAG:            return "TAG";
	case OP_RULE_ID:        return "RULE_ID";
	case OP_FIELD_XF:       return "FIELD_XF";
	case OP_STATIC_FIELD:   return "STATIC_FIELD";
	case OP_CTX_PUSH:       return "CTX_PUSH";
	case OP_CTX_POP:        return "CTX_POP";
	case OP_CTX_NEST:       return "CTX_NEST";
	case OP_CTX_UNNEST:     return "CTX_UNNEST";
	case OP_ASSERT_CHAR:    return "ASSERT_CHAR";
	case OP_ASSERT_END:     return "ASSERT_END";
	case OP_ASSERT_START:   return "ASSERT_START";
	case OP_SYSLOG_PRI:     return "SYSLOG_PRI";
	case OP_SYSLOG_TS:      return "SYSLOG_TS";
	case OP_CEF_HDR:        return "CEF_HDR";
	case OP_V2_IPTABLES:    return "V2_IPTABLES";
	case OP_CEE_SYSLOG:     return "CEE_SYSLOG";
	case OP_CHECKPOINT_LEA: return "CHECKPOINT_LEA";
	case OP_NOP:            return "NOP";
	case OP_DEBUG:          return "DEBUG";
	case OP_INVALID:        return "INVALID";
	default:                return "UNKNOWN";
	}
}

/**
 * @brief string-to: find the delimiter STRING, standard-parser semantics.
 *
 * Mirrors PARSER_Parse(StringTo) in parser.c exactly:
 *   - the scan starts one byte past the field start, so a delimiter sitting
 *     at offset 0 is skipped and the value is never empty;
 *   - the first occurrence wins and the delimiter itself is not consumed;
 *   - a delimiter shorter than two bytes never matches (the standard parser's
 *     inner loop cannot run for len < 2; replicated here so both engines
 *     agree, see doc/turbo.rst "Known differences").
 *
 * @return 0 and *out_len = value length on success, -1 on no match.
 */
static __attribute__((noinline)) int
parse_string_to(const char *ip, size_t rem, const char *delim, size_t dlen,
				size_t *out_len)
{
	size_t i = 1, last;

	if (dlen < 2 || rem <= dlen) return -1;
	last = rem - dlen;	/* last offset the delimiter can start at */

	/* 16 candidate offsets at a time: keep those where both the first and
	 * the last delimiter byte match, then compare the bytes between. */
#if defined(LN_SIMD_NEON)
	{
		const uint8x16_t f = vdupq_n_u8((uint8_t)delim[0]);
		const uint8x16_t l = vdupq_n_u8((uint8_t)delim[dlen - 1]);

		for (; i + 15 <= last; i += 16) {
			const uint8x16_t m = vandq_u8(
				vceqq_u8(vld1q_u8((const uint8_t *)ip + i), f),
				vceqq_u8(vld1q_u8((const uint8_t *)ip + i + dlen - 1), l));
			uint64_t bits = vget_lane_u64(vreinterpret_u64_u8(
				vshrn_n_u16(vreinterpretq_u16_u8(m), 4)), 0)
				& 0x8888888888888888ULL;

			while (bits != 0) {
				const size_t k = (size_t)__builtin_ctzll(bits) >> 2;

				if (memcmp(ip + i + k + 1, delim + 1, dlen - 2) == 0) {
					*out_len = i + k;
					return 0;
				}
				bits &= bits - 1;
			}
		}
	}
#elif defined(LN_SIMD_SSE42)
	{
		const __m128i f = _mm_set1_epi8(delim[0]);
		const __m128i l = _mm_set1_epi8(delim[dlen - 1]);

		for (; i + 15 <= last; i += 16) {
			unsigned bits = (unsigned)_mm_movemask_epi8(_mm_and_si128(
				_mm_cmpeq_epi8(_mm_loadu_si128(
					(const __m128i *)(const void *)(ip + i)), f),
				_mm_cmpeq_epi8(_mm_loadu_si128(
					(const __m128i *)(const void *)(ip + i + dlen - 1)), l)));

			while (bits != 0) {
				const size_t k = (size_t)__builtin_ctz(bits);

				if (memcmp(ip + i + k + 1, delim + 1, dlen - 2) == 0) {
					*out_len = i + k;
					return 0;
				}
				bits &= bits - 1;
			}
		}
	}
#endif
	for (; i <= last; i++) {
		if (ip[i] == delim[0] && memcmp(ip + i, delim, dlen) == 0) {
			*out_len = i;
			return 0;
		}
	}
	return -1;
}

/*============================================================================
 * Disassembly
 *============================================================================*/

int
ln_instr_disasm(const ln_instr_t *inst, char *buf, size_t len)
{
	const char *name;
	int n;

	if (!inst || !buf || len == 0) return 0;

	name = ln_opcode_name(inst->op);
	n = 0;

	switch (inst->op) {
	case OP_LITERAL:
	case OP_LITERAL_CI:
		n = snprintf(buf, len, "%s \"%.*s\"", name, (int)inst->aux, inst->data.str);
		break;
	case OP_LITERAL_EXT:
		n = snprintf(buf, len, "%s pool+%u/%u", name,
			     (unsigned)inst->data.lit_pool.off,
			     (unsigned)inst->data.lit_pool.len);
		break;
	case OP_CHAR:
		if (isprint((unsigned char)inst->data.str[0])) {
			n = snprintf(buf, len, "%s '%c'", name, inst->data.str[0]);
		} else {
			n = snprintf(buf, len, "%s 0x%02x", name, (unsigned char)inst->data.str[0]);
		}
		break;
	case OP_JUMP:
	case OP_FORK:
	case OP_CALL:
		n = snprintf(buf, len, "%s %+d", name, inst->data.jump.offset);
		break;
	case OP_MATCH:
	case OP_TAG:
	case OP_RULE_ID:
	case OP_FIELD_XF:
	case OP_CTX_PUSH:
	case OP_CTX_NEST:
	case OP_KEEP_LAST:
	case OP_FIELD_WORD:
	case OP_FIELD_STRING:
	case OP_FIELD_INT:
	case OP_FIELD_UINT:
	case OP_FIELD_FLOAT:
	case OP_FIELD_IPV4:
	case OP_FIELD_IPV6:
	case OP_FIELD_HEX:
	case OP_FIELD_QUOTED:
	case OP_FIELD_REST:
	case OP_FIELD_JSON:
	case OP_FIELD_XML:
	case OP_FIELD_MAC:
	case OP_FIELD_DATE:
	case OP_FIELD_TIME:
	case OP_FIELD_KERNEL_TS:
	case OP_CISCO_IFACE:
	case OP_REPEAT:
	case OP_V2_IPTABLES:
	case OP_CEE_SYSLOG:
		n = snprintf(buf, len, "%s \"%s\"", name, inst->data.str);
		break;
	case OP_STATIC_FIELD:
		if (inst->flags & LN_INSTR_F_KV_POOL) {
			n = snprintf(buf, len, "%s pool+%u=pool+%u", name,
						(unsigned)inst->data.kv_pool.key_off,
						(unsigned)inst->data.kv_pool.val_off);
		} else {
			n = snprintf(buf, len, "%s \"%s\"=\"%s\"", name,
						inst->data.kv.key, inst->data.kv.val);
		}
		break;
	case OP_FIELD_STR_TO:
		n = snprintf(buf, len, "%s \"%s\" delim=+%u/%u", name,
					inst->data.str_to.name,
					(unsigned)inst->data.str_to.delim_off, (unsigned)inst->aux);
		break;
	case OP_FIELD_CHAR_TO:
		if (isprint(inst->data.char_to.delim)) {
			n = snprintf(buf, len, "%s \"%s\" delim='%c'", name,
						inst->data.char_to.name, inst->data.char_to.delim);
		} else {
			n = snprintf(buf, len, "%s \"%s\" delim=0x%02x", name,
						inst->data.char_to.name, inst->data.char_to.delim);
		}
		break;
	case OP_CHECKPOINT_LEA:
		if (inst->data.char_to.delim) {
			n = snprintf(buf, len, "%s \"%s\" term='%c'", name,
						inst->data.char_to.name, inst->data.char_to.delim);
		} else {
			n = snprintf(buf, len, "%s \"%s\"", name, inst->data.char_to.name);
		}
		break;
	case OP_FIELD_NAME_VALUE:
		n = snprintf(buf, len, "%s \"%s\" sep=%s ass=%s", name,
					inst->data.char_to.name,
					inst->data.char_to.delim ? (char[]){inst->data.char_to.delim, 0} : "ws",
					inst->data.char_to.ass ? (char[]){inst->data.char_to.ass, 0} : "'='");
		break;
	case OP_SKIP_N:
		n = snprintf(buf, len, "%s %u", name, inst->aux);
		break;
	default:
		n = snprintf(buf, len, "%s", name);
		break;
	}

	return n;
}

void
ln_program_disasm(const ln_program_t *prog, FILE *fp)
{
	char buf[128];
	uint32_t i;

	if (!prog || !fp) return;

	fprintf(fp, "=== Program: %s ===\n", prog->name ? prog->name : "(unnamed)");
	fprintf(fp, "Instructions: %u\n\n", prog->code_len);

	for (i = 0; i < prog->code_len; i++) {
		ln_instr_disasm(&prog->code[i], buf, sizeof(buf));
		fprintf(fp, "[%4u] %s\n", i, buf);
	}
	fprintf(fp, "\n");
}

/*============================================================================
 * VM Lifecycle
 *============================================================================*/

int
ln_vm_init(ln_vm_t *vm, ln_arena_t *arena)
{
	if (!vm || !arena) return LN_VM_ERROR;

	memset(vm, 0, sizeof(*vm));
	vm->arena = arena;

	/* Private C locale for locale-independent number parsing (strtod_l). JSON
	 * numbers always use '.' as the decimal point, but plain strtod() honours
	 * LC_NUMERIC and would read "1.5" as 1.0 under a comma-decimal locale. "C"
	 * needs no locale files, so newlocale only fails on OOM; on failure we fail
	 * init, so the caller drops turbo and uses the locale-independent standard path
	 * rather than ever parsing a number under the wrong locale. Freed by
	 * ln_vm_destroy. */
	vm->c_locale = (void *)newlocale(LC_NUMERIC_MASK, "C", (locale_t)0);
	if (vm->c_locale == NULL) return LN_VM_ERROR;

	return LN_VM_OK;
}

void
ln_vm_destroy(ln_vm_t *vm)
{
	if (!vm) return;
	if (vm->c_locale != NULL) {
		freelocale((locale_t)vm->c_locale);
		vm->c_locale = NULL;
	}
}

void
ln_vm_reset(ln_vm_t *vm)
{
	if (!vm) return;

	vm->prog = NULL;
	vm->input = NULL;
	vm->input_end = NULL;
	vm->pc = 0;
	vm->ip = NULL;
	vm->fork_sp = 0;
	vm->call_sp = 0;
	vm->keep_dropped = 0;
	vm->bind_line0 = vm->bind_seq;
	vm->field_ctx_sp = 0;
	vm->sub_floor = 0;
	vm->result = NULL;
	vm->instr_count = 0;
	vm->backtrack_count = 0;
	vm->matched_rule = NULL;
	vm->error = NULL;
	vm->fail_on_dup = 0;
}


/*============================================================================
 * Date conversion for OP_FIELD_DATE with format="timestamp-unix"[-ms]
 *
 * Self-contained on purpose: the VM does not call into the standard parser and
 * does not build a json_object per message. tests/turbo_test_date.c compares
 * this against the standard parser over every accepted spelling of both
 * formats, so the duplication is held to exact parity by test rather than by
 * hope.
 *==========================================================================*/

typedef struct {
	int year, month, day;
	int hour, minute, second;
	int secfrac, secfrac_digits;
	int off_hour, off_minute;
	char off_mode;
} turbo_date_t;

static inline int
turbo_date_int(const unsigned char **buf, size_t *len)
{
	const unsigned char *p = *buf;
	size_t n = *len;
	int v = 0;

	while (n > 0 && *p >= '0' && *p <= '9') {
		v = v * 10 + (*p - '0');
		++p; --n;
	}
	*buf = p; *len = n;
	return v;
}

/* Days-from-civil; the standard parser clamps the same range and yields 0
 * outside it. */
static int64_t
turbo_date_to_unix(const turbo_date_t *d, int ms)
{
	int64_t y, era, yoe, doy, doe, days, ts;

	if (d->year < 1970 || d->year > 2100)
		return 0;

	y = d->year - (d->month <= 2);
	era = (y >= 0 ? y : y - 399) / 400;
	yoe = y - era * 400;
	doy = (153 * (d->month + (d->month > 2 ? -3 : 9)) + 2) / 5 + d->day - 1;
	doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
	days = era * 146097 + doe - 719468;

	ts = days * 86400 + d->hour * 3600 + d->minute * 60 + d->second;
	if (d->off_mode == '-')
		ts += d->off_hour * 3600 + d->off_minute * 60;
	else
		ts -= d->off_hour * 3600 + d->off_minute * 60;

	if (ms) {
		int frac = d->secfrac;
		int div = 1;

		ts *= 1000;
		if (d->secfrac_digits == 1) frac *= 100;
		else if (d->secfrac_digits == 2) frac *= 10;
		else if (d->secfrac_digits > 3) {
			int i;
			for (i = 0; i < d->secfrac_digits - 3; ++i) div *= 10;
		}
		ts += frac / div;
	}
	return ts;
}

static int
turbo_scan_rfc3164(const unsigned char *p, size_t orglen, size_t *parsed,
		   turbo_date_t *d)
{
	size_t len = orglen;
	int v;

	memset(d, 0, sizeof(*d));
	d->off_mode = '+';
	if (len < 3) return -1;

	switch (*p++) {
	case 'j': case 'J':
		if (*p == 'a' || *p == 'A') { d->month = 1; p++; if(*p!='n'&&*p!='N') return -1; p++; }
		else if (*p == 'u' || *p == 'U') {
			p++;
			if (*p == 'n' || *p == 'N') d->month = 6;
			else if (*p == 'l' || *p == 'L') d->month = 7;
			else return -1;
			p++;
		} else return -1;
		break;
	case 'f': case 'F':
		d->month = 2; if((*p!='e'&&*p!='E')) return -1; p++; if((*p!='b'&&*p!='B')) return -1; p++; break;
	case 'm': case 'M':
		if (*p != 'a' && *p != 'A') return -1;
		p++;
		if (*p == 'r' || *p == 'R') d->month = 3;
		else if (*p == 'y' || *p == 'Y') d->month = 5;
		else return -1;
		p++;
		break;
	case 'a': case 'A':
		if (*p == 'p' || *p == 'P') { d->month = 4; p++; if(*p!='r'&&*p!='R') return -1; p++; }
		else if (*p == 'u' || *p == 'U') { d->month = 8; p++; if(*p!='g'&&*p!='G') return -1; p++; }
		else return -1;
		break;
	case 's': case 'S':
		d->month = 9; if(*p!='e'&&*p!='E') return -1; p++; if(*p!='p'&&*p!='P') return -1; p++; break;
	case 'o': case 'O':
		d->month = 10; if(*p!='c'&&*p!='C') return -1; p++; if(*p!='t'&&*p!='T') return -1; p++; break;
	case 'n': case 'N':
		d->month = 11; if(*p!='o'&&*p!='O') return -1; p++; if(*p!='v'&&*p!='V') return -1; p++; break;
	case 'd': case 'D':
		d->month = 12; if(*p!='e'&&*p!='E') return -1; p++; if(*p!='c'&&*p!='C') return -1; p++; break;
	default: return -1;
	}
	len -= 3;

	if (len == 0 || *p++ != ' ') return -1;
	--len;
	if (len > 0 && *p == ' ') { --len; ++p; }        /* one-digit day */

	d->day = turbo_date_int(&p, &len);
	if (d->day < 1 || d->day > 31) return -1;
	if (len == 0 || *p++ != ' ') return -1;
	--len;

	v = turbo_date_int(&p, &len);
	if (v > 1970 && v < 2100) {                      /* Cisco year variant */
		if (len == 0 || *p++ != ' ') return -1;
		--len;
		v = turbo_date_int(&p, &len);
	}
	d->hour = v;
	if (d->hour < 0 || d->hour > 23) return -1;

	if (len == 0 || *p++ != ':') return -1;
	--len;
	d->minute = turbo_date_int(&p, &len);
	if (d->minute < 0 || d->minute > 59) return -1;

	if (len == 0 || *p++ != ':') return -1;
	--len;
	d->second = turbo_date_int(&p, &len);
	if (d->second < 0 || d->second > 60) return -1;

	if (len > 0 && *p == ':') { ++p; --len; }        /* tolerated extra colon */

	*parsed = orglen - len;
	return 0;
}

static int
turbo_scan_rfc5424(const unsigned char *p, size_t orglen, size_t *parsed,
		   turbo_date_t *d)
{
	size_t len = orglen;

	memset(d, 0, sizeof(*d));
	d->year = turbo_date_int(&p, &len);
	if (len == 0 || *p++ != '-') return -1;
	--len;
	d->month = turbo_date_int(&p, &len);
	if (d->month < 1 || d->month > 12) return -1;
	if (len == 0 || *p++ != '-') return -1;
	--len;
	d->day = turbo_date_int(&p, &len);
	if (d->day < 1 || d->day > 31) return -1;
	if (len == 0 || *p++ != 'T') return -1;
	--len;
	d->hour = turbo_date_int(&p, &len);
	if (d->hour < 0 || d->hour > 23) return -1;
	if (len == 0 || *p++ != ':') return -1;
	--len;
	d->minute = turbo_date_int(&p, &len);
	if (d->minute < 0 || d->minute > 59) return -1;
	if (len == 0 || *p++ != ':') return -1;
	--len;
	d->second = turbo_date_int(&p, &len);
	if (d->second < 0 || d->second > 60) return -1;

	if (len > 0 && *p == '.') {
		const unsigned char *start;
		--len; ++p;
		start = p;
		d->secfrac = turbo_date_int(&p, &len);
		d->secfrac_digits = (int)(p - start);
	}

	if (len == 0) return -1;
	if (*p == 'Z') {
		d->off_mode = '+'; --len; ++p;
	} else if (*p == '+' || *p == '-') {
		d->off_mode = (char)*p;
		--len; ++p;
		d->off_hour = turbo_date_int(&p, &len);
		if (d->off_hour < 0 || d->off_hour > 23) return -1;
		if (len == 0 || *p++ != ':') return -1;
		--len;
		d->off_minute = turbo_date_int(&p, &len);
		if (d->off_minute < 0 || d->off_minute > 59) return -1;
	} else {
		return -1;                                   /* TZ is mandatory */
	}

	*parsed = orglen - len;
	return 0;
}

int
ln_turbo_date2unix(const int kind, const char *const str, const size_t strLen,
	const int ms, size_t *const parsed, int64_t *const ts)
{
	turbo_date_t d;
	int r;

	*parsed = 0;
	r = (kind == 1)
	  ? turbo_scan_rfc5424((const unsigned char *)str, strLen, parsed, &d)
	  : turbo_scan_rfc3164((const unsigned char *)str, strLen, parsed, &d);
	if (r != 0) return -1;
	if (kind != 1) {
		struct tm tm;
		const time_t now = time(NULL);

		gmtime_r(&now, &tm);
		d.year = tm.tm_year + 1900;                  /* RFC3164 carries no year */
	}
	*ts = turbo_date_to_unix(&d, ms);
	return 0;
}

/* Length of the date-rfc3164 (kind 0) or date-rfc5424 (kind 1) at str, by
 * the standard parser's grammar, ranges included. 0 if there is none. */
static size_t
turbo_date_span(const int kind, const char *const str, const size_t strLen)
{
	turbo_date_t d;
	size_t parsed = 0;
	const int r = (kind == 1)
	  ? turbo_scan_rfc5424((const unsigned char *)str, strLen, &parsed, &d)
	  : turbo_scan_rfc3164((const unsigned char *)str, strLen, &parsed, &d);

	return r == 0 ? parsed : 0;
}

/*============================================================================
 * Field Context Stack Operations (for ".." substitution)
 *============================================================================*/

static inline bool
vm_push_field_ctx_ex(ln_vm_t *vm, const char *name, bool is_nested, bool rebound)
{
	ln_field_ctx_t *ctx;
	bool discard;

	if (vm->field_ctx_sp >= LN_VM_MAX_FIELD_CTX) {
		vm->error = "field context stack overflow";
		return false;
	}

	/*
	 * A context named ".." takes the name of the level above it: that is what
	 * ".." means, and it is how the standard parser collapses a single-member
	 * subtree into its parent's name. Pushing the literal instead put ".." (or
	 * nothing) into every field path produced underneath.
	 */
	if (name != NULL && name[0] == '.' && name[1] == '.' && name[2] == '\0') {
		/* Already a full path: the level above carries one. */
		name = (vm->field_ctx_sp > 0)
		     ? vm->field_ctx[vm->field_ctx_sp - 1].name
		     : NULL;
	} else if (name != NULL && name[0] != '\0'
		   && !(name[0] == '.' && name[1] == '\0')
		   && !(name[0] == '-' && name[1] == '\0')
		   && vm->field_ctx_sp > 0) {
		/*
		 * Contexts nest: %log:@outer% containing %mid:@inner% must yield
		 * log.mid.<field>. Only the top of the stack is consulted when a
		 * field name is built, so each context stores the whole path rather
		 * than its own segment; otherwise every level but the innermost was
		 * dropped.
		 */
		const ln_field_ctx_t *parent = &vm->field_ctx[vm->field_ctx_sp - 1];

		if (parent->name != NULL && parent->name[0] != '\0'
		    && !(parent->name[0] == '.' && parent->name[1] == '\0')
		    && !parent->discard) {
			char buf[512];   /* same ceiling as the JSON key scratch */
			size_t nl = strlen(name);

			if ((size_t)parent->name_len + 1 + nl < sizeof(buf)) {
				memcpy(buf, parent->name, parent->name_len);
				buf[parent->name_len] = '.';
				memcpy(buf + parent->name_len + 1, name, nl + 1);
				{
					const char *dup = ln_arena_strndup(vm->arena, buf,
							parent->name_len + 1 + nl);
					if (dup != NULL) name = dup;
				}
			}
		}
	}

	/*
	 * A field named "-" is matched but not stored, and that applies to a whole
	 * subtree, not just a scalar: the standard parser discards the parser's
	 * entire result. Mark the context so nothing emitted below it is kept, and
	 * inherit the mark so an inner context cannot escape it.
	 */
	discard = (name != NULL && name[0] == '-' && name[1] == '\0');
	if (vm->field_ctx_sp > 0 && vm->field_ctx[vm->field_ctx_sp - 1].discard)
		discard = true;
	/*
	 * Walker json_object_object_add_ex(KEY_IS_NEW): a custom type whose
	 * name is already a scalar is skipped whole. Children were being
	 * stored as name.date / name.time and the serializer then replaced
	 * the scalar with a nested object.
	 */
	if (!discard && !rebound && name != NULL && name[0] != '\0'
	    && !(name[0] == '.' && name[1] == '\0')
	    && vm->result != NULL && vm->result->n_fields != 0) {
		size_t nl = strlen(name);
		if (nl <= UINT16_MAX
		    && ln_fast_name_taken(vm->result, name, (uint16_t)nl))
			discard = true;
	}

	ctx = &vm->field_ctx[vm->field_ctx_sp++];
	ctx->name = name;
	ctx->name_len = name ? (uint16_t)strlen(name) : 0;
	ctx->is_nested = is_nested ? 1 : 0;
	ctx->discard = discard ? 1 : 0;
	ctx->n_fields_at_push = vm->result ? vm->result->n_fields : 0;

	TRACE("[CTX] push \"%s\" (sp=%u, nested=%d)\n",
		  name ? name : "(null)", vm->field_ctx_sp, is_nested);

	return true;
}

static inline bool
vm_push_field_ctx(ln_vm_t *vm, const char *name, bool is_nested)
{
	return vm_push_field_ctx_ex(vm, name, is_nested, false);
}

static const char *vm_build_field_name(ln_vm_t *vm, const char *name, uint16_t *out_len);

static inline bool
vm_pop_field_ctx(ln_vm_t *vm)
{
	const ln_field_ctx_t *closed;

	if (vm->field_ctx_sp == 0) {
		vm->error = "field context stack underflow";
		return false;
	}
	closed = &vm->field_ctx[vm->field_ctx_sp - 1];
	vm->field_ctx_sp--;

	/*
	 * A named parser that stored nothing still yields an (empty) object in the
	 * standard parser: a custom type whose members are all "-", or one whose
	 * matching alternative is an empty literal. Emitting nothing here would
	 * make the field absent instead of empty. A context stores its whole
	 * path (vm_push_field_ctx composes it under a named parent), so the
	 * name is used as is; prefixing it again gave f.f.Extensions.
	 */
	if (!closed->discard && closed->name != NULL && closed->name[0] != '\0'
	    && !(closed->name[0] == '.' && closed->name[1] == '\0')
	    && vm->result != NULL
	    && vm->result->n_fields == closed->n_fields_at_push)
		ln_fast_add_rawjson_static(vm->result, closed->name,
					   closed->name_len, "{}", 2);

	TRACE("[CTX] pop (sp=%u)\n", vm->field_ctx_sp);

	return true;
}

static inline const char *
vm_get_context_name(ln_vm_t *vm)
{
	if (vm->field_ctx_sp == 0) return NULL;
	return vm->field_ctx[vm->field_ctx_sp - 1].name;
}

static inline uint16_t
vm_get_context_name_len(ln_vm_t *vm)
{
	if (vm->field_ctx_sp == 0) return 0;
	return vm->field_ctx[vm->field_ctx_sp - 1].name_len;
}

/**
 * @brief Resolve ".." field name to parent context name.
 */
static inline const char * __attribute__((unused))
vm_resolve_field_name(ln_vm_t *vm, const char *name, uint16_t *out_len)
{
	if (name && name[0] == '.' && name[1] == '.' &&
		(name[2] == '\0' || name[2] == '.')) {
		const char *ctx_name = vm_get_context_name(vm);
		if (ctx_name && ctx_name[0]) {
			*out_len = vm_get_context_name_len(vm);
			TRACE("[RESOLVE] \"%s\" -> \"%s\"\n", name, ctx_name);
			return ctx_name;
		}
		TRACE("[RESOLVE] \"%s\" -> NULL (no context)\n", name);
		*out_len = 0;
		return NULL;
	}
	*out_len = (uint16_t)strlen(name);
	return name;
}

/*============================================================================
 * Fork Stack Operations
 *============================================================================*/

static inline bool
vm_push_fork(ln_vm_t *vm, uint32_t alt_pc)
{
	ln_fork_t *f;

	if (vm->fork_sp >= LN_VM_MAX_FORKS) {
		vm->error = "fork stack overflow";
		return false;
	}

	f = &vm->forks[vm->fork_sp++];
	f->pc = alt_pc;
	f->ip = vm->ip;
	f->n_fields = vm->result ? vm->result->n_fields : 0;
	f->n_tags = vm->result ? vm->result->n_tags : 0;
	f->call_sp = vm->call_sp;
	f->field_ctx_sp = vm->field_ctx_sp;

	return true;
}

static inline bool
vm_pop_fork(ln_vm_t *vm)
{
	ln_fork_t *f;

	if (vm->fork_sp == 0)
		return false;

	vm->backtrack_count++;
	f = &vm->forks[--vm->fork_sp];

	vm->pc = f->pc;
	vm->ip = f->ip;
	vm->call_sp = f->call_sp;
	vm->field_ctx_sp = f->field_ctx_sp;

	if (vm->result) {
		vm->result->n_fields = f->n_fields;
		vm->result->n_tags = f->n_tags;
	}

	return true;
}

/* Walker custom types are ordered choice: a successful alternative is
 * committed. Drop forks pushed inside the CALL we just returned from so a
 * later parent failure cannot retry them. */
static inline void
vm_commit_call(ln_vm_t *vm)
{
	while (vm->fork_sp > 0
	       && vm->forks[vm->fork_sp - 1].call_sp > vm->call_sp)
		vm->fork_sp--;
}

/* Lowest field index a last-wins store may overwrite in place. Fields below
 * it were stored before a point the VM can still roll n_fields back to (the
 * latest fork, or the start of the running repeat iteration), and an
 * overwrite would survive that rollback. */
static inline uint32_t
vm_field_floor(const ln_vm_t *vm)
{
	uint32_t floor = vm->sub_floor;

	if (vm->fork_sp > 0 && vm->forks[vm->fork_sp - 1].n_fields > floor)
		floor = vm->forks[vm->fork_sp - 1].n_fields;
	return floor;
}

static int vm_repeat(ln_vm_t *vm, const ln_instr_t *inst);

/*============================================================================
 * Optimized Field Extraction Helpers
 *============================================================================*/

/**
 * @brief Build prefixed field name for nested context.
 *
 * When inside custom type context "foo" and field is "bar",
 * produces "foo.bar". For ".." produces just "foo".
 * Uses arena for allocation.
 */
/* Resolve a field/context name for an instruction: the inline opcode buffer, or
 * the program string pool when the name was too long to inline
 * (LN_INSTR_F_NAME_POOL). inline_buf is the opcode's inline name buffer, which
 * holds a uint32 pool offset in the pooled case. Names in the pool are
 * NUL-terminated, so callers use the returned pointer as a plain C string. */
static inline const char *
turbo_iname(const ln_vm_t *vm, const ln_instr_t *inst, const char *inline_buf)
{
	/* Pooling is the rare case (names that fit inline dominate), so keep the
	 * common path a straight fall-through. */
	if (UNLIKELY(inst->flags & LN_INSTR_F_NAME_POOL)) {
		uint32_t off;
		memcpy(&off, inline_buf, sizeof(off));
		return vm->prog->strpool + off;
	}
	return inline_buf;
}

static inline const char *
vm_build_field_name(ln_vm_t *vm, const char *name, uint16_t *out_len)
{
	const char *ctx_name;
	uint16_t ctx_len;
	size_t name_slen;
	uint16_t name_len;
	bool all_dots;
	uint16_t i;
	uint16_t total_len;
	char *prefixed;

	/* "-" is matched but not stored, and neither is anything under a context
	 * that carries the same name, however deep. */
	if (name != NULL && name[0] == '-' && name[1] == '\0') {
		*out_len = 0;
		return NULL;
	}
	if (vm->field_ctx_sp > 0 && vm->field_ctx[vm->field_ctx_sp - 1].discard) {
		*out_len = 0;
		return NULL;
	}

	/* Handle ".." - resolve to context name only */
	if (name && name[0] == '.' && name[1] == '.' &&
		(name[2] == '\0' || name[2] == '.')) {
		ctx_name = vm_get_context_name(vm);
		/* Skip root context "." */
		if (ctx_name && ctx_name[0] && !(ctx_name[0] == '.' && ctx_name[1] == '\0')) {
			*out_len = vm_get_context_name_len(vm);
			return ctx_name;
		}
		*out_len = 0;
		return NULL;
	}

	/* If no context, use field name as-is */
	if (vm->field_ctx_sp == 0 || !name || !name[0]) {
		if (name) {
			size_t slen = strlen(name);
			if (slen > UINT16_MAX) { *out_len = 0; return NULL; }
			*out_len = (uint16_t)slen;
		} else {
			*out_len = 0;
		}
		return name;
	}

	/* Get context name */
	ctx_name = vm_get_context_name(vm);
	ctx_len = vm_get_context_name_len(vm);

	/* Skip root context "." or empty - don't prefix */
	if (!ctx_name || ctx_len == 0 ||
		(ctx_len == 1 && ctx_name[0] == '.') ||
		(ctx_len == 0 && ctx_name && ctx_name[0] == '\0')) {
		size_t slen = strlen(name);
		if (slen > UINT16_MAX) { *out_len = 0; return NULL; }
		*out_len = (uint16_t)slen;
		return name;
	}

	name_slen = strlen(name);
	if (name_slen > UINT16_MAX) { *out_len = 0; return NULL; }
	name_len = (uint16_t)name_slen;

	/* SAFETY: Skip if context name contains only dots */
	all_dots = true;
	for (i = 0; i < ctx_len; i++) {
		if (ctx_name[i] != '.') { all_dots = false; break; }
	}
	if (all_dots) {
		*out_len = name_len;
		return name;
	}

	/* Guard against uint16_t overflow on total length */
	if ((size_t)ctx_len + 1 + name_len > UINT16_MAX) {
		*out_len = name_len;
		return name;  /* Fallback to unprefixed */
	}
	total_len = ctx_len + 1 + name_len;  /* "ctx.name" */

	/* Allocate from arena */
	prefixed = ln_arena_alloc(vm->arena, total_len + 1);
	if (!prefixed) {
		*out_len = name_len;
		return name;  /* Fallback to unprefixed */
	}

	memcpy(prefixed, ctx_name, ctx_len);
	prefixed[ctx_len] = '.';
	memcpy(prefixed + ctx_len + 1, name, name_len);
	prefixed[total_len] = '\0';

	*out_len = total_len;
	return prefixed;
}

/*
 * CEF writes a delimiter that belongs to a value as "\|" or "\=", and a
 * literal backslash as "\\". A value therefore ends at the first delimiter
 * that is not itself escaped.
 */
static const char *
cef_find_unescaped(const char *const base, const char *s,
				   const char *const end, const char c)
{
	while (s < end) {
		const size_t off = ln_simd_find_char(s, (size_t)(end - s), c);
		const char *hit;
		const char *b;
		size_t nbs = 0;

		if (off >= (size_t)(end - s))
			return NULL;
		hit = s + off;
		b = hit;
		while (b > base && *(b - 1) == '\\') {
			++nbs;
			--b;
		}
		if ((nbs & 1) == 0)
			return hit;
		s = hit + 1;
	}
	return NULL;
}

/*
 * End of a CEF extension value. The walker stops at the first unescaped '='.
 * A space before that '=' is the start of the next key. No space means the
 * '=' sits immediately after the value (an empty next key, including a
 * trailing '=' at EOF) and is not part of the value: "data=abc\\=" stores
 * "abc\" and does not keep the '='.
 */
static void
cef_take_extension_value(const char *val_start, const char *end,
	size_t *val_len, const char **p_out)
{
	const char *next_eq;
	const char *kstart;

	next_eq = cef_find_unescaped(val_start, val_start, end, '=');
	if (next_eq == NULL || next_eq <= val_start) {
		*val_len = (size_t)(end - val_start);
		*p_out = end;
		return;
	}
	kstart = next_eq;
	while (kstart > val_start && *(kstart - 1) != ' ')
		kstart--;
	if (kstart > val_start) {
		/* The walker ends the value at lastword-1: every space but the
		 * last one before the next key stays in the value. */
		*val_len = (size_t)(kstart - val_start);
		if (*val_len > 0 && val_start[*val_len - 1] == ' ')
			(*val_len)--;
		*p_out = kstart;
	} else {
		*val_len = (size_t)(next_eq - val_start);
		*p_out = next_eq + 1;
	}
}

/* Walker cefParseName: an extension name is ASCII alnum, '_' or '.'.
 * A hyphen, quote, or anything else refuses the whole CEF parser. */
static int
cef_name_ok(const char *s, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++) {
		unsigned char c = (unsigned char)s[i];
		if (!((c >= '0' && c <= '9') ||
		      (c >= 'A' && c <= 'Z') ||
		      (c >= 'a' && c <= 'z') ||
		      c == '_' || c == '.'))
			return 0;
	}
	return 1;
}

/* Lengths of the six CEF header names, the rewrite= source keys for the
 * header fields. Same order as the header name arrays of both dispatchers. */
static const uint8_t cef_hdr_lens[6] = { 12, 13, 13, 11, 4, 8 };

/* ASCII lowercase in place. */
static inline void
vm_ascii_lower(char *s, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++) {
		if (s[i] >= 'A' && s[i] <= 'Z')
			s[i] = (char)(s[i] + 32);
	}
}

/* |lower alone: an arena copy from the first uppercase letter on, or val
 * itself when it has none. NULL on arena failure. */
static inline const char *
vm_lower_value(ln_vm_t *vm, const char *val, size_t len)
{
	size_t i = 0;
	char *copy;

	while (i < len && !(val[i] >= 'A' && val[i] <= 'Z'))
		i++;
	if (i == len)
		return val;
	copy = (char *)ln_arena_alloc(vm->arena, len);
	if (copy == NULL)
		return NULL;
	memcpy(copy, val, len);
	vm_ascii_lower(copy + i, len - i);
	return copy;
}

/* The value after the LN_XF_* transforms in xf: a new arena copy, or val
 * itself when there is nothing to change. NULL on arena failure. */
static __attribute__((noinline)) const char *
vm_xf_value(ln_vm_t *vm, unsigned xf, const char *val, size_t len,
	    size_t *out_len)
{
	size_t cap, n;
	char *buf;

	*out_len = len;
	if (xf == LN_XF_LOWER)
		return vm_lower_value(vm, val, len);
	if (xf == 0 || len == 0 || !ln_xf_may_change(xf, val, len))
		return val;
	cap = ln_xf_bound(xf, len);
	if (cap == 0)
		return val;
	buf = (char *)ln_arena_alloc(vm->arena, cap);
	if (buf == NULL)
		return NULL;
	if (!ln_xf_apply(xf, val, len, buf, cap, &n))
		return val;
	*out_len = n;
	return buf;
}

/* "decode" on a field: transform the string the previous parser stored.
 * A parser that stored nothing, or stored a number or an object, leaves
 * the last field alone; so does a value that does not decode. */
static NOINLINE COLD_FUNC void
vm_field_xf(ln_vm_t *vm, const ln_instr_t *inst)
{
	ln_fast_result_t *const r = vm->result;
	ln_fast_field_t *f;
	const char *name, *val, *out;
	uint16_t nlen;
	size_t len, n;
	uint8_t flags;

	if (r == NULL || r->n_fields == 0)
		return;
	f = &r->fields[r->n_fields - 1];
	if (f->type == LN_FTYPE_STRING_INLINE) {
		val = f->v.inl;
		len = strnlen(f->v.inl, LN_FAST_INLINE_SIZE);
	} else if (f->type == LN_FTYPE_STRING
		   && !(f->flags & LN_FFIELD_RAW_JSON)) {
		val = f->v.str.ptr;
		len = f->v.str.len;
	} else {
		return;
	}
	name = vm_build_field_name(vm, turbo_iname(vm, inst, inst->data.str),
				   &nlen);
	if (name == NULL || f->name_len != nlen
	    || memcmp(f->name, name, nlen) != 0)
		return;
	out = vm_xf_value(vm, inst->aux, val, len, &n);
	if (out == NULL || out == val)
		return;
	flags = f->flags;
	ln_fast_store_string(f, f->name, f->name_len, out, (uint32_t)n);
	f->flags = flags;
}

/* Store one value under its rewrite destination: a CEF header field or
 * extension, a name-value pair, or an XML element or attribute. Called
 * only when the lookup hit; a miss stores nothing. first_field is n_fields
 * when the parser started; see ln_fast_set_rewritten_string. The value must
 * outlive the result (input span or arena). */
static int
vm_store_rewritten(ln_vm_t *vm, const struct ln_rw_ent *e,
		   const char *val, size_t val_len, uint32_t first_field)
{
	const char *full_name;
	uint16_t full_len;
	char *name;
	size_t n = val_len;
	const char *v;

	if (e->xf == 0)
		v = val;
	else if (e->xf == LN_XF_LOWER)
		v = vm_lower_value(vm, val, val_len);
	else
		v = vm_xf_value(vm, e->xf, val, val_len, &n);
	if (v == NULL)
		return -1;
	name = ln_arena_strndup(vm->arena, e->dst, e->dlen);
	if (name == NULL)
		return -1;
	if (vm->result == NULL)
		return 0;
	full_name = vm_build_field_name(vm, name, &full_len);
	if (full_name == NULL || full_name[0] == '\0')
		return 0;
	if (ln_fast_set_rewritten_string(vm->result, first_field, full_name, full_len,
					 v, (uint32_t)n) != 0)
		return -1;
	return 0;
}

/*
 * Remove CEF escape characters. A header field escapes only the delimiter and
 * the backslash itself; an extension value additionally spells a newline as
 * "\n", a carriage return as "\r" and a solidus as "\/". Any other escape is
 * not valid CEF and rejects the message, which is what the standard parser
 * does, so an input both engines see must be accepted or refused by both.
 *
 * A value carrying no backslash is the common case and is returned as a span
 * into the input, so nothing is copied. Only an escaped value is rewritten,
 * into the arena, which keeps the per-message allocation count at zero for
 * ordinary input.
 *
 * Returns 0 on success, -1 if the value carries an escape CEF does not define.
 */
static int
cef_unescape(ln_vm_t *vm, const char *const s, const size_t len,
			 const int is_ext, const char **const out,
			 size_t *const out_len)
{
	char *dst;
	size_t si, di = 0;

	if (len == 0 || ln_simd_find_char(s, len, '\\') >= len) {
		*out = s;
		*out_len = len;
		return 0;
	}
	dst = (char *)ln_arena_alloc(vm->arena, len);
	if (dst == NULL) {
		return -1;
	}
	for (si = 0; si < len; ++si) {
		char c = s[si];

		if (c != '\\') {
			dst[di++] = c;
			continue;
		}
		if (si + 1 >= len)
			return -1;
		c = s[++si];
		if (is_ext) {
			switch (c) {
			case '=':  dst[di++] = '=';  break;
			case '\\': dst[di++] = '\\'; break;
			case 'n':  dst[di++] = '\n'; break;
			case 'r':  dst[di++] = '\r'; break;
			case '/':  dst[di++] = '/';  break;
			default:   return -1;
			}
		} else {
			if (c != '\\' && c != '|')
				return -1;
			dst[di++] = c;
		}
	}
	*out = dst;
	*out_len = di;
	return 0;
}

/*
 * name-value-list "unescape": drop the backslash before the value's own quote
 * character or before another backslash, as the walker does. Other sequences
 * are kept verbatim. A value without a backslash is returned in place; an
 * unescaped one is copied into the arena.
 *
 * Returns 0 on success, -1 if the arena is exhausted.
 */
static int
nv_unescape(ln_vm_t *vm, const char *const s, const size_t len,
	    const char quote, const char **const out, size_t *const out_len)
{
	char *dst;
	size_t si, di = 0;

	if (len == 0 || ln_simd_find_char(s, len, '\\') >= len) {
		*out = s;
		*out_len = len;
		return 0;
	}
	dst = (char *)ln_arena_alloc(vm->arena, len);
	if (dst == NULL)
		return -1;
	for (si = 0; si < len; si++) {
		if (s[si] == '\\' && si + 1 < len
		    && (s[si + 1] == '\\' || s[si + 1] == quote))
			si++;
		dst[di++] = s[si];
	}
	*out = dst;
	*out_len = di;
	return 0;
}

/**
 * @brief Add string field using fast result.
 *
 * The name pointer comes from instruction data which is stable
 * for the lifetime of the program. No copying needed.
 */

/*
 * Match a wall-clock time, exactly eight characters, HH:MM:SS.
 *
 * The standard parser accepts a fixed shape and nothing else, so this is a
 * bounded check rather than a scan: hours 00-23 on a 24-hour clock, 00-12 on a
 * 12-hour one, then minutes and seconds below 60. Returns 1 on a match.
 */
static inline int
vm_match_time(const char *p, size_t remaining, int is_12hr)
{
	if (remaining < 8)
		return 0;
	if (is_12hr) {
		if (p[0] == '0') {
			if (p[1] < '0' || p[1] > '9') return 0;
		} else if (p[0] == '1') {
			if (p[1] < '0' || p[1] > '2') return 0;
		} else {
			return 0;
		}
	} else {
		if (p[0] == '0' || p[0] == '1') {
			if (p[1] < '0' || p[1] > '9') return 0;
		} else if (p[0] == '2') {
			if (p[1] < '0' || p[1] > '3') return 0;
		} else {
			return 0;
		}
	}
	if (p[2] != ':') return 0;
	if (p[3] < '0' || p[3] > '5') return 0;
	if (p[4] < '0' || p[4] > '9') return 0;
	if (p[5] != ':') return 0;
	if (p[6] < '0' || p[6] > '5') return 0;
	if (p[7] < '0' || p[7] > '9') return 0;
	return 1;
}

/*
 * Duration is elapsed time, not a clock: hours are 1 or 2 digits and may
 * exceed 23. Minutes and seconds are still 00-59. Consumed length is 7 or 8.
 */
static inline int
vm_match_duration(const char *p, size_t remaining, size_t *out_len)
{
	size_t i;

	if (remaining == 0 || !myisdigit(p[0]))
		return 0;
	i = 1;
	if (i < remaining && myisdigit(p[i]))
		i++;
	if (i >= remaining || p[i] != ':')
		return 0;
	i++;
	if (i + 5 > remaining)
		return 0;
	if (p[i] < '0' || p[i] > '5')
		return 0;
	if (!myisdigit(p[i + 1]))
		return 0;
	if (p[i + 2] != ':')
		return 0;
	if (p[i + 3] < '0' || p[i + 3] > '5')
		return 0;
	if (!myisdigit(p[i + 4]))
		return 0;
	*out_len = i + 5;
	return 1;
}

/* [ + 5..12 digits + . + 6 digits + ]. Matches PARSER_Parse(KernelTimestamp). */
static inline int
parse_kernel_timestamp(const char *c, size_t len, size_t *out_len)
{
	size_t i;
	int j;

	if (len < 14 || c[0] != '[')
		return -1;
	if (!myisdigit(c[1]) || !myisdigit(c[2]) || !myisdigit(c[3])
	    || !myisdigit(c[4]) || !myisdigit(c[5]))
		return -1;
	i = 6;
	for (j = 0; j < 7 && i < len && myisdigit(c[i]); )
		++i, ++j;
	if (i >= len || c[i] != '.')
		return -1;
	++i;
	if (i + 7 > len)
		return -1;
	if (!myisdigit(c[i]) || !myisdigit(c[i + 1]) || !myisdigit(c[i + 2])
	    || !myisdigit(c[i + 3]) || !myisdigit(c[i + 4]) || !myisdigit(c[i + 5])
	    || c[i + 6] != ']')
		return -1;
	*out_len = i + 7;
	return 0;
}

/* a[0..n) == b[0..n) for an inline literal (n <= LN_INSTR_MAX_INLINE).
 * Loads of 8, 4 or 1 bytes that may overlap and never leave either
 * buffer; most literals are a few bytes, where a call to memcmp() costs
 * more than the compare. */
static ALWAYS_INLINE bool
lit_eq(const char *a, const char *b, size_t n)
{
	uint64_t x, y;
	uint32_t u, v;
	size_t i;

	if (n >= 8) {
		for (i = 0; i + 8 < n; i += 8) {
			memcpy(&x, a + i, 8);
			memcpy(&y, b + i, 8);
			if (x != y)
				return false;
		}
		memcpy(&x, a + n - 8, 8);
		memcpy(&y, b + n - 8, 8);
		return x == y;
	}
	if (n >= 4) {
		memcpy(&u, a, 4);
		memcpy(&v, b, 4);
		x = u ^ v;
		memcpy(&u, a + n - 4, 4);
		memcpy(&v, b + n - 4, 4);
		return (x | (u ^ v)) == 0;
	}
	if (n == 0)
		return true;
	return ((a[0] ^ b[0]) | (a[n / 2] ^ b[n / 2]) | (a[n - 1] ^ b[n - 1])) == 0;
}

static inline bool
vm_add_string_field(ln_vm_t *vm, const char *name, const char *val, size_t len)
{
	uint16_t name_len;
	const char *full_name;

	if (!vm->result) return true;

	/* Build prefixed name if inside context */
	full_name = vm_build_field_name(vm, name, &name_len);
	if (!full_name || !full_name[0]) return true;

	if (vm->fail_on_dup && vm->result->n_fields != 0
	    && ln_fast_name_taken(vm->result, full_name, name_len))
		return false;

	/* Direct add - name pointer is stable (from instruction or arena) */
	return ln_fast_add_string_static(vm->result, full_name, name_len, val, len) == 0;
}

/*
 * string field. The scan skips every byte its class does not stop on, 16
 * at a time when the class fits shufti tables, and runs the standard
 * parser's per-byte rules only on the bytes it stops on: the end quote, a
 * backslash, a space outside quotes and a byte matching.permitted refuses.
 */
static inline size_t
str_skip(const char *p, size_t n, const struct ln_str_cls *c)
{
	size_t i = 0;

#if defined(LN_SIMD_NEON)
	if (c->simd) {
		const uint8x16_t lo = vld1q_u8(c->lo);
		const uint8x16_t hi = vld1q_u8(c->hi);
		const uint8x16_t nib = vdupq_n_u8(0x0f);

		while (i + 16 <= n) {
			const uint8x16_t v = vld1q_u8((const uint8_t *)p + i);
			const uint8x16_t go = vtstq_u8(
				vqtbl1q_u8(lo, vandq_u8(v, nib)),
				vqtbl1q_u8(hi, vshrq_n_u8(v, 4)));
			const uint64_t stop = ~vget_lane_u64(vreinterpret_u64_u8(
				vshrn_n_u16(vreinterpretq_u16_u8(go), 4)), 0);

			if (stop != 0)
				return i + ((size_t)__builtin_ctzll(stop) >> 2);
			i += 16;
		}
	}
#elif defined(LN_SIMD_SSE42)
	if (c->simd) {
		const __m128i lo = _mm_loadu_si128((const __m128i *)(const void *)c->lo);
		const __m128i hi = _mm_loadu_si128((const __m128i *)(const void *)c->hi);
		const __m128i nib = _mm_set1_epi8(0x0f);
		const __m128i zero = _mm_setzero_si128();

		while (i + 16 <= n) {
			const __m128i v = _mm_loadu_si128((const __m128i *)(const void *)(p + i));
			const __m128i go = _mm_and_si128(
				_mm_shuffle_epi8(lo, _mm_and_si128(v, nib)),
				_mm_shuffle_epi8(hi, _mm_and_si128(_mm_srli_epi16(v, 4), nib)));
			const unsigned stop = (unsigned)_mm_movemask_epi8(
				_mm_cmpeq_epi8(go, zero));

			if (stop != 0)
				return i + (size_t)__builtin_ctz(stop);
			i += 16;
		}
	}
#endif
	while (i < n && !c->stop[(unsigned char)p[i]])
		i++;
	return i;
}

/* Undo the escapes the scan found, as the standard parser does on its copy:
 * drop each backslash and the first of each doubled end quote. The copy
 * stops at a NUL byte, like the strndup() there. */
static const char *
str_unescape(ln_vm_t *vm, const struct ln_str_spec *sp, const char *v,
	     size_t len, size_t *out_len)
{
	char *const d = (char *)ln_arena_alloc(vm->arena, len + 1);
	size_t j, o = 0;

	if (d == NULL)
		return NULL;
	len = strnlen(v, len);
	for (j = 0; j < len; j++) {
		const char c = v[j];

		if ((sp->esc_double && c == (char)sp->qchar_end && j + 1 < len
		     && v[j + 1] == (char)sp->qchar_end)
		    || (sp->esc_backslash && c == '\\')) {
			if (++j == len)
				break;
		}
		d[o++] = v[j];
	}
	d[o] = '\0';
	*out_len = o;
	return d;
}

/* Offset of the first byte equal to a or b, or n. */
static ALWAYS_INLINE size_t
str_find2(const char *p, size_t n, char a, char b)
{
	size_t i = 0;

#if defined(LN_SIMD_NEON)
	const uint8x16_t av = vdupq_n_u8((uint8_t)a);
	const uint8x16_t bv = vdupq_n_u8((uint8_t)b);

	while (i + 16 <= n) {
		const uint8x16_t v = vld1q_u8((const uint8_t *)p + i);
		const uint8x16_t m = vorrq_u8(vceqq_u8(v, av), vceqq_u8(v, bv));
		const uint64_t bits = vget_lane_u64(vreinterpret_u64_u8(
			vshrn_n_u16(vreinterpretq_u16_u8(m), 4)), 0);

		if (bits != 0)
			return i + ((size_t)__builtin_ctzll(bits) >> 2);
		i += 16;
	}
#elif defined(LN_SIMD_SSE42)
	const __m128i av = _mm_set1_epi8(a);
	const __m128i bv = _mm_set1_epi8(b);

	while (i + 16 <= n) {
		const __m128i v = _mm_loadu_si128((const __m128i *)(const void *)(p + i));
		const unsigned m = (unsigned)_mm_movemask_epi8(_mm_or_si128(
			_mm_cmpeq_epi8(v, av), _mm_cmpeq_epi8(v, bv)));

		if (m != 0)
			return i + (size_t)__builtin_ctz(m);
		i += 16;
	}
#endif
	while (i < n && p[i] != a && p[i] != b)
		i++;
	return i;
}

/* Inline path of OP_FIELD_STRING (see LN_INSTR_F_STR_PLAIN). Returns the
 * bytes consumed and sets *voff and *vlen to the value, or returns 0 when
 * the full rules must decide. */
static ALWAYS_INLINE size_t
str_plain_len(const ln_instr_t *inst, const char *p, size_t n,
	      size_t *voff, size_t *vlen)
{
	const char bs = (inst->flags & LN_INSTR_F_STR_BS) ? '\\' : ' ';
	size_t k;

	if (!(inst->flags & LN_INSTR_F_STR_PLAIN) || n == 0)
		return 0;
	if (!(inst->flags & LN_INSTR_F_STR_NOQUOTE)
	    && p[0] == (char)inst->data.bytes[LN_STR_QBEGIN]) {
		const char qe = (char)inst->data.bytes[LN_STR_QEND];

		k = 1 + (bs == ' ' ? ln_simd_find_char(p + 1, n - 1, qe)
			 : str_find2(p + 1, n - 1, qe, bs));
		if (k >= n || p[k] != qe || (k + 1 < n && p[k + 1] != ' '))
			return 0;
		*voff = 1;
		*vlen = k - 1;
		return k + 1;
	}
	k = bs == ' ' ? ln_simd_find_char(p, n, ' ') : str_find2(p, n, ' ', bs);
	if (k == 0 || (k != n && p[k] != ' '))
		return 0;
	*voff = 0;
	*vlen = k;
	return k;
}

static __attribute__((noinline)) int
vm_field_string(ln_vm_t *vm, const ln_instr_t *inst, const char *p, size_t n,
		size_t *consumed)
{
	const struct ln_str_spec *sp;
	const struct ln_str_cls *cls;
	const char *val;
	size_t i = 0, parsed, vlen;
	int quoted = 0, had_end = 0, had_esc = 0;

	if (UNLIKELY(inst->aux >= vm->prog->n_str_specs))
		return -1;
	sp = &vm->prog->str_specs[inst->aux];
	if (n == 0)
		return -1;
	if (sp->quote_mode == 2 || (sp->quote_mode == 0
				    && (unsigned char)p[0] == sp->qchar_begin)) {
		if ((unsigned char)p[0] != sp->qchar_begin)
			return -1;
		quoted = 1;
		i = 1;
	}
	cls = quoted ? &sp->quoted : &sp->unquoted;
	for (;;) {
		unsigned char c;

		i += str_skip(p + i, n - i, cls);
		if (i >= n)
			break;
		c = (unsigned char)p[i];
		if (quoted && c == sp->qchar_end) {
			if (sp->esc_double && i + 1 < n
			    && (unsigned char)p[i + 1] == sp->qchar_end) {
				had_esc = 1;
				i++;
			} else {
				had_end = 1;
				break;
			}
		}
		if (p[i] == '\\' && i + 1 < n && sp->esc_backslash) {
			had_esc = 1;
			i++;
		}
		if (!quoted && p[i] == ' ')
			break;
		if (!sp->permitted[(unsigned char)p[i]])
			break;
		i++;
	}
	if ((quoted && !had_end) || i == 0)
		return -1;
	if (!sp->lazy) {
		const size_t trm = quoted ? i + 1 : i;

		if (trm != n && p[trm] != ' ')
			return -1;
	}
	parsed = i + (size_t)had_end;
	*consumed = parsed;

	if (sp->dash_is_empty
	    && ((quoted && parsed == 3 && p[0] == '"' && p[1] == '-' && p[2] == '"')
		|| (!quoted && parsed == 1 && p[0] == '-'))) {
		vm_add_string_field(vm, turbo_iname(vm, inst, inst->data.str), p, 0);
		return 0;
	}
	val = quoted ? p + 1 : p;
	vlen = quoted ? parsed - 2 : parsed;
	if (UNLIKELY(had_esc)) {
		val = str_unescape(vm, sp, val, vlen, &vlen);
		if (val == NULL)
			return -1;
	}
	vm_add_string_field(vm, turbo_iname(vm, inst, inst->data.str), val, vlen);
	return 0;
}

/**
 * @brief Add integer field using fast result.
 */
static NOINLINE bool
vm_add_int_field(ln_vm_t *vm, const char *name, int64_t val)
{
	uint16_t name_len;
	const char *full_name;

	if (!vm->result) return true;

	full_name = vm_build_field_name(vm, name, &name_len);
	if (!full_name || !full_name[0]) return true;

	if (vm->fail_on_dup && vm->result->n_fields != 0
	    && ln_fast_name_taken(vm->result, full_name, name_len))
		return false;

	return ln_fast_add_int_static(vm->result, full_name, name_len, val) == 0;
}

/*
 * Full name of a key read from the message (name-value-list, checkpoint-lea,
 * iptables, CEF extensions). Such a key is data: "-", "." and ".." are
 * ordinary keys here, not the field-name directives vm_build_field_name()
 * applies to names from the rulebase. Resolving them as directives let a
 * log line drop a pair ("-") or write a value under the enclosing field's
 * own name (".."), next to the object the parser builds there. The key is
 * always placed under the current context, so it cannot leave it.
 */
static const char *
vm_build_key_name(ln_vm_t *vm, const char *key, uint16_t *out_len)
{
	const char *ctx_name;
	uint16_t ctx_len;
	size_t klen;
	char *full;

	*out_len = 0;
	if (key == NULL)
		return NULL;
	if (vm->field_ctx_sp > 0 && vm->field_ctx[vm->field_ctx_sp - 1].discard)
		return NULL;
	klen = strlen(key);
	ctx_name = vm_get_context_name(vm);
	ctx_len = vm_get_context_name_len(vm);
	if (ctx_name == NULL || ctx_len == 0
	    || (ctx_len == 1 && ctx_name[0] == '.')) {
		if (klen == 0 || klen > UINT16_MAX)
			return NULL;
		*out_len = (uint16_t)klen;
		return key;
	}
	if ((size_t)ctx_len + 1 + klen > UINT16_MAX)
		return NULL;
	full = (char *)ln_arena_alloc(vm->arena, (size_t)ctx_len + 1 + klen + 1);
	if (full == NULL)
		return NULL;
	memcpy(full, ctx_name, ctx_len);
	full[ctx_len] = '.';
	memcpy(full + ctx_len + 1, key, klen + 1);
	*out_len = (uint16_t)(ctx_len + 1 + klen);
	return full;
}

/* Last-wins string value under a key read from the message. CEF extensions
 * use json_object_object_add, which replaces a name already present (HTML
 * in a value can mint a second href=). */
static inline bool
vm_set_key_string(ln_vm_t *vm, const char *key, const char *val, size_t len)
{
	uint16_t name_len;
	const char *full_name;

	if (!vm->result) return true;

	full_name = vm_build_key_name(vm, key, &name_len);
	if (!full_name) return true;

	return ln_fast_set_string_static(vm->result, vm_field_floor(vm),
					 full_name, name_len, val, len) == 0;
}

/* Last-wins null value under a key read from the message. A valueless
 * iptables flag is a key with a null value in the standard parser, not a
 * key with an empty string. */
static inline bool
vm_set_key_null(ln_vm_t *vm, const char *key)
{
	uint16_t name_len;
	const char *full_name;

	if (!vm->result) return true;

	full_name = vm_build_key_name(vm, key, &name_len);
	if (!full_name) return true;

	return ln_fast_set_null_static(vm->result, vm_field_floor(vm),
				       full_name, name_len) == 0;
}

/**
 * @brief Add a raw JSON value (emitted verbatim, without quotes) using fast
 * result. Used for float format="number", where the matched text is already a
 * valid JSON number and is emitted as-is to preserve its serialization.
 */
static inline bool
vm_add_rawjson_field(ln_vm_t *vm, const char *name, const char *val, size_t len)
{
	uint16_t name_len;
	const char *full_name;

	if (!vm->result) return true;

	full_name = vm_build_field_name(vm, name, &name_len);
	if (!full_name || !full_name[0]) return true;

	return ln_fast_add_rawjson_static(vm->result, full_name, name_len, val, len) == 0;
}

/*
 * Checkpoint LEA: name: value; name: value; ...
 *
 * The walker stores a quoted value without the surrounding quotes, and a
 * semicolon or a backslash inside those quotes belongs to the value. Ending
 * the value at the first ';' instead splits a pair, leaves text the rest of
 * the rule cannot match, and the rule fails. Keeping the quotes is a value
 * difference on every field of a message that still matches.
 *
 * Extra colons after the name, a terminator that ends an unquoted value, and
 * trailing spaces on an unquoted value are the same as the walker.
 *
 * Returns 1 on success (at least one pair), -1 on failure.
 */
static int
vm_checkpoint_lea(ln_vm_t *vm, const char *ctx_name, char term)
{
	const char *p = vm->ip;
	const char *end = vm->input_end;
	int n_pairs = 0;
	int pushed = 0;

	if (ctx_name[0]) {
		if (!vm_push_field_ctx(vm, ctx_name, false))
			return -1;
		pushed = 1;
	}

	while (p < end) {
		const char *name_start;
		const char *val_start;
		size_t name_len;
		size_t val_len;
		char *arena_name;
		int odd_bs;

		while (p < end && *p == ' ')
			p++;
		if (p >= end) {
			if (n_pairs == 0)
				goto fail;
			break;
		}
		if (term && *p == term)
			break;

		name_start = p;
		while (p < end && *p != ':')
			p++;
		if (p + 1 >= end || *p != ':')
			goto fail;
		/* The name ends at the first colon; further colons belong to
		 * the separator ("a:: b" is a = b). */
		name_len = (size_t)(p - name_start);
		while (p + 1 < end && p[1] == ':')
			p++;
		p++;

		while (p < end && *p == ' ')
			p++;
		if (p >= end)
			goto fail;

		if (*p == '"') {
			p++;
			val_start = p;
			odd_bs = 0;
			while (p < end && (*p != '"' || (odd_bs & 1))) {
				if (*p == '\\')
					odd_bs++;
				else
					odd_bs = 0;
				p++;
			}
			val_len = (size_t)(p - val_start);
			if (p >= end)
				goto fail;
			p++;
		} else {
			val_start = p;
			while (p < end && *p != ';' && !(term && *p == term))
				p++;
			val_len = (size_t)(p - val_start);
			while (val_len > 0 && val_start[val_len - 1] == ' ')
				val_len--;
		}

		while (p < end && *p == ' ')
			p++;
		if (p >= end || (*p != ';' && !(term && *p == term)))
			goto fail;
		if (*p == ';')
			p++;

		arena_name = ln_arena_strndup(vm->arena, name_start, name_len);
		if (!arena_name)
			goto fail;
		vm_set_key_string(vm, arena_name, val_start, val_len);
		n_pairs++;
	}

	if (n_pairs < 1)
		goto fail;
	if (pushed)
		vm_pop_field_ctx(vm);
	vm->ip = p;
	return 1;

fail:
	if (pushed)
		vm_pop_field_ctx(vm);
	return -1;
}

/*
 * v2-iptables: uppercase names, optional =value, flags as JSON null.
 * Walker parseIPTablesNameValue + PARSER_Parse(v2IPTables): names are A-Z
 * only, values run to isspace, exactly one SP between pairs, the whole
 * remainder must be pairs, at least two pairs, object_add last-wins.
 */
static int
vm_v2_iptables(ln_vm_t *vm, const char *ctx_name)
{
	const char *p = vm->ip;
	const char *end = vm->input_end;
	int n_pairs = 0;
	int pushed = 0;

	if (ctx_name[0]) {
		if (!vm_push_field_ctx(vm, ctx_name, false))
			return -1;
		pushed = 1;
	}

	while (p < end) {
		const char *name_start = p;
		size_t name_len;
		char *arena_name;

		while (p < end && *p >= 'A' && *p <= 'Z')
			p++;
		name_len = (size_t)(p - name_start);
		if (name_len == 0 || (p < end && *p != '=' && *p != ' '))
			goto fail;

		arena_name = ln_arena_strndup(vm->arena, name_start, name_len);
		if (!arena_name)
			goto fail;

		if (p < end && *p == '=') {
			const char *val_start;
			size_t val_len;

			p++;
			val_start = p;
			val_len = ln_simd_find_space(p, (size_t)(end - p));
			p += val_len;
			if (!vm_set_key_string(vm, arena_name, val_start, val_len))
				goto fail;
		} else if (!vm_set_key_null(vm, arena_name)) {
			goto fail;
		}
		n_pairs++;

		if (p < end && *p == ' ')
			p++;
		else if (p < end)
			goto fail;
	}

	if (n_pairs < 2)
		goto fail;
	if (pushed)
		vm_pop_field_ctx(vm);
	vm->ip = p;
	return 1;

fail:
	if (pushed)
		vm_pop_field_ctx(vm);
	return -1;
}

/*============================================================================
 * Inline Parser Implementations
 *============================================================================*/

static inline int
parse_word(const char *buf, size_t len, size_t *out_len)
{
	size_t i = 0;
	while (i < len && buf[i] != ' ')
		i++;
	if (i == 0) return -1;
	*out_len = i;
	return 0;
}

static inline int
parse_number(const char *buf, size_t len, int64_t *value, size_t *out_len)
{
	size_t i = 0;
	uint64_t val = 0;

	/* Walker Number is digits only. No leading '-' or '+'. */
	if (len == 0 || !myisdigit(buf[0])) return -1;

	while (i < len && myisdigit(buf[i])) {
		int digit = buf[i] - '0';
		if (val > (UINT64_MAX - (uint64_t)digit) / 10)
			return -1;
		val = val * 10 + (uint64_t)digit;
		i++;
	}

	if (val > (uint64_t)INT64_MAX)
		return -1;
	*value = (int64_t)val;
	*out_len = i;
	return 0;
}

static inline int
parse_float(const char *buf, size_t len, size_t *out_len)
{
	size_t i = 0;
	int seen_point = 0;
	int digits = 0;

	if (len == 0) return -1;
	if (buf[0] == '-') i++;

	for (; i < len; i++) {
		if (buf[i] == '.') {
			if (seen_point) break;
			seen_point = 1;
		} else if (myisdigit(buf[i])) {
			digits++;
		} else {
			break;
		}
	}

	if (digits == 0) return -1;
	*out_len = i;
	return 0;
}

/* hexnumber, as the standard parser reads it: "0x" (lower case), any
 * number of hex digits, and a whitespace character right after them, which
 * is not consumed. The value wraps like the standard parser's. */
static inline int
parse_hex(const char *buf, size_t len, int64_t *value, size_t *out_len)
{
	size_t i;
	uint64_t val = 0;

	if (len < 2 || buf[0] != '0' || buf[1] != 'x') return -1;

	for (i = 2; i < len && isxdigit((unsigned char)buf[i]); i++) {
		const unsigned char c = (unsigned char)buf[i];

		val = val * 16
		    + (uint64_t)(c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10);
	}
	if (i == 2 || i >= len || !isspace((unsigned char)buf[i])) return -1;
	*value = (int64_t)val;
	*out_len = i;
	return 0;
}

static inline int
check_ipv4_byte(const char *buf, size_t len, size_t *pos)
{
	int val = 0;
	size_t i = *pos;

	if (i >= len || !myisdigit(buf[i])) return -1;

	val = buf[i++] - '0';
	if (i < len && myisdigit(buf[i])) {
		val = val * 10 + buf[i++] - '0';
		if (i < len && myisdigit(buf[i]))
			val = val * 10 + buf[i++] - '0';
	}

	if (val > 255) return -1;
	*pos = i;
	return 0;
}

static inline int
parse_ipv4(const char *buf, size_t len, size_t *out_len)
{
	size_t i = 0;
	if (len < 7) return -1;

	if (check_ipv4_byte(buf, len, &i) != 0) return -1;
	if (i >= len || buf[i++] != '.') return -1;
	if (check_ipv4_byte(buf, len, &i) != 0) return -1;
	if (i >= len || buf[i++] != '.') return -1;
	if (check_ipv4_byte(buf, len, &i) != 0) return -1;
	if (i >= len || buf[i++] != '.') return -1;
	if (check_ipv4_byte(buf, len, &i) != 0) return -1;

	*out_len = i;
	return 0;
}

/*
 * Cisco interface spec: [interface:]ip/port [ (ip2/port2)] [[ ](user)]
 * Interface name is scanned with SIMD charset (colon or whitespace).
 * IPv4 uses the same helper as OP_FIELD_IPV4.
 */
static int
vm_cisco_iface(ln_vm_t *vm, const char *ctx_name)
{
	const char *const end = vm->input_end;
	const char *p = vm->ip;
	int pushed = 0;
	int have_iface = 0;
	const char *iface = NULL;
	size_t iface_len = 0;
	const char *ip;
	size_t ip_len;
	const char *port;
	size_t port_len;
	int64_t dummy;
	const char *ip2 = NULL;
	size_t ip2_len = 0;
	const char *port2 = NULL;
	size_t port2_len = 0;
	int have_ip2 = 0;
	const char *user = NULL;
	size_t user_len = 0;
	int have_user = 0;

	if (p >= end || *p == ':' || isspace((unsigned char)*p))
		return -1;

	if (parse_ipv4(p, (size_t)(end - p), &ip_len) == 0) {
		ip = p;
		p += ip_len;
	} else {
		size_t off = ln_simd_find_char_set(p, (size_t)(end - p),
						   ":\t\n\v\f\r ");
		if (off >= (size_t)(end - p) || p[off] != ':')
			return -1;
		iface = p;
		iface_len = off;
		have_iface = 1;
		p += off + 1;
		if (parse_ipv4(p, (size_t)(end - p), &ip_len) != 0)
			return -1;
		ip = p;
		p += ip_len;
	}

	if (p >= end || *p != '/')
		return -1;
	p++;
	if (parse_number(p, (size_t)(end - p), &dummy, &port_len) != 0)
		return -1;
	port = p;
	p += port_len;

	if ((size_t)(end - p) > 5 && p[0] == ' ' && p[1] == '(') {
		const char *q = p + 2;

		if (parse_ipv4(q, (size_t)(end - q), &ip2_len) == 0) {
			q += ip2_len;
			/* Walker: if (i < strLen || c[iTmp] == '/') skip one. */
			if (p < end || (q < end && *q == '/')) {
				if (q < end)
					q++;
				if (parse_number(q, (size_t)(end - q), &dummy,
						 &port2_len) == 0) {
					port2 = q;
					q += port2_len;
					if (q < end && *q == ')') {
						ip2 = p + 2;
						have_ip2 = 1;
						p = q + 1;
					}
				}
			}
		}
	}

	{
		int with_sp = ((size_t)(end - p) > 3 && p[0] == ' '
			       && p[1] == '(' && !isspace((unsigned char)p[2]));
		int no_sp = ((size_t)(end - p) > 2 && p[0] == '('
			     && !isspace((unsigned char)p[1]));

		if (with_sp || no_sp) {
			const char *u = p + (with_sp ? 2 : 1);
			size_t off = ln_simd_find_char_set(u, (size_t)(end - u),
							   ")\t\n\v\f\r ");

			if (off < (size_t)(end - u) && u[off] == ')') {
				user = u;
				user_len = off;
				have_user = 1;
				p = u + off + 1;
			}
		}
	}

	if (ctx_name[0] && !(ctx_name[0] == '.' && ctx_name[1] == '\0')) {
		if (!vm_push_field_ctx(vm, ctx_name, false))
			return -1;
		pushed = 1;
	}

	if (have_iface)
		vm_add_string_field(vm, "interface", iface, iface_len);
	vm_add_string_field(vm, "ip", ip, ip_len);
	vm_add_string_field(vm, "port", port, port_len);
	if (have_ip2) {
		vm_add_string_field(vm, "ip2", ip2, ip2_len);
		vm_add_string_field(vm, "port2", port2, port2_len);
	}
	if (have_user)
		vm_add_string_field(vm, "user", user, user_len);

	if (pushed)
		vm_pop_field_ctx(vm);
	vm->ip = p;
	return 1;
}

static const uint8_t ipv6_hex[256] = {
	0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
	0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,1,1,1,1,1,1,1,1,1,0,0,0,0,0,0,
	0,1,1,1,1,1,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
	0,1,1,1,1,1,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
	0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
	0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
	0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
	0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
};

/* End of the hex block at i: up to four hex digits. */
static inline size_t
ipv6_block(const char *buf, size_t len, size_t i)
{
	const size_t lim = (len - i < 4) ? len : i + 4;

	while (i < lim && ipv6_hex[(unsigned char)buf[i]])
		i++;
	return i;
}

/* The unrolled block scan is faster on x86-64 with gcc and clang. On
 * AArch64 clang turns its last step into a conditional select, which
 * makes the separator load wait for the digits; the plain loop is
 * faster there. */
#if defined(__x86_64__)
#define IPV6_UNROLLED_BLOCK 1
#else
#define IPV6_UNROLLED_BLOCK 0
#endif

/* RFC 4291 section 2.2 text form, same grammar as the standard ipv6
 * parser: eight blocks of one to four hex digits, or fewer with one
 * "::", with an optional dotted IPv4 tail worth two blocks. A bare hex
 * word ("dead", the "d" of "dsthost") is not an address. */
static int
parse_ipv6_exact(const char *buf, size_t len, size_t *out_len)
{
	const unsigned char *const s = (const unsigned char *)buf;
	size_t i = 0;
	int groups = 0;
	int abbrev = 0;

	if (len < 2)
		return -1;
	if (s[0] == ':') {
		if (s[1] != ':')
			return -1;
		abbrev = 1;
		i = 2;
		if (i == len || !ipv6_hex[s[i]])
			goto chk_ok;
	}

	for (;;) {
		const size_t grp = i;
		unsigned char ch;

		if (IPV6_UNROLLED_BLOCK && len - i >= 6) {
			/* The block, its separator and the byte after it are
			 * in the buffer: no bounds check per byte. */
			if (!ipv6_hex[s[i]])
				return -1;	/* empty block, or ':' left dangling */
			if (!ipv6_hex[s[i + 1]])
				i += 1;
			else if (!ipv6_hex[s[i + 2]])
				i += 2;
			else if (!ipv6_hex[s[i + 3]])
				i += 3;
			else
				i += 4;
			ch = s[i];
			if (ch == ':') {
				if (++groups == 8)
					break;
				if (s[i + 1] == ':') {
					if (abbrev)
						return -1;
					abbrev = 1;
					i += 2;
					if (i == len || !ipv6_hex[s[i]])
						break;
				} else {
					i++;
				}
				continue;
			}
		} else {
			i = ipv6_block(buf, len, i);
			if (i == grp)
				return -1;
			if (i == len) {
				groups++;
				break;
			}
			ch = s[i];
			if (ch == ':') {
				if (++groups == 8)
					break;
				if (i + 1 < len && s[i + 1] == ':') {
					if (abbrev)
						return -1;
					abbrev = 1;
					i += 2;
					if (i == len || !ipv6_hex[s[i]])
						break;
				} else {
					i++;
				}
				continue;
			}
		}
		if (ch == '.') {
			size_t v4;

			if (groups + 2 > (abbrev ? 7 : 8))
				return -1;
			if (parse_ipv4(buf + grp, len - grp, &v4) != 0)
				return -1;
			i = grp + v4;
			groups += 2;
			break;
		}
		if (ipv6_hex[ch])
			return -1;		/* five digits */
		groups++;
		break;
	}

chk_ok:
	if (abbrev ? groups > 7 : groups != 8)
		return -1;
	*out_len = i;
	return 0;
}

/*
 * Common case in at most 32 bytes: the address is followed by another byte
 * within the window, it has no block longer than four digits, no ":::", at
 * most one "::" and fewer than eight blocks. Then the standard parser ends
 * it at the first byte that is not a hex digit or ':' (or at the end of a
 * trailing dotted IPv4 part), and only the "::", the first and the last
 * bytes need checking: fewer than eight blocks need a "::", and a dotted
 * tail without one needs exactly six blocks before it. Anything else goes
 * to the exact scan. The masks hold one bit per byte.
 */
#if defined(LN_SIMD_NEON)
static ALWAYS_INLINE void
v6_classify(const char *buf, size_t len, uint32_t *h, uint32_t *c,
	    uint32_t *d)
{
	static const uint8_t w[16] = { 1, 2, 4, 8, 16, 32, 64, 128,
				       1, 2, 4, 8, 16, 32, 64, 128 };
	const uint8x16_t wt = vld1q_u8(w);
	const uint8x16_t v0 = vld1q_u8((const uint8_t *)buf);
	const uint8x16_t v1 = len >= 32 ? vld1q_u8((const uint8_t *)buf + 16)
					: vdupq_n_u8(0);
#define V6_HEX(v) vorrq_u8( \
		vcltq_u8(vsubq_u8((v), vdupq_n_u8('0')), vdupq_n_u8(10)), \
		vcltq_u8(vsubq_u8(vorrq_u8((v), vdupq_n_u8(0x20)), \
				  vdupq_n_u8('a')), vdupq_n_u8(6)))
	const uint8x16_t h01 = vpaddq_u8(vandq_u8(V6_HEX(v0), wt),
					 vandq_u8(V6_HEX(v1), wt));
	const uint8x16_t c01 = vpaddq_u8(
		vandq_u8(vceqq_u8(v0, vdupq_n_u8(':')), wt),
		vandq_u8(vceqq_u8(v1, vdupq_n_u8(':')), wt));
	const uint8x16_t d01 = vpaddq_u8(
		vandq_u8(vceqq_u8(v0, vdupq_n_u8('.')), wt),
		vandq_u8(vceqq_u8(v1, vdupq_n_u8('.')), wt));
#undef V6_HEX
	const uint8x16_t hc = vpaddq_u8(h01, c01);
	const uint8x16_t dd = vpaddq_u8(d01, d01);
	const uint8x16_t all = vpaddq_u8(hc, dd);
	const uint64_t lo = vgetq_lane_u64(vreinterpretq_u64_u8(all), 0);

	*h = (uint32_t)lo;
	*c = (uint32_t)(lo >> 32);
	*d = (uint32_t)vgetq_lane_u64(vreinterpretq_u64_u8(all), 1);
}
#elif defined(LN_SIMD_SSE42)
static ALWAYS_INLINE uint32_t
v6_mask16(__m128i v, uint32_t *c, uint32_t *d)
{
	const __m128i lc = _mm_or_si128(v, _mm_set1_epi8(0x20));
	const __m128i dg = _mm_sub_epi8(v, _mm_set1_epi8('0'));
	const __m128i al = _mm_sub_epi8(lc, _mm_set1_epi8('a'));
	/* unsigned x < n as min(x, n-1) == x */
	const __m128i hx = _mm_or_si128(
		_mm_cmpeq_epi8(_mm_min_epu8(dg, _mm_set1_epi8(9)), dg),
		_mm_cmpeq_epi8(_mm_min_epu8(al, _mm_set1_epi8(5)), al));

	*c = (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(v, _mm_set1_epi8(':')));
	*d = (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(v, _mm_set1_epi8('.')));
	return (uint32_t)_mm_movemask_epi8(hx);
}

static ALWAYS_INLINE void
v6_classify(const char *buf, size_t len, uint32_t *h, uint32_t *c,
	    uint32_t *d)
{
	uint32_t c1 = 0, d1 = 0, h1 = 0;

	*h = v6_mask16(_mm_loadu_si128((const __m128i *)(const void *)buf), c, d);
	if (len >= 32)
		h1 = v6_mask16(_mm_loadu_si128(
			(const __m128i *)(const void *)(buf + 16)), &c1, &d1);
	*h |= h1 << 16;
	*c |= c1 << 16;
	*d |= d1 << 16;
}
#endif

#if defined(LN_SIMD_NEON) || defined(LN_SIMD_SSE42)
static ALWAYS_INLINE int
ipv6_fast(const char *buf, size_t len, size_t *out_len, int *res)
{
	uint32_t H, C, D, other, CC, span;
	unsigned eb;

	v6_classify(buf, len, &H, &C, &D);
	other = ~(H | C | D);
	if (len < 32)
		other &= 0xFFFFu;		/* second half not loaded */
	if (other == 0)
		return 1;			/* longer than the window */
	eb = (unsigned)__builtin_ctz(other);
	span = (1u << eb) - 1;			/* eb <= 31 */
	H &= span;
	C &= span;
	D &= span;
	if (H & (H >> 1) & (H >> 2) & (H >> 3) & (H >> 4))
		return 1;			/* block of five digits or more */
	if (D) {
		/* Trailing dotted IPv4: the hex blocks end at the last ':'
		 * before the first '.', and the standard parser reads an
		 * IPv4 address from the start of that block. */
		const unsigned fd = (unsigned)__builtin_ctz(D);
		const uint32_t Cp = C & ((1u << fd) - 1);
		uint32_t CCp;
		unsigned begin;
		size_t v4;

		if (Cp == 0) {
			*res = -1;		/* a bare IPv4 address */
			return 0;
		}
		CCp = Cp & (Cp >> 1);
		if ((CCp & (Cp >> 2)) || (CCp & (CCp - 1)))
			return 1;
		if (CCp == 0) {
			/* six blocks and the IPv4 part, or exact scan */
			if (__builtin_popcount(Cp) > 6)
				return 1;
			if (__builtin_popcount(Cp) < 6) {
				*res = -1;
				return 0;
			}
		} else if (__builtin_popcount(Cp) - 1 >= 6) {
			return 1;		/* at most five blocks with "::" */
		}
		if (!(H & 1) && (Cp & 3) != 3) {
			*res = -1;
			return 0;
		}
		begin = 32u - (unsigned)__builtin_clz(Cp);
		if (!((H >> begin) & 1))
			return 1;		/* "::." ends before the dot */
		if (parse_ipv4(buf + begin, len - begin, &v4) != 0) {
			*res = -1;
			return 0;
		}
		*out_len = begin + v4;
		*res = 0;
		return 0;
	}
	CC = C & (C >> 1);
	if ((CC & (C >> 2)) || (CC & (CC - 1)))
		return 1;			/* ":::" or a second "::" */
	if (__builtin_popcount(C) - __builtin_popcount(CC) + 1 >= 8)
		return 1;			/* block limits */
	if (CC == 0) {
		*res = -1;			/* fewer than eight blocks, no "::" */
		return 0;
	}
	/* First byte: a hex digit or "::". */
	if (!(H & 1) && (C & 3) != 3) {
		*res = -1;
		return 0;
	}
	/* No dangling single ':' at the end. */
	if (eb >= 1 && ((C >> (eb - 1)) & 1)
	    && !(eb >= 2 && ((C >> (eb - 2)) & 1))) {
		*res = -1;
		return 0;
	}
	*out_len = eb;
	*res = 0;
	return 0;
}
#else
static ALWAYS_INLINE int
ipv6_fast(const char *buf, size_t len, size_t *out_len, int *res)
{
	(void)buf; (void)len; (void)out_len; (void)res;
	return 1;
}
#endif

static __attribute__((noinline)) int
parse_ipv6(const char *buf, size_t len, size_t *out_len)
{
	int res;

	if (len >= 16 && ipv6_fast(buf, len, out_len, &res) == 0)
		return res;
	return parse_ipv6_exact(buf, len, out_len);
}

static inline int
parse_op_quoted(const char *buf, size_t len, size_t *start,
				size_t *out_len, size_t *consumed, unsigned mode)
{
	/* mode 0: op-quoted, no escape. 2: quoted-string, quotes required.
	 * op-quoted with escape is vm_op_quoted_esc().
	 * Walker quoted strings use only '"' ; a leading "'" is an unquoted
	 * word. */
	const int require_quote = (mode == 2);

	if (len == 0) return -1;
	if (require_quote && len < 2) return -1;

	if (buf[0] != '"') {
		size_t wlen;
		if (require_quote) return -1;
		if (parse_word(buf, len, &wlen) != 0) return -1;
		*start = 0;
		*out_len = wlen;
		*consumed = wlen;
		return 0;
	}

	{
		size_t off = ln_simd_find_char(buf + 1, len - 1, '"');

		if (off >= len - 1)
			return -1;
		*start = 1;
		*out_len = off;
		*consumed = off + 2;
		return 0;
	}
}

/* First '"' or '\\' in p[0..n), or n. */
static inline size_t
find_quote_or_bs(const char *p, size_t n)
{
	size_t i = 0;

#if defined(LN_SIMD_NEON)
	const uint8x16_t q = vdupq_n_u8('"');
	const uint8x16_t b = vdupq_n_u8('\\');

	while (i + 16 <= n) {
		const uint8x16_t v = vld1q_u8((const uint8_t *)p + i);
		const uint8x16_t m = vorrq_u8(vceqq_u8(v, q), vceqq_u8(v, b));
		const uint64_t bits = vget_lane_u64(vreinterpret_u64_u8(
			vshrn_n_u16(vreinterpretq_u16_u8(m), 4)), 0);

		if (bits != 0)
			return i + ((size_t)__builtin_ctzll(bits) >> 2);
		i += 16;
	}
#elif defined(LN_SIMD_SSE42)
	const __m128i q = _mm_set1_epi8('"');
	const __m128i b = _mm_set1_epi8('\\');

	while (i + 16 <= n) {
		const __m128i v = _mm_loadu_si128((const __m128i *)(const void *)(p + i));
		const unsigned m = (unsigned)_mm_movemask_epi8(_mm_or_si128(
			_mm_cmpeq_epi8(v, q), _mm_cmpeq_epi8(v, b)));

		if (m != 0)
			return i + (size_t)__builtin_ctz(m);
		i += 16;
	}
#endif
	while (i < n && p[i] != '"' && p[i] != '\\')
		i++;
	return i;
}

/*
 * op-quoted-string with escape: the value ends at the first '"' after an
 * even run of backslashes, and \\ and \" lose their backslash, as in the
 * standard parser. Without a backslash the value is the input span, found
 * 16 bytes at a time. From the first backslash on, one scalar pass scans
 * and unescapes into a stack buffer while the value fits the result's
 * inline buffer (the store copies it); a longer value is unescaped into
 * the arena. Stores the field; returns the bytes consumed, or 0 when the
 * field does not match.
 */
static __attribute__((noinline)) size_t
vm_op_quoted_esc(ln_vm_t *vm, const char *name, const char *p, size_t n)
{
	char tmp[LN_FAST_INLINE_SIZE];
	size_t i, o, end, j;
	char *d;

	if (n == 0)
		return 0;
	if (p[0] != '"') {
		if (parse_word(p, n, &end) != 0)
			return 0;
		vm_add_string_field(vm, name, p, end);
		return end;
	}
	i = 1 + find_quote_or_bs(p + 1, n - 1);
	if (i >= n)
		return 0;
	if (p[i] == '"') {
		vm_add_string_field(vm, name, p + 1, i - 1);
		return i + 1;
	}
	/* p[i] is the first backslash. */
	o = i - 1;
	if (o < sizeof(tmp)) {
		memcpy(tmp, p + 1, o);
		while (i < n && o < sizeof(tmp) - 1) {
			const char c = p[i];

			if (c == '"') {
				tmp[o] = '\0';
				vm_add_string_field(vm, name, tmp, strnlen(tmp, o));
				return i + 1;
			}
			if (c == '\\' && i + 1 < n
			    && (p[i + 1] == '\\' || p[i + 1] == '"')) {
				tmp[o++] = p[i + 1];
				i += 2;
			} else {
				tmp[o++] = c;
				i++;
			}
		}
		if (i >= n)
			return 0;
	}
	/* Longer value: find the end from i, which is on a token boundary,
	 * then unescape the whole value into the arena. */
	for (;;) {
		size_t k;

		i += find_quote_or_bs(p + i, n - i);
		if (i >= n)
			return 0;
		if (p[i] == '"')
			break;
		for (k = i; k < n && p[k] == '\\'; k++)
			;
		i = (((k - i) & 1) && k < n && p[k] == '"') ? k + 1 : k;
	}
	end = i;
	d = (char *)ln_arena_alloc(vm->arena, end);
	if (d == NULL)
		return 0;
	/* Copy the runs between backslashes whole. */
	for (j = 1, o = 0; j < end; ) {
		const char *bs = memchr(p + j, '\\', end - j);
		const size_t sl = bs != NULL ? (size_t)(bs - (p + j)) : end - j;

		memcpy(d + o, p + j, sl);
		o += sl;
		j += sl;
		if (j >= end)
			break;
		if (p[j + 1] == '\\' || p[j + 1] == '"')
			j++;
		d[o++] = p[j++];
	}
	d[o] = '\0';
	vm_add_string_field(vm, name, d, strnlen(d, o));
	return end + 1;
}

/*
 * name-value-list: length of an unquoted value. As in the walker, the value
 * ends at the first separator (sep, or whitespace when sep is 0) that is not
 * escaped by an odd number of backslashes. The backslashes stay in the value.
 */
static size_t
nv_unquoted_len(const char *const s, const size_t len, const char sep)
{
	size_t i;
	int odd_bs = 0;

	if (sep) {
		const char *const hit = cef_find_unescaped(s, s, s + len, sep);
		return (hit != NULL) ? (size_t)(hit - s) : len;
	}
	for (i = 0; i < len; i++) {
		if (!odd_bs && isspace((unsigned char)s[i]))
			break;
		odd_bs = (s[i] == '\\') ? !odd_bs : 0;
	}
	return i;
}

static inline int
parse_json(const char *buf, size_t len, size_t *out_len)
{
	char open;
	char close;
	int depth = 0;
	bool in_string = false;
	size_t i;

	if (len == 0) return -1;

	open = buf[0];

	if (open == '{') close = '}';
	else if (open == '[') close = ']';
	else return -1;

	for (i = 0; i < len; i++) {
		char c = buf[i];
		if (in_string) {
			if (c == '\\' && i + 1 < len) { i++; }
			else if (c == '"') { in_string = false; }
		} else {
			if (c == '"') { in_string = true; }
			else if (c == open) { depth++; }
			else if (c == close) {
				depth--;
				if (depth == 0) {
					*out_len = i + 1;
					return 0;
				}
			}
		}
	}
	return -1;
}

/*============================================================================
 * SIMD-accelerated JSON flattening
 *============================================================================
 *
 * OP_FIELD_JSON flattens a nested JSON object into the flat result store using
 * dotted keys (e.g. {"alert":{"severity":3}} -> "alert.severity"=3). The
 * dotted keys integrate with the existing flat result-tree key convention
 * (the JSON serializer re-nests them on output) and reuse the same separator
 * the other nested turbo fields use (vm_build_field_name '.').
 *
 * Design: a length-gated hybrid scan that REUSES the VM's existing SIMD
 * primitives (ln_simd_find_char / ln_simd_skip_space, SSE4.2 + NEON + scalar
 * backends) rather than inventing new vector machinery, so OP_FIELD_JSON
 * inherits the dual-arch + scalar fallback contract for free.
 *
 *   - Structural walk (scalar recursive descent): typical log JSON is
 *     structurally DENSE (structural bytes sit only a few bytes apart) so a
 *     16-wide vector structural-set scan loses its per-chunk setup cost against
 *     a tight scalar dispatch on the next byte. A pure-SIMD structural-set scan
 *     measured slower than the scalar walk on representative log corpora, so we
 *     walk structural bytes scalarly.
 *   - String-body leap (length-gated SIMD): the one place long byte runs occur
 *     is inside long string values (URLs, long identifiers). json_scan_string()
 *     uses ln_simd_find_char() to jump to the closing quote, but ONLY when the
 *     remaining span is >= 2 vector widths; short bodies take the scalar path.
 *     This yields the SIMD win where it exists and zero regression where it
 *     doesn't.
 *   - Whitespace is skipped via the vectorized ln_simd_skip_space().
 *
 * Value lifetime (correctness landmine): BOTH the dotted key and any string
 * value are ln_arena_strndup'd into the VM arena before we return. The flat
 * store keeps STATIC (non-owning) pointers; only arena pointers survive for the
 * lifetime of the result. A pointer into the transient input line would dangle.
 * Keys are built in a small stack buffer then arena-duped.
 */

/* LN_JSON_MAX_DEPTH is defined in turbo_result_fast.h so the flattener here and
 * the JSON serializer in turbo_json_impl.c share one ceiling. */
#define LN_JSON_KEYBUF     512          /* dotted-path scratch (stack) */

/*
 * The pruned copy is the input with some ranges cut out. Kept text is not
 * copied byte by byte: out[0..o) is final, and s[mark..) is kept text not
 * copied yet. A cut flushes s[mark..from) and moves mark past the range.
 * vout(p) is where input position p (p >= mark) lands in the output, which
 * lets a cut also take back text already flushed, as when a container turns
 * out to be empty after its members were cut.
 */
struct prune_st {
	char *out;		/* allocated at the first cut */
	size_t o;
	size_t mark;
	ln_vm_t *vm;
	size_t cap;
	int oom;
};

static inline size_t
prune_vout(const struct prune_st *st, size_t p)
{
	return st->o + (p - st->mark);
}

/* Drop output from virtual offset vo on, and input up to position to. */
static void
prune_cut(const char *s, struct prune_st *st, size_t vo, size_t to)
{
	if (st->out == NULL && !st->oom) {
		st->out = (char *)ln_arena_alloc(st->vm->arena, st->cap);
		if (st->out == NULL)
			st->oom = 1;
	}
	if (vo > st->o && st->out != NULL)
		memcpy(st->out + st->o, s + st->mark, vo - st->o);
	st->o = vo;
	st->mark = to;
}

/* Maximum object/array nesting accepted in a JSON field value. Matches json-c's
 * JSON_TOKENER_DEFAULT_DEPTH so a %field:json% value is accepted or rejected at
 * the same nesting as the standard parser. */
#define LN_JSON_INPUT_MAX_DEPTH  32

typedef struct {
	ln_vm_t      *vm;
	const char   *buf;          /* whole JSON span being parsed */
	size_t        len;
	size_t        pos;          /* scalar cursor (offset into buf) */
	char          key[LN_JSON_KEYBUF];  /* current dotted prefix */
	size_t        key_len;      /* bytes used in key[] */
	int           n_emitted;    /* leaves added to the flat store */
	bool          full;         /* hit LN_FAST_MAX_FIELDS: stop adding */
	bool          validate_only;/* when set, the parser only checks that the JSON
	                             * is well-formed and measures its byte span; it
	                             * stores no fields */
	const struct ln_rw_tab *map; /* NULL: store every key under its own name */
	uint32_t      first_field;  /* n_fields when this inlined object started */
	bool          supersedes;   /* last json_rewrite_slot appended over an
	                             * earlier parser's field */
	struct prune_st *prune;     /* validate-only: also cut empty values
	                             * (json skipempty) */
	bool          empty;        /* the value just parsed is empty for
	                             * skipempty */
} ln_json_ctx_t;

/*
 * Stage-1 SIMD skip of insignificant whitespace at ctx->pos. Reuses the VM's
 * vectorized whitespace skip.
 */
static inline void
json_skip_ws(ln_json_ctx_t *c)
{
	if (c->pos < c->len)
		c->pos += ln_simd_skip_space(c->buf + c->pos, c->len - c->pos);
}

/*
 * Scan a JSON string body starting just AFTER the opening quote. One SIMD
 * search stops on the quote or on a backslash; an escape is checked where it
 * stands (one of \" \' \\ \/ \b \f \n \r \t, or \u and four hex digits) and
 * skipped, so an escaped quote never ends the body. On return str/slen
 * describe the raw (still-escaped) body and ctx->pos points just past the
 * closing quote. Returns -1 if unterminated or if an escape is malformed: a
 * captured JSON value is emitted verbatim and must stay valid.
 */
static int
json_scan_string(ln_json_ctx_t *c, const char **str, size_t *slen, char quote)
{
	const char *const b = c->buf;
	const size_t start = c->pos;	/* first byte of body */
	size_t p = start;

	for (;;) {
		p += str_find2(b + p, c->len - p, quote, '\\');
		if (p >= c->len)
			return -1;		/* no closing quote */
		if (b[p] == quote)
			break;
		if (c->len - p < 2)
			return -1;		/* trailing backslash */
		switch (b[p + 1]) {
		case '"': case '\'': case '\\': case '/': case 'b':
		case 'f': case 'n': case 'r': case 't':
			p += 2;
			break;
		case 'u': {
			size_t k;

			if (c->len - p < 6)
				return -1;
			for (k = 2; k < 6; k++)
				if (!((b[p + k] >= '0' && b[p + k] <= '9')
				      || ((b[p + k] | 0x20) >= 'a'
					  && (b[p + k] | 0x20) <= 'f')))
					return -1;
			p += 6;
			break;
		}
		default:
			return -1;		/* unknown escape */
		}
	}
	*str = b + start;
	*slen = p - start;
	c->pos = p + 1;			/* consume closing quote */
	return 0;
}

/*
 * Unescape a raw JSON string body into an arena buffer (the common JSON
 * sequences: \" \\ \/ \n \r \t \b \f and \uXXXX -> UTF-8).
 * If the body has no backslash, we arena-strndup directly (fast path). Returns
 * arena pointer + out length, or NULL on OOM.
 */
static const char *
json_unescape_arena(ln_vm_t *vm, const char *s, size_t n, size_t *out_len)
{
	const char *bs = memchr(s, '\\', n);
	char *dst;
	size_t o = 0;
	size_t i;
	if (bs == NULL) {
		char *dup = ln_arena_strndup(vm->arena, s, n);
		if (dup) *out_len = n;
		return dup;
	}
	/* n is an input-derived length; guard n+1 against size_t wrap: n ==
	 * SIZE_MAX would make ln_arena_alloc see 0 and round it up to a 1-byte
	 * buffer, which the unescape loop below would then overflow. */
	if (n == SIZE_MAX) return NULL;
	dst = ln_arena_alloc(vm->arena, n + 1);
	if (!dst) return NULL;
	for (i = 0; i < n; i++) {
		char ch = s[i];
		if (ch == '\\' && i + 1 < n) {
			char e = s[++i];
			switch (e) {
			case '"':  dst[o++] = '"';  break;
			case '\'': dst[o++] = '\''; break;
			case '\\': dst[o++] = '\\'; break;
			case '/':  dst[o++] = '/';  break;
			case 'n':  dst[o++] = '\n'; break;
			case 'r':  dst[o++] = '\r'; break;
			case 't':  dst[o++] = '\t'; break;
			case 'b':  dst[o++] = '\b'; break;
			case 'f':  dst[o++] = '\f'; break;
			case 'u': {
				/* \uXXXX -> UTF-8 (BMP only; surrogate pairs left as-is). */
				if (i + 4 < n) {
					unsigned cp = 0; int ok = 1, k;
					for (k = 1; k <= 4; k++) {
						char h = s[i + k]; unsigned d;
						if (h >= '0' && h <= '9') d = (unsigned)(h - '0');
						else if (h >= 'a' && h <= 'f') d = (unsigned)(h - 'a' + 10);
						else if (h >= 'A' && h <= 'F') d = (unsigned)(h - 'A' + 10);
						else { ok = 0; break; }
						cp = (cp << 4) | d;
					}
					if (ok) {
						i += 4;
						if (cp < 0x80) {
							dst[o++] = (char)cp;
						} else if (cp < 0x800) {
							dst[o++] = (char)(0xC0 | (cp >> 6));
							dst[o++] = (char)(0x80 | (cp & 0x3F));
						} else {
							dst[o++] = (char)(0xE0 | (cp >> 12));
							dst[o++] = (char)(0x80 | ((cp >> 6) & 0x3F));
							dst[o++] = (char)(0x80 | (cp & 0x3F));
						}
						break;
					}
				}
				/* malformed \u: emit the backslash + 'u' literally; the
				 * hex-ish bytes that follow are emitted as normal chars. */
				dst[o++] = '\\';
				dst[o++] = 'u';
				break;
			}
			default: dst[o++] = e; break;
			}
		} else {
			dst[o++] = ch;
		}
	}
	dst[o] = '\0';
	*out_len = o;
	return dst;
}

/*
 * Resolve the name this leaf is stored under.
 * Returns 1 and fills key/klen when the leaf is kept, 0 when a rewrite
 * table drops it (this does not consume a field slot), -1 on arena failure.
 * With no table the name is the dotted path, as before.
 */
static int
json_take_key(ln_json_ctx_t *c, const char **key, uint16_t *klen, unsigned *xf)
{
	const char *src;
	size_t slen;

	*xf = 0;
	if (c->map != NULL) {
		const struct ln_rw_ent *e = ln_rw_lookup(c->map, c->key, c->key_len);

		if (e == NULL)
			return 0;
		src = e->dst;
		slen = e->dlen;
		*xf = e->xf;
	} else {
		src = c->key;
		slen = c->key_len;
	}
	/* A rewrite replaces an existing name in place, so a full result
	 * can still take the update. The no-map path keeps the old cap. */
	if (c->map == NULL) {
		if (c->full)
			return 0;
		if (c->vm->result->n_fields >= LN_FAST_MAX_FIELDS) {
			c->full = true;
			c->vm->result->flags |= LN_FRESULT_TRUNCATED;
			return 0;
		}
	}
	if (slen > UINT16_MAX)
		return 0;
	*key = ln_arena_strndup(c->vm->arena, src, slen);
	if (*key == NULL)
		return -1;
	*klen = (uint16_t)slen;
	return 1;
}

/* The rule matched: a value marked LN_FFIELD_SUPERSEDES replaces the
 * latest earlier field of the same name, as the walker's
 * json_object_object_add() would have. The earlier field is removed, not
 * just unnamed: callers walk the fields by index (mmnormalize builds $! that
 * way) and would see an unnamed entry. The VM is done here, so no fork
 * snapshot refers to field indices any more. */
static void
vm_resolve_supersedes(ln_fast_result_t *r)
{
	int k, j;

	for (k = 0; k < (int)r->n_fields; k++) {
		ln_fast_field_t *f = &r->fields[k];

		if (!(f->flags & LN_FFIELD_SUPERSEDES))
			continue;
		f->flags &= (uint8_t)~LN_FFIELD_SUPERSEDES;
		for (j = k - 1; j >= 0; j--) {
			const ln_fast_field_t *old = &r->fields[j];

			if (old->name == NULL || old->name_len != f->name_len
			    || memcmp(old->name, f->name, f->name_len) != 0)
				continue;
			memmove(&r->fields[j], &r->fields[j + 1],
				(size_t)(r->n_fields - j - 1) * sizeof(r->fields[0]));
			r->n_fields--;
			k--;	/* the superseding field moved down by one */
			break;
		}
	}
	r->flags &= (uint8_t)~LN_FRESULT_SUPERSEDE;
}

/*
 * A rule that binds a name twice keeps the last binding, as the walker does.
 * OP_BIND stamps the fields each binding of such a name stores, and
 * OP_KEEP_LAST, before the rule's OP_MATCH (or the type body's OP_RET),
 * drops the fields of every binding of the name but the last. A field
 * belongs to the name when it is the name or nested under it ("a" for
 * "%a:word%", "a.v" for "%a:@t%"), after `prefix` bytes of context.
 */
static inline bool
vm_field_of(const ln_fast_field_t *f, const char *name, uint16_t nl, uint16_t prefix)
{
	const uint32_t end = (uint32_t)prefix + nl;

	return f->name_len >= end && f->name[prefix] == name[0]
	    && (f->name_len == end || f->name[end] == '.')
	    && memcmp(f->name + prefix, name, nl) == 0;
}

static NOINLINE COLD_FUNC void
vm_keep_last(ln_vm_t *vm, const ln_instr_t *inst)
{
	ln_fast_result_t *const r = vm->result;
	const char *name;
	uint32_t from = 0, last_bind = 0;
	uint16_t prefix = 0;
	const uint16_t nl = inst->aux;
	int k, seen = 0;

	if (r == NULL || nl == 0)
		return;
	name = turbo_iname(vm, inst, inst->data.str);
	if (inst->flags & LN_INSTR_F_IN_BODY) {
		/* the body's own fields, named under the context it runs in */
		if (vm->call_sp > 0)
			from = vm->call_nfields[vm->call_sp - 1];
		if (vm->field_ctx_sp > 0) {
			const ln_field_ctx_t *const c = &vm->field_ctx[vm->field_ctx_sp - 1];
			if (c->name_len != 0)
				prefix = (uint16_t)(c->name_len + 1);
		}
	}
	/* From the end: the first field of the name found belongs to the last
	 * binding; a field of the name from another binding is dropped. */
	if (inst->flags & LN_INSTR_F_EXACT) {
		const uint32_t end = (uint32_t)prefix + nl;

		for (k = (int)r->n_fields - 1; k >= (int)from; k--) {
			ln_fast_field_t *const f = &r->fields[k];

			if (f->name_len != end || f->bind <= vm->bind_line0
			    || memcmp(f->name + prefix, name, nl) != 0)
				continue;
			if (!seen) {
				seen = 1;
				last_bind = f->bind;
			} else if (f->bind != last_bind) {
				f->flags |= LN_FFIELD_DROPPED;
				vm->keep_dropped = 1;
			}
		}
	} else for (k = (int)r->n_fields - 1; k >= (int)from; k--) {
		ln_fast_field_t *const f = &r->fields[k];

		if (f->bind <= vm->bind_line0 || !vm_field_of(f, name, nl, prefix))
			continue;
		if (!seen) {
			seen = 1;
			last_bind = f->bind;
		} else if (f->bind != last_bind) {
			f->flags |= LN_FFIELD_DROPPED;
			vm->keep_dropped = 1;
		}
	}
	if ((inst->flags & LN_INSTR_F_COMPACT) && vm->keep_dropped) {
		uint32_t w = from, i;

		vm->keep_dropped = 0;
		for (i = from; i < r->n_fields; i++) {
			if (r->fields[i].flags & LN_FFIELD_DROPPED)
				continue;
			if (w != i)
				r->fields[w] = r->fields[i];
			w++;
		}
		r->n_fields = (uint8_t)w;
	}
}

/* OP_BIND. Without flags a binding starts; with LN_INSTR_F_BIND_END it
 * ended: stamp what it stored. A backtrack never resumes between the two
 * without running the start again, so the start is current. With
 * LN_INSTR_F_BODY_START a type body starts and its OP_KEEP_LAST will
 * look at the fields stored from here on. */
static NOINLINE COLD_FUNC void
vm_bind(ln_vm_t *vm, const ln_instr_t *inst)
{
	ln_fast_result_t *const r = vm->result;
	uint32_t k;

	if (r == NULL)
		return;
	if (inst->flags & LN_INSTR_F_BODY_START) {
		if (vm->call_sp > 0)
			vm->call_nfields[vm->call_sp - 1] = r->n_fields;
		return;
	}
	if (!(inst->flags & LN_INSTR_F_BIND_END)) {
		vm->bind_start[vm->call_sp] = r->n_fields;
		return;
	}
	if (++vm->bind_seq == 0)
		vm->bind_seq = 1;
	for (k = vm->bind_start[vm->call_sp]; k < r->n_fields; k++)
		r->fields[k].bind = vm->bind_seq;
}

/* Last write wins, matching json_object_object_add on the walker.
 * Called only when a rewrite table is active. The no-map path appends
 * and does not scan. A slot this object stored is reused. A name an earlier
 * parser of the rule stored gets a new slot marked LN_FFIELD_SUPERSEDES
 * instead (see json_rewrite_mark): overwriting the earlier field in place
 * would survive a backtrack, which only rolls n_fields back. */
static ln_fast_field_t *
json_rewrite_slot(ln_json_ctx_t *c, const char *name, uint16_t nlen)
{
	ln_fast_result_t *r = c->vm->result;
	int i;

	c->supersedes = false;
	for (i = (int)r->n_fields - 1; i >= 0; i--) {
		ln_fast_field_t *f = &r->fields[i];

		if (f->name_len != nlen || f->name == NULL)
			continue;
		if (memcmp(f->name, name, nlen) != 0)
			continue;
		if ((uint32_t)i >= c->first_field) {
			/* a store resets the flags: keep the mark of a slot that
			 * already supersedes an earlier parser's field */
			c->supersedes = (f->flags & LN_FFIELD_SUPERSEDES) != 0;
			return f;
		}
		c->supersedes = true;
		break;
	}
	if (r->n_fields >= LN_FAST_MAX_FIELDS) {
		c->full = true;
		r->flags |= LN_FRESULT_TRUNCATED;
		return NULL;
	}
	return &r->fields[r->n_fields++];
}

/* Call after the value is stored in the slot json_rewrite_slot returned. */
static void
json_rewrite_mark(ln_json_ctx_t *c, ln_fast_field_t *f)
{
	if (!c->supersedes)
		return;
	f->flags |= LN_FFIELD_SUPERSEDES;
	c->vm->result->flags |= LN_FRESULT_SUPERSEDE;
}

/* Emit a leaf into the flat store. key[]/key_len is the dotted path. */
static void
json_emit_string(ln_json_ctx_t *c, const char *raw, size_t raw_len)
{
	size_t vlen;
	const char *key;
	const char *val;
	uint16_t klen;
	unsigned xf;
	int took;

	if (c->validate_only) return;
	if (c->vm->result == NULL) return;
	took = json_take_key(c, &key, &klen, &xf);
	if (took <= 0) return;
	if (xf == 0 && raw_len < LN_FAST_INLINE_SIZE
	    && memchr(raw, '\\', raw_len) == NULL) {
		/* The store copies a short value into the field, so the input
		 * span needs no arena copy first. A longer value keeps one: the
		 * field points at it, and the buffer may not outlive the call
		 * (XML is parsed from a rendered string). */
		val = raw;
		vlen = raw_len;
	} else {
		val = json_unescape_arena(c->vm, raw, raw_len, &vlen);
		if (!val) return;
		if (xf == LN_XF_LOWER)
			vm_ascii_lower((char *)val, vlen);	/* val is an arena copy */
		else if (xf != 0
			 && (val = vm_xf_value(c->vm, xf, val, vlen, &vlen)) == NULL)
			return;
	}
	if (c->map != NULL) {
		ln_fast_field_t *f = json_rewrite_slot(c, key, klen);

		if (f == NULL) return;
		ln_fast_store_string(f, key, klen, val, (uint32_t)vlen);
		json_rewrite_mark(c, f);
		c->n_emitted++;
		return;
	}
	if (ln_fast_add_string_static(c->vm->result, key, klen,
				      val, (uint32_t)vlen) == 0)
		c->n_emitted++;
}

/*
 * Emit a nested array verbatim, tagged LN_FFIELD_RAW_JSON.
 *
 * Flattening an array to .0/.1/... keys loses the fact that it was an array:
 * both the JSON serializer and any consumer of the fast result can only rebuild
 * an object with numeric keys, and "0" is indistinguishable from a genuine
 * object key. Keeping the array as a raw JSON span is what %field:json% already
 * does for a whole object, so consumers that handle RAW_JSON need no change.
 */
static int
json_emit_rawjson(ln_json_ctx_t *c, const char *raw, size_t raw_len)
{
	const char *key;
	const char *val;
	uint16_t klen;
	unsigned xf;
	int took;

	if (c->validate_only) return 0;
	if (c->vm->result == NULL) return 0;
	took = json_take_key(c, &key, &klen, &xf);
	(void)xf;
	if (took == 0) return 0;          /* unmapped, or the field cap */
	if (took < 0) return -1;
	val = ln_arena_strndup(c->vm->arena, raw, raw_len);
	if (!val) return -1;   /* arena exhausted: caller flattens instead */
	if (c->map != NULL) {
		ln_fast_field_t *f = json_rewrite_slot(c, key, klen);

		if (f == NULL) return -1;
		ln_fast_store_string(f, key, klen, val, (uint32_t)raw_len);
		f->flags |= LN_FFIELD_RAW_JSON;
		json_rewrite_mark(c, f);
		c->n_emitted++;
		return 0;
	}
	if (ln_fast_add_rawjson_static(c->vm->result, key, klen,
				       val, (uint32_t)raw_len) != 0)
		return -1;
	c->n_emitted++;
	return 0;
}

static void
json_emit_int(ln_json_ctx_t *c, int64_t v)
{
	const char *key;
	uint16_t klen;
	unsigned xf;
	int took;

	if (c->validate_only) return;
	if (c->vm->result == NULL) return;
	took = json_take_key(c, &key, &klen, &xf);
	(void)xf;
	if (took <= 0) return;
	if (c->map != NULL) {
		ln_fast_field_t *f = json_rewrite_slot(c, key, klen);

		if (f == NULL) return;
		f->name = key;
		f->name_len = klen;
		f->type = LN_FTYPE_INT;
		f->flags = LN_FFIELD_STATIC_NAME | ln_ffield_detect_nested(key, klen);
		f->v.i = v;
		json_rewrite_mark(c, f);
		c->n_emitted++;
		return;
	}
	if (ln_fast_add_int_static(c->vm->result, key, klen, v) == 0)
		c->n_emitted++;
}

static void
json_emit_double(ln_json_ctx_t *c, double v)
{
	const char *key;
	uint16_t klen;
	unsigned xf;
	int took;

	if (c->validate_only) return;
	if (c->vm->result == NULL) return;
	took = json_take_key(c, &key, &klen, &xf);
	(void)xf;
	if (took <= 0) return;
	if (c->map != NULL) {
		ln_fast_field_t *f = json_rewrite_slot(c, key, klen);

		if (f == NULL) return;
		f->name = key;
		f->name_len = klen;
		f->type = LN_FTYPE_DOUBLE;
		f->flags = LN_FFIELD_STATIC_NAME | ln_ffield_detect_nested(key, klen);
		f->v.d = v;
		json_rewrite_mark(c, f);
		c->n_emitted++;
		return;
	}
	if (ln_fast_add_double_static(c->vm->result, key, klen, v) == 0)
		c->n_emitted++;
}

/*
 * Emit s[0..len) (an already grammar-validated JSON number span) as a double.
 * The common case fits the stack buffer; a pathologically long number is copied
 * in full via the VM arena, because truncating to the stack buffer could cut a
 * trailing 'eNN' exponent and silently corrupt the magnitude. Parsing goes
 * through the VM's private C locale (strtod_l), so the decimal point is always
 * '.' regardless of the process LC_NUMERIC, matching the locale-independent standard
 * path; out-of-range values saturate to +/-HUGE_VAL per C, acceptable here. The
 * locale is guaranteed valid here: ln_vm_init fails if it cannot be created, so
 * the turbo context is never built and the standard path is used instead.
 */
static void
json_emit_double_span(ln_json_ctx_t *c, const char *s, size_t len)
{
	char stackbuf[64];
	const char *num;

	/*
	 * libfastjson keeps the source spelling of a number: 1.50 stays 1.50,
	 * 100.0 stays 100.0, 1e3 stays 1e3. Storing the span verbatim is
	 * therefore what matches the standard parser byte for byte, and it
	 * skips strtod entirely. The parse below is only the fallback for a
	 * span the arena could not take.
	 */
	if (json_emit_rawjson(c, s, len) == 0)
		return;

	if (len < sizeof(stackbuf)) {
		memcpy(stackbuf, s, len);
		stackbuf[len] = '\0';
		num = stackbuf;
	} else {
		num = ln_arena_strndup(c->vm->arena, s, len);
		if (num == NULL) return;   /* OOM: drop this field, keep the line */
	}
	json_emit_double(c, strtod_l(num, NULL, (locale_t)c->vm->c_locale));
}

static void
json_emit_bool(ln_json_ctx_t *c, bool v)
{
	const char *key;
	uint16_t klen;
	unsigned xf;
	int took;

	if (c->validate_only) return;
	if (c->vm->result == NULL) return;
	took = json_take_key(c, &key, &klen, &xf);
	(void)xf;
	if (took <= 0) return;
	if (c->map != NULL) {
		ln_fast_field_t *f = json_rewrite_slot(c, key, klen);

		if (f == NULL) return;
		f->name = key;
		f->name_len = klen;
		f->type = LN_FTYPE_BOOL;
		f->flags = LN_FFIELD_STATIC_NAME | ln_ffield_detect_nested(key, klen);
		f->v.b = v ? 1 : 0;
		json_rewrite_mark(c, f);
		c->n_emitted++;
		return;
	}
	if (ln_fast_add_bool_static(c->vm->result, key, klen, v) == 0)
		c->n_emitted++;
}

/* A null member is part of the document; dropping it would make the field
 * absent, which is not what the standard parser produces. */
static void
json_emit_null(ln_json_ctx_t *c)
{
	const char *key;
	uint16_t klen;
	unsigned xf;
	int took;

	if (c->validate_only) return;
	if (c->vm->result == NULL) return;
	took = json_take_key(c, &key, &klen, &xf);
	(void)xf;
	if (took <= 0) return;
	if (c->map != NULL) {
		ln_fast_field_t *f = json_rewrite_slot(c, key, klen);

		if (f == NULL) return;
		f->name = key;
		f->name_len = klen;
		f->type = LN_FTYPE_NULL;
		f->flags = LN_FFIELD_STATIC_NAME | ln_ffield_detect_nested(key, klen);
		f->v.i = 0;
		json_rewrite_mark(c, f);
		c->n_emitted++;
		return;
	}
	if (ln_fast_add_null_static(c->vm->result, key, klen) == 0)
		c->n_emitted++;
}

static int json_parse_value(ln_json_ctx_t *c, int depth);

/*
 * Parse a JSON number at ctx->pos with a strict JSON-grammar validator:
 *   optional leading '-', required integer digits, optional '.'+frac digits,
 *   optional 'e'/'E' (+/-) exp digits. Returns -1 on any invalid form
 *   (lone '-'/'.', '+'-prefix, multiple '.'/'e', sign mid-number, ...) WITHOUT
 *   advancing the cursor, so the caller backtracks the whole line instead of
 *   mis-consuming garbage. On success advances pos by exactly the validated
 *   length. Decides int vs double by presence of '.', 'e' or 'E'.
 */
static int
json_parse_number(ln_json_ctx_t *c)
{
	const char *s = c->buf + c->pos;
	size_t rem = c->len - c->pos;
	size_t i = 0;
	bool is_double = false;

	if (i < rem && s[i] == '-') i++;        /* JSON allows leading '-' only */

	{
		size_t int_start = i;
		while (i < rem && s[i] >= '0' && s[i] <= '9') i++;
		if (i == int_start) return -1;      /* integer digits required */
	}

	if (i < rem && s[i] == '.') {
		size_t frac_start;
		is_double = true; i++;
		frac_start = i;
		while (i < rem && s[i] >= '0' && s[i] <= '9') i++;
		if (i == frac_start) return -1;     /* '.' must be followed by digits */
	}

	if (i < rem && (s[i] == 'e' || s[i] == 'E')) {
		size_t exp_start;
		is_double = true; i++;
		if (i < rem && (s[i] == '+' || s[i] == '-')) i++;
		exp_start = i;
		while (i < rem && s[i] >= '0' && s[i] <= '9') i++;
		if (i == exp_start) return -1;      /* exponent digits required */
	}

	if (is_double) {
		json_emit_double_span(c, s, i);
	} else {
		int64_t v;
		size_t consumed;
		if (parse_number(s, i, &v, &consumed) == 0)
			json_emit_int(c, v);
		else
			/* overflow / too-long int: keep full span as double for fidelity */
			json_emit_double_span(c, s, i);
	}
	c->pos += i;
	return 0;
}

/*
 * Parse a JSON object body: ctx->pos is just past '{'. Appends ".<key>" to the
 * dotted path for each member, recurses into the value, then truncates back.
 */
static int
json_parse_object(ln_json_ctx_t *c, int depth)
{
	size_t saved_len = c->key_len;
	struct prune_st *const pr = c->prune;
	size_t vkept = 0;
	int kept = 0;

	json_skip_ws(c);
	if (c->pos < c->len && c->buf[c->pos] == '}') {
		c->pos++;
		c->empty = true;
		/* The walker stores an empty object as {}. skipempty is the only
		 * way to drop it, and this path is not skipempty. A nested empty
		 * array already emits its span (including []); objects did not. */
		if (c->key_len > 0)
			return json_emit_rawjson(c, "{}", 2);
		return 0;
	}

	/* skipempty: output offset just after the last kept member, or just
	 * after the brace while none is kept. */
	if (pr != NULL)
		vkept = prune_vout(pr, c->pos);
	for (;;) {
		const char *kstr; size_t klen;
		size_t vms = 0;

		json_skip_ws(c);
		if (c->pos >= c->len) return -1;
		if (pr != NULL)
			vms = prune_vout(pr, c->pos);
		/* libfastjson accepts single-quoted keys; the walker uses that
		 * tokener, so turbo must too or a following literal never sees
		 * the remainder. */
		if (c->buf[c->pos] != '"' && c->buf[c->pos] != '\'') return -1;
		c->pos++;                                   /* opening quote */
		if (json_scan_string(c, &kstr, &klen, c->buf[c->pos - 1]) != 0)
			return -1;

		/* append ".<key>" to dotted path; fail (backtrack the line) on
		 * overflow rather than silently dropping the segment, which would
		 * mislabel this leaf under the parent/root key = silent corruption. */
		c->key_len = saved_len;
		if (c->validate_only) {
			/* The dotted key is unused: an over-long path is not a
			 * reason to reject otherwise-valid JSON. */
		} else if (klen >= LN_JSON_KEYBUF || saved_len + 1 + klen >= LN_JSON_KEYBUF) {
			/* klen is input-derived: reject it alone first so the sum below
			 * cannot wrap past the bound. */
			return -1;
		} else {
			const char *key = kstr;
			size_t kn = klen;

			/* the walker keys a member by its decoded name (libfastjson
			 * unescapes it), so decode here too: one name for the dotted
			 * path and for the rewrite lookup on both engines. Decoding
			 * never grows the key, so the bound above still holds. */
			if (memchr(kstr, '\\', klen) != NULL) {
				key = json_unescape_arena(c->vm, kstr, klen, &kn);
				if (key == NULL) return -1;
				/* libfastjson keeps keys as C strings: a \u0000 ends it */
				kn = strnlen(key, kn);
			}
			if (saved_len > 0) c->key[c->key_len++] = '.';
			memcpy(c->key + c->key_len, key, kn);
			c->key_len += kn;
		}

		json_skip_ws(c);
		if (c->pos >= c->len || c->buf[c->pos] != ':') return -1;
		c->pos++;                                   /* ':' */

		if (json_parse_value(c, depth + 1) != 0) return -1;

		c->key_len = saved_len;                     /* pop member key */

		if (pr != NULL && !c->empty) {
			kept = 1;
			vkept = prune_vout(pr, c->pos);
		}
		json_skip_ws(c);
		if (c->pos >= c->len) return -1;
		if (c->buf[c->pos] == ',') {
			c->pos++;
			/* An empty member goes with the comma after it. */
			if (pr != NULL && c->empty)
				prune_cut(c->buf, pr, vms, c->pos);
			continue;
		}
		if (c->buf[c->pos] == '}') {
			/* An empty last member goes with the comma before it,
			 * back to the end of the last kept member. */
			if (pr != NULL && c->empty)
				prune_cut(c->buf, pr, vkept, c->pos);
			c->pos++;
			c->empty = !kept;
			return 0;
		}
		return -1;
	}
}

/*
 * Parse a JSON array body (pos is just past '['). Each element is parsed in
 * turn to validate it and advance the cursor. In flatten mode scalar elements
 * are keyed by their index (.0, .1, ...).
 */
static int
json_parse_array(ln_json_ctx_t *c, int depth)
{
	size_t saved_len = c->key_len;
	struct prune_st *const pr = c->prune;
	size_t vkept = 0;
	int kept = 0;
	int idx = 0;

	json_skip_ws(c);
	if (c->pos < c->len && c->buf[c->pos] == ']') {
		c->pos++;
		c->empty = true;
		return 0;
	}

	if (pr != NULL)
		vkept = prune_vout(pr, c->pos);
	for (;;) {
		size_t vms = 0;

		json_skip_ws(c);
		if (c->pos >= c->len) return -1;
		if (pr != NULL)
			vms = prune_vout(pr, c->pos);

		/* index-suffix key for scalar elements; fail (backtrack the line)
		 * on overflow rather than silently mislabelling the element.
		 * validate-only leaves the dotted key unused. */
		c->key_len = saved_len;
		if (!c->validate_only) {
			char ib[24];
			const int n = snprintf(ib, sizeof(ib), ".%d", idx);

			if (n <= 0 || saved_len + (size_t)n >= LN_JSON_KEYBUF)
				return -1;
			memcpy(c->key + c->key_len, ib, (size_t)n);
			c->key_len += (size_t)n;
		}

		if (json_parse_value(c, depth + 1) != 0) return -1;
		c->key_len = saved_len;

		if (pr != NULL && !c->empty) {
			kept = 1;
			vkept = prune_vout(pr, c->pos);
		}
		json_skip_ws(c);
		if (c->pos >= c->len) return -1;
		if (c->buf[c->pos] == ',') {
			c->pos++;
			idx++;
			if (pr != NULL && c->empty)
				prune_cut(c->buf, pr, vms, c->pos);
			continue;
		}
		if (c->buf[c->pos] == ']') {
			if (pr != NULL && c->empty)
				prune_cut(c->buf, pr, vkept, c->pos);
			c->pos++;
			c->empty = !kept;
			return 0;
		}
		return -1;
	}
}

static int
json_parse_value(ln_json_ctx_t *c, int depth)
{
	if (depth >= LN_JSON_INPUT_MAX_DEPTH) return -1;
	json_skip_ws(c);
	if (c->pos >= c->len) return -1;

	switch (c->buf[c->pos]) {
	case '{':
		c->pos++;
		return json_parse_object(c, depth);
	case '[': {
		size_t start = c->pos;
		bool saved_validate_only = c->validate_only;
		int rc;

		/* A top-level array has no key to hang the value on; merging one
		 * into the parent object is not meaningful, so leave that case on
		 * the original path. */
		if (c->key_len == 0) {
			c->pos++;
			return json_parse_array(c, depth);
		}
		/* Walk the array to validate it and find its end without emitting
		 * per-element fields, then store the whole span. */
		c->validate_only = true;
		c->pos++;
		rc = json_parse_array(c, depth);
		c->validate_only = saved_validate_only;
		if (rc != 0) return -1;
		if (json_emit_rawjson(c, c->buf + start, c->pos - start) == 0)
			return 0;
		/* The span did not fit the per-message arena (it is sized for a
		 * whole message, and a large array can exceed what is left).
		 * Fall back to per-element flattening, which allocates in small
		 * pieces: the array shape is lost, but no data is. */
		c->pos = start + 1;
		return json_parse_array(c, depth);
	}
	case '"':
	case '\'': {
		const char *s; size_t sl;
		char quote = c->buf[c->pos];
		c->pos++;
		if (json_scan_string(c, &s, &sl, quote) != 0) return -1;
		json_emit_string(c, s, sl);
		c->empty = sl == 0;
		return 0;
	}
	case 't':
	case 'T':
		/* libfastjson matches these case-insensitively. */
		if (c->len - c->pos >= 4
		    && (c->buf[c->pos + 1] | 32) == 'r'
		    && (c->buf[c->pos + 2] | 32) == 'u'
		    && (c->buf[c->pos + 3] | 32) == 'e') {
			json_emit_bool(c, true); c->empty = false;
			c->pos += 4; return 0;
		}
		return -1;
	case 'f':
	case 'F':
		if (c->len - c->pos >= 5
		    && (c->buf[c->pos + 1] | 32) == 'a'
		    && (c->buf[c->pos + 2] | 32) == 'l'
		    && (c->buf[c->pos + 3] | 32) == 's'
		    && (c->buf[c->pos + 4] | 32) == 'e') {
			json_emit_bool(c, false); c->empty = false;
			c->pos += 5; return 0;
		}
		return -1;
	case 'n':
	case 'N':
		if (c->len - c->pos >= 4
		    && (c->buf[c->pos + 1] | 32) == 'u'
		    && (c->buf[c->pos + 2] | 32) == 'l'
		    && (c->buf[c->pos + 3] | 32) == 'l') {
			json_emit_null(c);
			/* null is a NULL object in the standard parser, which
			 * skipempty drops like an empty string. */
			c->empty = true;
			c->pos += 4; return 0;
		}
		return -1;
	default:
		c->empty = false;
		return json_parse_number(c);     /* number or invalid */
	}
}

/*
 * json skipempty: validate the value at c->pos and, in the same walk, cut
 * its nulls and empty strings, arrays and objects, as the standard parser's
 * jsonPruneEmpty() does. A container whose members all go away goes away
 * too. Returns -1 on malformed input, 1 when the whole value is empty, 0
 * with out/olen set: the input span itself when nothing was cut, else a
 * NUL-terminated arena copy. c->pos ends just after the value.
 */
static int
json_validate_prune(ln_json_ctx_t *c, const char **out, size_t *olen)
{
	struct prune_st st;
	size_t start, end;
	int r;

	json_skip_ws(c);
	start = c->pos;
	st.out = NULL;
	st.o = 0;
	st.mark = start;
	st.vm = c->vm;
	st.cap = c->len - start + 1;
	st.oom = 0;
	c->prune = &st;
	c->validate_only = true;
	r = json_parse_value(c, 0);
	c->prune = NULL;
	if (r != 0 || st.oom)
		return -1;
	if (c->empty)
		return 1;
	end = c->pos;
	if (st.out == NULL) {
		*out = c->buf + start;
		*olen = end - start;
		return 0;
	}
	prune_cut(c->buf, &st, prune_vout(&st, end), end);
	if (st.oom)
		return -1;
	st.out[st.o] = '\0';
	*out = st.out;
	*olen = st.o;
	return 0;
}

/*
 * Handle a JSON field. Three name contracts, matching the standard parser
 * (doc/configuration.rst "Special field names"):
 *
 *   "-" / empty  matched, not stored (same as any other discarded field).
 *   "."          inline: object keys become leaves at the current context
 *                (root at top level). This is the v1 merge for parsers that
 *                return a set of fields. Turbo walks the object once into
 *                the arena so mmenrich/mmwake can ln_fast_result_get_string.
 *   other        store the value as one LN_FFIELD_RAW_JSON field so arrays,
 *                booleans, nulls and full-precision numbers round-trip like v1.
 *
 * Malformed JSON fails the rule. Returns 0 on success, -1 on parse error.
 * *out_consumed is the byte span of the JSON value.
 */
static const struct ln_rw_tab *
vm_rewrite_tab(const ln_vm_t *vm, const ln_instr_t *inst)
{
	if (inst->aux == 0 || vm->prog == NULL || vm->prog->rw_tabs == NULL)
		return NULL;
	if (inst->aux > vm->prog->n_rw_tabs)
		return NULL;
	return &vm->prog->rw_tabs[inst->aux - 1];
}

static int
vm_json_flatten(ln_vm_t *vm, const char *field_name,
		const char *buf, size_t len, size_t *out_consumed,
		const struct ln_rw_tab *map, int skipempty)
{
	ln_json_ctx_t c;
	uint16_t fn_len;
	const char *name;
	const char *val;
	size_t start, vlen;
	int discarded, inlined;

	if (len == 0) return -1;

	discarded = (field_name == NULL || field_name[0] == '\0'
	    || (field_name[0] == '-' && field_name[1] == '\0'));
	inlined = (field_name != NULL && field_name[0] == '.'
	    && field_name[1] == '\0');

	memset(&c, 0, sizeof(c));
	c.vm  = vm;
	c.buf = buf;
	c.len = len;
	c.pos = 0;

	json_skip_ws(&c);
	start = c.pos;
	if (start >= len || (buf[start] != '{' && buf[start] != '[')) return -1;

	if (discarded) {
		c.validate_only = true;
		if (json_parse_value(&c, 0) != 0) return -1;
		/* json-c treats whitespace after the value as part of the
		 * parse (parser.c JSON). Consume it so a following literal
		 * sees the same remainder. */
		json_skip_ws(&c);
		*out_consumed = c.pos;
		return 0;
	}

	/* The standard parser merges only an object into the parent. Without
	 * a rewrite table any other value is stored under the name ".", like
	 * a named field; with one it maps nothing. */
	if (inlined && buf[start] != '{' && map == NULL)
		inlined = 0;

	if (inlined && skipempty) {
		/* Validate and measure the original, then flatten the pruned
		 * copy. An all-empty value is stored as "." null, as the
		 * standard parser does, or maps nothing under a rewrite table. */
		const char *pr;
		size_t plen;
		const int r = json_validate_prune(&c, &pr, &plen);

		if (r < 0)
			return -1;
		json_skip_ws(&c);
		*out_consumed = c.pos;
		if (r == 1) {
			if (vm->result == NULL || map != NULL)
				return 0;
			if (vm->result->n_fields >= LN_FAST_MAX_FIELDS) {
				vm->result->flags |= LN_FRESULT_TRUNCATED;
				return 0;
			}
			name = vm_build_field_name(vm, field_name, &fn_len);
			if (name != NULL && fn_len != 0) {
				name = ln_arena_strndup(vm->arena, name, fn_len);
				if (name != NULL)
					ln_fast_set_null_static(vm->result,
						vm_field_floor(vm), name, fn_len);
			}
			return 0;
		}
		memset(&c, 0, sizeof(c));
		c.vm = vm;
		c.buf = pr;
		c.len = plen;
		c.map = map;
		c.first_field = vm->result != NULL ? vm->result->n_fields : 0;
		return json_parse_value(&c, 0);
	}

	if (inlined) {
		/* v1 "." : emit dotted leaves at the current context (root here). */
		c.validate_only = false;
		c.map = map;
		c.first_field = vm->result != NULL ? vm->result->n_fields : 0;
		if (json_parse_value(&c, 0) != 0) return -1;
		json_skip_ws(&c);
		*out_consumed = c.pos;
		return 0;
	}

	/* Named %field:json%: validate, then store as one RAW JSON field.
	 * skipempty prunes in the same walk. */
	if (skipempty) {
		const int r = json_validate_prune(&c, &val, &vlen);

		if (r < 0)
			return -1;
		if (r == 1)
			val = NULL;
	} else {
		c.validate_only = true;
		if (json_parse_value(&c, 0) != 0) return -1;
		val = buf + start;
		vlen = c.pos - start;
	}
	json_skip_ws(&c);
	*out_consumed = c.pos;

	if (vm->result == NULL) return 0;
	if (vm->result->n_fields >= LN_FAST_MAX_FIELDS) {
		vm->result->flags |= LN_FRESULT_TRUNCATED;
		return 0;
	}

	name = vm_build_field_name(vm, field_name, &fn_len);
	if (name == NULL || fn_len == 0) return 0;

	name = ln_arena_strndup(vm->arena, name, fn_len);
	if (name == NULL) return 0;
	/* All empty: the standard parser stores null. */
	if (val == NULL) {
		ln_fast_set_null_static(vm->result, vm_field_floor(vm),
					name, fn_len);
		return 0;
	}
	/* libfastjson accepts single-quoted keys/strings. Store those via a
	 * json-c dump so the output is RFC JSON, matching the walker. The
	 * RFC-quoted path stays a memcpy. A pruned value is the json-c dump
	 * of the pruned text, which holds the same members. */
	if (vlen > 0 && memchr(val, '\'', vlen) != NULL) {
		struct json_tokener *tok;
		struct json_object *obj;
		const char *dump;
		size_t dlen;

		tok = json_tokener_new();
		if (tok == NULL) return 0;
		obj = json_tokener_parse_ex(tok, val, (int)vlen);
		json_tokener_free(tok);
		if (obj == NULL) return -1;
		dump = json_object_to_json_string(obj);
		if (dump == NULL) {
			json_object_put(obj);
			return 0;
		}
		dlen = strlen(dump);
		val = ln_arena_strndup(vm->arena, dump, dlen);
		json_object_put(obj);
		vlen = dlen;
	} else if (val == buf + start) {
		val = ln_arena_strndup(vm->arena, buf + start, vlen);
	}
	if (val == NULL) return 0;

	ln_fast_add_rawjson_static(vm->result, name, fn_len, val, (uint32_t)vlen);
	return 0;
}

#ifdef FEATURE_XML
struct vm_xml_rw {
	ln_vm_t *vm;
	uint32_t first_field;
};

/* rewrite= store for %.:xml%. The value lives only for the call, so it is
 * copied into the arena first; vm_store_rewritten may copy it again to
 * apply the entry's transforms. */
static int
vm_xml_store(void *cookie, const struct ln_rw_ent *e, const char *val,
	     size_t len)
{
	struct vm_xml_rw *const c = cookie;
	const char *const v = ln_arena_strndup(c->vm->arena, val, len);

	if (v == NULL)
		return LN_NOMEM;
	/* A full result is flagged truncated; the match goes on, as for the
	 * CEF header fields. */
	(void)vm_store_rewritten(c->vm, e, v, len, c->first_field);
	return 0;
}

/* The walker stores the XML document as a JSON object. Serialize that
 * object and reuse the JSON flattener so turbo and the walker agree,
 * including a "." field name, which inlines the root keys. With a
 * rewrite table, %.:xml% stores the mapped elements and attributes
 * directly, through the same walk the walker uses. */
static int
vm_apply_xml(ln_vm_t *vm, const ln_instr_t *inst, const char *ip,
	     size_t remaining, size_t *out_consumed)
{
	struct json_object *doc = NULL;
	const struct ln_rw_tab *map = vm_rewrite_tab(vm, inst);
	const char *rendered;
	size_t consumed = 0;
	size_t ignored = 0;
	int r;

	if (map != NULL) {
		struct vm_xml_rw c;

		c.vm = vm;
		c.first_field = vm->result != NULL ? vm->result->n_fields : 0;
		if (ln_xml_parse_rewrite(ip, remaining, 0, map, vm_xml_store, &c,
					 &consumed) != 0 || consumed == 0)
			return -1;
		*out_consumed = consumed;
		return 0;
	}
	if(ln_xml_parse(ip, remaining, 0, &doc, &consumed) != 0
	   || doc == NULL || consumed == 0)
		return -1;
	rendered = json_object_to_json_string_ext(doc, JSON_C_TO_STRING_PLAIN);
	if(rendered == NULL) {
		json_object_put(doc);
		return -1;
	}
	r = vm_json_flatten(vm, turbo_iname(vm, inst, inst->data.str),
			    rendered, strlen(rendered), &ignored, NULL, 0);
	json_object_put(doc);
	if(r != 0)
		return -1;
	*out_consumed = consumed;
	return 0;
}
#endif

static inline int
parse_mac48(const char *buf, size_t len, size_t *out_len)
{
	char sep;
	size_t i;
	int octet;

	if (len < 17) return -1;
	sep = 0;
	i = 0;

	for (octet = 0; octet < 6; octet++) {
		if (!isxdigit((unsigned char)buf[i]) ||
			!isxdigit((unsigned char)buf[i + 1]))
			return -1;
		i += 2;
		if (octet < 5) {
			if (sep == 0) {
				if (buf[i] == ':' || buf[i] == '-') sep = buf[i];
				else return -1;
			} else if (buf[i] != sep) return -1;
			i++;
		}
	}
	*out_len = i;
	return 0;
}

/*============================================================================
 * Instruction Execution (legacy switch-based, kept for reference/fallback)
 *============================================================================
 *
 * NOTE: The primary execution path is now ln_vm_continue() below, which
 * uses computed goto dispatch (via turbo_vm_opt.h macros).
 * vm_exec_instr() is retained for:
 *   - Disassembly/debug tools that need per-instruction stepping
 *   - Compilers without computed goto support (MSVC fallback path)
 *
 * When LN_VM_COMPUTED_GOTO == 1, ln_vm_continue() bypasses this function
 * entirely and dispatches inline for maximum throughput.
 *============================================================================*/

/*
 * name=value list. Shared by both dispatchers, kept out of the
 * computed-goto loop: returns 1 with vm->ip and vm->pc advanced, -1 when
 * no pair matches.
 */
static __attribute__((noinline)) int
vm_op_name_value(ln_vm_t *vm, const ln_instr_t *inst)
{
	/*
	 * Parse name=value pairs from the remaining input.
	 * Supports: name=value, name="value", name='value', name= (empty)
	 * Separator between pairs: whitespace (default) or custom char.
	 * Assignator between name/value: '=' (default) or custom char.
	 *
	 * Each extracted field is added with the context prefix from the
	 * instruction's name field (e.g., "sns" → fields become "sns.key").
	 *
	 * Uses SIMD primitives for scanning where possible.
	 */
	const char *ctx_name = turbo_iname(vm, inst, inst->data.char_to.name);
	const struct ln_rw_tab *map = vm_rewrite_tab(vm, inst);
	const uint32_t nv_first = vm->result != NULL ? vm->result->n_fields : 0;
	const char sep = (char)inst->data.char_to.delim;  /* 0 = whitespace */
	const char ass = (char)inst->data.char_to.ass;     /* 0 = '=' */
	const char ass_char = ass ? ass : '=';
	const int ignore_ws = inst->data.char_to.ignore_ws;
	const char *p;
	const char *end;
	int n_pairs;
	size_t consumed;

	/* Push the context so fields are nested under ctx_name */
	if (ctx_name[0]) {
		vm_push_field_ctx(vm, ctx_name, false);
	}

	p = vm->ip;
	end = vm->input_end;
	n_pairs = 0;

	while (p < end) {
		/* --- Parse name --- */
		const char *name_start;
		size_t name_end_off; /* raw distance to assignator */
		size_t name_len;     /* stored name length (may be trimmed) */
		const char *val_start;
		size_t val_len;
		char *arena_name;

		/* ignore_whitespaces: skip leading whitespace before the name
		 * (SIMD-accelerated; same whitespace class as isspace). */
		if (ignore_ws) {
			p += ln_simd_skip_space(p, (size_t)(end - p));
			if (p >= end) break;
		}
		name_start = p;

		/* Scan for assignator char using SIMD find_char */
		name_end_off = ln_simd_find_char(p, (size_t)(end - p), ass_char);
		if (name_end_off >= (size_t)(end - p)) {
			/* No more assignator found: done */
			break;
		}

		/* Validate name: must be non-empty */
		name_len = name_end_off;
		if (name_len == 0) break;

		if (ass == 0) {
			/* Default mode: name must be a contiguous run of valid
			 * chars immediately followed by '=' (matches the
			 * standard parser; no trailing-whitespace trim here). */
			int valid = 1;
			size_t k;
			for (k = 0; k < name_len; k++) {
				unsigned char c = (unsigned char)name_start[k];
				if (!(isalnum(c) || c == '.' || c == '_' || c == '-')) {
					valid = 0;
					break;
				}
			}
			if (!valid) break;
		} else if (ignore_ws) {
			/* Custom assignator: name is anything before ass; trim its
			 * trailing whitespace to match the standard parser. */
			while (name_len > 0
				&& isspace((unsigned char)name_start[name_len - 1]))
				name_len--;
			if (name_len == 0) break;
		}

		p += name_end_off + 1; /* skip name span + assignator */

		/* ignore_whitespaces: skip whitespace between assignator and
		 * value (SIMD-accelerated). */
		if (ignore_ws) {
			p += ln_simd_skip_space(p, (size_t)(end - p));
		}

		/* --- Parse value --- */
		if (p < end && (*p == '"' || *p == '\'')) {
			/* Quoted value */
			char quote = *p;
			int backslashes = 0;
			p++; /* skip opening quote */
			val_start = p;
			/* Scan for closing quote, handling backslash escapes */
			while (p < end) {
				if (*p == quote && (backslashes % 2 == 0)) break;
				if (*p == '\\') backslashes++;
				else backslashes = 0;
				p++;
			}
			val_len = (size_t)(p - val_start);
			if (p < end && *p == quote) {
				p++; /* skip closing quote */
			} else {
				/* Unterminated quote: fail */
				break;
			}
			/* unescape: remove \ from \\ and \<quote>; fail
			 * rather than drop the pair if the arena is full */
			if (inst->data.char_to.unescape
			    && nv_unescape(vm, val_start, val_len, quote,
					   &val_start, &val_len) != 0) {
				if (ctx_name[0]) vm_pop_field_ctx(vm);
				return -1;
			}
		} else {
			/* Unquoted value: scan to separator */
			val_start = p;
			val_len = nv_unquoted_len(p, (size_t)(end - p), sep);
			p += val_len;
			/* ignore_whitespaces: trim trailing whitespace from an
			 * unquoted value (quoted values are kept verbatim). */
			if (ignore_ws) {
				while (val_len > 0
					&& isspace((unsigned char)val_start[val_len - 1]))
					val_len--;
			}
		}

		/* --- Store the field --- */
		if (map != NULL) {
			const struct ln_rw_ent *e = ln_rw_lookup(map, name_start, name_len);

			if (e != NULL && vm_store_rewritten(vm, e, val_start, val_len, nv_first) != 0)
				break;
		} else {
			/* Arena-allocate name so it outlives this stack frame */
			arena_name = ln_arena_strndup(vm->arena, name_start, name_len);
			if (!arena_name) break;

			/* Replacing add: the walker uses json_object_object_add, so a
			 * second pair with the same name overwrites the first. */
			vm_set_key_string(vm, arena_name, val_start, val_len);
		}
		n_pairs++;

		/* --- Advance to the next pair ---
		 * Matches the standard parser: with ignore_whitespaces and a
		 * custom separator, skip whitespace before the separator; then
		 * a separator (whitespace when sep == 0) must follow, otherwise
		 * stop. Finally consume the separator run. */
		if (ignore_ws && sep) {
			p += ln_simd_skip_space(p, (size_t)(end - p));
		}
		if (p < end
			&& !(sep ? (*p == sep) : isspace((unsigned char)*p)))
			break;
		if (sep) {
			while (p < end && *p == sep) p++;
		} else {
			while (p < end && isspace((unsigned char)*p)) p++;
		}
	}

	/* Pop context */
	if (ctx_name[0]) {
		vm_pop_field_ctx(vm);
	}

	/* Must have parsed at least one pair */
	if (n_pairs == 0) return -1;

	consumed = (size_t)(p - vm->ip);
	vm->ip += consumed;
	vm->pc++;
	return 1;
}

/*
 * CEF header and extensions. Shared by both dispatchers, kept out of the
 * computed-goto loop: returns 1 with vm->ip and vm->pc advanced, -1 when
 * the field does not match.
 */
static __attribute__((noinline)) int
vm_op_cef_hdr(ln_vm_t *vm, const ln_instr_t *inst)
{
	const char *name = turbo_iname(vm, inst, inst->data.str);
	const struct ln_rw_tab *map = vm_rewrite_tab(vm, inst);
	const char *p = vm->ip;
	const char *end = vm->input_end;
	size_t rem = (size_t)(vm->input_end - vm->ip);
	int hdr_idx;
	uint32_t cef_first;

	/* Fixed header field names */
	static const char *hdr_names[6] = {
		"DeviceVendor", "DeviceProduct", "DeviceVersion",
		"SignatureID", "Name", "Severity"
	};

	/* Must start with "CEF:0|" (6 chars) */
	if (rem < 6) return -1;
	if (memcmp(p, "CEF:0|", 6) != 0) return -1;
	p += 6;

	if (name[0]) {
		vm_push_field_ctx(vm, name, false);
	}

	/* With a rewrite table, header fields and extensions share one
	 * flat namespace: no "Extensions" level, and an extension that
	 * maps to a header's destination replaces it, as in the walker. */
	cef_first = vm->result != NULL ? vm->result->n_fields : 0;

	/* Parse 6 pipe-delimited header fields with escape handling */
	for (hdr_idx = 0; hdr_idx < 6; hdr_idx++) {
		const char *field_start = p;
		const char *field_val;
		size_t field_len;

		/* Scan for unescaped '|' or end of input */
		while (p < end) {
			if (*p == '\\' && p + 1 < end) {
				p += 2; /* skip escaped char */
				continue;
			}
			if (*p == '|') break;
			p++;
		}

		field_len = (size_t)(p - field_start);
		if (cef_unescape(vm, field_start, field_len, 0,
						 &field_val, &field_len) != 0) {
			if (name[0]) vm_pop_field_ctx(vm);
			return -1;
		}
		if (map == NULL) {
			vm_add_string_field(vm, hdr_names[hdr_idx],
					    field_val, field_len);
		} else {
			const struct ln_rw_ent *e = ln_rw_lookup(map,
				hdr_names[hdr_idx], cef_hdr_lens[hdr_idx]);

			if (e != NULL)
				(void)vm_store_rewritten(vm, e, field_val,
							 field_len, cef_first);
		}

		/* Every header field ends with '|', the severity too; the
		 * walker refuses a header that stops before it. */
		if (p >= end || *p != '|') {
			if (name[0]) vm_pop_field_ctx(vm);
			return -1;
		}
		p++; /* skip '|' */
	}

	/* Parse extensions: key=value pairs separated by spaces.
	 * Push "Extensions" sub-context. Without a rewrite table the
	 * walker stores "Extensions" even when there are none; the
	 * context emits {} when it closes empty. */
	if (map == NULL || p < end) {
		/* Extensions nest under the field, so compose "<field>.Extensions"
		 * (the context stack tracks only the top level). */
		const char *ext_ctx = "Extensions";
		int n_ext;
		uint32_t ext_first;

		/* Push the plain segment: the context stack composes the
		 * full path itself. */
		if (map == NULL)
			vm_push_field_ctx(vm, ext_ctx, false);
		n_ext = 0;
		ext_first = map != NULL ? cef_first
			: (vm->result != NULL ? vm->result->n_fields : 0);

		while (p < end) {
			const char *key_start;
			size_t eq_off;
			size_t key_len;
			const char *val_start;
			size_t val_len;
			const char *key_eq;
			const char *val_span;
			char *arena_key;

			/* Skip spaces */
			while (p < end && *p == ' ') p++;
			if (p >= end) break;

			key_start = p;

			/* Find '=' */
			key_eq = cef_find_unescaped(p, p, end, '=');
			if (key_eq == NULL) break;
			eq_off = (size_t)(key_eq - p);

			key_len = eq_off;
			if (key_len == 0) break;
			if (!cef_name_ok(key_start, key_len)) {
				if (map == NULL) vm_pop_field_ctx(vm);
				if (name[0]) vm_pop_field_ctx(vm);
				return -1;
			}

			p += key_len + 1; /* skip key + '=' */

			val_start = p;
			cef_take_extension_value(val_start, end, &val_len, &p);

			if (map != NULL) {
				const struct ln_rw_ent *e;

				if (cef_unescape(vm, val_start, val_len, 1,
								 &val_span, &val_len) != 0) {
					if (map == NULL) vm_pop_field_ctx(vm);
					if (name[0]) vm_pop_field_ctx(vm);
					return -1;
				}
				e = ln_rw_lookup(map, key_start, key_len);
				if (e != NULL && vm_store_rewritten(vm, e,
						val_span, val_len, ext_first) != 0)
					break;
				n_ext++;
				continue;
			}
			arena_key = ln_arena_strndup(vm->arena,
						key_start, key_len);
			if (!arena_key) break;
			if (cef_unescape(vm, val_start, val_len, 1,
							 &val_span, &val_len) != 0) {
				if (map == NULL) vm_pop_field_ctx(vm);
				if (name[0]) vm_pop_field_ctx(vm);
				return -1;
			}
			vm_set_key_string(vm, arena_key,
								val_span, val_len);
			n_ext++;
		}

		if (map == NULL)
			vm_pop_field_ctx(vm); /* pop Extensions */
		(void)n_ext;
	}

	if (name[0]) {
		vm_pop_field_ctx(vm);
	}

	vm->ip = p;
	vm->pc++;
	return 1;
}

static int __attribute__((unused))
vm_exec_instr(ln_vm_t *vm)
{
	const ln_instr_t *inst;
	size_t remaining;

	if (UNLIKELY(vm->pc >= vm->prog->code_len)) {
		vm->error = "PC out of bounds";
		return -1;
	}

	inst = &vm->prog->code[vm->pc];
	remaining = (size_t)(vm->input_end - vm->ip);

	vm->instr_count++;

	TRACE("[%u] %s ip=%zu rem=%zu ctx_sp=%u\n", vm->pc, ln_opcode_name(inst->op),
		  (size_t)(vm->ip - vm->input), remaining, vm->field_ctx_sp);

	switch (inst->op) {

	/*=== Control ===*/

	case OP_HALT:
		return -1;

	case OP_MATCH:
		vm->matched_rule = inst->data.str;
		if (vm->result) {
			if (vm->result->flags & LN_FRESULT_SUPERSEDE)
				vm_resolve_supersedes(vm->result);
			ln_fast_set_rule_id(vm->result, inst->data.str);
		}
		return 0;

	case OP_JUMP:
		vm->pc += inst->data.jump.offset;
		return 1;

	case OP_FORK: {
		uint32_t alt_pc = vm->pc + inst->data.jump.offset;
		if (!vm_push_fork(vm, alt_pc)) return -1;
		vm->pc++;
		return 1;
	}

	case OP_FAIL:
		return -1;

	case OP_CALL: {
		if (vm->call_sp >= LN_VM_MAX_CALLS) {
			vm->error = "call stack overflow";
			return -1;
		}
		vm->calls[vm->call_sp++] = vm->pc + 1;
		vm->pc += inst->data.jump.offset;
		return 1;
	}

	case OP_RET: {
		if (vm->call_sp == 0) {
			vm->error = "call stack underflow";
			return -1;
		}
		vm->pc = vm->calls[--vm->call_sp];
		vm_commit_call(vm);
		return 1;
	}

	/*=== Field Context ===*/

	case OP_CTX_PUSH: {
		if (!vm_push_field_ctx_ex(vm, turbo_iname(vm, inst, inst->data.str), false,
					  (inst->flags & LN_INSTR_F_REBOUND) != 0)) return -1;
		vm->pc++;
		return 1;
	}

	case OP_CTX_POP: {
		if (!vm_pop_field_ctx(vm)) return -1;
		vm->pc++;
		return 1;
	}

	case OP_CTX_NEST: {
		if (!vm_push_field_ctx(vm, turbo_iname(vm, inst, inst->data.str), true)) return -1;
		vm->pc++;
		return 1;
	}

	case OP_CTX_UNNEST: {
		if (!vm_pop_field_ctx(vm)) return -1;
		vm->pc++;
		return 1;
	}

	/*=== Literals ===*/

	case OP_LITERAL: {
		uint16_t len = inst->aux;
		/* Bound inline compare to the 60-byte union (security audit #6b). */
		if (len > LN_INSTR_MAX_INLINE) return -1;
		if (remaining < len) return -1;
		if (!lit_eq(vm->ip, inst->data.str, len)) return -1;
		vm->ip += len;
		vm->pc++;
		return 1;
	}

	case OP_LITERAL_EXT: {
		uint32_t len = inst->data.lit_pool.len;
		const char *lit;

		if (vm->prog == NULL || vm->prog->strpool == NULL) return -1;
		if (remaining < len) return -1;
		lit = vm->prog->strpool + inst->data.lit_pool.off;
		if (!ln_simd_memeq(vm->ip, lit, len)) return -1;
		vm->ip += len;
		vm->pc++;
		return 1;
	}

	case OP_LITERAL_CI: {
		uint16_t len = inst->aux;
		/* Bound inline compare to the 60-byte union (security audit #6b). */
		if (len > LN_INSTR_MAX_INLINE) return -1;
		if (remaining < len) return -1;
		for (uint16_t i = 0; i < len; i++) {
			if (tolower((unsigned char)vm->ip[i]) !=
				tolower((unsigned char)inst->data.str[i])) {
				return -1;
			}
		}
		vm->ip += len;
		vm->pc++;
		return 1;
	}

	case OP_CHAR: {
		if (remaining < 1) return -1;
		if (*vm->ip != inst->data.str[0]) return -1;
		vm->ip++;
		vm->pc++;
		return 1;
	}

	case OP_ANY: {
		if (remaining < 1) return -1;
		vm->ip++;
		vm->pc++;
		return 1;
	}

	/*=== Fields ===*/

	case OP_FIELD_STRING: {
		size_t voff, vlen;
		size_t n = str_plain_len(inst, vm->ip, remaining, &voff, &vlen);

		if (n != 0)
			vm_add_string_field(vm, turbo_iname(vm, inst, inst->data.str),
					    vm->ip + voff, vlen);
		else if (vm_field_string(vm, inst, vm->ip, remaining, &n) != 0)
			return -1;
		vm->ip += n;
		vm->pc++;
		return 1;
	}

	case OP_FIELD_WORD: {
		const char *name = turbo_iname(vm, inst, inst->data.str);
		ln_span_t span;

		if (UNLIKELY(inst->aux != 0)) {
			size_t n = 0;
			if (inst->aux == 2) {
				while (n < remaining
				       && isalpha((unsigned char)vm->ip[n]))
					n++;
			} else {
				return -1;
			}
			if (n == 0) return -1;
			vm_add_string_field(vm, name, vm->ip, n);
			vm->ip += n;
			vm->pc++;
			return 1;
		}

		if (ln_simd_word(vm->ip, remaining, &span) != LN_SIMD_OK) return -1;

		vm_add_string_field(vm, name, span.start, span.len);
		vm->ip += span.consumed;
		vm->pc++;
		return 1;
	}

	case OP_FIELD_INT: {
		const char *name = turbo_iname(vm, inst, inst->data.str);
		int64_t value;
		size_t len;

		if (parse_number(vm->ip, remaining, &value, &len) != 0) return -1;
		/* aux carries "maxval"; 0 means unconstrained. */
		if (inst->aux != 0
		    && (value < 0 || (uint64_t)value > (uint64_t)inst->aux))
			return -1;

		/* Native JSON integer with format="number", the matched string otherwise. */
		if (inst->flags & LN_INSTR_F_NUMERIC) {
			if (!vm_add_int_field(vm, name, value)) return -1;
		} else if (!vm_add_string_field(vm, name, vm->ip, len)) {
			return -1;
		}
		vm->ip += len;
		vm->pc++;
		return 1;
	}

	case OP_FIELD_UINT: {
		const char *name = turbo_iname(vm, inst, inst->data.str);
		int64_t value;
		size_t len;

		if (parse_number(vm->ip, remaining, &value, &len) != 0) return -1;
		if (vm->ip[0] == '-') return -1;

		vm_add_int_field(vm, name, value);
		vm->ip += len;
		vm->pc++;
		return 1;
	}

	case OP_FIELD_FLOAT: {
		const char *name = turbo_iname(vm, inst, inst->data.str);
		size_t len;

		if (parse_float(vm->ip, remaining, &len) != 0) return -1;

		/* Native JSON number (verbatim) with format="number", string otherwise. */
		if (inst->flags & LN_INSTR_F_NUMERIC)
			vm_add_rawjson_field(vm, name, vm->ip, len);
		else
			vm_add_string_field(vm, name, vm->ip, len);
		vm->ip += len;
		vm->pc++;
		return 1;
	}

	case OP_FIELD_IPV4: {
		const char *name = turbo_iname(vm, inst, inst->data.str);
		size_t len;

		if (parse_ipv4(vm->ip, remaining, &len) != 0) return -1;

		vm_add_string_field(vm, name, vm->ip, len);
		vm->ip += len;
		vm->pc++;
		return 1;
	}

	case OP_FIELD_IPV6: {
		const char *name = turbo_iname(vm, inst, inst->data.str);
		size_t len;

		if (parse_ipv6(vm->ip, remaining, &len) != 0) return -1;

		vm_add_string_field(vm, name, vm->ip, len);
		vm->ip += len;
		vm->pc++;
		return 1;
	}

	case OP_FIELD_HEX: {
		const char *name = turbo_iname(vm, inst, inst->data.str);
		int64_t value;
		size_t len;

		if (parse_hex(vm->ip, remaining, &value, &len) != 0) return -1;
		if (inst->aux != 0
		    && (value < 0 || (uint64_t)value > (uint64_t)inst->aux))
			return -1;

		/* Native JSON integer (decimal) with format="number", the matched hex
		 * literal as a string otherwise. */
		if (inst->flags & LN_INSTR_F_NUMERIC)
			vm_add_int_field(vm, name, value);
		else
			vm_add_string_field(vm, name, vm->ip, len);
		vm->ip += len;
		vm->pc++;
		return 1;
	}

	case OP_FIELD_QUOTED: {
		const char *name = turbo_iname(vm, inst, inst->data.str);
		size_t start, len, consumed;

		if (inst->aux == 1) {
			consumed = vm_op_quoted_esc(vm, name, vm->ip, remaining);
			if (consumed == 0)
				return -1;
			vm->ip += consumed;
			vm->pc++;
			return 1;
		}
		if (parse_op_quoted(vm->ip, remaining, &start, &len, &consumed,
				    inst->aux) != 0) return -1;

		vm_add_string_field(vm, name, vm->ip + start, len);
		vm->ip += consumed;
		vm->pc++;
		return 1;
	}

	case OP_FIELD_CHAR_TO: {
		const char *name = turbo_iname(vm, inst, inst->data.char_to.name);
		char delim = (char)inst->data.char_to.delim;
		ln_span_t span;
		int rc;

		/* Empty extra on char-sep: no terminator, the field is the rest. */
		if ((inst->flags & LN_INSTR_F_CHARSEP) && delim == 0
		    && !(inst->flags & LN_INSTR_F_CHARSET)) {
			span.start = vm->ip;
			span.len = remaining;
			span.consumed = remaining;
			rc = LN_SIMD_OK;
		} else if (UNLIKELY(inst->flags & LN_INSTR_F_CHARSET)) {
			if (vm->prog->strpool == NULL) return -1;
			rc = ln_simd_char_to_set(vm->ip, remaining,
						 vm->prog->strpool + inst->data.char_to.set_off,
						 &span);
		} else {
			rc = ln_simd_char_to(vm->ip, remaining, delim, &span);
		}
		if (rc != LN_SIMD_OK) {
			/* char-sep matches whatever is left when no terminator is in
			 * range; char-to refuses. */
			if (!(inst->flags & LN_INSTR_F_CHARSEP)) return -1;
			span.start = vm->ip;
			span.len = remaining;
			span.consumed = remaining;
		} else if (span.len == 0 && !(inst->flags & LN_INSTR_F_CHARSEP)) {
			/* char-to refuses an empty field. */
			return -1;
		}

		vm_add_string_field(vm, name, span.start, span.len);
		vm->ip += span.consumed;
		vm->pc++;
		return 1;
	}

	case OP_FIELD_STR_TO: {
		const char *name = turbo_iname(vm, inst, inst->data.str_to.name);
		const char *delim;
		size_t len;

		/* Test the pool before indexing it: forming strpool + off on a
		 * NULL pool is undefined even when the result is never read, and
		 * lets a compiler drop the check that follows. */
		if (!vm->prog->strpool) return -1;
		delim = vm->prog->strpool + inst->data.str_to.delim_off;
		if (parse_string_to(vm->ip, remaining, delim, inst->aux, &len) != 0)
			return -1;

		vm_add_string_field(vm, name, vm->ip, len);
		vm->ip += len;
		vm->pc++;
		return 1;
	}

	case OP_FIELD_REST: {
		const char *name = turbo_iname(vm, inst, inst->data.str);
		vm_add_string_field(vm, name, vm->ip, remaining);
		vm->ip += remaining;
		vm->pc++;
		return 1;
	}

	case OP_FIELD_TIME: {
		const char *name = turbo_iname(vm, inst, inst->data.str);
		size_t n;

		if (inst->aux == 2) {
			if (!vm_match_duration(vm->ip, remaining, &n)) return -1;
			vm_add_string_field(vm, name, vm->ip, n);
			vm->ip += n;
		} else {
			if (!vm_match_time(vm->ip, remaining, inst->aux != 0)) return -1;
			vm_add_string_field(vm, name, vm->ip, 8);
			vm->ip += 8;
		}
		vm->pc++;
		return 1;
	}

	case OP_FIELD_KERNEL_TS: {
		size_t n;

		if (parse_kernel_timestamp(vm->ip, remaining, &n) != 0) return -1;
		vm_add_string_field(vm, turbo_iname(vm, inst, inst->data.str),
				    vm->ip, n);
		vm->ip += n;
		vm->pc++;
		return 1;
	}

	case OP_CISCO_IFACE: {
		if (vm_cisco_iface(vm, turbo_iname(vm, inst, inst->data.str)) != 1)
			return -1;
		vm->pc++;
		return 1;
	}

	case OP_REPEAT: {
		int rr = vm_repeat(vm, inst);
		if (rr != 1) return rr;
		vm->pc++;
		return 1;
	}

	case OP_FIELD_DATE: {
		const char *name = turbo_iname(vm, inst, inst->data.str);
		ln_span_t span;
		int rc;

		if (inst->flags & LN_INSTR_F_DATE_FMT) {
			size_t dparsed = 0;
			int64_t ts = 0;

			if (ln_turbo_date2unix((int)(inst->aux >> 8), vm->ip, remaining,
					(inst->aux & 0xff) == FMT_MODE_TIMESTAMP_UX_MS,
					&dparsed, &ts) != 0 || dparsed == 0)
				return -1;
			vm_add_int_field(vm, name, ts);
			vm->ip += dparsed;
			vm->pc++;
			return 1;
		}

		if (inst->aux == LN_DATE_AUX_ISO) {
			if (ln_simd_iso_date(vm->ip, remaining, &span) != LN_SIMD_OK)
				return -1;
			vm_add_string_field(vm, name, span.start, span.len);
			vm->ip += span.consumed;
			vm->pc++;
			return 1;
		}
		if (inst->aux == LN_DATE_AUX_RFC3164 || inst->aux == LN_DATE_AUX_RFC5424) {
			const size_t dlen = turbo_date_span(inst->aux == LN_DATE_AUX_RFC5424,
							    vm->ip, remaining);

			if (dlen == 0)
				return -1;
			vm_add_string_field(vm, name, vm->ip, dlen);
			vm->ip += dlen;
			vm->pc++;
			return 1;
		}

		rc = ln_simd_timestamp(vm->ip, remaining, &span, NULL);
		if (rc != LN_SIMD_OK) return -1;

		vm_add_string_field(vm, name, span.start, span.len);
		vm->ip += span.consumed;
		vm->pc++;
		return 1;
	}

	case OP_FIELD_JSON: {
		const char *name = turbo_iname(vm, inst, inst->data.str);
		size_t len;

		/* SIMD-flatten nested JSON into dotted flat keys. */
		if (vm_json_flatten(vm, name, vm->ip, remaining, &len,
				    vm_rewrite_tab(vm, inst),
				    inst->flags & LN_INSTR_F_SKIPEMPTY) != 0)
			return -1;

		vm->ip += len;
		vm->pc++;
		return 1;
	}

	case OP_FIELD_XML: {
#ifdef FEATURE_XML
		size_t consumed;

		if (vm_apply_xml(vm, inst, vm->ip, remaining, &consumed) != 0)
			return -1;
		vm->ip += consumed;
		vm->pc++;
		return 1;
#else
		(void)inst;
		(void)remaining;
		return -1;
#endif
	}

	case OP_FIELD_MAC: {
		const char *name = turbo_iname(vm, inst, inst->data.str);
		size_t len;

		if (parse_mac48(vm->ip, remaining, &len) != 0) return -1;

		vm_add_string_field(vm, name, vm->ip, len);
		vm->ip += len;
		vm->pc++;
		return 1;
	}

	/*=== Name-Value-List ===*/

	case OP_FIELD_NAME_VALUE:
		return vm_op_name_value(vm, inst);

	/*=== Skipping ===*/

	case OP_SKIP_SPACE: {
		size_t ws = ln_simd_skip_space(vm->ip, remaining);
		if (ws == 0) return -1;   /* whitespace field requires one or more */
		if (inst->flags & LN_INSTR_F_STORE)
			vm_add_string_field(vm, turbo_iname(vm, inst, inst->data.str), vm->ip, ws);
		vm->ip += ws;
		vm->pc++;
		return 1;
	}

	case OP_SKIP_SPACE1: {
		size_t skipped;
		if (remaining == 0 || !isspace((unsigned char)vm->ip[0])) return -1;
		skipped = 1;
		while (skipped < remaining && isspace((unsigned char)vm->ip[skipped]))
			skipped++;
		vm->ip += skipped;
		vm->pc++;
		return 1;
	}

	case OP_SKIP_N: {
		uint16_t n = inst->aux;
		if (remaining < n) return -1;
		vm->ip += n;
		vm->pc++;
		return 1;
	}

	case OP_SKIP_TO: {
		char c = inst->data.str[0];
		size_t pos = 0;
		while (pos < remaining && vm->ip[pos] != c) pos++;
		if (pos >= remaining) return -1;
		vm->ip += pos;
		vm->pc++;
		return 1;
	}

	case OP_SKIP_PAST: {
		char c = inst->data.str[0];
		size_t pos = 0;
		while (pos < remaining && vm->ip[pos] != c) pos++;
		if (pos >= remaining) return -1;
		vm->ip += pos + 1;
		vm->pc++;
		return 1;
	}

	case OP_SKIP_LINE: {
		size_t pos = 0;
		while (pos < remaining && vm->ip[pos] != '\n') pos++;
		vm->ip += (pos < remaining) ? pos + 1 : remaining;
		vm->pc++;
		return 1;
	}

	/*=== Tags ===*/

	case OP_TAG: {
		if (vm->result && inst->data.str[0]) {
			ln_fast_add_tag(vm->result, inst->data.str);
		}
		vm->pc++;
		return 1;
	}

	case OP_RULE_ID: {
		if (vm->result && inst->data.str[0]) {
			ln_fast_set_rule_id(vm->result, inst->data.str);
		}
		vm->pc++;
		return 1;
	}

	case OP_FIELD_XF:
		vm_field_xf(vm, inst);
		vm->pc++;
		return 1;

	case OP_STATIC_FIELD: {
		/* Add a pre-baked key=value field from compile-time annotation resolution.
		 * key is in data.kv.key (null-terminated), key length in aux.
		 * value is in data.kv.val (null-terminated).
		 * Zero per-message cost beyond the ln_fast_add_string_static call. */
		if (vm->result) {
			const int annot = (inst->flags & LN_INSTR_F_ANNOT) != 0;

			if (inst->flags & LN_INSTR_F_KV_POOL) {
				if (vm->prog->strpool) {
					const char *const k = vm->prog->strpool
							    + inst->data.kv_pool.key_off;
					const char *const v = vm->prog->strpool
							    + inst->data.kv_pool.val_off;

					if (annot)
						ln_fast_set_string_static(vm->result, vm_field_floor(vm), k,
								inst->aux, v,
								inst->data.kv_pool.val_len);
					else
						ln_fast_add_string_static(vm->result, k,
								inst->aux, v,
								inst->data.kv_pool.val_len);
				}
			} else if (inst->data.kv.key[0]) {
				const uint32_t vlen =
					(uint32_t)strlen(inst->data.kv.val);

				if (annot)
					ln_fast_set_string_static(vm->result, vm_field_floor(vm),
							inst->data.kv.key, inst->aux,
							inst->data.kv.val, vlen);
				else
					ln_fast_add_string_static(vm->result,
							inst->data.kv.key, inst->aux,
							inst->data.kv.val, vlen);
			}
		}
		vm->pc++;
		return 1;
	}

	/*=== Assertions ===*/

	case OP_ASSERT_CHAR: {
		if (remaining < 1) return -1;
		if (*vm->ip != inst->data.str[0]) return -1;
		vm->pc++;
		return 1;
	}

	case OP_ASSERT_END: {
		if (remaining > 0) return -1;
		vm->pc++;
		return 1;
	}

	case OP_ASSERT_START: {
		if (vm->ip != vm->input) return -1;
		vm->pc++;
		return 1;
	}

	/*=== Special ===*/

	case OP_SYSLOG_PRI: {
		const char *p;
		const char *end;
		uint32_t pri;
		int digits;
		uint8_t facility;
		uint8_t severity;

		if (remaining < 3) return -1;
		if (vm->ip[0] != '<') return -1;

		p = vm->ip + 1;
		end = vm->input_end;
		pri = 0;
		digits = 0;

		while (p < end && *p >= '0' && *p <= '9' && digits < 3) {
			pri = pri * 10 + (*p - '0');
			p++;
			digits++;
		}

		if (p >= end || *p != '>' || digits == 0) return -1;
		if (pri > 191) return -1;
		p++;

		facility = pri / 8;
		severity = pri % 8;

		vm_add_int_field(vm, "facility", facility);
		vm_add_int_field(vm, "severity", severity);

		vm->ip = p;
		vm->pc++;
		return 1;
	}

	/*=== iptables name=value ===*/

	case OP_V2_IPTABLES: {
		const char *ctx_name = turbo_iname(vm, inst, inst->data.str);

		if (vm_v2_iptables(vm, ctx_name) != 1)
			return -1;
		vm->pc++;
		return 1;
	}

	/*=== CEE-syslog ===*/

	case OP_CEE_SYSLOG: {
		const char *name = turbo_iname(vm, inst, inst->data.str);
		const char *p = vm->ip;
		size_t rem = remaining;
		size_t json_len;

		/* Must start with "@cee:" (5 chars) */
		if (rem < 6) return -1;
		if (memcmp(p, "@cee:", 5) != 0) return -1;
		p += 5;
		rem -= 5;

		/* Skip optional whitespace after ':' */
		while (rem > 0 && (*p == ' ' || *p == '\t')) {
			p++;
			rem--;
		}

		/* Must have '{' for JSON object */
		if (rem == 0 || *p != '{') return -1;

		/* Parse JSON body */
		if (parse_json(p, rem, &json_len) != 0) return -1;

		/* JSON must consume rest of input */
		if (json_len != rem) return -1;

		vm_add_string_field(vm, name, p, json_len);
		vm->ip = p + json_len;
		vm->pc++;
		return 1;
	}

	/*=== Checkpoint LEA ===*/

	case OP_CHECKPOINT_LEA: {
		const char *ctx_name = turbo_iname(vm, inst, inst->data.char_to.name);
		const char term = (char)inst->data.char_to.delim;

		if (vm_checkpoint_lea(vm, ctx_name, term) != 1)
			return -1;
		vm->pc++;
		return 1;
	}

	/*=== CEF header ===*/

	case OP_CEF_HDR:
		return vm_op_cef_hdr(vm, inst);

	/*=== Debug ===*/

	case OP_NOP:
		vm->pc++;
		return 1;

	case OP_BIND:
		vm_bind(vm, inst);
		vm->pc++;
		return 1;

	case OP_KEEP_LAST:
		vm_keep_last(vm, inst);
		vm->pc++;
		return 1;

	case OP_DEBUG:
		fprintf(stderr, "[DEBUG] pc=%u ip=%zu ctx_sp=%u\n",
				vm->pc, (size_t)(vm->ip - vm->input), vm->field_ctx_sp);
		vm->pc++;
		return 1;

	default: {
		snprintf(vm->error_buf, sizeof(vm->error_buf), "unknown opcode 0x%02x at pc=%u", inst->op, vm->pc);
		vm->error = vm->error_buf;
		return -1;
	}
	}
}

#define VM_PC_SUBDONE UINT32_MAX

/*
 * Run a RET-terminated subroutine starting at target_pc. Isolates forks
 * pushed inside the sub: exhausting them fails the sub without touching
 * outer forks. Repeat is not the hot path, so this uses the switch
 * interpreter even when the outer loop is computed-goto.
 */
static int
vm_exec_sub_run(ln_vm_t *vm, uint32_t target_pc)
{
	uint8_t call0 = (uint8_t)vm->call_sp;
	uint8_t fork0 = (uint8_t)vm->fork_sp;
	uint8_t ctx0 = (uint8_t)vm->field_ctx_sp;
	uint8_t nf0 = vm->result ? vm->result->n_fields : 0;
	uint8_t nt0 = vm->result ? vm->result->n_tags : 0;
	const char *ip0 = vm->ip;
	const uint64_t MAX_INSTRUCTIONS = 100000000;

	if (vm->call_sp >= LN_VM_MAX_CALLS) {
		vm->error = "call stack overflow";
		return -1;
	}
	if (target_pc >= vm->prog->code_len) {
		vm->error = "repeat sub out of bounds";
		return -1;
	}

	vm->calls[vm->call_sp++] = VM_PC_SUBDONE;
	vm->pc = target_pc;

	while (vm->call_sp > call0) {
		int r;

		if (UNLIKELY(vm->instr_count > MAX_INSTRUCTIONS)) {
			vm->error = "instruction limit exceeded";
			return -1;
		}
		r = vm_exec_instr(vm);
		if (r < 0) {
			if (vm->fork_sp <= fork0) {
				vm->call_sp = call0;
				vm->fork_sp = fork0;
				vm->field_ctx_sp = ctx0;
				vm->ip = ip0;
				if (vm->result) {
					vm->result->n_fields = nf0;
					vm->result->n_tags = nt0;
				}
				return -1;
			}
			if (!vm_pop_fork(vm)) {
				vm->call_sp = call0;
				return -1;
			}
		}
	}
	return 0;
}

static int
vm_exec_sub(ln_vm_t *vm, uint32_t target_pc)
{
	const uint8_t floor0 = vm->sub_floor;
	int r;

	vm->sub_floor = vm->result ? vm->result->n_fields : 0;
	r = vm_exec_sub_run(vm, target_pc);
	vm->sub_floor = floor0;
	return r;
}

/*
 * Length-bounded reparse of a RAW_JSON span. write_field_value emits the
 * same span verbatim; a named repeat has to reify it as a json_object.
 * A span holding JSON null gives NULL, the null value. Any other span that
 * is not valid JSON falls back to the raw string, so the field is never
 * silently dropped to null.
 */
static json_object *
vm_parse_raw_json(const char *s, uint32_t slen)
{
	json_object *jval = NULL;
	struct json_tokener *jtok;

	if (s == NULL)
		return json_object_new_string("");
	jtok = json_tokener_new();
	if (jtok != NULL) {
		jval = json_tokener_parse_ex(jtok, s, (int)slen);
		/* A bare number, true, false or null has no closing delimiter,
		 * so the tokener waits for more input. Feeding the terminating
		 * NUL ends the value; a JSON null then comes back as NULL with
		 * success, which is what vm_field_json returns for a null. */
		if (jval == NULL
		    && fjson_tokener_get_error(jtok) == fjson_tokener_continue) {
			jval = json_tokener_parse_ex(jtok, "", 1);
			if (jval == NULL
			    && fjson_tokener_get_error(jtok) == fjson_tokener_success) {
				json_tokener_free(jtok);
				return NULL;
			}
		}
		json_tokener_free(jtok);
	}
	if (jval != NULL)
		return jval;
	return json_object_new_string_len(s, (int)slen);
}

static json_object *
vm_field_json(const ln_fast_field_t *f)
{
	switch (f->type) {
	case LN_FTYPE_STRING:
		if (f->flags & LN_FFIELD_RAW_JSON)
			return vm_parse_raw_json(f->v.str.ptr, f->v.str.len);
		return json_object_new_string_len(f->v.str.ptr, (int)f->v.str.len);
	case LN_FTYPE_STRING_INLINE:
		if (f->flags & LN_FFIELD_RAW_JSON)
			return vm_parse_raw_json(f->v.inl, (uint32_t)strlen(f->v.inl));
		return json_object_new_string(f->v.inl);
	case LN_FTYPE_INT:
		return json_object_new_int64(f->v.i);
	case LN_FTYPE_BOOL:
		return json_object_new_boolean(f->v.b);
	case LN_FTYPE_DOUBLE:
		return json_object_new_double(f->v.d);
	case LN_FTYPE_NULL:
		return NULL;
	default:
		return json_object_new_string("");
	}
}

json_object *
ln_turbo_field_json(const ln_fast_field_t *f)
{
	return vm_field_json(f);
}

/*
 * Add a field of a repeat iteration to its object. A dotted name comes from
 * a custom type inside the repeat body (w.k for %w:@u% with %k:...%), and is
 * nested the way the top-level result nests it. A name with an empty
 * segment is stored as one key. Takes ownership of val on success.
 */
static int
vm_pack_add(json_object *obj, char *key, json_object *val)
{
	char *dot = strchr(key, '.');

	while (dot != NULL && dot != key && dot[1] != '\0' && dot[1] != '.') {
		json_object *child = NULL;

		*dot = '\0';
		if (!json_object_object_get_ex(obj, key, &child)
		    || !json_object_is_type(child, json_type_object)) {
			child = json_object_new_object();
			if (child == NULL)
				return -1;
			json_object_object_add(obj, key, child);
		}
		obj = child;
		key = dot + 1;
		dot = strchr(key, '.');
	}
	json_object_object_add(obj, key, val);
	return 0;
}

static json_object *
vm_pack_iter(ln_fast_result_t *res, uint8_t n0)
{
	json_object *obj;
	json_object *dot_val = NULL;
	uint8_t i;

	obj = json_object_new_object();
	if (obj == NULL) return NULL;
	for (i = n0; i < res->n_fields; i++) {
		const ln_fast_field_t *f = &res->fields[i];
		json_object *val;
		char keybuf[256];

		if (f->name == NULL || f->name_len == 0)
			continue;
		if (f->name_len == 1 && f->name[0] == '.') {
			if (dot_val != NULL)
				json_object_put(dot_val);
			dot_val = vm_field_json(f);
			continue;
		}
		if (f->name_len >= sizeof(keybuf))
			continue;
		memcpy(keybuf, f->name, f->name_len);
		keybuf[f->name_len] = '\0';
		val = vm_field_json(f);
		if (vm_pack_add(obj, keybuf, val) != 0) {
			if (val != NULL)
				json_object_put(val);
			json_object_put(obj);
			if (dot_val != NULL)
				json_object_put(dot_val);
			return NULL;
		}
	}
	if (dot_val != NULL) {
		json_object_put(obj);
		return dot_val;
	}
	return obj;
}

static int
vm_repeat(ln_vm_t *vm, const ln_instr_t *inst)
{
	uint32_t parser_pc, while_pc, repeat_pc;
	const char *name;
	uint16_t name_len = 0;
	int merge;
	int permit;
	int n_iter = 0;
	const char *last_good;
	json_object *arr = NULL;
	const char *js;
	char *copy;
	size_t jslen;

	repeat_pc = vm->pc;
	parser_pc = (uint32_t)((int32_t)repeat_pc + inst->data.repeat.parser_off);
	while_pc = (uint32_t)((int32_t)repeat_pc + inst->data.repeat.while_off);
	if (parser_pc >= vm->prog->code_len || while_pc >= vm->prog->code_len) {
		vm->error = "repeat sub out of bounds";
		return -1;
	}

	name = turbo_iname(vm, inst, inst->data.repeat.name);
	merge = (name != NULL && name[0] == '.' && name[1] == '\0');
	permit = (inst->flags & LN_INSTR_F_REPEAT_PERMIT) != 0;
	{
		uint16_t nlen = 0;
		const char *full = vm_build_field_name(vm, name, &nlen);
		/* Discarded under "-": still consume, do not store. */
		if (!merge && (full == NULL || nlen == 0)) {
			name = NULL;
			name_len = 0;
		} else if (!merge && full != NULL) {
			name = full;
			name_len = nlen;
		}
	}

	/* Where the walker resumes on a permitted parser miss: after the last
	 * element that parsed, before the separator that followed it. */
	last_good = vm->ip;
	for (;;) {
		uint8_t n0 = vm->result ? vm->result->n_fields : 0;
		int pr;

		vm->fail_on_dup = (inst->aux & 1) != 0;
		/* Each iteration is packed into its own object, so its field
		 * names are relative to it. Under a custom type the context
		 * would prefix them (x.v, x..); the root context keeps them
		 * bare, as in the standard parser. */
		if (name != NULL && !merge) {
			if (!vm_push_field_ctx(vm, ".", false))
				goto fail;
			pr = vm_exec_sub(vm, parser_pc);
			vm_pop_field_ctx(vm);
		} else {
			pr = vm_exec_sub(vm, parser_pc);
		}
		vm->fail_on_dup = 0;
		if (pr != 0) {
			/* Walker: a parser miss fails the whole repeat unless
			 * permitMismatchInParser, which keeps what was collected. */
			if (permit) {
				if (vm->result)
					vm->result->n_fields = n0;
				vm->ip = last_good;
				break;
			}
			goto fail;
		}
		n_iter++;
		last_good = vm->ip;
		if (!merge && name != NULL && vm->result) {
			json_object *elem = vm_pack_iter(vm->result, n0);
			if (elem == NULL)
				goto fail;
			if (arr == NULL) {
				arr = json_object_new_array();
				if (arr == NULL) {
					json_object_put(elem);
					goto fail;
				}
			}
			json_object_array_add(arr, elem);
			vm->result->n_fields = n0;
		}

		if (!vm_push_field_ctx(vm, "-", false))
			goto fail;
		pr = vm_exec_sub(vm, while_pc);
		vm_pop_field_ctx(vm);
		if (pr != 0)
			break;
	}

	vm->pc = repeat_pc;
	if (merge || name == NULL)
		return 1;
	if (arr == NULL) {
		if (permit && n_iter == 0)
			return 1;
		goto fail;
	}
	js = json_object_to_json_string_ext(arr, JSON_C_TO_STRING_PLAIN);
	if (js == NULL)
		goto fail;
	jslen = strlen(js);
	copy = ln_arena_alloc(vm->arena, jslen + 1);
	if (copy == NULL)
		goto fail;
	memcpy(copy, js, jslen + 1);
	json_object_put(arr);
	arr = NULL;
	if (ln_fast_add_rawjson_static(vm->result, name, name_len,
				       copy, (uint32_t)jslen) != 0)
		return -1;
	return 1;

fail:
	if (arr != NULL)
		json_object_put(arr);
	vm->pc = repeat_pc;
	return -1;
}

/*============================================================================
 * Main Execution Loop
 *============================================================================
 *
 * Two implementations:
 *
 * 1. COMPUTED GOTO (GCC/Clang): Flat dispatch loop with direct jumps
 *    between opcode handlers. Each handler ends with NEXT() which
 *    increments pc and jumps directly to the next handler, no loop
 *    overhead, no switch bounds check. Failed handlers jump to
 *    backtrack: which pops the fork stack or returns NOMATCH.
 *
 * 2. SWITCH FALLBACK (MSVC): Traditional loop calling vm_exec_instr().
 *    Same semantics, ~20-30% slower dispatch.
 *============================================================================*/

int
ln_vm_exec(ln_vm_t *vm, const ln_program_t *prog,
		   const char *input, size_t len,
		   ln_fast_result_t *result)
{

	if (UNLIKELY(!vm || !prog || !prog->code || !input)) {
		return LN_VM_ERROR;
	}

	vm->prog = prog;
	vm->input = input;
	vm->input_end = input + len;
	vm->pc = 0;
	vm->ip = input;
	vm->fork_sp = 0;
	vm->call_sp = 0;
	vm->keep_dropped = 0;
	vm->bind_line0 = vm->bind_seq;
	vm->field_ctx_sp = 0;
	vm->sub_floor = 0;
	vm->result = result;
	vm->instr_count = 0;
	vm->backtrack_count = 0;
	vm->matched_rule = NULL;
	vm->error = NULL;
	vm->fail_on_dup = 0;

	/* The standard parser starts at the first byte. A leading space is
	 * either part of the first field (char-to keeps it) or makes that
	 * field refuse (word, number). Do not trim it here. */

	return ln_vm_continue(vm);
}

#if LN_VM_COMPUTED_GOTO

/*
 * Computed goto dispatch loop.
 *
 * All opcode handlers are labels within this single function.
 * The dispatch table maps opcode bytes → label addresses.
 * Each handler ends with NEXT() (success → advance pc and dispatch)
 * or BACKTRACK() (failure → pop fork stack or return NOMATCH).
 *
 * Local variables used by handlers:
 *   inst       - current instruction pointer
 *   remaining  - bytes remaining in input
 *   pc         - program counter (local copy, written back to vm on exit)
 *   prog       - program pointer (const, avoids vm-> indirection)
 *
 * The hot path is: DISPATCH → handler → NEXT → DISPATCH → ...
 * Each DISPATCH does: prefetch(code[pc+1]), goto *table[code[pc].op]
 */
HOT_FUNC
int
ln_vm_continue(ln_vm_t *vm)
{
	const ln_program_t *prog;
	uint32_t pc;
	const char *ip;
	const char *input_end;
	const uint64_t MAX_INSTRUCTIONS = 100000000;
	DISPATCH_INIT();

	if (UNLIKELY(!vm || !vm->prog)) {
		return LN_VM_ERROR;
	}

	/* Hoist frequently accessed fields into local variables */
	prog = vm->prog;
	pc = vm->pc;
	ip = vm->ip;
	input_end = vm->input_end;

	/* Convenience macros for the handler bodies */
	#define REMAINING()  ((size_t)(input_end - ip))
	#define INST()       (&prog->code[pc])
	#define WRITEBACK()  do { vm->pc = pc; vm->ip = ip; } while(0)

	/*
	 * VALIDATE_TARGET (security audit #5): compute a control-flow target
	 * (jump/fork/call/ret) in int64_t and range-check it against
	 * [0, code_len) BEFORE it is used or pushed. This prevents a crafted
	 * relative offset from wrapping uint32_t arithmetic back into a
	 * valid-looking-but-wrong pc. The DISPATCH bounds guard is the
	 * backstop; this yields a clean error at the offending site.
	 * `_t64` is the int64_t target expression; on success `_dst` (a
	 * uint32_t lvalue) receives the validated value.
	 */
	#define VALIDATE_TARGET(_dst, _t64) \
		do { \
			int64_t _tt = (_t64); \
			if (UNLIKELY(_tt < 0 || (uint64_t)_tt >= prog->code_len)) { \
				vm->error = "control-flow target out of bounds"; \
				WRITEBACK(); \
				return LN_VM_ERROR; \
			} \
			(_dst) = (uint32_t)_tt; \
		} while (0)

	/* Start dispatch */
	DISPATCH();

	/*=================================================================
	 * Control Flow Opcodes
	 *=================================================================*/

	CASE(halt)
		WRITEBACK();
		BACKTRACK();

	CASE(match) {
		const ln_instr_t *inst = INST();
		vm->matched_rule = inst->data.str;
		if (vm->result) {
			if (vm->result->flags & LN_FRESULT_SUPERSEDE)
				vm_resolve_supersedes(vm->result);
			ln_fast_set_rule_id(vm->result, inst->data.str);
		}
		WRITEBACK();
		return LN_VM_OK;
	}

	CASE(jump) {
		const ln_instr_t *inst = INST();
		VALIDATE_TARGET(pc, (int64_t)pc + inst->data.jump.offset);
		DISPATCH();
	}

	CASE(fork) {
		const ln_instr_t *inst = INST();
		uint32_t alt_pc;
		VALIDATE_TARGET(alt_pc, (int64_t)pc + inst->data.jump.offset);
		vm->pc = pc; vm->ip = ip; /* push_fork reads vm state */
		if (UNLIKELY(!vm_push_fork(vm, alt_pc))) {
			WRITEBACK();
			BACKTRACK();
		}
		pc++;
		DISPATCH();
	}

	CASE(fail)
		WRITEBACK();
		BACKTRACK();

	CASE(call) {
		const ln_instr_t *inst;
		uint32_t ret_pc, target_pc;
		if (UNLIKELY(vm->call_sp >= LN_VM_MAX_CALLS)) {
			vm->error = "call stack overflow";
			WRITEBACK();
			BACKTRACK();
		}
		inst = INST();
		/* Validate both the return addr (pc+1) and the call target
		 * before mutating the call stack (security audit #5). */
		VALIDATE_TARGET(ret_pc, (int64_t)pc + 1);
		VALIDATE_TARGET(target_pc, (int64_t)pc + inst->data.jump.offset);
		vm->calls[vm->call_sp++] = ret_pc;
		pc = target_pc;
		DISPATCH();
	}

	CASE(ret) {
		if (UNLIKELY(vm->call_sp == 0)) {
			vm->error = "call stack underflow";
			WRITEBACK();
			BACKTRACK();
		}
		/* Validate the popped return target (security audit #5). */
		VALIDATE_TARGET(pc, (int64_t)vm->calls[--vm->call_sp]);
		vm_commit_call(vm);
		DISPATCH();
	}

	/*=================================================================
	 * Field Context Opcodes
	 *=================================================================*/

	CASE(ctx_push) {
		const ln_instr_t *inst = INST();
		if (UNLIKELY(!vm_push_field_ctx_ex(vm, turbo_iname(vm, inst, inst->data.str), false,
						   (inst->flags & LN_INSTR_F_REBOUND) != 0))) {
			WRITEBACK();
			BACKTRACK();
		}
		NEXT();
	}

	CASE(ctx_pop) {
		if (UNLIKELY(!vm_pop_field_ctx(vm))) {
			WRITEBACK();
			BACKTRACK();
		}
		pc++;
		DISPATCH();
	}

	CASE(ctx_nest) {
		const ln_instr_t *inst = INST();
		if (UNLIKELY(!vm_push_field_ctx(vm, turbo_iname(vm, inst, inst->data.str), true))) {
			WRITEBACK();
			BACKTRACK();
		}
		pc++;
		DISPATCH();
	}

	CASE(ctx_unnest) {
		if (UNLIKELY(!vm_pop_field_ctx(vm))) {
			WRITEBACK();
			BACKTRACK();
		}
		pc++;
		DISPATCH();
	}

	/*=================================================================
	 * Literal Matching Opcodes
	 *=================================================================*/

	CASE(literal) {
		const ln_instr_t *inst = INST();
		uint16_t len;
		len = inst->aux;
		/* Inline literals live in the 60-byte union; a malformed aux must
		 * not let memcmp over-read past data.str (security audit #6b). */
		if (UNLIKELY(len > LN_INSTR_MAX_INLINE)) {
			WRITEBACK();
			BACKTRACK();
		}
		if (UNLIKELY(REMAINING() < len)) {
			WRITEBACK();
			BACKTRACK();
		}
		if (UNLIKELY(!lit_eq(ip, inst->data.str, len))) {
			WRITEBACK();
			BACKTRACK();
		}
		ip += len;
		pc++;
		DISPATCH();
	}

	CASE(literal_ext) {
		const ln_instr_t *inst = INST();
		uint32_t len;
		const char *lit;

		if (UNLIKELY(prog->strpool == NULL)) {
			WRITEBACK();
			BACKTRACK();
		}
		len = inst->data.lit_pool.len;
		if (UNLIKELY(REMAINING() < len)) {
			WRITEBACK();
			BACKTRACK();
		}
		lit = prog->strpool + inst->data.lit_pool.off;
		if (UNLIKELY(!ln_simd_memeq(ip, lit, len))) {
			WRITEBACK();
			BACKTRACK();
		}
		ip += len;
		pc++;
		DISPATCH();
	}

	CASE(literal_ci) {
		const ln_instr_t *inst = INST();
		uint16_t len;
		len = inst->aux;
		/* Bound the inline compare to the 60-byte union (security audit #6b). */
		if (UNLIKELY(len > LN_INSTR_MAX_INLINE)) {
			WRITEBACK();
			BACKTRACK();
		}
		if (UNLIKELY(REMAINING() < len)) {
			WRITEBACK();
			BACKTRACK();
		}
		for (uint16_t i = 0; i < len; i++) {
			if (tolower((unsigned char)ip[i]) !=
				tolower((unsigned char)inst->data.str[i])) {
				WRITEBACK();
				BACKTRACK();
			}
		}
		ip += len;
		pc++;
		DISPATCH();
	}

	CASE(char) {
		if (UNLIKELY(REMAINING() < 1)) {
			WRITEBACK();
			BACKTRACK();
		}
		if (UNLIKELY(*ip != INST()->data.str[0])) {
			WRITEBACK();
			BACKTRACK();
		}
		ip++;
		pc++;
		DISPATCH();
	}

	CASE(any) {
		if (UNLIKELY(REMAINING() < 1)) {
			WRITEBACK();
			BACKTRACK();
		}
		ip++;
		pc++;
		DISPATCH();
	}

	CASE(charset) {
		/* External charset bitmap: reserved but not yet used */
		WRITEBACK();
		BACKTRACK();
	}

	/*=================================================================
	 * Field Extraction Opcodes
	 *=================================================================*/

	CASE(field_string) {
		const ln_instr_t *inst = INST();
		size_t voff, vlen;
		size_t n = str_plain_len(inst, ip, REMAINING(), &voff, &vlen);

		vm->ip = ip;
		if (LIKELY(n != 0)) {
			vm_add_string_field(vm, turbo_iname(vm, inst, inst->data.str),
					    ip + voff, vlen);
		} else if (UNLIKELY(vm_field_string(vm, inst, ip, REMAINING(), &n) != 0)) {
			WRITEBACK();
			BACKTRACK();
		}
		ip += n;
		pc++;
		DISPATCH();
	}

	CASE(field_word) {
		const ln_instr_t *inst = INST();
		ln_span_t span;
		if (UNLIKELY(inst->aux != 0)) {
			size_t n = 0;
			size_t rem = REMAINING();
			if (inst->aux == 2) {
				while (n < rem && isalpha((unsigned char)ip[n]))
					n++;
			} else {
				WRITEBACK();
				BACKTRACK();
			}
			if (UNLIKELY(n == 0)) {
				WRITEBACK();
				BACKTRACK();
			}
			vm->ip = ip;
			vm_add_string_field(vm, turbo_iname(vm, inst, inst->data.str), ip, n);
			ip += n;
			pc++;
			DISPATCH();
		}
		if (UNLIKELY(ln_simd_word(ip, REMAINING(), &span) != LN_SIMD_OK)) {
			WRITEBACK();
			BACKTRACK();
		}
		vm->ip = ip; /* vm_add reads vm->ip */
		vm_add_string_field(vm, turbo_iname(vm, inst, inst->data.str), span.start, span.len);
		ip += span.consumed;
		pc++;
		DISPATCH();
	}

	CASE(field_int) {
		const ln_instr_t *inst = INST();
		int64_t value;
		size_t len;
		if (UNLIKELY(parse_number(ip, REMAINING(), &value, &len) != 0)) {
			WRITEBACK();
			BACKTRACK();
		}
		/* aux carries "maxval"; 0 means unconstrained. */
		if (UNLIKELY(inst->aux != 0
			     && (value < 0 || (uint64_t)value > (uint64_t)inst->aux))) {
			WRITEBACK();
			BACKTRACK();
		}
		vm->ip = ip;
		/* Native JSON integer with format="number", the matched string otherwise. */
		if (inst->flags & LN_INSTR_F_NUMERIC) {
			if (UNLIKELY(!vm_add_int_field(vm, turbo_iname(vm, inst, inst->data.str), value))) {
				WRITEBACK();
				BACKTRACK();
			}
		} else if (UNLIKELY(!vm_add_string_field(vm, turbo_iname(vm, inst, inst->data.str), ip, len))) {
			WRITEBACK();
			BACKTRACK();
		}
		ip += len;
		pc++;
		DISPATCH();
	}

	CASE(field_uint) {
		const ln_instr_t *inst = INST();
		int64_t value;
		size_t len;
		if (UNLIKELY(parse_number(ip, REMAINING(), &value, &len) != 0)) {
			WRITEBACK();
			BACKTRACK();
		}
		if (UNLIKELY(ip[0] == '-')) {
			WRITEBACK();
			BACKTRACK();
		}
		vm->ip = ip;
		vm_add_int_field(vm, turbo_iname(vm, inst, inst->data.str), value);
		ip += len;
		pc++;
		DISPATCH();
	}

	CASE(field_float) {
		const ln_instr_t *inst = INST();
		size_t len;
		if (UNLIKELY(parse_float(ip, REMAINING(), &len) != 0)) {
			WRITEBACK();
			BACKTRACK();
		}
		vm->ip = ip;
		/* Native JSON number with format="number" (emitted verbatim to preserve
		 * the serialization), the matched string otherwise. */
		if (inst->flags & LN_INSTR_F_NUMERIC)
			vm_add_rawjson_field(vm, turbo_iname(vm, inst, inst->data.str), ip, len);
		else
			vm_add_string_field(vm, turbo_iname(vm, inst, inst->data.str), ip, len);
		ip += len;
		pc++;
		DISPATCH();
	}

	CASE(field_ipv4) {
		const ln_instr_t *inst = INST();
		size_t len;
		if (UNLIKELY(parse_ipv4(ip, REMAINING(), &len) != 0)) {
			WRITEBACK();
			BACKTRACK();
		}
		vm->ip = ip;
		vm_add_string_field(vm, turbo_iname(vm, inst, inst->data.str), ip, len);
		ip += len;
		pc++;
		DISPATCH();
	}

	CASE(field_ipv6) {
		const ln_instr_t *inst = INST();
		size_t len;
		if (UNLIKELY(parse_ipv6(ip, REMAINING(), &len) != 0)) {
			WRITEBACK();
			BACKTRACK();
		}
		vm->ip = ip;
		vm_add_string_field(vm, turbo_iname(vm, inst, inst->data.str), ip, len);
		ip += len;
		pc++;
		DISPATCH();
	}

	CASE(field_hex) {
		const ln_instr_t *inst = INST();
		int64_t value;
		size_t len;
		if (UNLIKELY(parse_hex(ip, REMAINING(), &value, &len) != 0)) {
			WRITEBACK();
			BACKTRACK();
		}
		if (UNLIKELY(inst->aux != 0
			     && (value < 0 || (uint64_t)value > (uint64_t)inst->aux))) {
			WRITEBACK();
			BACKTRACK();
		}
		vm->ip = ip;
		/* Native JSON integer (decimal) with format="number", the matched hex
		 * literal as a string otherwise. */
		if (inst->flags & LN_INSTR_F_NUMERIC)
			vm_add_int_field(vm, turbo_iname(vm, inst, inst->data.str), value);
		else
			vm_add_string_field(vm, turbo_iname(vm, inst, inst->data.str), ip, len);
		ip += len;
		pc++;
		DISPATCH();
	}

	CASE(field_quoted) {
		const ln_instr_t *inst = INST();
		size_t start, len, consumed;
		if (UNLIKELY(inst->aux == 1)) {
			vm->ip = ip;
			consumed = vm_op_quoted_esc(vm, turbo_iname(vm, inst, inst->data.str),
						    ip, REMAINING());
			if (consumed == 0) {
				WRITEBACK();
				BACKTRACK();
			}
			ip += consumed;
			pc++;
			DISPATCH();
		}
		if (UNLIKELY(parse_op_quoted(ip, REMAINING(), &start, &len, &consumed,
					     inst->aux) != 0)) {
			WRITEBACK();
			BACKTRACK();
		}
		vm->ip = ip;
		vm_add_string_field(vm, turbo_iname(vm, inst, inst->data.str), ip + start, len);
		ip += consumed;
		pc++;
		DISPATCH();
	}

	CASE(field_char_to) {
		const ln_instr_t *inst = INST();
		char delim;
		ln_span_t span;
		int rc;
		delim = (char)inst->data.char_to.delim;
		if ((inst->flags & LN_INSTR_F_CHARSEP) && delim == 0
		    && !(inst->flags & LN_INSTR_F_CHARSET)) {
			span.start = ip;
			span.len = REMAINING();
			span.consumed = REMAINING();
			rc = LN_SIMD_OK;
		} else if (UNLIKELY(inst->flags & LN_INSTR_F_CHARSET)) {
			if (UNLIKELY(prog->strpool == NULL)) {
				WRITEBACK();
				BACKTRACK();
			}
			rc = ln_simd_char_to_set(ip, REMAINING(),
						 prog->strpool + inst->data.char_to.set_off,
						 &span);
		} else {
			rc = ln_simd_char_to(ip, REMAINING(), delim, &span);
		}
		if (UNLIKELY(rc != LN_SIMD_OK)) {
			/* char-sep matches whatever is left when no terminator is in
			 * range; char-to refuses. */
			if (!(inst->flags & LN_INSTR_F_CHARSEP)) {
				WRITEBACK();
				BACKTRACK();
			}
			span.start = ip;
			span.len = REMAINING();
			span.consumed = REMAINING();
		} else if (UNLIKELY(span.len == 0 && !(inst->flags & LN_INSTR_F_CHARSEP))) {
			/* char-to refuses an empty field. */
			WRITEBACK();
			BACKTRACK();
		}
		vm->ip = ip;
		vm_add_string_field(vm, turbo_iname(vm, inst, inst->data.char_to.name), span.start, span.len);
		ip += span.consumed;
		pc++;
		DISPATCH();
	}

	CASE(field_str_to) {
		const ln_instr_t *inst = INST();
		const char *delim;
		size_t len;
		if (UNLIKELY(prog->strpool == NULL)) {
			WRITEBACK();
			BACKTRACK();
		}
		delim = prog->strpool + inst->data.str_to.delim_off;
		if (UNLIKELY(parse_string_to(ip, REMAINING(), delim, inst->aux, &len) != 0)) {
			WRITEBACK();
			BACKTRACK();
		}
		vm->ip = ip;
		vm_add_string_field(vm, turbo_iname(vm, inst, inst->data.str_to.name), ip, len);
		ip += len;
		pc++;
		DISPATCH();
	}

	CASE(field_rest) {
		const ln_instr_t *inst = INST();
		size_t rem;
		rem = REMAINING();
		vm->ip = ip;
		vm_add_string_field(vm, turbo_iname(vm, inst, inst->data.str), ip, rem);
		ip += rem;
		pc++;
		DISPATCH();
	}

	CASE(field_json) {
		const ln_instr_t *inst = INST();
		size_t len;
		vm->ip = ip;
		/* SIMD stage-1 structural scan + scalar stage-2 flatten.
		 * On parse failure BACKTRACK restores result->n_fields from the
		 * fork snapshot, rolling back any partially-emitted leaves. */
		if (UNLIKELY(vm_json_flatten(vm, turbo_iname(vm, inst, inst->data.str), ip,
					     REMAINING(), &len, vm_rewrite_tab(vm, inst),
					     inst->flags & LN_INSTR_F_SKIPEMPTY) != 0)) {
			WRITEBACK();
			BACKTRACK();
		}
		ip += len;
		pc++;
		DISPATCH();
	}

	CASE(field_xml) {
#ifdef FEATURE_XML
		const ln_instr_t *inst = INST();
		size_t consumed;

		vm->ip = ip;
		if (UNLIKELY(vm_apply_xml(vm, inst, ip, REMAINING(), &consumed) != 0)) {
			WRITEBACK();
			BACKTRACK();
		}
		ip += consumed;
		pc++;
		DISPATCH();
#else
		(void)ip;
		WRITEBACK();
		BACKTRACK();
#endif
	}

	CASE(field_mac) {
		const ln_instr_t *inst = INST();
		size_t len;
		if (UNLIKELY(parse_mac48(ip, REMAINING(), &len) != 0)) {
			WRITEBACK();
			BACKTRACK();
		}
		vm->ip = ip;
		vm_add_string_field(vm, turbo_iname(vm, inst, inst->data.str), ip, len);
		ip += len;
		pc++;
		DISPATCH();
	}

	CASE(field_time) {
		const ln_instr_t *inst = INST();
		const char *name = turbo_iname(vm, inst, inst->data.str);
		size_t n;

		if (inst->aux == 2) {
			if (UNLIKELY(!vm_match_duration(ip, REMAINING(), &n))) {
				WRITEBACK();
				BACKTRACK();
			}
		} else {
			if (UNLIKELY(!vm_match_time(ip, REMAINING(), inst->aux != 0))) {
				WRITEBACK();
				BACKTRACK();
			}
			n = 8;
		}
		vm->ip = ip;
		vm_add_string_field(vm, name, ip, n);
		ip += n;
		pc++;
		DISPATCH();
	}

	CASE(field_kernel_ts) {
		const ln_instr_t *inst = INST();
		size_t n;

		if (UNLIKELY(parse_kernel_timestamp(ip, REMAINING(), &n) != 0)) {
			WRITEBACK();
			BACKTRACK();
		}
		vm->ip = ip;
		vm_add_string_field(vm, turbo_iname(vm, inst, inst->data.str), ip, n);
		ip += n;
		pc++;
		DISPATCH();
	}

	CASE(cisco_iface) {
		const ln_instr_t *inst = INST();

		vm->ip = ip;
		vm->pc = pc;
		if (UNLIKELY(vm_cisco_iface(vm, turbo_iname(vm, inst, inst->data.str)) != 1)) {
			WRITEBACK();
			BACKTRACK();
		}
		ip = vm->ip;
		pc++;
		DISPATCH();
	}

	CASE(repeat) {
		const ln_instr_t *inst = INST();

		WRITEBACK();
		if (UNLIKELY(vm_repeat(vm, inst) != 1)) {
			BACKTRACK();
		}
		ip = vm->ip;
		pc = vm->pc + 1;
		DISPATCH();
	}

	CASE(field_date) {
		const ln_instr_t *inst = INST();
		ln_span_t span;
		/*
		 * format="timestamp-unix"[-ms] turns the date into an epoch integer.
		 * ln_turbo_date2unix() runs the standard parser's own scan and
		 * conversion and returns a plain int64_t, so the grammar and the
		 * leap-year/offset/sub-second arithmetic exist once while the fast
		 * path still allocates nothing per message.
		 */
		if (UNLIKELY(inst->flags & LN_INSTR_F_DATE_FMT)) {
			size_t dparsed = 0;
			int64_t ts = 0;

			if (UNLIKELY(ln_turbo_date2unix((int)(inst->aux >> 8), ip,
						REMAINING(),
						(inst->aux & 0xff) == FMT_MODE_TIMESTAMP_UX_MS,
						&dparsed, &ts) != 0 || dparsed == 0)) {
				WRITEBACK();
				BACKTRACK();
			}
			vm->ip = ip;
			vm_add_int_field(vm, turbo_iname(vm, inst, inst->data.str), ts);
			ip += dparsed;
			pc++;
			DISPATCH();
		}
		if (LIKELY(inst->aux == LN_DATE_AUX_RFC3164
			   || inst->aux == LN_DATE_AUX_RFC5424)) {
			const size_t dlen = turbo_date_span(inst->aux == LN_DATE_AUX_RFC5424,
							    ip, REMAINING());

			if (UNLIKELY(dlen == 0)) {
				WRITEBACK();
				BACKTRACK();
			}
			vm->ip = ip;
			vm_add_string_field(vm, turbo_iname(vm, inst, inst->data.str),
					    ip, dlen);
			ip += dlen;
			pc++;
			DISPATCH();
		}
		if (UNLIKELY(inst->aux == LN_DATE_AUX_ISO)) {
			if (UNLIKELY(ln_simd_iso_date(ip, REMAINING(), &span) != LN_SIMD_OK)) {
				WRITEBACK();
				BACKTRACK();
			}
			vm->ip = ip;
			vm_add_string_field(vm, turbo_iname(vm, inst, inst->data.str),
					    span.start, span.len);
			ip += span.consumed;
			pc++;
			DISPATCH();
		}
		if (UNLIKELY(ln_simd_timestamp(ip, REMAINING(), &span, NULL) != LN_SIMD_OK)) {
			WRITEBACK();
			BACKTRACK();
		}
		vm->ip = ip;
		vm_add_string_field(vm, turbo_iname(vm, inst, inst->data.str), span.start, span.len);
		ip += span.consumed;
		pc++;
		DISPATCH();
	}

	CASE(field_regex) {
		/* OP_FIELD_REGEX: handled via external regex engine.
		 * For now, fall through to backtrack if encountered. */
		WRITEBACK();
		BACKTRACK();
	}

	CASE(field_name_value) {
		vm->ip = ip;
		vm->pc = pc;
		if (UNLIKELY(vm_op_name_value(vm, INST()) < 0)) {
			WRITEBACK();
			BACKTRACK();
		}
		ip = vm->ip;
		pc = vm->pc;
		DISPATCH();
	}

	/*=================================================================
	 * Skipping Opcodes
	 *=================================================================*/

	CASE(skip_space) {
		const ln_instr_t *inst = INST();
		size_t ws = ln_simd_skip_space(ip, REMAINING());
		if (UNLIKELY(ws == 0)) {   /* whitespace field requires one or more */
			WRITEBACK();
			BACKTRACK();
		}
		if (inst->flags & LN_INSTR_F_STORE) {
			vm->ip = ip;
			vm_add_string_field(vm, turbo_iname(vm, inst, inst->data.str), ip, ws);
		}
		ip += ws;
		pc++;
		DISPATCH();
	}

	CASE(skip_space1) {
		size_t rem;
		size_t skipped;
		rem = REMAINING();
		if (UNLIKELY(rem == 0 || !isspace((unsigned char)ip[0]))) {
			WRITEBACK();
			BACKTRACK();
		}
		skipped = 1;
		while (skipped < rem && isspace((unsigned char)ip[skipped]))
			skipped++;
		ip += skipped;
		pc++;
		DISPATCH();
	}

	CASE(skip_n) {
		const ln_instr_t *inst = INST();
		uint16_t n;
		n = inst->aux;
		if (UNLIKELY(REMAINING() < n)) {
			WRITEBACK();
			BACKTRACK();
		}
		ip += n;
		pc++;
		DISPATCH();
	}

	CASE(skip_to) {
		const ln_instr_t *inst = INST();
		char c;
		size_t rem;
		size_t pos;
		c = inst->data.str[0];
		rem = REMAINING();
		pos = ln_simd_find_char(ip, rem, c);
		if (UNLIKELY(pos >= rem)) {
			WRITEBACK();
			BACKTRACK();
		}
		ip += pos;
		pc++;
		DISPATCH();
	}

	CASE(skip_past) {
		const ln_instr_t *inst = INST();
		char c;
		size_t rem;
		size_t pos;
		c = inst->data.str[0];
		rem = REMAINING();
		pos = ln_simd_find_char(ip, rem, c);
		if (UNLIKELY(pos >= rem)) {
			WRITEBACK();
			BACKTRACK();
		}
		ip += pos + 1;
		pc++;
		DISPATCH();
	}

	CASE(skip_line) {
		size_t rem;
		size_t pos;
		rem = REMAINING();
		pos = ln_simd_find_char(ip, rem, '\n');
		ip += (pos < rem) ? pos + 1 : rem;
		pc++;
		DISPATCH();
	}

	/*=================================================================
	 * Tag / Rule ID Opcodes
	 *=================================================================*/

	CASE(tag) {
		const ln_instr_t *inst = INST();
		if (vm->result && inst->data.str[0]) {
			ln_fast_add_tag(vm->result, inst->data.str);
		}
		pc++;
		DISPATCH();
	}

	CASE(rule_id) {
		const ln_instr_t *inst = INST();
		if (vm->result && inst->data.str[0]) {
			ln_fast_set_rule_id(vm->result, inst->data.str);
		}
		pc++;
		DISPATCH();
	}

	CASE(field_xf) {
		vm_field_xf(vm, INST());
		pc++;
		DISPATCH();
	}

	CASE(static_field) {
		const ln_instr_t *inst = INST();
		if (vm->result) {
			const char *key = NULL;
			const char *val = NULL;
			uint32_t vlen = 0;

			if (inst->flags & LN_INSTR_F_KV_POOL) {
				if (prog->strpool) {
					key = prog->strpool + inst->data.kv_pool.key_off;
					val = prog->strpool + inst->data.kv_pool.val_off;
					vlen = inst->data.kv_pool.val_len;
				}
			} else if (inst->data.kv.key[0]) {
				key = inst->data.kv.key;
				val = inst->data.kv.val;
				vlen = (uint32_t)strlen(inst->data.kv.val);
			}
			/* Resolve like any other field: a static field inside a context
			 * takes its prefix, ".." takes the enclosing name, and "-" stores
			 * nothing. Adding it raw skipped all three. */
			if (key != NULL) {
				uint16_t nlen;
				const char *full = vm_build_field_name(vm, key, &nlen);

				if (full != NULL && full[0] != '\0') {
					if (inst->flags & LN_INSTR_F_ANNOT)
						ln_fast_set_string_static(vm->result, vm_field_floor(vm), full,
									  nlen, val, vlen);
					else
						ln_fast_add_string_static(vm->result, full,
									  nlen, val, vlen);
				}
			}
		}
		pc++;
		DISPATCH();
	}

	/*=================================================================
	 * Assertion Opcodes
	 *=================================================================*/

	CASE(assert_char) {
		if (UNLIKELY(REMAINING() < 1 || *ip != INST()->data.str[0])) {
			WRITEBACK();
			BACKTRACK();
		}
		pc++;
		DISPATCH();
	}

	CASE(assert_end) {
		if (UNLIKELY(REMAINING() > 0)) {
			WRITEBACK();
			BACKTRACK();
		}
		pc++;
		DISPATCH();
	}

	CASE(assert_start) {
		if (UNLIKELY(ip != vm->input)) {
			WRITEBACK();
			BACKTRACK();
		}
		pc++;
		DISPATCH();
	}

	/*=================================================================
	 * Special Opcodes
	 *=================================================================*/

	CASE(syslog_pri) {
		size_t rem;
		const char *p;
		uint32_t pri;
		int digits;
		rem = REMAINING();
		if (UNLIKELY(rem < 3 || ip[0] != '<')) {
			WRITEBACK();
			BACKTRACK();
		}
		p = ip + 1;
		pri = 0;
		digits = 0;
		while (p < input_end && *p >= '0' && *p <= '9' && digits < 3) {
			pri = pri * 10 + (*p - '0');
			p++;
			digits++;
		}
		if (UNLIKELY(p >= input_end || *p != '>' || digits == 0 || pri > 191)) {
			WRITEBACK();
			BACKTRACK();
		}
		p++;
		vm->ip = ip;
		vm_add_int_field(vm, "facility", pri / 8);
		vm_add_int_field(vm, "severity", pri % 8);
		ip = p;
		pc++;
		DISPATCH();
	}

	CASE(syslog_ts) {
		/* OP_SYSLOG_TS: parse syslog timestamp; delegates to SIMD */
		const ln_instr_t *inst = INST();
		ln_span_t span;
		const char *name;
		if (UNLIKELY(ln_simd_timestamp(ip, REMAINING(), &span, NULL) != LN_SIMD_OK)) {
			WRITEBACK();
			BACKTRACK();
		}
		vm->ip = ip;
		/* Store as "timestamp" field if no name specified */
		name = inst->data.str[0] ? inst->data.str : "timestamp";
		vm_add_string_field(vm, name, span.start, span.len);
		ip += span.consumed;
		pc++;
		DISPATCH();
	}

	CASE(cef_hdr) {
		vm->ip = ip;
		vm->pc = pc;
		if (UNLIKELY(vm_op_cef_hdr(vm, INST()) < 0)) {
			WRITEBACK();
			BACKTRACK();
		}
		ip = vm->ip;
		pc = vm->pc;
		DISPATCH();
	}

	CASE(v2_iptables) {
		const ln_instr_t *inst = INST();
		const char *ctx_name;

		vm->ip = ip;
		vm->pc = pc;
		ctx_name = turbo_iname(vm, inst, inst->data.str);
		if (UNLIKELY(vm_v2_iptables(vm, ctx_name) != 1)) {
			WRITEBACK();
			BACKTRACK();
		}
		ip = vm->ip;
		pc++;
		DISPATCH();
	}

	CASE(cee_syslog) {
		/*
		 * Parse CEE-syslog format: "@cee:" prefix + JSON object.
		 * The JSON body is stored as the field value.
		 */
		const ln_instr_t *inst = INST();
		const char *fname;
		const char *p;
		size_t rem;
		size_t json_len;


		fname = turbo_iname(vm, inst, inst->data.str);
		rem = REMAINING();

		/* Must start with "@cee:" (5 chars) + at least '{' */
		if (UNLIKELY(rem < 6 || memcmp(ip, "@cee:", 5) != 0)) {
			WRITEBACK();
			BACKTRACK();
		}

		p = ip + 5;
		rem -= 5;

		/* Skip optional whitespace after ':' */
		while (rem > 0 && (*p == ' ' || *p == '\t')) {
			p++;
			rem--;
		}

		/* Must have '{' */
		if (UNLIKELY(rem == 0 || *p != '{')) {
			WRITEBACK();
			BACKTRACK();
		}

		/* SIMD-flatten the CEE JSON body into dotted flat keys. */
		vm->ip = ip;
		if (UNLIKELY(vm_json_flatten(vm, fname, p, rem, &json_len, NULL, 0) != 0)) {
			WRITEBACK();
			BACKTRACK();
		}

		/* JSON must consume rest of input (trailing whitespace allowed). */
		json_len += ln_simd_skip_space(p + json_len, rem - json_len);
		if (UNLIKELY(json_len != rem)) {
			WRITEBACK();
			BACKTRACK();
		}

		ip = p + json_len;
		pc++;
		DISPATCH();
	}

	CASE(checkpoint_lea) {
		const ln_instr_t *inst = INST();
		const char *ctx_name;
		char term;

		vm->ip = ip;
		vm->pc = pc;
		ctx_name = turbo_iname(vm, inst, inst->data.char_to.name);
		term = (char)inst->data.char_to.delim;
		if (UNLIKELY(vm_checkpoint_lea(vm, ctx_name, term) != 1)) {
			WRITEBACK();
			BACKTRACK();
		}
		ip = vm->ip;
		pc++;
		DISPATCH();
	}

	/*=================================================================
	 * Debug / NOP Opcodes
	 *=================================================================*/

	CASE(nop) {
		pc++;
		DISPATCH();
	}

	CASE(bind) {
		vm_bind(vm, INST());
		pc++;
		DISPATCH();
	}

	CASE(keep_last) {
		vm_keep_last(vm, INST());
		pc++;
		DISPATCH();
	}

	CASE(debug) {
		WRITEBACK();
		fprintf(stderr, "[DEBUG] pc=%u ip=%zu ctx_sp=%u\n",
				pc, (size_t)(ip - vm->input), vm->field_ctx_sp);
		pc++;
		DISPATCH();
	}

	CASE(invalid) {
		snprintf(vm->error_buf, sizeof(vm->error_buf), "unknown opcode 0x%02x at pc=%u",
				 prog->code[pc].op, pc);
		vm->error = vm->error_buf;
		WRITEBACK();
		return LN_VM_ERROR;
	}

	/*=================================================================
	 * Backtrack Handler
	 *=================================================================*/

backtrack:
	vm->pc = pc;
	vm->ip = ip;
	if (UNLIKELY(vm->instr_count > MAX_INSTRUCTIONS)) {
		vm->error = "instruction limit exceeded";
		return LN_VM_LIMIT;
	}
	if (!vm_pop_fork(vm)) {
		return LN_VM_NOMATCH;
	}
	/* Restore local variables from vm state (pop_fork wrote them) */
	pc = vm->pc;
	ip = vm->ip;
	DISPATCH();

	#undef REMAINING
	#undef INST
	#undef WRITEBACK
	#undef VALIDATE_TARGET
}

#else /* !LN_VM_COMPUTED_GOTO: switch-based fallback */

int
ln_vm_continue(ln_vm_t *vm)
{
	if (!vm || !vm->prog) {
		return LN_VM_ERROR;
	}

	const uint64_t MAX_INSTRUCTIONS = 100000000;

	for (;;) {
		if (UNLIKELY(vm->instr_count > MAX_INSTRUCTIONS)) {
			vm->error = "instruction limit exceeded";
			return LN_VM_LIMIT;
		}

		int rc = vm_exec_instr(vm);

		if (rc == 0) {
			return LN_VM_OK;
		}

		if (rc < 0) {
			if (!vm_pop_fork(vm)) {
				return LN_VM_NOMATCH;
			}
		}
	}
}

#endif /* LN_VM_COMPUTED_GOTO */

/*============================================================================
 * Debug
 *============================================================================*/

void
ln_vm_dump(const ln_vm_t *vm, FILE *fp)
{
	if (!vm || !fp) return;

	fprintf(fp, "=== VM State ===\n");
	fprintf(fp, "Program:    %s\n", vm->prog ?
			(vm->prog->name ? vm->prog->name : "(unnamed)") : "(none)");
	fprintf(fp, "PC:         %u\n", vm->pc);
	fprintf(fp, "IP offset:  %zu\n", vm->ip ? (size_t)(vm->ip - vm->input) : 0);
	fprintf(fp, "Remaining:  %zu\n", ln_vm_remaining(vm));
	fprintf(fp, "Fork SP:    %u\n", vm->fork_sp);
	fprintf(fp, "Call SP:    %u\n", vm->call_sp);
	fprintf(fp, "Field Ctx:  %u\n", vm->field_ctx_sp);
	fprintf(fp, "Instr cnt:  %lu\n", (unsigned long)vm->instr_count);
	fprintf(fp, "Backtracks: %lu\n", (unsigned long)vm->backtrack_count);
	fprintf(fp, "Matched:    %s\n", vm->matched_rule ? vm->matched_rule : "(none)");
	fprintf(fp, "Error:      %s\n", vm->error ? vm->error : "(none)");

	if (vm->field_ctx_sp > 0) {
		fprintf(fp, "Field context stack:\n");
		for (uint32_t i = 0; i < vm->field_ctx_sp; i++) {
			fprintf(fp, "  [%u] \"%s\" (nested=%d)\n",
					i, vm->field_ctx[i].name ? vm->field_ctx[i].name : "(null)",
					vm->field_ctx[i].is_nested);
		}
	}

	if (vm->ip && vm->input_end > vm->ip) {
		size_t show = (size_t)(vm->input_end - vm->ip);
		if (show > 40) show = 40;
		fprintf(fp, "At input:   \"%.*s%s\"\n", (int)show, vm->ip,
				show < (size_t)(vm->input_end - vm->ip) ? "..." : "");
	}
	fprintf(fp, "\n");
}

void
ln_vm_set_trace(ln_vm_t *vm, bool enable)
{
	(void)vm;
	(void)enable;
#ifdef LN_VM_TRACE
	g_trace_enabled = enable;
#endif
}

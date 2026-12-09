/*
 * Deterministic smoke for rewrite=, plus an optional libFuzzer entry.
 *
 *   clang -fsanitize=fuzzer,address -DREWRITE_LIBFUZZER -I src \
 *         -o rewrite_fuzz tests/rewrite_fuzz.c src/.libs/liblognorm.a ...
 *   ./rewrite_fuzz -max_total_time=30
 *
 * make check runs main(), which feeds generated JSON objects, CEF records,
 * XML events (with --enable-xml), their mutations and raw bytes through
 * both engines. It checks that every stored key is a rewrite destination,
 * and that both engines store the same values when both match.
 *
 * This file is part of the liblognorm project, released under ASL 2.0.
 */
#include "config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "liblognorm.h"
#include "lognorm.h"

static const char RB[] =
	"version=2\n"
	"rewrite=e:src_ip=source.ip\n"
	"rewrite=e:proto=network.transport|lower\n"
	"rewrite=e:alert.signature_id=rule.id\n"
	"annotate=e:+event.action=\"ids_alert\"\n"
	"rule=e:%.:json%\n"
	"rewrite=c:src=source.ip\n"
	"rewrite=c:proto=network.transport|lower\n"
	"rewrite=c:Name=rule.name\n"
	"rewrite=c:Severity=event.severity\n"
	"rewrite=c:act=rule.name\n"
	"rule=c:%.:cef%\n"
#ifdef FEATURE_XML
	"rewrite=x:Event.System.EventID=event.code\n"
	"rewrite=x:Event.System.Provider.@Name=event.provider\n"
	"rewrite=x:Event.Data=event.reason|lower\n"
	"rewrite=x:Event.Data.@Name=event.kind\n"
	"rule=x:%.:xml%\n"
#endif
	;

static const char *const ALLOWED[] = {
	"source.ip",
	"network.transport",
	"rule.id",
	"rule.name",
	"event.action",
	"event.severity",
	"event.code",
	"event.provider",
	"event.reason",
	"event.kind",
	"event.tags",
	"tags",
	"unparsed-data",
	"unparsed-data-binary",
	NULL
};

static int
allowed_path(const char *path)
{
	int i;

	for (i = 0; ALLOWED[i] != NULL; i++) {
		if (strcmp(path, ALLOWED[i]) == 0)
			return 1;
	}
	return 0;
}

/* Walk every leaf. Return -1 if a key is outside the rewrite destinations. */
static int
check_obj(struct json_object *o, char *path, size_t plen)
{
	struct json_object_iterator it, end;

	if (o == NULL || !json_object_is_type(o, json_type_object))
		return 0;
	it = json_object_iter_begin(o);
	end = json_object_iter_end(o);
	while (!json_object_iter_equal(&it, &end)) {
		const char *key = json_object_iter_peek_name(&it);
		struct json_object *val = json_object_iter_peek_value(&it);
		size_t klen = strlen(key);
		size_t saved = plen;

		if (plen + (plen ? 1 : 0) + klen >= 512)
			return -1;
		if (plen)
			path[plen++] = '.';
		memcpy(path + plen, key, klen);
		plen += klen;
		path[plen] = '\0';
		if (json_object_is_type(val, json_type_object)) {
			if (check_obj(val, path, plen) != 0)
				return -1;
		} else if (!allowed_path(path)) {
			/* A flat destination ("source.ip") is one key. */
			if (!allowed_path(key))
				return -1;
		}
		plen = saved;
		path[plen] = '\0';
		json_object_iter_next(&it);
	}
	return 0;
}

/* Leaves of a document as "path=value", into a flat object keyed by the
 * dotted path. The walker stores "source.ip" as one key and turbo nests
 * it; both give the same path here. Tags and annotations are left out. */
static void
collect(struct json_object *o, char *path, size_t plen, struct json_object *out)
{
	struct json_object_iterator it, end;

	if (o == NULL || !json_object_is_type(o, json_type_object))
		return;
	it = json_object_iter_begin(o);
	end = json_object_iter_end(o);
	while (!json_object_iter_equal(&it, &end)) {
		const char *key = json_object_iter_peek_name(&it);
		struct json_object *val = json_object_iter_peek_value(&it);
		size_t klen = strlen(key);

		if (plen + (plen ? 1 : 0) + klen < 512) {
			size_t at = plen;

			if (plen)
				path[at++] = '.';
			memcpy(path + at, key, klen);
			path[at + klen] = '\0';
			if (json_object_is_type(val, json_type_object))
				collect(val, path, at + klen, out);
			else if (strcmp(path, "tags") != 0
				 && strcmp(path, "event.tags") != 0
				 && strcmp(path, "event.action") != 0)
				json_object_object_add(out, path, json_object_new_string(
					json_object_to_json_string_ext(val,
						JSON_C_TO_STRING_PLAIN)));
			path[plen] = '\0';
		}
		json_object_iter_next(&it);
	}
}

static unsigned both_matched;

static int
same_values(struct json_object *w, struct json_object *t)
{
	struct json_object *fw = json_object_new_object();
	struct json_object *ft = json_object_new_object();
	char path[512];
	int rc;

	both_matched++;
	path[0] = '\0';
	collect(w, path, 0, fw);
	path[0] = '\0';
	collect(t, path, 0, ft);
	rc = json_object_object_length(fw) == json_object_object_length(ft);
	if (rc) {
		struct json_object_iterator it = json_object_iter_begin(fw);
		struct json_object_iterator end = json_object_iter_end(fw);

		while (rc && !json_object_iter_equal(&it, &end)) {
			struct json_object *other = NULL;

			if (!json_object_object_get_ex(ft,
					json_object_iter_peek_name(&it), &other)
			    || strcmp(json_object_get_string(other),
				json_object_get_string(json_object_iter_peek_value(&it))) != 0)
				rc = 0;
			json_object_iter_next(&it);
		}
	}
	if (!rc)
		fprintf(stderr, "rewrite_fuzz: walker %s turbo %s\n",
			json_object_to_json_string(fw), json_object_to_json_string(ft));
	json_object_put(fw);
	json_object_put(ft);
	return rc;
}

static int
exercise(ln_ctx walk, ln_ctx turbo, const char *msg, size_t len)
{
	struct json_object *doc = NULL;
	struct json_object *tdoc = NULL;
	char path[512];
	char *rendered = NULL;
	size_t n = 0;
	int rc = 0;
	int wmatch = 0;

	/* A rejected line still returns a document (unparsed-data). Free it
	 * on every path. Leaving it for the next input is a leak, and the
	 * fuzzer dies on it. */
	if (ln_normalize(walk, msg, len, &doc) == 0 && doc != NULL) {
		path[0] = '\0';
		if (check_obj(doc, path, 0) != 0)
			rc = -1;
		wmatch = !json_object_object_get_ex(doc, "unparsed-data", NULL);
	}
	if (turbo != NULL
	    && ln_normalize_to_str(turbo, msg, len, &rendered, &n) == 0
	    && rendered != NULL) {
		tdoc = json_tokener_parse(rendered);
		free(rendered);
		if (tdoc != NULL) {
			path[0] = '\0';
			if (check_obj(tdoc, path, 0) != 0)
				rc = -1;
		}
	} else {
		free(rendered);
	}
	/* When both engines match, the values must be the same. */
	if (wmatch && tdoc != NULL
	    && !json_object_object_get_ex(tdoc, "unparsed-data", NULL)
	    && !same_values(doc, tdoc)) {
		size_t k;

		fprintf(stderr, "rewrite_fuzz: input \"");
		for (k = 0; k < len; k++) {
			unsigned char ch = (unsigned char)msg[k];

			if (ch >= 0x20 && ch < 0x7f && ch != '\\' && ch != '"')
				fputc(ch, stderr);
			else
				fprintf(stderr, "\\x%02x", ch);
		}
		fprintf(stderr, "\"\n");
		rc = -1;
	}
	if (doc != NULL)
		json_object_put(doc);
	if (tdoc != NULL)
		json_object_put(tdoc);
	return rc;
}

/* ln_normalize takes a length, not a C string. Hand the engines an exact
 * heap copy with no NUL after it, so a sanitizer build sees any read past
 * the end of the message. */
static int
exercise_exact(ln_ctx walk, ln_ctx turbo, const char *msg, size_t len)
{
	char *copy = malloc(len != 0 ? len : 1);
	int rc;

	if (copy == NULL)
		return -1;
	memcpy(copy, msg, len);
	rc = exercise(walk, turbo, copy, len);
	free(copy);
	return rc;
}

#ifdef REWRITE_LIBFUZZER
int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static ln_ctx walk, turbo;
	static int ready;

	if (!ready) {
		walk = ln_initCtx();
		turbo = ln_initCtx();
		if (walk == NULL || turbo == NULL)
			return 0;
		ln_setCtxOpts(turbo, LN_CTXOPT_TURBO | LN_CTXOPT_TURBO_STRICT);
		if (ln_loadSamplesFromString(walk, RB) != 0
		    || ln_loadSamplesFromString(turbo, RB) != 0)
			abort();
		ready = 1;
	}
	if (size > 4096)
		size = 4096;
	exercise(walk, turbo, (const char *)data, size);
	return 0;
}
#else
static uint32_t
xorshift(uint32_t *s)
{
	uint32_t x = *s;

	x ^= x << 13;
	x ^= x >> 17;
	x ^= x << 5;
	*s = x;
	return x;
}

static void
gen_json(char *out, size_t cap, uint32_t *st)
{
	static const char *keys[] = {
		"src_ip", "proto", "junk", "dest_port", "alert", "ok"
	};
	size_t used = 0;
	int n, i;

	n = (int)(xorshift(st) % 8);
	if (used + 1 >= cap)
		return;
	out[used++] = '{';
	for (i = 0; i < n && used + 32 < cap; i++) {
		const char *k = keys[xorshift(st) % 6];

		if (i)
			out[used++] = ',';
		used += (size_t)snprintf(out + used, cap - used,
			"\"%s\":", k);
		if (strcmp(k, "alert") == 0)
			used += (size_t)snprintf(out + used, cap - used,
				"{\"signature_id\":%u}", xorshift(st) % 1000);
		else if (strcmp(k, "proto") == 0)
			used += (size_t)snprintf(out + used, cap - used,
				"\"%s\"", (xorshift(st) & 1) ? "TCP" : "udp");
		else
			used += (size_t)snprintf(out + used, cap - used,
				"\"v%u\"", xorshift(st) % 50);
	}
	if (used + 1 < cap)
		out[used++] = '}';
	out[used] = '\0';
}

/* A CEF record whose extensions come in any order, some repeated. */
static void
gen_cef(char *out, size_t cap, uint32_t *st)
{
	static const char *keys[] = { "src", "proto", "act", "dst", "msg" };
	size_t used;
	int n, i;

	/* One draw per statement: the order in which a compiler evaluates
	 * call arguments is unspecified, and the inputs must not depend on it. */
	uint32_t r[5];

	for (i = 0; i < 5; i++)
		r[i] = xorshift(st);
	used = (size_t)snprintf(out, cap, "CEF:0|V%u|P|1.%u|%u|N%u|%u|",
		r[0] % 3, r[1] % 9, r[2] % 500, r[3] % 7, r[4] % 11);
	n = (int)(xorshift(st) % 6);
	for (i = 0; i < n && used + 32 < cap; i++) {
		const char *k = keys[xorshift(st) % 5];
		const uint32_t kind = xorshift(st);
		const uint32_t num = xorshift(st);

		used += (size_t)snprintf(out + used, cap - used, "%s%s=%s%u",
			i ? " " : "", k, (kind & 1) ? "TcP" : "v", num % 50);
	}
	out[used < cap ? used : cap - 1] = '\0';
}

/* An XML event whose elements come in any order, some missing or
 * repeated, with and without attributes. */
static void
gen_xml(char *out, size_t cap, uint32_t *st)
{
	size_t used;
	uint32_t a, b;
	int n, i;

	used = (size_t)snprintf(out, cap, "<Event>");
	n = (int)(xorshift(st) % 6);
	for (i = 0; i < n && used + 64 < cap; i++) {
		switch (xorshift(st) % 4) {
		case 0:
			a = xorshift(st);
			used += (size_t)snprintf(out + used, cap - used,
				"<System><EventID>%u</EventID></System>", a % 9999);
			break;
		case 1:
			a = xorshift(st);
			used += (size_t)snprintf(out + used, cap - used,
				"<System><Provider Name=\"P%u\"/></System>", a % 9);
			break;
		case 2:
			a = xorshift(st);
			b = xorshift(st);
			used += (size_t)snprintf(out + used, cap - used,
				"<Data Name=\"K%u\">VaL%u</Data>", a % 9, b % 9);
			break;
		default:
			a = xorshift(st);
			used += (size_t)snprintf(out + used, cap - used,
				"<Other a=\"%u\">x</Other>", a % 9);
			break;
		}
	}
	if (used + 9 < cap)
		used += (size_t)snprintf(out + used, cap - used, "</Event>");
	out[used < cap ? used : cap - 1] = '\0';
}

/* Flip, drop or duplicate a few bytes of a well-formed record. */
static void
mutate(char *buf, size_t cap, uint32_t *st)
{
	size_t len = strlen(buf);
	int k, n = 1 + (int)(xorshift(st) % 3);

	for (k = 0; k < n && len > 0; k++) {
		size_t at = xorshift(st) % len;

		switch (xorshift(st) % 3) {
		case 0:
			buf[at] = (char)(xorshift(st) & 0xff);
			if (buf[at] == '\0')
				buf[at] = '<';
			break;
		case 1:
			memmove(buf + at, buf + at + 1, len - at);
			len--;
			break;
		default:
			if (len + 1 < cap) {
				memmove(buf + at + 1, buf + at, len - at + 1);
				len++;
			}
			break;
		}
	}
}

int
main(void)
{
	ln_ctx walk, turbo;
	uint32_t st = 0xC0FFEEu;
	int i, bad = 0;
	char buf[512];
	static const char *nasty[] = {
		"", "{", "}", "[]", "null", "{\"src_ip\":",
		"{\"src_ip\":\"a\",\"src_ip\":\"b\"}",
		"{\"a\":{\"b\":{\"c\":{\"d\":1}}}}",
		"CEF:0|", "CEF:0|a|b|c|d|e|f|", "CEF:0|a|b|c|d|e|f|src=",
		"CEF:0|Vend|Prod|1.0|100|Lo<", "CEF:0|Vend|Prod|1.0|100|Lo\\",
		"CEF:0|a|b|c|d|e|f|src", "CEF:0|a|b|c|d|e|f|src=1 dst",
		"CEF:0|a|b|c|d|e|f|src=\\", "CEF:0|a\\|b|c|d|e|f|g|act=x",
		"<", "<>", "<Event>", "<Event/>", "<Event><Data Name=\"a\"/></Event>",
		"<!DOCTYPE Event [<!ENTITY e \"x\">]><Event><Data>&e;</Data></Event>",
		"<Event><Data>&undeclared;</Data></Event>",
		"<Event><System><EventID>1</EventID><EventID>2</EventID></System></Event>",
		NULL
	};

	walk = ln_initCtx();
	turbo = ln_initCtx();
	if (walk == NULL || turbo == NULL)
		return 1;
	ln_setCtxOpts(turbo, LN_CTXOPT_TURBO | LN_CTXOPT_TURBO_STRICT);
	if (ln_loadSamplesFromString(walk, RB) != 0
	    || ln_loadSamplesFromString(turbo, RB) != 0) {
		fprintf(stderr, "rewrite_fuzz: rulebase rejected\n");
		return 1;
	}
	for (i = 0; nasty[i] != NULL; i++) {
		if (exercise_exact(walk, turbo, nasty[i], strlen(nasty[i])) != 0)
			bad++;
	}
	for (i = 0; i < 500; i++) {
		uint32_t n = xorshift(&st) % 64;
		uint32_t j;

		for (j = 0; j < n; j++)
			buf[j] = (char)(xorshift(&st) & 0xff);
		if (exercise_exact(walk, turbo, buf, n) != 0)
			bad++;
	}
	for (i = 0; i < 500; i++) {
		gen_json(buf, sizeof(buf), &st);
		if (exercise_exact(walk, turbo, buf, strlen(buf)) != 0)
			bad++;
	}
	for (i = 0; i < 2000; i++) {
		if (i & 1)
			gen_xml(buf, sizeof(buf), &st);
		else
			gen_cef(buf, sizeof(buf), &st);
		if (exercise_exact(walk, turbo, buf, strlen(buf)) != 0)
			bad++;
		mutate(buf, sizeof(buf), &st);
		if (exercise_exact(walk, turbo, buf, strlen(buf)) != 0)
			bad++;
	}
	ln_exitCtx(walk);
	ln_exitCtx(turbo);
	if (bad != 0) {
		fprintf(stderr, "rewrite_fuzz: %d invariant failure(s)\n", bad);
		return 1;
	}
	printf("rewrite_fuzz: ok, %u lines matched by both engines\n",
		both_matched);
	return 0;
}
#endif

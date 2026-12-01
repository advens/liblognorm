/**
 * @file field_name_after_exitctx.c
 * @brief The object ln_normalize() returns outlives its context.
 *
 * A caller may keep the result of ln_normalize() after ln_exitCtx(), for
 * instance a message still queued when rsyslog reloads its rulebase on HUP.
 * The keys of that object must therefore not point into the parse DAG,
 * whose field names ln_exitCtx() frees.
 *
 * @copyright 2026 Advens. Released under ASL 2.0.
 */
#include "config.h"
#include "liblognorm.h"
#include "lognorm.h"
#include "pdag.h"

#include <json.h>
#include <stdio.h>
#include <string.h>

static const char *names[64];
static int nnames;

static void
collect_names(const struct ln_pdag *const dag)
{
	if(dag == NULL)
		return;
	for(int i = 0 ; i < dag->nparsers ; i++) {
		const ln_parser_t *const prs = &dag->parsers[i];
		if(prs->name != NULL && nnames < (int)(sizeof(names) / sizeof(names[0])))
			names[nnames++] = prs->name;
		collect_names(prs->node);
	}
}

static int
key_in_dag(const char *const key)
{
	for(int i = 0 ; i < nnames ; i++)
		if(names[i] == key)
			return 1;
	return 0;
}

int
main(void)
{
	static const char rulebase[] =
		"version=2\n"
		"rule=:%host:word% %app:word% %.:json%\n";
	static const char input[] = "srv1 sshd {\"user\":\"root\",\"n\":1}";
	static const char *const expect[][2] = {
		{"host", "srv1"}, {"app", "sshd"}, {"user", "root"}, {"n", "1"}
	};
	struct json_object *json = NULL;
	ln_ctx ctx = ln_initCtx();
	int ret = 1;

	if(ctx == NULL)
		return ret;
	if(ln_loadSamplesFromString(ctx, rulebase) != 0
	   || ln_normalize(ctx, input, strlen(input), &json) != 0 || json == NULL) {
		fprintf(stderr, "rulebase did not load or input did not parse\n");
		goto done;
	}

	collect_names(ctx->pdag);
	if(nnames == 0) {
		fprintf(stderr, "no field name found in the parse DAG\n");
		goto done;
	}
	struct json_object_iterator it = json_object_iter_begin(json);
	const struct json_object_iterator itEnd = json_object_iter_end(json);
	for( ; !json_object_iter_equal(&it, &itEnd) ; json_object_iter_next(&it)) {
		const char *const key = json_object_iter_peek_name(&it);
		if(key_in_dag(key)) {
			fprintf(stderr, "key '%s' points into the parse DAG\n", key);
			goto done;
		}
	}

	ln_exitCtx(ctx);
	ctx = NULL;
	/* look up every key once the context is gone */
	if(json_object_object_length(json) != 4) {
		fprintf(stderr, "after ln_exitCtx(): %s\n", json_object_to_json_string(json));
		goto done;
	}
	for(size_t i = 0 ; i < sizeof(expect) / sizeof(expect[0]) ; i++) {
		struct json_object *val = NULL;
		if(!json_object_object_get_ex(json, expect[i][0], &val)
		   || strcmp(json_object_get_string(val), expect[i][1]) != 0) {
			fprintf(stderr, "after ln_exitCtx(): '%s' is not '%s' in %s\n",
				expect[i][0], expect[i][1], json_object_to_json_string(json));
			goto done;
		}
	}
	ret = 0;

done:
	if(json != NULL)
		json_object_put(json);
	if(ctx != NULL)
		ln_exitCtx(ctx);
	return ret;
}

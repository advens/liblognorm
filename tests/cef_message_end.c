/*
 * ln_normalize() takes a length, not a C string. Feed CEF records that end
 * inside the header or on an extension name as exact-length heap copies with
 * no NUL after them, through a v1 rulebase (loaded from a file, the only way
 * to get the v1 engine) and a v2 rulebase. Each must be a no-match;
 * a sanitizer build also reports any read past the end of the copy.
 *
 * This file is part of the liblognorm project, released under ASL 2.0.
 */
#include "config.h"
#include "liblognorm.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int
run(const char *v1file, const char *rulebase, const char *msg, int want_match)
{
	struct json_object *json = NULL;
	ln_ctx ctx = ln_initCtx();
	size_t len = strlen(msg);
	char *copy = malloc(len);
	int r, matched, bad = 1;

	if(ctx == NULL || copy == NULL)
		goto done;
	memcpy(copy, msg, len);
	if(v1file != NULL) {
		if(ln_loadSamples(ctx, v1file) != 0)
			goto done;
	} else if(ln_loadSamplesFromString(ctx, rulebase) != 0) {
		goto done;
	}
	r = ln_normalize(ctx, copy, len, &json);
	/* the v1 engine returns 0 on a no-match and adds unparsed-data */
	matched = (r == 0 && json != NULL
		   && !json_object_object_get_ex(json, "unparsed-data", NULL));
	bad = (want_match != matched);
	if(bad)
		fprintf(stderr, "cef_message_end: '%s' %s\n", msg,
			want_match ? "did not match" : "matched");
done:
	if(json != NULL)
		json_object_put(json);
	free(copy);
	if(ctx != NULL)
		ln_exitCtx(ctx);
	return bad;
}

int
main(void)
{
	static const char *const truncated[] = {
		"CEF:0|Vendor|Product|1.0|100|Lo",
		"CEF:0|Vendor|Product|1.0|100|Lo\\",
		"CEF:0|Vendor|Product|1.0|100|Login|5",
		"CEF:0|Vendor|Product|1.0|100|Login|5\\",
		"CEF:0|Vendor|Product|1.0|100|Login|5|src",
	};
	static const char valid[] = "CEF:0|Vendor|Product|1.0|100|Login|5|src=1 dst=2";
	static const char v1rule[] = "rule=:%f:cef%\n";
	const char *tmpdir = getenv("TMPDIR");
	char v1file[4096];
	const char *v1;
	size_t i, j;
	int fd, bad = 0;

	if(tmpdir == NULL || *tmpdir == '\0')
		tmpdir = "/tmp";
	if(snprintf(v1file, sizeof(v1file), "%s/cef_message_end.XXXXXX", tmpdir)
	   >= (int) sizeof(v1file))
		return 1;
	if((fd = mkstemp(v1file)) < 0)
		return 1;
	if(write(fd, v1rule, sizeof(v1rule) - 1) != (ssize_t) (sizeof(v1rule) - 1)) {
		close(fd);
		unlink(v1file);
		return 1;
	}
	close(fd);

	for(i = 0 ; i < 2 ; ++i) {
		v1 = (i == 0) ? v1file : NULL;
		for(j = 0 ; j < sizeof(truncated) / sizeof(truncated[0]) ; ++j)
			bad += run(v1, "version=2\nrule=:%f:cef%\n", truncated[j], 0);
		bad += run(v1, "version=2\nrule=:%f:cef%\n", valid, 1);
	}
	unlink(v1file);
	return bad != 0;
}

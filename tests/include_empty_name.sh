#!/bin/bash
# This file is part of the liblognorm project, released under ASL 2.0
# An include= record without a file name must fail the load cleanly.
. $srcdir/exec.sh

test_def $0 "include with an empty file name"

reset_rules
add_rule 'version=2'
add_rule 'rule=:%field:word%'
add_rule_no_LF 'include='

rc=0
(
	cd "$test_tmpdir"
	printf 'data\n' | $cmd $ln_opts -r "$(rulebase_file_name)" -e json > "$test_out" 2>&1
) || rc=$?
cat "$test_out"
if [ "$rc" -ne 1 ]; then
	echo "FAIL: expected exit 1 (rulebase not loaded), got $rc"
	exit 1
fi
assert_output_contains 'cannot load rulebase'

cleanup_tmp_files

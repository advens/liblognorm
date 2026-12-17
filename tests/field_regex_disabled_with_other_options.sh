#!/bin/bash
# This file is part of the liblognorm project, released under ASL 2.0
# Another context option must not enable regex matching.
export ln_opts='-oaddRuleLocation'
srcdir="${srcdir:-.}"
# shellcheck disable=SC1091
. "$srcdir"/exec.sh

test_def "$0" "field regex, disabled while another option is set"
add_rule 'rule=:%first:regex:[a-z]+%'
execute 'foo'
assert_output_contains '"unparsed-data": "foo"'


cleanup_tmp_files

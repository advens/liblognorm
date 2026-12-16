#!/bin/bash
# A key read from the message is data on TurboVM, as on the standard parser
# This file is part of the liblognorm project, released under ASL 2.0
#
# "-", "." and ".." are field-name directives in a rulebase. A key that a
# parser reads from the message is not a rulebase name: "-" must be stored,
# and ".." must stay under the field the parser fills instead of writing a
# value under that field's own name.
srcdir="${srcdir:-.}"
# shellcheck disable=SC1091
. "$srcdir"/exec.sh

test_def "$0" "keys read from the message are not field-name directives"

export ln_opts='-oturbostrict'

# shellcheck disable=SC2154 # test_out is set by exec.sh
lacks() {
    if LC_ALL=C grep -a -q -- "$1" "$test_out"; then
        echo "FAIL: output carries $1"
        cat "$test_out"
        exit 1
    fi
}

reset_rules
add_rule 'version=2'
add_rule 'type=@t:%kv:name-value-list%'
add_rule 'rule=:%user:@t%'
execute '..=hidden -=dash a=1'
lacks '"kv":"hidden"'
lacks '"kv": "hidden"'
assert_output_json_eq '{ "user": { "kv": { "-": "dash", "a": "1" } } }'

reset_rules
add_rule 'version=2'
add_rule 'rule=:[ %{"name":"f","type":"checkpoint-lea","terminator":"]"}%]'
execute '[ ..:hidden; -:dash; k:v ]'
lacks '"f":"hidden"'
assert_output_json_eq '{ "f": { "-": "dash", "k": "v" } }'

reset_rules
add_rule 'version=2'
add_rule 'rule=:%f:cef%'
execute 'CEF:0|V|P|1|2|n|5|..=hidden a=1'
lacks '"Extensions":"hidden"'
assert_output_json_eq '{ "f": { "Extensions": { "a": "1" } } }'

cleanup_tmp_files

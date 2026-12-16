#!/bin/bash
# A rule alternative that fails must leave no value behind
# This file is part of the liblognorm project, released under ASL 2.0
#
# Each rulebase has two rules sharing the prefix %host:word%. The first
# continues with a parser that stores several fields, one of them named
# like the prefix field, and then fails later in the line. The second rule
# matches. Both engines must report the prefix value, never the one the
# abandoned alternative parsed.
srcdir="${srcdir:-.}"
# shellcheck disable=SC1091
. "$srcdir"/exec.sh

test_def "$0" "abandoned alternative does not overwrite an earlier field"

# two rules: $1 is the first rule's body after the shared prefix
check() {
    reset_rules
    add_rule 'version=2'
    add_rule "rule=first:%$2:word% $1"
    add_rule "rule=second:%$2:word% %msg:rest%"
    local rest="${3#* }"
    execute "$3"
    assert_output_json_eq "{ \"$2\": \"$4\", \"msg\": \"${rest//\"/\\\"}\" }"
}

for engine in walker turbo; do
    if [ "$engine" == "turbo" ]; then
        export ln_opts='-oturbostrict'
    else
        export ln_opts=''
    fi

    check '%.:name-value-list%' host 'realhost host=fakehost oops' realhost
    check '%.:name-value-list% end' host 'realhost a=1 host=fakehost b=2 x' realhost
    check '%.:checkpoint-lea% end' host 'realhost host: fakehost; oops' realhost
    check '%.:v2-iptables% end' IN 'realif IN=fakeif OUT=eth1 oops' realif
    check '%.:json% end' host 'realhost {"host":"fakehost"} oops' realhost
    check '%.:cef{"rewrite":"src=host"}% end' host 'realhost CEF:0|V|P|1|2|N|3|src=fakehost oops' realhost
    check '%{"name":".","type":"repeat","parser":{"name":".","type":"name-value-list"},"while":{"type":"literal","text":","}}% end' \
        host 'realhost host=fakehost oops' realhost
    check '%{"name":".","type":"repeat","parser":[{"name":".","type":"name-value-list","separator":"/"},{"type":"literal","text":";"}],"while":{"type":"literal","text":","}}% end' \
        host 'realhost host=fakehost;,x oops' realhost

    # the alternative fails two parsers after the overwrite
    reset_rules
    add_rule 'version=2'
    add_rule 'rule=first:%host:word% %.:name-value-list% %n:number% end'
    add_rule 'rule=second:%host:word% %msg:rest%'
    execute 'realhost host=fakehost 12 oops'
    assert_output_json_eq '{ "host": "realhost", "msg": "host=fakehost 12 oops" }'

    # inside the matching alternative a later pair still replaces an earlier one
    reset_rules
    add_rule 'version=2'
    add_rule 'rule=:%host:word% %kv:name-value-list%'
    execute 'realhost a=1 a=2'
    assert_output_json_eq '{ "host": "realhost", "kv": { "a": "2" } }'
done

cleanup_tmp_files

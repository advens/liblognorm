#!/bin/bash
# A rule that binds a field name twice loads with a warning
# This file is part of the liblognorm project, released under ASL 2.0
#
# The warning goes through the error callback and names the rulebase file
# and line. The rule still loads and matches on both engines, and both keep
# the last value, once, however the rule binds the name: a named field or a
# custom type, named or merged with ".". A field discarded with "-" binds
# no name.
srcdir="${srcdir:-.}"
# shellcheck disable=SC1091
. "$srcdir"/exec.sh

test_def "$0" "warning for a field name bound twice in one rule"

add_rule 'version=2'
add_rule 'rule=:%a:word% %-:word% %-:word% %.:name-value-list%'
add_rule 'rule=:%a:word% %a:number% %b:word%'

# shellcheck disable=SC2154 # test_tmpdir and test_out are set by exec.sh
err_file="$test_tmpdir/test.err"
rb="$(rulebase_file_name)"

for opts in '' '-oturbostrict'; do
    # shellcheck disable=SC2154 # cmd is set by exec.sh
    printf 'first 12 z\n' | $cmd $opts -r "$rb" -e json >"$test_out" 2>"$err_file"
    cat "$test_out" "$err_file"

    if [ "$(grep -c 'more than once' "$err_file")" != 1 ]; then
        echo "FAIL: expected one warning"
        exit 1
    fi
    grep -F "$(basename "$rb")[3]: rule binds field 'a' more than once" "$err_file"
    grep -q '"b": *"z"' "$test_out"
    # the last value, and only that one
    grep -q '"a": *"12"' "$test_out"
    if grep -q '"first"' "$test_out"; then
        echo "FAIL: the first value of 'a' is still there"
        exit 1
    fi
done

for opts in '' '-oturbostrict'; do
    export ln_opts="$opts"
    # A parser shared with a rule that binds the name once is not affected
    reset_rules
    add_rule 'version=2'
    add_rule 'rule=:%a:word% %a:number% z'
    add_rule 'rule=:%a:word% %b:number% y'
    execute 'first 12 y'
    assert_output_json_eq '{ "a": "first", "b": "12" }'
    execute 'first 12 z'
    assert_output_json_eq '{ "a": "12" }'

    # A type body binds its own names: the last value wins there too, and
    # the calling rule is not affected
    reset_rules
    add_rule 'version=2'
    add_rule 'type=@pri:<%p:number%>%p:number%'
    add_rule 'rule=:%.:@pri% %h:word%'
    execute '<15>1 host'
    assert_output_json_eq '{ "p": "1", "h": "host" }'

    # A custom type binds a name too: merged with "." it binds the names
    # of its body, named it binds its own name. The last binding wins.
    reset_rules
    add_rule 'version=2'
    add_rule 'type=@a:%a:word%'
    add_rule 'type=@v:%v:word%'
    add_rule 'type=@w:%w:word%'
    add_rule 'rule=:%a:word% %.:@a% one'
    add_rule 'rule=:%.:@a% %a:number% two'
    add_rule 'rule=:%a:word% %a:@v% three'
    add_rule 'rule=:%a:@v% %a:word% four'
    add_rule 'rule=:%a:@v% %a:@w% five'
    execute 'x y one'
    assert_output_json_eq '{ "a": "y" }'
    execute 'x 12 two'
    assert_output_json_eq '{ "a": "12" }'
    execute 'x y three'
    assert_output_json_eq '{ "a": { "v": "y" } }'
    execute 'x y four'
    assert_output_json_eq '{ "a": "y" }'
    execute 'x y five'
    assert_output_json_eq '{ "a": { "w": "y" } }'

    # Alternatives of a type body: the one that matches decides
    reset_rules
    add_rule 'version=2'
    add_rule 'type=@bt:%a:word% %a:number%'
    add_rule 'type=@bt:%a:word% %b:word%'
    add_rule 'rule=:%x:@bt%'
    execute 'p q'
    assert_output_json_eq '{ "x": { "a": "p", "b": "q" } }'
    execute 'p 5'
    assert_output_json_eq '{ "x": { "a": "5" } }'
done


cleanup_tmp_files

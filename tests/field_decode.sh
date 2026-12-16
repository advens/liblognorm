#!/bin/bash
# "decode" on a field, on both engines, and the rulebases it refuses
# This file is part of the liblognorm project, released under ASL 2.0
#
# tests/turbo_parity.py compares the decoded values of both engines; this
# test checks the values themselves and the load-time errors.
srcdir="${srcdir:-.}"
# shellcheck disable=SC1091
. "$srcdir"/exec.sh

test_def "$0" "decode option on a field"

for ln_opts in '' '-oturbostrict'; do
    export ln_opts

    reset_rules
    add_rule 'version=2'
    add_rule 'rule=:Subject: %{"name":"subject","type":"rest","decode":"mime"}%'
    execute 'Subject: Re: =?UTF-8?Q?Eingangsbest=C3=A4tigung_Schaden_&_Tracking-ID?= =?utf-8?B?w4p0cmU=?='
    assert_output_json_eq '{ "subject": "Re: Eingangsbestätigung Schaden & Tracking-IDÊtre" }'

    # inside a user type, and a field that does not decode
    reset_rules
    add_rule 'version=2'
    add_rule 'type=@pair:%{"name":"a","type":"word","decode":"base64|lower"}% %{"name":"b","type":"word","decode":"base64"}%'
    add_rule 'rule=:%p:@pair%'
    execute 'SEVMTE8= test'
    assert_output_json_eq '{ "p": { "a": "hello", "b": "test" } }'
done

# shellcheck disable=SC2154 # test_tmpdir and cmd are set by exec.sh
err_file="$test_tmpdir/test.err"
for bad in \
    '"name":"-","type":"rest","decode":"mime"' \
    '"name":".","type":"rest","decode":"mime"' \
    '"name":"f","type":"rest","decode":"rot13"' \
    '"name":"f","type":"rest","decode":"mime|qp"' \
    '"name":"f","type":"rest","decode":1'; do
    reset_rules
    add_rule 'version=2'
    add_rule "rule=:%{$bad}%"
    # shellcheck disable=SC2154 # cmd is set by exec.sh
    printf 'x\n' | $cmd -r "$(rulebase_file_name)" -e json >/dev/null 2>"$err_file" || true
    if ! grep -q 'decode: ' "$err_file"; then
        cat "$err_file"
        echo "FAIL: {$bad} was not refused"
        exit 1
    fi
done

cleanup_tmp_files

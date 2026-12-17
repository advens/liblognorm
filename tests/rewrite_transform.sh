#!/bin/bash
# rewrite= transforms (mime, qp, base64, lower) on both engines
# This file is part of the liblognorm project, released under ASL 2.0
#
# A decoder turns the value into UTF-8 text. A value that does not decode
# (unknown charset, not base64, invalid UTF-8) is stored as it was read.
# The standard parser stores a dotted destination as one key, TurboVM
# nests it; the values are the same, so the destinations here are flat.
srcdir="${srcdir:-.}"
# shellcheck disable=SC1091
. "$srcdir"/exec.sh

test_def "$0" "rewrite= value transforms"

for ln_opts in '' '-oturbostrict'; do
    export ln_opts

    # CEF: the escapes are removed first, then the encoded words decoded
    reset_rules
    add_rule 'version=2'
    add_rule 'rewrite=cef:msg=subject|mime'
    add_rule 'rewrite=cef:cs2=other|mime'
    add_rule 'rewrite=cef:cs1=b64|base64'
    add_rule 'rewrite=cef:cs3=notb64|base64'
    add_rule 'rewrite=cef:cs4=qp|qp'
    add_rule 'rewrite=cef:suser=user|lower'
    add_rule 'rule=cef:%.:cef%'
    execute 'CEF:0|V|P|1|2|n|5|suser=Bob@Example.ORG cs1=w4p0cmUtbMOg cs3=test cs4=caf\=C3\=A9 cs2=\=?x-unknown?Q?a\=E9?\= \=?UTF-8?Q?ok?\= msg='"'"'\=?UTF-8?Q?Notre_prochaine_r\=C3\=A9union_"Etre_l\=C3\=A0"_Hauts_de_France.?\='"'"
    assert_output_json_eq '{ "subject": "'"'"'Notre prochaine réunion \"Etre là\" Hauts de France.'"'"'", "other": "=?x-unknown?Q?a=E9?= ok", "b64": "Être-là", "notb64": "test", "qp": "café", "user": "bob@example.org" }'

    # name-value-list: B and Q words, latin-1 and windows-1252, the
    # space between two words dropped, text around them kept
    reset_rules
    add_rule 'version=2'
    add_rule 'rewrite=kv:s=subject|mime'
    add_rule 'rule=kv:KV %.:name-value-list%'
    execute 'KV s="Re: =?utf-8?B?w4p0cmU=?= =?iso-8859-1?q?caf=E9?= =?windows-1252?Q?=80?= x"'
    assert_output_json_eq '{ "subject": "Re: Êtrecafé€ x" }'

    # inline JSON: decode, then lowercase
    reset_rules
    add_rule 'version=2'
    add_rule 'rewrite=js:s=subject|mime|lower'
    add_rule 'rule=js:JS %.:json%'
    execute 'JS {"s":"=?UTF-8?Q?Eingangsbest=C3=A4tigung_SCHADEN?="}'
    assert_output_json_eq '{ "subject": "eingangsbestätigung schaden" }'

    # a word that decodes to invalid UTF-8 or to a NUL stays as it was read
    reset_rules
    add_rule 'version=2'
    add_rule 'rewrite=kv:s=subject|mime'
    add_rule 'rule=kv:KV %.:name-value-list%'
    execute 'KV s==?UTF-8?Q?=FF?=x=?UTF-8?Q?=00?='
    assert_output_json_eq '{ "subject": "=?UTF-8?Q?=FF?=x=?UTF-8?Q?=00?=" }'
done

# A second decoder and an unknown transform are refused at load time
# shellcheck disable=SC2154 # test_tmpdir and cmd are set by exec.sh
err_file="$test_tmpdir/test.err"
for bad in 'mime|base64' 'rot13'; do
    reset_rules
    add_rule 'version=2'
    add_rule "rewrite=kv:s=subject|$bad"
    add_rule 'rule=kv:KV %.:name-value-list%'
    # shellcheck disable=SC2154 # cmd is set by exec.sh
    printf 'KV s=x\n' | $cmd -r "$(rulebase_file_name)" -e json >/dev/null 2>"$err_file" || true
    if ! grep -Eq 'rewrite: (only one decoder|unknown transform)' "$err_file"; then
        cat "$err_file"
        echo "FAIL: '$bad' was not refused"
        exit 1
    fi
done

cleanup_tmp_files

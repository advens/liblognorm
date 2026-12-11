#!/bin/bash
# date-rfc3164 and date-rfc5424 accept only their own format, on both engines
# This file is part of the liblognorm project, released under ASL 2.0
srcdir="${srcdir:-.}"
# shellcheck disable=SC1091
. "$srcdir"/exec.sh

test_def "$0" "each date parser keeps its own grammar and ranges"

# shellcheck disable=SC2154 # test_out is set by exec.sh
nomatch() {
    if ! LC_ALL=C grep -a -q '"unparsed-data"' "$test_out"; then
        echo "FAIL: expected a no-match for: $1"
        exit 1
    fi
}

date_rule() {
    reset_rules
    add_rule 'version=2'
    add_rule "rule=:%t:$1% end"
}

for engine in walker turbo; do
    if [ "$engine" == "turbo" ]; then
        export ln_opts='-oturbostrict'
    else
        export ln_opts=''
    fi

    date_rule date-rfc3164
    for m in '2026-12-25T23:59:59.123456Z end' 'Feb 30 23:59:89 end' \
        'Dec 32 10:00:00 end' 'Dec 25 24:00:00 end' 'Dec 25 23:60:00 end' \
        'Dex 25 23:59:59 end'; do
        execute "$m"
        nomatch "$m"
    done
    execute 'Dec  5 23:59:59 end'
    assert_output_json_eq '{ "t": "Dec  5 23:59:59" }'
    execute 'Dec 5 2025 23:59:59: end'
    assert_output_json_eq '{ "t": "Dec 5 2025 23:59:59:" }'

    date_rule date-rfc5424
    for m in 'Dec 25 23:59:59 end' '2003-13-41T25:61:15 end' \
        '2003-10-11T22:14:15 end' '2003-10-11T22:14:15.003+25:00 end' \
        '2003-10-00T22:14:15Z end'; do
        execute "$m"
        nomatch "$m"
    done
    execute '2003-10-11T22:14:15.003Z end'
    assert_output_json_eq '{ "t": "2003-10-11T22:14:15.003Z" }'
    execute '2003-08-24T05:14:15.000003-07:00 end'
    assert_output_json_eq '{ "t": "2003-08-24T05:14:15.000003-07:00" }'

    # both formats in one rulebase: the line picks the rule of its format
    reset_rules
    add_rule 'version=2'
    add_rule 'rule=:%old:date-rfc3164% end'
    add_rule 'rule=:%new:date-rfc5424% end'
    execute '2026-12-25T23:59:59Z end'
    assert_output_json_eq '{ "new": "2026-12-25T23:59:59Z" }'
    execute 'Dec 25 23:59:59 end'
    assert_output_json_eq '{ "old": "Dec 25 23:59:59" }'
done

cleanup_tmp_files

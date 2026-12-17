#!/bin/bash
# This file is part of the liblognorm project, released under ASL 2.0
# lognormalizer keeps the last byte of a final line without a newline,
# and gives an empty line a record on both engines.
srcdir="${srcdir:-.}"
# shellcheck disable=SC1091
. "$srcdir"/exec.sh

test_def "$0" "lognormalizer line input: final line without newline, empty line"
add_rule 'version=2'
add_rule 'rule=:%w:word%'

for engine in walker turbo; do
    # shellcheck disable=SC2154 # cmd is set by exec.sh
    if [ "$engine" == "turbo" ] && ! "$cmd" -oturbostrict -V >/dev/null 2>&1; then
        echo "built without TurboVM, skipping the turbo pass"
        continue
    fi
    opts=''
    [ "$engine" == "turbo" ] && opts='-oturbostrict'
    # shellcheck disable=SC2154 # test_out is set by exec.sh
    printf 'first\n\nlast' | "$cmd" ${opts:+"$opts"} -r "$(rulebase_file_name)" -e json > "$test_out"
    cat "$test_out"
    assert_output_contains '"w": "last"' || assert_output_contains '"w":"last"'
    records=$(wc -l < "$test_out")
    if [ "$records" -ne 3 ]; then
        echo "$engine: $records records for 3 lines"
        exit 1
    fi
done


cleanup_tmp_files

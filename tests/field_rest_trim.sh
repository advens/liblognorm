#!/bin/bash
# This file is part of the liblognorm project, released under ASL 2.0
# rest{"trim":"leading"} drops the whitespace before the value, on both
# engines; plain rest keeps it.
srcdir="${srcdir:-.}"
# shellcheck disable=SC1091
. "$srcdir"/exec.sh

test_def "$0" "rest with trim leading"
add_rule 'version=2'
add_rule 'rule=:cmd=%command:rest{"trim":"leading"}%'
add_rule 'rule=:raw=%command:rest%'

for engine in walker turbo; do
    # shellcheck disable=SC2154 # cmd is set by exec.sh
    if [ "$engine" == "turbo" ] && ! "$cmd" -oturbostrict -V >/dev/null 2>&1; then
        echo "built without TurboVM, skipping the turbo pass"
        continue
    fi
    if [ "$engine" == "turbo" ]; then
        export ln_opts='-oturbostrict'
    else
        unset ln_opts
    fi

    execute 'cmd=  zfs receive -s -F tank/a'
    assert_output_json_eq '{ "command": "zfs receive -s -F tank/a" }'

    execute 'cmd=exit'
    assert_output_json_eq '{ "command": "exit" }'

    execute "$(printf 'cmd=\t ps -Ao args=')"
    assert_output_json_eq '{ "command": "ps -Ao args=" }'

    execute 'cmd=   '
    assert_output_json_eq '{ "command": "" }'

    execute 'cmd='
    assert_output_json_eq '{ "command": "" }'

    execute 'raw=  zfs list'
    assert_output_json_eq '{ "command": "  zfs list" }'
done


cleanup_tmp_files

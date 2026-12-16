#!/bin/bash
# a user type tries an address first and a host name second, on both engines
# This file is part of the liblognorm project, released under ASL 2.0
srcdir="${srcdir:-.}"
# shellcheck disable=SC1091
. "$srcdir"/exec.sh

test_def "$0" "a host name made of hex letters is not taken as an IPv6 address"

for engine in walker turbo; do
    # shellcheck disable=SC2154 # cmd is set by exec.sh
    if [ "$engine" == "turbo" ] && ! "$cmd" -oturbostrict -V >/dev/null 2>&1; then
        echo "built without TurboVM, skipping the turbo pass"
        continue
    fi
    if [ "$engine" == "turbo" ]; then
        export ln_opts='-oturbostrict'
    else
        export ln_opts=''
    fi

    reset_rules
    add_rule 'version=2'
    add_rule 'type=@ip:%..:ipv4%'
    add_rule 'type=@ip:%..:ipv6%'
    add_rule 'type=@x:%dst:@ip%'
    add_rule 'type=@x:%host:char-to:]%'
    add_rule 'rule=:to[%.:@x%] end'

    execute 'to[dsthost.example] end'
    assert_output_json_eq '{ "host": "dsthost.example" }'
    execute 'to[ddd] end'
    assert_output_json_eq '{ "host": "ddd" }'
    execute 'to[cafe:1] end'
    assert_output_json_eq '{ "host": "cafe:1" }'
    execute 'to[2001:db8::1] end'
    assert_output_json_eq '{ "dst": "2001:db8::1" }'
    execute 'to[192.0.2.1] end'
    assert_output_json_eq '{ "dst": "192.0.2.1" }'
done

cleanup_tmp_files

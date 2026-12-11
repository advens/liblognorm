#!/bin/bash
# JSON members inside a repeat keep their type on both engines
# This file is part of the liblognorm project, released under ASL 2.0
#
# TurboVM keeps a number in its source spelling (a fraction, a negative
# value) as a raw JSON span. A repeat rebuilds each iteration as an object,
# and a bare number has no closing delimiter, so the parse must end at the
# end of the span. Otherwise 1.5 comes out as "1.5".
srcdir="${srcdir:-.}"
# shellcheck disable=SC1091
. "$srcdir"/exec.sh

test_def "$0" "json members keep their type inside a repeat"

for engine in walker turbo; do
    if [ "$engine" == "turbo" ]; then
        export ln_opts='-oturbostrict'
    else
        export ln_opts=''
    fi

    reset_rules
    add_rule 'version=2'
    add_rule 'rule=:a %{"name":"r", "type":"repeat",
			"parser":[ {"type":"json", "name":"."} ],
			"while":[ {"type":"literal", "text":","} ]
		  }%'
    execute 'a {"f":1.5,"n":-2,"e":1e3,"t":true,"z":null,"s":"1.5"},{"f":2.5}'
    assert_output_json_eq '{ "r": [ { "f": 1.5, "n": -2, "e": 1e3, "t": true, "z": null, "s": "1.5" }, { "f": 2.5 } ] }'
done

cleanup_tmp_files

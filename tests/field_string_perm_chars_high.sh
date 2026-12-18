#!/bin/bash
# This file is part of the liblognorm project, released under ASL 2.0
# Permitted characters at or above 0x80 (here the UTF-8 bytes of e-acute
# and of the euro sign) must index the 256-entry table as unsigned bytes.
. $srcdir/exec.sh
no_solaris10

test_def $0 "string type with permitted chars above 0x7f"

reset_rules
add_rule 'version=2'
add_rule 'rule=:a %f:string{"matching.permitted":"ab\u00e9\u20ac"}% b'

execute 'a abé€ b'
assert_output_json_eq '{"f": "abé€"}'

execute 'a abéx b'
assert_output_json_eq '{"originalmsg": "a abéx b", "unparsed-data": "abéx b" }'

echo "param array"
reset_rules
add_rule 'version=2'
add_rule 'rule=:a %f:string{"matching.permitted":[
			       {"class":"digit"},
			       {"chars":"\u00e9"}
                               ]}% b'

execute 'a 1é2 b'
assert_output_json_eq '{"f": "1é2"}'

cleanup_tmp_files

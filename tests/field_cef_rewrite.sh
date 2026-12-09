#!/bin/bash
# rewrite= on a CEF record, on the standard parser and on TurboVM
# This file is part of the liblognorm project, released under ASL 2.0
#
# With a rewrite table the CEF value is flat: mapped header fields and
# extensions are stored under their destination, at the root for %.:cef%,
# and nothing else is stored. Without one the value keeps the six header
# keys and the Extensions object. The standard parser stores a dotted
# destination as one key, TurboVM nests it; the values are the same.
srcdir="${srcdir:-.}"
# shellcheck disable=SC1091
. "$srcdir"/exec.sh

test_def "$0" "rewrite= on CEF header fields and extensions"

msg='CEF:0|Vend|Prod|1.0|100|Login failed|7|src=203.0.113.7 dst=198.51.100.2 proto=TCP act=blocked app=ssh'

# json_eq checks that the expected keys are present; this checks that a
# key is not.
# shellcheck disable=SC2154 # test_out is set by exec.sh
lacks() {
    if LC_ALL=C grep -a -q -- "$1" "$test_out"; then
        echo "FAIL: output carries $1"
        exit 1
    fi
}

for engine in walker turbo; do
    if [ "$engine" == "turbo" ]; then
        export ln_opts='-oturbostrict'
    else
        export ln_opts=''
    fi

    # rewrite off: the value is unchanged
    reset_rules
    add_rule 'version=2'
    add_rule 'rule=:%.:cef%'
    execute "$msg"
    assert_output_json_eq '{ "DeviceVendor": "Vend", "DeviceProduct": "Prod", "DeviceVersion": "1.0", "SignatureID": "100", "Name": "Login failed", "Severity": "7", "Extensions": { "src": "203.0.113.7", "dst": "198.51.100.2", "proto": "TCP", "act": "blocked", "app": "ssh" } }'

    # rewrite on: header fields and extensions at the root
    reset_rules
    add_rule 'version=2'
    add_rule 'rewrite=cef:Name=event.reason'
    add_rule 'rewrite=cef:Severity=event.severity'
    add_rule 'rewrite=cef:DeviceVendor=observer.vendor|lower'
    add_rule 'rewrite=cef:src=source.ip'
    add_rule 'rewrite=cef:dst=destination.ip'
    add_rule 'rewrite=cef:proto=network.transport|lower'
    add_rule 'rewrite=cef:act=event.action'
    add_rule 'rule=cef:%.:cef%'
    execute "$msg"
    if [ "$engine" == "turbo" ]; then
        assert_output_json_eq '{ "event": { "reason": "Login failed", "severity": "7", "action": "blocked" }, "observer": { "vendor": "vend" }, "source": { "ip": "203.0.113.7" }, "destination": { "ip": "198.51.100.2" }, "network": { "transport": "tcp" } }'
    else
        assert_output_json_eq '{ "event.reason": "Login failed", "event.severity": "7", "observer.vendor": "vend", "source.ip": "203.0.113.7", "destination.ip": "198.51.100.2", "network.transport": "tcp", "event.action": "blocked" }'
    fi
    lacks '"Extensions"'
    lacks '"DeviceProduct"'
    lacks '"DeviceVersion"'
    lacks '"SignatureID"'
    lacks '"app"'
    lacks '"ssh"'

    # a header field only, no extension mapped
    reset_rules
    add_rule 'version=2'
    add_rule 'rewrite=cef:SignatureID=event.code'
    add_rule 'rule=cef:%.:cef%'
    execute "$msg"
    if [ "$engine" == "turbo" ]; then
        assert_output_json_eq '{ "event": { "code": "100" } }'
    else
        assert_output_json_eq '{ "event.code": "100" }'
    fi
    lacks '"src"'
    lacks '"Extensions"'

    # escaped header: the unescaped value is what is stored
    execute 'CEF:0|Vend|Prod|1.0|1\|2|Test|5|src=1.2.3.4'
    if [ "$engine" == "turbo" ]; then
        assert_output_json_eq '{ "event": { "code": "1|2" } }'
    else
        assert_output_json_eq '{ "event.code": "1|2" }'
    fi

    # a named field keeps the flat value under its own name
    reset_rules
    add_rule 'version=2'
    add_rule 'rewrite=cef:Name=event.reason'
    add_rule 'rewrite=cef:src=source.ip'
    add_rule 'rule=cef:%cef:cef%'
    execute "$msg"
    if [ "$engine" == "turbo" ]; then
        assert_output_json_eq '{ "cef": { "event": { "reason": "Login failed" }, "source": { "ip": "203.0.113.7" } } }'
    else
        assert_output_json_eq '{ "cef": { "event.reason": "Login failed", "source.ip": "203.0.113.7" } }'
    fi
    lacks '"Extensions"'

    # a truncated header is still a no-match with a table
    execute 'CEF:0|Vend|Prod|1.0|100|Test'
    assert_output_json_eq '{ "unparsed-data": "CEF:0|Vend|Prod|1.0|100|Test" }'
done

cleanup_tmp_files

#!/bin/bash
# rewrite= on an inlined XML document, on the standard parser and on TurboVM
# This file is part of the liblognorm project, released under ASL 2.0
#
# The source key of an element is its dotted path from the root, local
# names only; the key of an attribute is <element path>.@<name>. Mapped
# keys are stored under their destination, unmapped ones are dropped. A
# repeated element keeps the last value. The standard parser stores a
# dotted destination as one key, TurboVM nests it; the values are the same.
srcdir="${srcdir:-.}"
# shellcheck disable=SC1091
. "$srcdir"/exec.sh

test_def "$0" "rewrite= on %.:xml%"

msg='<ev:Event xmlns:ev="urn:example:event"><System><Provider Name="Sample-Auth"/><EventID>4625</EventID><Computer>HOST-01.Example.COM</Computer></System><EventData><Data Name="First">one</Data><Data Name="Second">two</Data></EventData></ev:Event>'

# shellcheck disable=SC2154 # test_out is set by exec.sh
lacks() {
    if LC_ALL=C grep -a -q -- "$1" "$test_out"; then
        echo "FAIL: output carries $1"
        exit 1
    fi
}

# shellcheck disable=SC2154 # test_out is set by exec.sh
nomatch() {
    if ! LC_ALL=C grep -a -q '"unparsed-data"' "$test_out"; then
        echo "FAIL: expected a no-match"
        exit 1
    fi
}

for engine in walker turbo; do
    if [ "$engine" == "turbo" ]; then
        export ln_opts='-oturbostrict'
    else
        export ln_opts=''
    fi

    # rewrite off: the element tree, no attributes
    reset_rules
    add_rule 'version=2'
    add_rule 'rule=:%.:xml%'
    execute "$msg"
    assert_output_json_eq '{ "Event": { "System": { "Provider": "", "EventID": "4625", "Computer": "HOST-01.Example.COM" }, "EventData": { "Data": "two" } } }'
    lacks '"Sample-Auth"'
    lacks '"one"'

    # rewrite on
    reset_rules
    add_rule 'version=2'
    add_rule 'rewrite=x:Event.System.EventID=event.code'
    add_rule 'rewrite=x:Event.System.Provider.@Name=event.provider'
    add_rule 'rewrite=x:Event.System.Computer=host.name|lower'
    add_rule 'rewrite=x:Event.System.Level=log.level'
    add_rule 'rewrite=x:Event.EventData.Data=event.reason'
    add_rule 'rewrite=x:Event.EventData.Data.@Name=event.kind'
    add_rule 'rule=x:%.:xml%'
    execute "$msg"
    if [ "$engine" == "turbo" ]; then
        assert_output_json_eq '{ "event": { "code": "4625", "provider": "Sample-Auth", "reason": "two", "kind": "Second" }, "host": { "name": "host-01.example.com" } }'
    else
        assert_output_json_eq '{ "event.code": "4625", "event.provider": "Sample-Auth", "host.name": "host-01.example.com", "event.reason": "two", "event.kind": "Second" }'
    fi
    lacks '"Event"'
    lacks '"log'
    lacks '"one"'
    lacks '"First"'

    # elements in another order, some missing
    execute '<Event><EventData/><System><Computer>H</Computer><EventID>7</EventID></System></Event>'
    if [ "$engine" == "turbo" ]; then
        assert_output_json_eq '{ "event": { "code": "7" }, "host": { "name": "h" } }'
    else
        assert_output_json_eq '{ "event.code": "7", "host.name": "h" }'
    fi
    lacks '"event.provider"'
    lacks '"provider"'
    lacks '"reason"'

    # entities XML predefines and character references are text
    execute '<Event><System><Computer>a&amp;b&#x41;</Computer></System></Event>'
    if [ "$engine" == "turbo" ]; then
        assert_output_json_eq '{ "host": { "name": "a&ba" } }'
    else
        assert_output_json_eq '{ "host.name": "a&ba" }'
    fi

    # nothing mapped is a match with no field
    execute '<Other><x>1</x></Other>'
    lacks '"unparsed-data"'
    lacks '"x":'

    # malformed and hostile input is a no-match
    execute '<Event><System></Event>'
    nomatch
    execute '<Event><System><EventID>1</EventID></System>'
    nomatch
    execute '<Event><System><EventID>&e;</EventID></System></Event>'
    nomatch
    execute '<!DOCTYPE Event [<!ENTITY e "4625">]><Event><System><EventID>&e;</EventID></System></Event>'
    nomatch
    execute '<!DOCTYPE Event [<!ENTITY e SYSTEM "file:///etc/hosts">]><Event><System><EventID>&e;</EventID></System></Event>'
    nomatch
    execute '<!DOCTYPE Event SYSTEM "http://192.0.2.1/e.dtd"><Event/>'
    nomatch
    lol='<!DOCTYPE l [<!ENTITY a "aaaaaaaaaa">'
    prev=a
    for n in 1 2 3 4 5 6 7 8 9; do
        lol="$lol<!ENTITY a$n \"$(printf '&%s;' $prev $prev $prev $prev $prev $prev $prev $prev $prev $prev)\">"
        prev=a$n
    done
    execute "$lol]><Event>&a9;</Event>"
    nomatch
    deep=''
    for n in $(seq 1 2000); do deep="$deep<a>"; done
    deep="${deep}x"
    for n in $(seq 1 2000); do deep="$deep</a>"; done
    execute "$deep"
    nomatch
    execute "$(printf '<\001\002\377>')"
    nomatch

    # a path longer than any source key is skipped, not refused
    long=$(head -c 600 /dev/zero | tr '\0' 'n')
    execute "<Event><$long>v</$long><System><EventID>9</EventID></System></Event>"
    if [ "$engine" == "turbo" ]; then
        assert_output_json_eq '{ "event": { "code": "9" } }'
    else
        assert_output_json_eq '{ "event.code": "9" }'
    fi
done

cleanup_tmp_files

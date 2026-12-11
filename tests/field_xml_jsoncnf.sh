#!/bin/bash
# added 2021-11-14 by Theo Bertin
# This file is part of the liblognorm project, released under ASL 2.0
srcdir="${srcdir:-.}"
# shellcheck disable=SC1091
. "$srcdir"/exec.sh

test_def "$0" "XML field"
add_rule 'version=2'
add_rule 'rule=:%{"name":"field", "type":"xml"}%'

execute '<?xml version="1.0" encoding="UTF-8"?><note>This is a simple note</note>'
assert_output_json_eq '{ "field": { "note": "This is a simple note"} }'

execute '<?xml version="1.0" encoding="UTF-8"?><note><one>first note</one><two>second note</two></note>'
assert_output_json_eq '{ "field": { "note": { "one": "first note", "two": "second note" } } }'

execute '<?xml version="1.0" encoding="UTF-8"?><note/>'
assert_output_json_eq '{ "field": { "note": "" } }'

# execute '@cee: {"f1": "1", "f2": 2}'
# assert_output_json_eq '{ "field": { "f1": "1", "f2": 2 } }'

# execute '@cee:     {"f1": "1", "f2": 2}'
# assert_output_json_eq '{ "field": { "f1": "1", "f2": 2 } }'

#
# Things that MUST NOT work
#
execute '<?xml version="1.0" encoding="UTF-8"?><note>This is a simple note</note> ' # note the trailing space
assert_output_json_eq '{ "originalmsg": "<?xml version=\"1.0\" encoding=\"UTF-8\"?><note>This is a simple note<\/note> ", "unparsed-data": " " }'

execute '<?xml version="1.0" encoding="UTF-8"?><note>This is a simple note'
assert_output_json_eq '{ "originalmsg": "<?xml version=\"1.0\" encoding=\"UTF-8\"?><note>This is a simple note", "unparsed-data": "<?xml version=\"1.0\" encoding=\"UTF-8\"?><note>This is a simple note" }'

execute '<?xml version="1.0" encoding="UTF-8"?><note>This is a simple note</note2>'
assert_output_json_eq '{ "originalmsg": "<?xml version=\"1.0\" encoding=\"UTF-8\"?><note>This is a simple note</note2>", "unparsed-data": "<?xml version=\"1.0\" encoding=\"UTF-8\"?><note>This is a simple note</note2>" }'


#
# Hostile input: a miss, never a crash, never an expansion
#
# shellcheck disable=SC2154 # test_out is set by exec.sh
nomatch() {
    if ! LC_ALL=C grep -a -q '"unparsed-data"' "$test_out"; then
        echo "FAIL: expected a no-match"
        exit 1
    fi
}

# a DTD is refused, so no entity is declared or expanded
execute '<?xml version="1.0"?><!DOCTYPE note><note>x</note>'
nomatch
execute '<!DOCTYPE note [<!ENTITY e "expanded">]><note>&e;</note>'
nomatch
execute '<!DOCTYPE note [<!ENTITY e SYSTEM "file:///etc/hosts">]><note>&e;</note>'
nomatch
execute '<!DOCTYPE note SYSTEM "http://192.0.2.1/note.dtd"><note>x</note>'
nomatch
lol='<!DOCTYPE l [<!ENTITY a "aaaaaaaaaa">'
prev=a
for n in 1 2 3 4 5 6 7 8 9; do
    lol="$lol<!ENTITY a$n \"$(printf '&%s;' $prev $prev $prev $prev $prev $prev $prev $prev $prev $prev)\">"
    prev=a$n
done
execute "$lol]><l>&a9;</l>"
nomatch

# an entity that is not declared is not well-formed
execute '<note>&undeclared;</note>'
nomatch

# nesting deeper than the libxml2 limit
deep=''
for n in $(seq 1 2000); do deep="$deep<a>"; done
deep="${deep}x"
for n in $(seq 1 2000); do deep="$deep</a>"; done
execute "$deep"
nomatch

# truncated, mismatched and binary input
execute '<note><a>x</a>'
nomatch
execute '<note><a>x</b></note>'
nomatch
execute '<note attr="x>y</note>'
nomatch
execute "$(printf '<\001\002\377>')"
nomatch
execute '<>'
nomatch

# a large text node is the size of the message, no more
big=$(head -c 100000 /dev/zero | tr '\0' 'x')
execute "<note>$big</note>"
assert_output_json_eq "{ \"field\": { \"note\": \"$big\" } }"


cleanup_tmp_files

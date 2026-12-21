#!/usr/bin/env bash
# End-to-end tests: flatc makes schema + payloads, scapy wraps them in pcaps,
# tshark (with the built plugin) decodes them, and we assert on its output.
# Needs: tshark, python3 + scapy, flatc (FLATC=/path/to/flatc), a prior `make`.
set -uo pipefail
cd "$(dirname "$0")/.."

FLATC=${FLATC:-flatc}
OUT=tests/out
WS_VER=$(tshark --version | sed -n '1s/.* \([0-9]*\.[0-9]*\)\..*/\1/p')
[[ -f build/plugins/$WS_VER/epan/fbf.so ]] || { echo "run make first"; exit 2; }
command -v "$FLATC" >/dev/null || { echo "flatc not found, set FLATC"; exit 2; }

# Isolate from the user's own plugins and preferences.
export WIRESHARK_PLUGIN_DIR=$PWD/build/plugins
export WIRESHARK_CONFIG_DIR=$PWD/$OUT/config

rm -rf "$OUT" && mkdir -p "$OUT/config" || exit 2
"$FLATC" --binary --schema -o $OUT tests/monster.fbs &&
"$FLATC" -b -o $OUT tests/monster.fbs tests/monster.json &&
"$FLATC" -b --root-type Example.Weapon -o $OUT tests/monster.fbs tests/weapon.json &&
python3 -c 'print("{name:\"d\",boss:" * 40 + "{hp:1}" + "}" * 40)' > $OUT/deep.json &&
"$FLATC" -b -o $OUT tests/monster.fbs $OUT/deep.json &&
"$FLATC" --binary --schema -o $OUT tests/structs.fbs &&
"$FLATC" -b -o $OUT tests/structs.fbs tests/structs.json &&
"$FLATC" --binary --schema -o $OUT tests/unions.fbs &&
"$FLATC" -b -o $OUT tests/unions.fbs tests/unions.json &&
python3 tests/make_cases.py $OUT || { echo "fixture generation failed"; exit 2; }

pass=0 fail=0
check() {  # name expected actual
    if [[ "$3" == "$2" ]]; then
        pass=$((pass + 1)); echo "ok   $1"
    else
        fail=$((fail + 1)); printf 'FAIL %s\n  expected: %s\n  actual:   %s\n' "$1" "$2" "$3"
    fi
}
has() {  # name needle haystack
    if [[ "$3" == *"$2"* ]]; then
        pass=$((pass + 1)); echo "ok   $1"
    else
        fail=$((fail + 1)); printf 'FAIL %s\n  wanted to find: %s\n  in: %s\n' "$1" "$2" "$3"
    fi
}

SCHEMA=$OUT/monster.bfbs
# a thrown tvb exception or a dissector bug; our own expert infos do not count
EXC='_ws.malformed.expert || _ws.dissector_bug'
ts() { timeout 60 tshark -n -o fbf.udp.port:7777 "$@"; }
frame() { grep -nx "$1" $OUT/cases.txt | cut -d: -f1; }
# f CASE FIELD...: aggregated field values for one case
f() {
    local n; n=$(frame "$1"); shift
    local args=(); for e in "$@"; do args+=(-e "$e"); done
    ts -o fbf.bfbs_file:$SCHEMA -r $OUT/cases.pcap -Y "frame.number==$n" \
       -T fields -E occurrence=a -E aggregator=, -E separator='|' "${args[@]}"
}
experts() { f "$1" _ws.expert.message; }

echo "== decode"
M=fbf.Example.Monster
check "root offset + ident"   "52|MONS"                 "$(f good fbf.root_offset fbf.file_identifier)"
check "scalars hp (root,boss)" "300,900"                "$(f good $M.hp)"
check "absent field not shown" ""                       "$(f good $M.mana)"
check "strings name"          "Orc,Warlord"             "$(f good $M.name)"
check "[ubyte] as bytes"      "00010203ff"              "$(f good $M.inventory)"
check "enum raw value"        "1"                       "$(f good $M.color)"
check "struct Vec3.x"         "1.5,1,4"                 "$(f good fbf.Example.Vec3.x)"
check "struct Vec3.z"         "-3.25,3,6"               "$(f good fbf.Example.Vec3.z)"
check "vector of tables + union" "Sword,Axe,Bow"        "$(f good fbf.Example.Weapon.name)"
check "weapon damage"         "3,5,7"                   "$(f good fbf.Example.Weapon.damage)"
check "vector of strings"     "green,angry"             "$(f good $M.tags)"
check "vector of ints"        "-1,42,1000000"           "$(f good $M.scores)"
check "vector of enums"       "0,2"                     "$(f good $M.colors)"
check "bool, ulong, double"   "True|18446744073709551615|0.125" "$(f good $M.friendly $M.big $M.ratio)"
check "union types"           "1,2"                     "$(f good $M.equipped_type)"
check "union -> Shield"       "11"                      "$(f good fbf.Example.Shield.strength)"
check "info column"           "Example.Monster"         "$(f good _ws.col.info)"

V=$(ts -o fbf.bfbs_file:$SCHEMA -r $OUT/cases.pcap -Y "frame.number==$(frame good)" -V)
has "enum by name"            "color: Green (1)"        "$V"
has "union type by name"      "equipped_type: Weapon (1)" "$V"
has "union type Shield"       "equipped_type: Shield (2)" "$V"
has "vector header"           "weapons [2]"             "$V"

# frames 6 and 7 (bad string, bad vector) still decode their other fields
check "display filter on schema field" "1,6,7" \
    "$(ts -o fbf.bfbs_file:$SCHEMA -r $OUT/cases.pcap -Y 'fbf.Example.Weapon.damage == 5' -T fields -e frame.number | paste -sd,)"
check "filter on enum name" "1,6,7" \
    "$(ts -o fbf.bfbs_file:$SCHEMA -r $OUT/cases.pcap -Y 'fbf.Example.Monster.color == "Green"' -T fields -e frame.number | paste -sd,)"

echo "== other dissectors pass a root type"
check "caller -> Example.Weapon" "Dagger|2|Example.Weapon" \
    "$(f caller_weapon fbf.Example.Weapon.name fbf.Example.Weapon.damage _ws.col.info)"

echo "== prefs"
n=$(frame ident_mismatch)
check "root_type pref skips ident check" "300,900" \
    "$(ts -o fbf.bfbs_file:$SCHEMA -o fbf.root_type:Example.Monster -r $OUT/cases.pcap -Y "frame.number==$n" -T fields -E occurrence=a -E aggregator=, -e $M.hp)"
has "unknown root_type" "Root type No.Such not in schema" \
    "$(ts -o fbf.bfbs_file:$SCHEMA -o fbf.root_type:No.Such -r $OUT/cases.pcap -Y frame.number==1 -T fields -e _ws.expert.message)"
check "no schema" "No schema loaded (fbf.bfbs_file)" \
    "$(ts -r $OUT/cases.pcap -Y frame.number==1 -T fields -e _ws.expert.message)"
check "no schema -> fbf.raw" "1" "$(ts -r $OUT/cases.pcap -Y 'frame.number==1 && fbf.raw' -T fields -e frame.number)"
bad_out=$(ts -o fbf.bfbs_file:$OUT/bad.bfbs -r $OUT/cases.pcap -Y frame.number==1 -T fields -e _ws.expert.message 2>&1)
has "truncated .bfbs rejected" "is not a usable .bfbs" "$bad_out"
has "then packets fall back"   "No schema loaded"      "$bad_out"

echo "== malformed buffers"
has "truncated"      "Bad table at offset 52"            "$(experts truncated)"
has "bad root"       "Bad root offset at offset 0"       "$(experts bad_root)"
has "bad vtable"     "Bad table at offset 52"            "$(experts bad_vtable)"
has "bad string"     "Bad string"                        "$(experts bad_string)"
check "bad string keeps the rest" "300,900"              "$(f bad_string $M.hp)"
has "bad vector"     "Bad vector"                        "$(experts bad_vector)"
has "32-bit wrap"    "Bad root offset"                   "$(experts wrap_loop)"
has "self offset"    "Bad root offset"                   "$(experts self_offset)"
has "deep nesting"   "Nesting deeper than 32"            "$(experts deep)"
has "shared-subtree blowup" "Item limit reached"         "$(experts blowup)"
has "ident mismatch" "File identifier does not match schema (MONS)" "$(experts ident_mismatch)"
check "ident mismatch -> raw" "1"                        "$(f ident_mismatch fbf.raw | grep -c .)"
has "5-byte payload" "File identifier does not match"    "$(experts short)"
check "no tvb exceptions in cases" "" \
    "$(ts -o fbf.bfbs_file:$SCHEMA -r $OUT/cases.pcap -Y "$EXC" -T fields -e frame.number)"
# test the test: DNS on these bytes does throw, so the filter can see exceptions
has "exception filter works" "1" \
    "$(ts -r $OUT/cases.pcap -d udp.port==7777,dns -Y "$EXC" -T fields -e frame.number)"

secs() { local t=$SECONDS; "$@" >/dev/null 2>&1; echo $((SECONDS - t)); }
fan=$(frame fanout)
has "fan-out at the depth limit is counted" "Item limit reached" "$(experts fanout)"
check "fan-out at the depth limit is quick" "yes" \
    "$( (( $(secs ts -o fbf.bfbs_file:$SCHEMA -r $OUT/cases.pcap -Y "frame.number==$fan" -V) < 10 )) && echo yes)"

echo "== struct schemas"
S2=$OUT/structs.bfbs
sf() { ts -o fbf.bfbs_file:$1 -r $OUT/structs.pcap -T fields -E occurrence=a -E aggregator=, -E separator='|' "${@:2}"; }
check "struct as a union member" "1,3,7|2,4,9" "$(sf $S2 -e fbf.T.In.x -e fbf.T.In.y)"
check "a struct that holds itself ends quickly" "yes" "$( (( $(secs sf $OUT/cycle.bfbs -V) < 10 )) && echo yes)"

echo "== unions in vectors, strings in unions"
uf() { ts -o fbf.bfbs_file:$OUT/unions.bfbs -r $OUT/unions.pcap "$@"; }
check "vector of unions"      "5,9|1|2" "$(uf -T fields -E occurrence=a -E aggregator=, -E separator='|' -e fbf.V.Hit.damage -e fbf.V.Move.x -e fbf.V.Move.y)"
has "string in a vector of unions" "events: ouch" "$(uf -V)"
has "string union"            "last: bye"        "$(uf -V)"
check "nothing left undecoded" ""                "$(uf -T fields -e _ws.expert.message)"

echo "== defaults"
d=fbf.V.Log
check "off: not shown"        "||"               "$(uf -T fields -E separator='|' -e $d.speed -e $d.lives -e $d.debt)"
check "on: float, ubyte, long" "2.5|3|-5"        "$(uf -o fbf.show_defaults:TRUE -T fields -E separator='|' -e $d.speed -e $d.lives -e $d.debt)"
check "an optional field has no default" ""      "$(uf -o fbf.show_defaults:TRUE -T fields -e $d.luck)"
has "a default says so"       "mana: 150 (default, not sent)" "$(ts -o fbf.show_defaults:TRUE -o fbf.bfbs_file:$SCHEMA -r $OUT/cases.pcap -Y frame.number==1 -V)"

echo "== size prefix and TCP"
pf() { ts -o fbf.bfbs_file:$SCHEMA -o fbf.size_prefixed:TRUE -r $OUT/prefixed.pcap -T fields -E occurrence=a -E aggregator=, -E separator='|' -Y frame.number==$1 "${@:2}"; }
check "size prefix on UDP"    "300,900"          "$(pf 1 -e $M.hp)"
check "bytes after the buffer" "300,900"         "$(pf 2 -e $M.hp)"
has "cut short"               "but only 76 bytes follow" "$(pf 3 -e _ws.expert.message)"
tf() { ts -o fbf.tcp.port:7777 -o fbf.bfbs_file:$SCHEMA -r $OUT/stream.pcap "$@"; }
check "three buffers out of one TCP stream" "392,908,392" "$(tf -Y 'fbf.size < 5000' -T fields -e fbf.size | paste -sd,)"
check "and what is in them"   "3:300,900 5:300,900" "$(tf -Y "$M.hp == 900" -T fields -E occurrence=a -E aggregator=, -E separator=: -e frame.number -e $M.hp | paste -sd' ')"
has "a size that makes no sense" "but only 36 bytes follow" "$(tf -Y frame.number==6 -T fields -e _ws.expert.message)"
check "no exceptions"         ""                 "$(tf -Y "$EXC" -T fields -e frame.number)$(pf 4 -e _ws.malformed)"

echo "== fuzz"
start=$(date +%s)
fz=$(ts -o fbf.show_defaults:TRUE -o fbf.bfbs_file:$SCHEMA -r $OUT/fuzz.pcap -Y "$EXC" -T fields -e frame.number); rc=$?
check "2000 mutated buffers: exit 0" "0" "$rc"
check "2000 mutated buffers: no exceptions" "" "$fz"
fz=$(ts -o fbf.show_defaults:TRUE -o fbf.bfbs_file:$OUT/unions.bfbs -r $OUT/fuzz_unions.pcap -Y "$EXC" -T fields -e frame.number); rc=$?
check "1000 mutated buffers with unions" "0|" "$rc|$fz"
echo "     ($(( $(date +%s) - start ))s)"

crashes=0
for i in $(seq 1 60); do
    python3 - "$SCHEMA" "$OUT/fz.bfbs" "$i" <<'EOF'
import random, sys
b = bytearray(open(sys.argv[1], "rb").read()); r = random.Random(int(sys.argv[3]))
for _ in range(r.randint(1, 6)): b[r.randrange(8, len(b))] = r.randrange(256)
open(sys.argv[2], "wb").write(b)
EOF
    ts -o fbf.bfbs_file:$OUT/fz.bfbs -r $OUT/cases.pcap -V >/dev/null 2>&1
    rc=$?; [[ $rc -ne 0 ]] && { crashes=$((crashes + 1)); echo "     schema mutation $i: exit $rc"; }
done
check "60 mutated schemas: no crash/hang" "0" "$crashes"

echo "== $pass passed, $fail failed"
[[ $fail -eq 0 ]]

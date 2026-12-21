#!/usr/bin/env bash
set -euo pipefail
library="$1"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cp "$library" "$work/libstellaris_mt.so"
printf 'int main(void) { return 0; }\n' > "$work/stand_in.c"
gcc -o "$work/stellaris" "$work/stand_in.c"
gcc -o "$work/other_program" "$work/stand_in.c"
printf '{"version": "Stand-in v0.0.0 (0000)"}\n' > "$work/launcher-settings.json"
failures=0
expect() { if eval "$2"; then echo "PASS: $1"; else echo "FAIL: $1"; failures=$((failures + 1)); fi; }

(cd "$work" && LD_PRELOAD="$work/libstellaris_mt.so" ./other_program)
expect "a process that is not the game writes nothing" '[[ ! -e "$work/stellaris_mt_start.txt" && ! -e "$work/stellaris_mt.log" ]]'

(cd "$work" && LD_PRELOAD="$work/libstellaris_mt.so" ./stellaris)
report="$work/stellaris_mt_start.txt"
expect "an unknown build writes a start report" '[[ -s "$report" ]]'
expect "the report names the unsupported build" 'grep -q "^Start:    unsupported build: no Linux release covers this game build" "$report"'
expect "the report reads the game version" 'grep -q "Stellaris Stand-in v0.0.0 (0000)" "$report"'
expect "the report gives the executable hash" "grep -q \"SHA-256 $(sha256sum "$work/stellaris" | cut -c1-64)\" \"$report\""
expect "the log says no feature was started" 'grep -q "no feature was started" "$work/stellaris_mt.log"'

rm -f "$report"
(cd "$work" && LD_PRELOAD="$work/libstellaris_mt.so" STELLARIS_MT_FEATURES=engine_task_threads,not_a_feature ./stellaris)
expect "a named start on an unknown build is refused as unsupported" 'grep -q "^Start:    unsupported build" "$report"'
expect "the named start says so in its header" 'grep -q "(named features, Linux)" "$report"'

[[ $failures == 0 ]]

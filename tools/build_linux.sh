#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="${SMT_LINUX_OUT:-$root/build/linux}"
game="${SMT_LINUX_GAME:-/run/media/system/G/SteamLibrary/steamapps/common/Stellaris/stellaris}"
build_id="${SMT_LINUX_BUILD:-4_6_2_b9ff7e82}"
fixtures="$root/research/private/$build_id"
newest_glibc="2.35"
run_tests=1
[[ "${1:-}" == "--no-tests" ]] && run_tests=0

version="$(tr -d '\r\n' < "$root/VERSION")"
cxx="${CXX:-g++}"
cc="${CC:-gcc}"
minhook="$root/third_party/minhook-1.3.4"
reproducible=(-ffile-prefix-map="$root"=. -fdebug-prefix-map="$root"=.)
cxxflags=(-std=c++20 -O2 -g -Wall -Wextra -fPIC -fvisibility=hidden -ftls-model=initial-exec "${reproducible[@]}"
          -I"$root/src" -I"$root/src/platform/linux/minhook_compat" -I"$minhook/include" -I"$minhook/src"
          "-DSMT_VERSION=$version")
cflags=(-std=gnu17 -O2 -g -Wall -Wextra -fPIC -fvisibility=hidden "${reproducible[@]}"
        -I"$root/src/platform/linux/minhook_compat" -I"$minhook/include" -I"$minhook/src")

feature_sources=(
  src/build_adapter.cpp
  src/feature_activity.cpp
  src/engine_task_threads.cpp
  src/define_tuning.cpp
  src/render_cap.cpp
  src/flag_scan.cpp
  src/mega_afford_cache.cpp
  src/multiplayer_latch.cpp
  src/numeric_fixes.cpp
  src/parallel_guard.cpp
  src/tick_batch.cpp
)

mkdir -p "$out/obj"

compile() {
  local source="$1" object="$out/obj/$(echo "$1" | tr '/' '_').o"
  case "$source" in
    *.c) "$cc" "${cflags[@]}" -c "$root/$source" -o "$object" ;;
    *) "$cxx" "${cxxflags[@]}" -c "$root/$source" -o "$object" ;;
  esac
  echo "$object"
}

library_objects=()
preload_object=""
while IFS= read -r source; do
  object="$(compile "$source")"
  if [[ "$source" == src/platform/linux/preload.cpp ]]; then preload_object="$object"; else library_objects+=("$object"); fi
done < <(cd "$root" && { ls src/platform/linux/*.cpp src/platform/linux/*.c 2>/dev/null; printf '%s\n' "${feature_sources[@]}"; } | sort -u)

test_only_sources=(
  src/resource_scale.cpp
)
test_only_objects=()
for source in "${test_only_sources[@]}"; do test_only_objects+=("$(compile "$source")"); done

library="$out/libstellaris_mt.so"
"$cxx" -shared -o "$library" "$preload_object" "${library_objects[@]}" \
  -static-libstdc++ -static-libgcc -Wl,--exclude-libs,ALL -Wl,--version-script="$root/src/platform/linux/libstellaris_mt.map" -Wl,-z,defs -Wl,-z,now -Wl,--build-id=sha1 -ldl -lpthread

newest_needed="$(objdump -T "$library" | grep -o 'GLIBC_[0-9.]*' | sed 's/GLIBC_//' | sort -V | tail -1)"
if [[ "$(printf '%s\n%s\n' "$newest_needed" "$newest_glibc" | sort -V | tail -1)" != "$newest_glibc" ]]; then
  echo "libstellaris_mt.so needs glibc $newest_needed, newer than the game's $newest_glibc:" >&2
  objdump -T "$library" | grep "GLIBC_$newest_needed" >&2
  exit 1
fi
exported="$(nm -D --defined-only "$library" | awk '$2 ~ /[TWDBRV]/ {print $3}' | grep -v '^_init$\|^_fini$' || true)"
if [[ -n "$exported" ]]; then
  echo "libstellaris_mt.so exports symbols it must keep hidden:" >&2
  echo "$exported" | head -20 >&2
  exit 1
fi
echo "built $library (glibc $newest_needed at most, nothing exported)"

declare -A test_arguments=(
  [start_image_test]="$game $build_id"
  [define_tuning_test]="$build_id $fixtures/define_tuning_linux.fixture"
  [flag_simd_test]="$build_id $fixtures/flag_scan_linux.bin"
  [resource_scale_test]="$build_id $fixtures/resource_scale_linux.bin"
  [numeric_resource_amount_test]="$build_id $fixtures/numeric_resource_amount_linux.bin"
  [fleet_parallel_grain_test]="$build_id $fixtures/fleet_parallel_grain_linux.bin"
  [mega_afford_cache_test]="$build_id $fixtures/mega_afford_cache_linux.bin"
  [tick_batch_test]="$build_id $fixtures/tick_batch_linux.bin"
  [render_cap_test]="$build_id $fixtures/render_cap_linux.bin"
  [engine_task_threads_test]="$root/research/builds/$build_id/manifest.json $fixtures/engine_task_threads.bin"
)

[[ $run_tests == 1 ]] || exit 0
archive="$out/libsmt_linux.a"
rm -f "$archive"
ar rcs "$archive" "${library_objects[@]}" "${test_only_objects[@]}"
status=0
for test_source in "$root"/tests/linux/*_test.cpp; do
  name="$(basename "$test_source" .cpp)"
  "$cxx" "${cxxflags[@]}" -I"$root/tests/linux" -fvisibility=default "$test_source" "$archive" -ldl -lpthread -o "$out/$name"
  arguments="${test_arguments[$name]:-}"
  if [[ -n "$arguments" ]]; then
    missing=""
    for argument in $arguments; do [[ "$argument" == /* && ! -e "$argument" ]] && missing="$argument"; done
    if [[ -n "$missing" ]]; then echo "SKIP $name: $missing is not here"; continue; fi
  fi
  if (cd "$out" && "./$name" $arguments > "$out/$name.out" 2>&1); then
    echo "PASS $name ($(grep -c '^PASS' "$out/$name.out" || true) checks)"
  else
    echo "FAIL $name"; grep -v '^PASS' "$out/$name.out" | tail -20 || true
    status=1
  fi
done
if "$root/tests/linux/preload_smoke.sh" "$library" > "$out/preload_smoke.out" 2>&1; then
  echo "PASS preload_smoke ($(grep -c '^PASS' "$out/preload_smoke.out") checks)"
else
  echo "FAIL preload_smoke"; grep -v '^PASS' "$out/preload_smoke.out" | tail -20 || true
  status=1
fi
exit $status

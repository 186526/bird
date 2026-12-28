#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d "${TMPDIR:-/tmp}/bird-rta.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
export UBSAN_OPTIONS=halt_on_error=1
cc=${CC:-gcc}
flags=(-Iobj -I. -O2 -fno-strict-aliasing -fno-strict-overflow -g -pthread '-DBIRD_VERSION="2.20.1"')
timeout 30 "$cc" "${flags[@]}" -Dmain=bird_main -c sysdep/unix/main.c -o "$work/main.o"
link=$(timeout 15 make -n -W obj/nest/rt-attr.o VERBOSE=1 bird | tail -1)
read -ra arguments <<< "$link"
objects=()
for argument in "${arguments[@]}"; do
  case "$argument" in
    obj/sysdep/unix/main.o|obj/nest/rt-attr.o) ;;
    obj/*.o|-l*) objects+=("$argument");;
  esac
done
run_index() {
  echo "Testing $*"
  timeout 45 "$cc" "${flags[@]}" -fsanitize=address,undefined -DRTA_INDEX_STATS "$@" \
    -c test/rta_index.c -o "$work/check.o"
  timeout 90 "$cc" -pthread -fsanitize=address,undefined -o "$work/check" \
    "$work/check.o" "$work/main.o" "${objects[@]}"
  timeout 30 "$work/check"
}
run_index
run_index -DRTA_INDEX_DYNAMIC
run_index -DRTA_INDEX_SWISS
run_index -DRTA_INDEX_SWISS -DRTA_INDEX_SCALAR
run_index -DRTA_INDEX_SWISS -DRTA_INDEX_BUDGET=65536

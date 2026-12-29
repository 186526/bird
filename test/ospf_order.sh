#!/usr/bin/env bash
# Run after building bird, inside an isolated network namespace.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d "${TMPDIR:-/tmp}/bird-ospf.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
cc=${CC:-clang}
flags=(-Iobj -I. -O2 -std=gnu23 -fno-strict-aliasing -fno-strict-overflow -g -pthread '-DBIRD_VERSION="2.20.1"')
timeout 30 "$cc" "${flags[@]}" -Dmain=bird_main -c sysdep/unix/main.c -o "$work/main.o"
link=$(timeout 15 make -n -W obj/proto/ospf/topology.o VERBOSE=1 bird | tail -1)
read -ra arguments <<< "$link"
objects=()
for argument in "${arguments[@]}"; do
  case "$argument" in
    obj/sysdep/unix/main.o|obj/proto/ospf/topology.o|obj/proto/ospf/rt.o) ;;
    obj/*.o|-l*) objects+=("$argument");;
  esac
done
timeout 45 "$cc" "${flags[@]}" -fsanitize=address,undefined -c test/ospf_order.c -o "$work/check.o"
timeout 30 "$cc" -pthread -fsanitize=address,undefined -o "$work/check" \
  "$work/check.o" "$work/main.o" "${objects[@]}"
UBSAN_OPTIONS=halt_on_error=1 timeout 15 "$work/check"

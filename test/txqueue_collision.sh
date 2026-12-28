#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d "$PWD/test/txqueue-check.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
export TMPDIR="$work" UBSAN_OPTIONS=halt_on_error=1
flags=(-Iobj -I. -O2 -fno-strict-aliasing -fno-strict-overflow -g -pthread '-DBIRD_VERSION="2.20.1"')
timeout 30 gcc "${flags[@]}" -Dmain=bird_main -c sysdep/unix/main.c -o "$work/main.o"
timeout 30 gcc "${flags[@]}" -fsanitize=address,undefined -c test/txqueue_collision.c -o "$work/check.o"
link=$(timeout 15 make -n -W obj/proto/bgp/txqueue.o VERBOSE=1 bird | tail -1)
read -ra arguments <<< "$link"
objects=()
for argument in "${arguments[@]}"; do
  case "$argument" in
    obj/sysdep/unix/main.o|obj/proto/bgp/attrs.o|obj/proto/bgp/txqueue.o) ;;
    obj/*.o|-l*) objects+=("$argument");;
  esac
done
timeout 90 gcc -pthread -flto=2 -fsanitize=address,undefined -o "$work/check" \
  "$work/check.o" "$work/main.o" "${objects[@]}"
timeout 30 "$work/check"

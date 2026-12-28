#!/usr/bin/env bash
# Cargo's wrapper around rustc for the build of the module. Cargo gives rustc a hash for each crate, to tell its
# builds apart, and that also holds the machine's kind. The names of the crate's functions follow from it, and from
# them their order in the module. So the same source gives another module on another kind of machine, and nobody could
# compare their hashes. Here a crate's name, version, kind and features take that hash's place.
set -euo pipefail
# Cargo also asks rustc about the target, which concerns no crate.
if [[ " $* " == *" --target wasm32v1-none "* && " $* " == *" metadata="* ]]; then
  crate="$CARGO_PKG_NAME $CARGO_PKG_VERSION" args=()
  for arg in "$@"; do
    case "$arg" in lib | rlib | cdylib | feature=*) crate+=" $arg" ;; esac
  done
  for arg in "$@"; do
    case "$arg" in metadata=*) arg="metadata=$crate" ;; esac
    args+=("$arg")
  done
  set -- "${args[@]}"
fi
exec "$@"

#!/bin/sh
# sync.sh -- compares the C files each RTL module copies with the versions recorded in SYNC.
# It reports which modules were checked against an older C file.  It changes no RTL and no C,
# and it does not compare the RTL with the C: the testbenches do that (`make fpga-sim`).
#
#   sync.sh check             print each module whose C file has changed since it was checked, and
#                             each written module that copies C and has no line in SYNC; exit 1 if
#                             there is any (`make fpga-sync`; `make fpga-sim` does not run it)
#   sync.sh record RTL-FILE   store the current hashes of that module's C files in SYNC
#
# RTL-FILE is from the repository root (edge/fpga/rtl/prim/gf256_mul.sv) or from edge/fpga
# (rtl/prim/gf256_mul.sv).  The hash is a C file's git blob hash, the last field of its line.
#
# The hash covers the whole C file as it is on disk, whether or not it is committed.  An edit
# anywhere in the file therefore marks every module that copies it as changed, even when the edit
# is in a function that the module does not copy.  (The functions field of SYNC is for the reader;
# the script does not use it.)  A C file that no longer exists also counts as changed.  `record`
# checks nothing, so run it only after the module has been compared with the current C.
#
# A module is written once its header no longer says "Not yet written", and it copies C unless
# its "Copies:" field begins "no C function".

set -eu
here=$(cd "$(dirname "$0")" && pwd)
manifest=$here/SYNC
cd "$here/../.."   # the repository root, where SYNC's paths start

usage() {
    echo "usage: sync.sh check | sync.sh record RTL-FILE" >&2
    exit 2
}

# The current blob hash of a file, or "missing".
hash_of() {
    git hash-object "$1" 2>/dev/null || echo missing
}

set -f   # the functions field is free text: no file-name expansion when splitting lines
case "${1:-}" in
check)
    changed=0
    while read -r rtl c rest; do
        case "$rtl" in '' | '#'*) continue ;; esac
        recorded=${rest##* }
        current=$(hash_of "$c")
        if [ "$recorded" != "$current" ]; then
            echo "changed: $rtl copies $c (checked at $recorded, now $current)"
            changed=1
        fi
    done < "$manifest"
    for rtl in $(set +f; echo edge/fpga/rtl/*/*.sv); do
        grep -q '^// Copies:' "$rtl" || continue   # the generated package
        grep -q '^// Copies: *no C function' "$rtl" && continue
        grep -q 'Not yet written' "$rtl" && continue
        if ! grep -q "^$rtl " "$manifest"; then
            echo "not listed: $rtl is written and has no line in SYNC"
            changed=1
        fi
    done
    if [ "$changed" -eq 0 ]; then
        echo "fpga sync: every module was last checked against the current C"
    fi
    exit "$changed"
    ;;
record)
    [ $# -eq 2 ] || usage
    target=${2#edge/fpga/}
    found=0
    while IFS= read -r line; do
        set -- $line
        if [ $# -ge 3 ] && [ "${1#edge/fpga/}" = "$target" ]; then
            line="${line% *} $(hash_of "$2")"   # replace the last field
            found=1
        fi
        printf '%s\n' "$line"
    done < "$manifest" > "$manifest.new"
    if [ "$found" -eq 0 ]; then
        rm -f "$manifest.new"
        echo "sync.sh: no line for $target in SYNC" >&2
        exit 1
    fi
    mv "$manifest.new" "$manifest"
    echo "sync.sh: recorded the current C for $target"
    ;;
*)
    usage
    ;;
esac

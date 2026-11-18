#!/bin/sh
# interop.sh -- the C link against the Python reference (../../compare_py), in
# both directions, on both channels.  Each run pipes a file through the link
# and compares what comes out.
#
#   ./interop.sh ./cdslink
#
# The Python side is compare_py/pipe_tool.py, one end of the link as a raw
# byte pipe.  The role given to pipe_tool is the opposite of the C role, so
# their channels agree: the enclave sends the backward channel and receives
# the forward one; the external the reverse.  The C --sender --role external
# therefore pairs with pipe_tool --role enclave, and so on.
#
# Needs a Python with numpy, cryptography and kyber-py.  Set PY to that
# interpreter; it defaults to the venv the vectors were generated with.
set -e

CDSLINK=${1:-./cdslink}
PY=${PY:-$HOME/.venvs/cds-vectors/bin/python3}
COMPARE_PY=../../compare_py
SECRET="interop test passphrase"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"; kill $(jobs -p) 2>/dev/null || true' EXIT

if [ ! -x "$CDSLINK" ]; then echo "no cdslink at $CDSLINK (run: make cdslink)"; exit 2; fi
if [ ! -f "$COMPARE_PY/pipe_tool.py" ]; then echo "no $COMPARE_PY/pipe_tool.py"; exit 2; fi

# A test input: a few hundred KB of random bytes.
head -c 300000 /dev/urandom > "$TMP/in.bin"

fail=0
# $1 description  $2 C role  $3 python role  $4 direction: c2py | py2c
run() {
    desc=$1; crole=$2; pyrole=$3; dir=$4
    pa=$((20000 + RANDOM % 20000)); pb=$((pa + 1))
    out="$TMP/out.bin"; rm -f "$out"
    if [ "$dir" = c2py ]; then
        # Python listens and prints what it receives; C sends the file.
        "$PY" -E -s -B "$COMPARE_PY/pipe_tool.py" --role "$pyrole" --listen "$pb" --dest 127.0.0.1:"$pa" \
            --secret "$SECRET" --idle 3 < /dev/null > "$out" 2>"$TMP/py.err" &
        sleep 1
        "$CDSLINK" --sender 127.0.0.1 "$pb" 2000 --secret "$SECRET" --role "$crole" < "$TMP/in.bin" 2>"$TMP/c.err" || true
        wait
    else
        # C listens and prints; Python sends the file.
        "$CDSLINK" --receiver "$pa" --secret "$SECRET" --role "$crole" > "$out" 2>"$TMP/c.err" &
        cpid=$!
        sleep 0.5
        "$PY" -E -s -B "$COMPARE_PY/pipe_tool.py" --role "$pyrole" --listen "$pb" --dest 127.0.0.1:"$pa" \
            --secret "$SECRET" < "$TMP/in.bin" > /dev/null 2>"$TMP/py.err" || true
        sleep 1; kill -INT $cpid 2>/dev/null || true; wait $cpid 2>/dev/null || true
    fi
    if cmp -s "$TMP/in.bin" "$out"; then
        echo "ok   $desc"
    else
        echo "FAIL $desc (in=$(wc -c <"$TMP/in.bin") out=$(wc -c <"$out" 2>/dev/null || echo 0))"
        fail=1
    fi
}

echo "C <-> Python interop ($COMPARE_PY, secret='$SECRET')"
run "C sender (external, forward) -> Python enclave"  external enclave  c2py
run "Python external (forward)    -> C receiver enclave" enclave external py2c
run "C sender (enclave, backward) -> Python external"  enclave external c2py
run "Python enclave (backward)    -> C receiver external" external enclave py2c

exit $fail

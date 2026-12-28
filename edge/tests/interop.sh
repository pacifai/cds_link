#!/bin/sh
# interop.sh -- the C peer against the Python reference (../../ref_python),
# in both directions.  Each run pairs one C peer with one Python peer
# (pipe_tool.py, one end of the link as a raw byte pipe), pipes a file
# through the link one way, and compares what comes out.  Both peers send
# all the time, so every run also exercises the key exchange over the
# reverse channel; the forward runs last several eras.
#
#   ./interop.sh ./cdslink                       quantum-safe mode
#   ./interop.sh ./cdslink_classical classical   classical mode (`make CLASSICAL=1 interop`)
#
# Modes to run are named after the program's path (default: pq).  Classical
# mode is deprecated and switched off, so it runs only when named, and needs
# a C program built with the switch on (constants.h section 8).
#
# The two peers always take opposite roles: the enclave sends the backward
# channel and receives the forward one, the external the reverse.
#
# Needs a Python with numpy, cryptography and kyber-py.  Set PY to that
# interpreter.  Without PY it is python3 if that can load the reference,
# else ~/.venvs/cds-vectors/bin/python3.
set -e

CDSLINK=${1:-./cdslink}
if [ $# -gt 0 ]; then shift; fi
MODES=${*:-pq}
for mode in $MODES; do
    case $mode in pq|classical) ;; *) echo "usage: $0 [PATH_TO_CDSLINK [pq|classical ...]]"; exit 2 ;; esac
done
PY_REF=../../ref_python
# Whether the interpreter $1 can load the reference (and so has the modules it needs).
can_load() { (cd "$PY_REF" && "$1" -E -s -B -c 'import pipe_tool' >/dev/null 2>&1); }
if [ -z "$PY" ]; then
    PY=python3
    if ! can_load "$PY" && can_load "$HOME/.venvs/cds-vectors/bin/python3"; then
        PY=$HOME/.venvs/cds-vectors/bin/python3
    fi
fi
SECRET="interop test passphrase"
DEADLINE=${DEADLINE:-120}   # seconds a sending peer may take before the run is failed (a sender holds its
                            # data until the first era key is agreed, PROTOCOL-edge.md 4.1: normally ~2 s)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"; kill $(jobs -p) 2>/dev/null || true' EXIT

if [ ! -x "$CDSLINK" ]; then echo "no cdslink at $CDSLINK (run: make cdslink)"; exit 2; fi
if [ ! -f "$PY_REF/pipe_tool.py" ]; then echo "no $PY_REF/pipe_tool.py"; exit 2; fi
if ! can_load "$PY"; then
    echo "$PY cannot load $PY_REF/pipe_tool.py: it needs numpy, cryptography and kyber-py (set PY=...)"
    (cd "$PY_REF" && "$PY" -E -s -B -c 'import pipe_tool' 2>&1 | tail -1) || true
    exit 2
fi

# Test inputs: the forward run lasts about three eras at 2,000 pps, the backward one at 500 pps.
head -c 3000000 /dev/urandom > "$TMP/fwd.bin"
head -c 150000 /dev/urandom > "$TMP/bwd.bin"

# Runs a command with a deadline, portably (no coreutils `timeout`): the command is killed after
# $DEADLINE seconds.  @return the command's status, or 124 if it was killed.
with_deadline() {
    infile=$1; shift
    "$@" < "$infile" & cmd=$!         # stdin redirected explicitly: an async command's default is /dev/null
    ( sleep "$DEADLINE"; kill "$cmd" 2>/dev/null ) & watchdog=$!
    wait "$cmd"; rc=$?
    kill "$watchdog" 2>/dev/null; wait "$watchdog" 2>/dev/null
    return $rc
}

fail=0
# $1 description  $2 C role  $3 python role  $4 direction: c2py | py2c  $5 mode  $6 input file
run() {
    desc=$1; crole=$2; pyrole=$3; dir=$4; mode=$5; in=$6
    pa=$((20000 + RANDOM % 20000)); pb=$((pa + 1))
    out="$TMP/out.bin"; rm -f "$out"
    # The rate of the channel the C peer sends: the Python's defaults are 2,000 pps forward, 500 backward.
    if [ "$crole" = external ]; then pps=2000; else pps=500; fi
    if [ "$dir" = c2py ]; then
        # Python listens and prints what it receives, exiting once the link has been quiet; C sends the file.
        "$PY" -E -s -B "$PY_REF/pipe_tool.py" --role "$pyrole" --listen "$pb" --dest 127.0.0.1:"$pa" \
            --secret "$SECRET" --mode "$mode" --idle 3 < /dev/null > "$out" 2>"$TMP/py.err" &
        sleep 1
        with_deadline "$in" "$CDSLINK" --role "$crole" --secret "$SECRET" --mode "$mode" --listen "$pa" --dest 127.0.0.1:"$pb" \
            --pps "$pps" --exit-after-eof 2>"$TMP/c.err" > /dev/null || echo "     (the C sender did not finish within $DEADLINE s)"
        wait
    else
        # C listens and prints; Python sends the file and exits once it has gone out.
        "$CDSLINK" --role "$crole" --secret "$SECRET" --mode "$mode" --listen "$pa" --dest 127.0.0.1:"$pb" --pps "$pps" \
            < /dev/null > "$out" 2>"$TMP/c.err" &
        cpid=$!
        sleep 0.5
        with_deadline "$in" "$PY" -E -s -B "$PY_REF/pipe_tool.py" --role "$pyrole" --listen "$pb" --dest 127.0.0.1:"$pa" \
            --secret "$SECRET" --mode "$mode" > /dev/null 2>"$TMP/py.err" || echo "     (the Python sender did not finish within $DEADLINE s)"
        sleep 1; kill -INT $cpid 2>/dev/null || true; wait $cpid 2>/dev/null || true
    fi
    if cmp -s "$in" "$out"; then
        echo "ok   $desc"
    else
        echo "FAIL $desc (in=$(wc -c <"$in") out=$(wc -c <"$out" 2>/dev/null || echo 0))"
        sed 's/^/     c:  /' "$TMP/c.err" | tail -5
        sed 's/^/     py: /' "$TMP/py.err" | tail -5
        fail=1
    fi
}

echo "C <-> Python interop ($PY_REF, secret='$SECRET')"
for mode in $MODES; do
    run "$mode: C external (forward)  -> Python enclave"   external enclave  c2py $mode "$TMP/fwd.bin"
    run "$mode: Python external (fwd) -> C enclave"        enclave  external py2c $mode "$TMP/fwd.bin"
    run "$mode: C enclave (backward)  -> Python external"  enclave  external c2py $mode "$TMP/bwd.bin"
    run "$mode: Python enclave (bwd)  -> C external"       external enclave  py2c $mode "$TMP/bwd.bin"
done

exit $fail

#!/bin/sh
# demo.sh -- two softguard processes as a guard pair over a local TCP port.
#
#   sh tests/demo.sh softguard/softguard [PORT]
#
# 1. The wire profile, keys from files made by tools/guard_keygen: TLPs fed to each guard come
#    out of the other, byte for byte.
# 2. The guarded profile: writes the accelerator makes into the sealed window reach the host as
#    sealed records; and, if the Python reference can be run, it opens them with the storage
#    key: the C guard's records are the reference's records.
#
# Each run lasts a few seconds.  Exit status 0 if everything matched.

set -eu
SOFTGUARD=${1:?usage: demo.sh PATH/TO/softguard [PORT]}
PORT=${2:-39100}
HERE=$(cd "$(dirname "$0")" && pwd)
TOOLS=$HERE/../../tools
PYTHON=${PYTHON:-python3}
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
status=0

echo "== 1. wire profile, key files"
"$TOOLS/guard_keygen" "$T" > /dev/null
"$PYTHON" "$TOOLS/tlp.py" writes 300 --bytes 1024 --seed h2a > "$T/host_in.tlp"
"$PYTHON" "$TOOLS/tlp.py" completions 300 --bytes 512 --seed a2h > "$T/acc_in.tlp"
"$SOFTGUARD" accelerator --key-file "$T/accelerator.key" --share-file "$T/psk-share-b.key" --listen "$PORT" \
    --cells-per-second 400 --era-cells 200 --tlp-in "$T/acc_in.tlp" --tlp-out "$T/acc_out.tlp" --duration 4 2> "$T/acc.log" &
"$SOFTGUARD" host --key-file "$T/host.key" --share-file "$T/psk-share-b.key" --connect "127.0.0.1:$PORT" \
    --cells-per-second 400 --era-cells 200 --tlp-in "$T/host_in.tlp" --tlp-out "$T/host_out.tlp" --duration 4 2> "$T/host.log"
wait
sed 's/^/   /' "$T/host.log"
if cmp -s "$T/host_in.tlp" "$T/acc_out.tlp" && cmp -s "$T/acc_in.tlp" "$T/host_out.tlp"; then
    echo "   ok: 300 writes arrived at the accelerator side and 300 completions at the host side, byte for byte"
else
    echo "   MISMATCH: what came out of one guard is not what went into the other"; status=1
fi

echo "== 2. guarded profile, sealed window"
PORT=$((PORT + 1))
SECRET="demo passphrase"
"$PYTHON" "$TOOLS/tlp.py" writes 40 --base 0x80000000 --bytes 2048 --seed sealed --requester 0x0300 > "$T/acc_in.tlp"
: > "$T/host_in.tlp"
"$SOFTGUARD" accelerator --secret "$SECRET" --listen "$PORT" --cells-per-second 400 --era-cells 200 \
    --guarded --sealed-window 0x80000000:0x100000 --tlp-in "$T/acc_in.tlp" --tlp-out "$T/acc_out.tlp" --duration 4 2> "$T/acc.log" &
"$SOFTGUARD" host --secret "$SECRET" --connect "127.0.0.1:$PORT" --cells-per-second 400 --era-cells 200 \
    --tlp-in "$T/host_in.tlp" --tlp-out "$T/host_out.tlp" --duration 4 2> "$T/host.log"
wait
sed 's/^/   /' "$T/acc.log"
records=$("$PYTHON" "$TOOLS/tlp.py" dump < "$T/host_out.tlp" | grep -c "MWr *at 0x80.*, 4096 bytes" || true)
if [ "$records" = 40 ] && ! cmp -s "$T/acc_in.tlp" "$T/host_out.tlp"; then
    echo "   ok: the host side received 40 writes of 4096 bytes in the sealed window, none of them the data written"
else
    echo "   MISMATCH: expected 40 sealed records at the host side, found $records"; status=1
fi
if "$PYTHON" -c "import cryptography, kyber_py" 2> /dev/null; then
    if "$PYTHON" "$TOOLS/tlp.py" unseal --secret "$SECRET" --window 0x80000000 --requester 0x0300 < "$T/host_out.tlp" > "$T/unsealed.tlp" 2> "$T/unseal.log" \
            && cmp -s "$T/unsealed.tlp" "$T/acc_in.tlp"; then
        echo "   ok: the Python reference opened all 40 records with the storage key and got back the 40 writes"
    else
        sed 's/^/   /' "$T/unseal.log"; echo "   MISMATCH: the Python reference did not recover the writes"; status=1
    fi
else
    echo "   (skipped: opening the records with the Python reference needs cryptography and kyber-py)"
fi
exit $status

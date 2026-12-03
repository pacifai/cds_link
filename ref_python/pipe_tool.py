#!/usr/bin/env python3
"""
pipe_tool.py -- one end of the secure link as a plain byte pipe, for testing
the C implementation against this Python reference.

    python3 pipe_tool.py --role enclave|external --listen PORT --dest HOST:PORT
                         (--secret PHRASE | --key-file F --psk-share-file F)
                         [--idle SECONDS] [--mode pq|classical]

Bytes read on stdin are fed into the link; bytes delivered by the link are
written to stdout, exactly as received, with no framing added.  Both roles
send and receive (the enclave sends the backward channel and receives the
forward one; the external the reverse), so one run of this tool is the peer
of a C `cdslink` peer running with the *other* role.

Keys come from key files (secure_link.py --keygen) or, for testing, from a
passphrase the same way secure_link.py's --secret derives them; the C side
must use the same files or the same phrase.

--mode is pq unless given.  Classical mode is deprecated and switched off in
secure_link (CLASSICAL_MODE).  This tool is a test harness, and the interop
test can still check the classical code against the C when asked
(`make CLASSICAL=1 interop`), so --mode classical switches it on here, as that
target builds the C peer it runs against with the switch on.

The process ends when stdin has hit end-of-file, everything fed has been
sent, and two block times have passed; or, if --idle is given, when no
packet has arrived for that many seconds (for use as a pure receiver).
"""
import argparse
import sys
import threading
import time

import secure_link as L


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--role", choices=L.ROLES, required=True)
    ap.add_argument("--listen", type=int, required=True, metavar="PORT", help="local UDP port to receive on")
    ap.add_argument("--dest", required=True, metavar="HOST:PORT", help="where this side sends")
    keys = ap.add_mutually_exclusive_group(required=True)
    keys.add_argument("--secret", help="testing only: shared passphrase")
    keys.add_argument("--key-file", help="this end's key file")
    ap.add_argument("--psk-share-file", help="the PSK's second share (with --key-file)")
    ap.add_argument("--mode", choices=L.EXCHANGES, default=L.DEFAULT_MODE)
    ap.add_argument("--idle", type=float, default=0.0, metavar="SECONDS",
                    help="exit after this long without a received packet (0 = never)")
    ap.add_argument("--bind", default="127.0.0.1", help="local interface (default 127.0.0.1)")
    a = ap.parse_args(argv)
    if a.mode == "classical":
        L.CLASSICAL_MODE = True      # deprecated and off in secure_link; on here for the interop test (see above)

    if a.key_file is not None:
        if a.psk_share_file is None:
            ap.error("--key-file needs --psk-share-file")
        try:
            psk, own_sk, peer_pk = L.load_keys(a.role, a.key_file, a.psk_share_file, a.mode)
        except (OSError, ValueError) as e:
            ap.error(str(e))
    else:
        peer_role = "external" if a.role == "enclave" else "enclave"
        psk = L.derive_psk(a.secret)
        own_sk, _ = L.derive_identity(a.secret, a.role.encode(), a.mode)
        _, peer_pk = L.derive_identity(a.secret, peer_role.encode(), a.mode)

    out = sys.stdout.buffer
    last_rx = [time.monotonic()]

    def on_data(body):
        out.write(body)
        out.flush()
        last_rx[0] = time.monotonic()

    peer = L.make_peer(a.role, psk, own_sk, peer_pk, a.mode, bind=(a.bind, a.listen),
                       dest=L.hostport(a.dest), on_data=on_data)

    eof, stop = threading.Event(), threading.Event()

    def feed_stdin():
        src = sys.stdin.buffer
        while True:
            chunk = src.read(4096)
            if not chunk:
                break
            peer.feed(chunk)
        eof.set()

    peer.start(stop)
    threading.Thread(target=feed_stdin, daemon=True).start()
    block_s = peer.scfg.m * peer.scfg.interval
    started = time.monotonic()
    try:
        drained_at = None
        while True:
            time.sleep(0.05)
            now = time.monotonic()
            if a.idle > 0:
                # Receiver: stdin is usually empty (EOF at once), so exit on quiet, not on EOF.
                if peer.rx["accepted"] > 0 and now - last_rx[0] > a.idle:
                    break
                if peer.rx["accepted"] == 0 and now - started > a.idle + 5:
                    break                                        # nothing ever arrived
            elif eof.is_set() and peer.pending_chunks() == 0:
                # Sender: everything fed has been queued; run on for a couple of block times.
                if drained_at is None:
                    drained_at = now
                elif now - drained_at > 2 * block_s + 0.5:
                    break
    finally:
        stop.set()
        peer.join()
        peer.close()
        out.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

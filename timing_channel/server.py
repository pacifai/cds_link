"""
server.py - receiver for side-channel capacity measurement (UDP + TCP modes).

Control channel (TCP) carries run descriptors only. Per run the server captures
over the selected transport, reconstructs the payload to recv_run<ID>.bin, and
returns the decoded per-carrier digit tuples so the client can score every
dimension.

  python3 server.py --mode udp                       # no root
  sudo python3 server.py --mode tcp --iface veth-rx   # root + scapy

A control line the server cannot use (not JSON, a field missing or out of
range) gets {"status": "error", "error": ...} in reply, and the server goes on
serving; so does a client whose connection fails.
"""
from __future__ import annotations
import argparse
import json
import math
import os
import socket
import threading

import common

MAX_DATAGRAM = 65507              # the largest UDP payload over IPv4: bounds the length alphabet


def log(*a):
    print("[server]", *a, flush=True)


class RunThread(threading.Thread):
    def __init__(self, target, args):
        super().__init__(daemon=True)
        self._target, self._args, self.result = target, args, None

    def run(self):
        self.result = self._target(*self._args)


class DataSocket:
    """The UDP data socket, kept from run to run and client to client, and bound to the port the
    current run asks for: a run that names another port than the last gets a socket of its own."""

    def __init__(self, host):
        self.host, self.sock = host, None

    def get(self, port):
        if self.sock is not None and self.sock.getsockname()[1] != port:
            self.close()
        if self.sock is None:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind((self.host, port))
            except OSError:
                sock.close()
                raise
            self.sock = sock
        return self.sock

    def close(self):
        if self.sock is not None:
            self.sock.close()
            self.sock = None


def _integer(msg, key, lo, hi, default=None):
    v = msg.get(key, default)
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        raise ValueError(f"{key} must be an integer from {lo} to {hi}, not {v!r}")
    return v


def _seconds(msg, key, hi, default=None):
    v = msg.get(key, default)
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 < v <= hi or math.isnan(v):
        raise ValueError(f"{key} must be a number of seconds above 0 and at most {hi}, not {v!r}")
    return float(v)


def parse_start_run(msg, default_dport):
    """The run a start_run message describes, each field checked; ValueError says what is wrong.
    run_id names the output file, so it must be a number, never a path."""
    if msg.get("mode") not in ("udp", "tcp"):
        raise ValueError(f"mode must be udp or tcp, not {msg.get('mode')!r}")
    enabled = msg.get("dims")
    if not isinstance(enabled, list) or not all(isinstance(d, str) for d in enabled):
        raise ValueError("dims must be a list of dimension names")
    run = {"mode": msg["mode"],
           "M": _integer(msg, "M", 2, 1 << 16),
           "unit": _seconds(msg, "unit", 60.0),
           "length_radix": _integer(msg, "length_radix", 1, MAX_DATAGRAM - 2, 1),
           "n_carriers": _integer(msg, "n_carriers", 0, common.MAX_CARRIERS),
           "payload_bits": _integer(msg, "payload_bits", 0, 1 << 32),
           "dport": _integer(msg, "dport", 1, 65535, default_dport),
           "timeout": _seconds(msg, "idle_timeout", 3600.0, 3.0),
           "run_id": _integer(msg, "run_id", 0, (1 << 31) - 1)}
    run["dims"] = common.build_dimensions(run["mode"], run["M"], run["length_radix"], enabled)
    if not run["dims"]:
        raise ValueError(f"none of dims {enabled} is a {run['mode']} dimension")
    return run


def _drain(udp):
    udp.setblocking(False)
    try:
        while True:
            udp.recvfrom(65535)
    except (BlockingIOError, OSError):
        pass
    udp.setblocking(True)


MAX_CONTROL_LINE = 1 << 16   # characters in one control line; the longest message is far shorter


class BadLine(ValueError):
    """A control line that is not a JSON object."""


def handle_client(conn, args, data):
    r = conn.makefile("r", encoding="utf-8", errors="replace")
    w = conn.makefile("w", encoding="utf-8")

    def send(m):
        common.send_json(w, m)

    def recv():
        # Bounded: a client that never sends a newline must not fill the server's memory.
        line = r.readline(MAX_CONTROL_LINE)
        if not line:
            return None
        if not line.endswith("\n") and len(line) >= MAX_CONTROL_LINE:
            refuse(f"control line longer than {MAX_CONTROL_LINE} characters; closing")
            return None                      # not a client of this protocol: the connection ends
        try:
            msg = json.loads(line)
        except ValueError as e:
            raise BadLine(f"not JSON ({e})") from None
        if not isinstance(msg, dict):
            raise BadLine("not a JSON object")
        return msg

    def refuse(why):
        log(f"refused: {why}")
        send({"status": "error", "error": why})

    while True:
        try:
            msg = recv()
        except BadLine as e:
            refuse(f"control line {e}")
            continue
        if msg is None or msg.get("cmd") == "bye":
            break
        if msg.get("cmd") != "start_run":
            continue

        try:
            run = parse_start_run(msg, args.data_port)
            if run["mode"] == "udp":
                from transport_udp import udp_receive
                udp = data.get(run["dport"])
                _drain(udp)
                t = RunThread(udp_receive, (udp, run["dims"], run["n_carriers"], run["M"],
                                            run["unit"], run["timeout"]))
            else:
                from transport_tcp import tcp_receive, _imports
                _imports()                   # scapy, or the ImportError that refuses the run
                t = RunThread(tcp_receive, (run["dims"], run["n_carriers"], run["M"], run["unit"],
                                            args.iface, run["dport"], run["timeout"]))
        except (ValueError, OSError, ImportError) as e:
            refuse(f"start_run: {e}")
            continue
        radices = [d["radix"] for d in run["dims"]]
        payload_bits, run_id = run["payload_bits"], run["run_id"]

        t.start()
        send({"status": "ready"})
        try:
            fin = recv()
        except BadLine as e:
            fin = e
        t.join()                         # the capture ends by itself: every carrier in, or idle
        if fin is None:
            break
        if not isinstance(fin, dict) or fin.get("cmd") != "finish_run":
            refuse(f"run {run_id}: expected finish_run, got {fin}")
            continue
        carriers = t.result or []

        recv_bits = common.decode_mixed_radix(carriers, radices, payload_bits)
        path = os.path.join(args.out_dir, f"recv_run{run_id}.bin")
        with open(path, "wb") as fh:
            fh.write(common.bits_to_bytes(recv_bits))
        log(f"run {run_id}: {len(carriers)} carriers -> {path}")
        send({"status": "done",
              "carriers": [list(c) for c in carriers]})


def main():
    ap = argparse.ArgumentParser(description="Side-channel capacity: receiver")
    ap.add_argument("--mode", choices=["udp", "tcp"], default="udp",
                    help="informational; the per-run config selects the transport")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--control-port", type=int, default=9000)
    ap.add_argument("--data-port", type=int, default=9001)
    ap.add_argument("--iface", default=None, help="sniff interface for TCP mode")
    ap.add_argument("--out-dir", default="recv_out")
    args = ap.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.host, args.control_port))
    srv.listen(1)
    log(f"control(TCP) {args.host}:{args.control_port}  data :{args.data_port}  "
        f"out={args.out_dir}/")

    data = DataSocket(args.host)
    try:
        while True:
            conn, addr = srv.accept()
            log("client connected:", addr)
            try:
                handle_client(conn, args, data)
            except OSError as e:
                log(f"client connection failed: {e}")
            finally:
                try:
                    conn.close()
                except OSError:
                    pass
            log("client done")
    except KeyboardInterrupt:
        log("shutting down")


if __name__ == "__main__":
    main()

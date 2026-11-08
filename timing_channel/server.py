"""
server.py - receiver for side-channel capacity measurement (UDP + TCP modes).

Control channel (TCP) carries run descriptors only. Per run the server captures
over the selected transport, reconstructs the payload to recv_run<ID>.bin, and
returns the decoded per-carrier digit tuples so the client can score every
dimension.

  python3 server.py --mode udp                       # no root
  sudo python3 server.py --mode tcp --iface veth-rx   # root + scapy
"""
from __future__ import annotations
import argparse
import json
import os
import socket
import threading
import time

import common


def log(*a):
    print("[server]", *a, flush=True)


class RunThread(threading.Thread):
    def __init__(self, target, args):
        super().__init__(daemon=True)
        self._target, self._args, self.result = target, args, None

    def run(self):
        self.result = self._target(*self._args)


def _get_udp(udp, host, port):
    if udp is None:
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        udp.bind((host, port))
    return udp


def _drain(udp):
    udp.setblocking(False)
    try:
        while True:
            udp.recvfrom(65535)
    except (BlockingIOError, OSError):
        pass
    udp.setblocking(True)


def handle_client(conn, args, udp):
    r = conn.makefile("r", encoding="utf-8")
    w = conn.makefile("w", encoding="utf-8")

    def send(m):
        w.write(json.dumps(m) + "\n")
        w.flush()

    def recv():
        line = r.readline()
        return json.loads(line) if line else None

    while True:
        msg = recv()
        if msg is None or msg.get("cmd") == "bye":
            break
        if msg.get("cmd") != "start_run":
            continue

        mode = msg["mode"]
        M = msg["M"]
        unit = msg["unit"]
        length_radix = msg.get("length_radix", 1)
        enabled = msg["dims"]
        n_carriers = msg["n_carriers"]
        payload_bits = msg["payload_bits"]
        dport = msg.get("dport", args.data_port)
        timeout = msg.get("idle_timeout", 3.0)
        run_id = msg["run_id"]

        dims = common.build_dimensions(mode, M, length_radix, enabled)
        radices = [d["radix"] for d in dims]

        if mode == "udp":
            from transport_udp import udp_receive
            udp = _get_udp(udp, args.host, dport)
            _drain(udp)
            t = RunThread(udp_receive, (udp, dims, n_carriers, M, unit, timeout))
        else:
            from transport_tcp import tcp_receive
            t = RunThread(tcp_receive,
                          (dims, n_carriers, M, unit, args.iface, dport, timeout))

        t.start()
        send({"status": "ready"})
        fin = recv()
        if not fin or fin.get("cmd") != "finish_run":
            break
        t.join()
        carriers = t.result or []

        recv_bits = common.decode_mixed_radix(carriers, radices, payload_bits)
        path = os.path.join(args.out_dir, f"recv_run{run_id}.bin")
        with open(path, "wb") as fh:
            fh.write(common.bits_to_bytes(recv_bits))
        log(f"run {run_id}: {len(carriers)} carriers -> {path}")
        send({"status": "done",
              "carriers": [list(c) for c in carriers]})

    try:
        conn.close()
    except OSError:
        pass
    return udp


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

    udp = None
    try:
        while True:
            conn, addr = srv.accept()
            log("client connected:", addr)
            udp = handle_client(conn, args, udp)
            log("client done")
    except KeyboardInterrupt:
        log("shutting down")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""make_fixture.py OUT_DIR [edge|guard] [--count N] [--single-group] -- write a SYNTHETIC demo data set
(index.js and one trace per scenario) that passes tools/demo_check.py.

It is made-up data for exercising the replay kit; it is not a recording and must never be shown as one.
Every text in it says so.

    python3 demos/shared/fixture/make_fixture.py demos/shared/fixture/data
    python3 tools/demo_check.py demos/shared/fixture

Options, for testing the kit's edge cases in a scratch directory:
    --count N        write N scenarios (6 to 12; default 8)
    --single-group   put every scenario in one group
"""
import json
import os
import random
import sys


def dump(call, value):
    text = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    text = text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    return "CDSDemo.%s(%s);\n" % (call, text)


def lane(rng, lane_id, role, label, blocks, attack, busy=True, quiet=False):
    """One synthetic lane of `blocks` blocks of 22 forward packets (plus backward ones), with
    `attack` applied: "drop", "burst", "alter" or None.  Returns (lane, duration)."""
    fields = ["t", "ch", "kind", "seq", "blk", "idx", "bytes", "wire", "rx"]
    rows, seq, t = [], 0, 0.0
    log = [] if quiet else [{"t": 0.0, "level": "info", "text": "Synthetic lane starts"}]
    points = [[0.0, 4096]]
    cap = [[0.0, 3072]]
    level = 4096
    for blk in range(blocks):
        hit = set()
        if attack == "drop" and blk % 3 == 1:
            hit = set(rng.sample(range(22), 4))
        if attack == "burst" and blk in (4, 9):
            hit = set(range(3, 13))
        rebuilt = attack == "drop" and len(hit) <= 6
        for idx in range(22):
            t = round(t + 0.5, 3)
            kind = ("data" if busy or idx % 5 == 0 else "fill") if idx < 16 else "repair"
            wire, rx = "ok", "accepted"
            if idx in hit:
                wire, rx = "dropped", ("rebuilt" if rebuilt and idx < 16 else None)
            elif attack == "alter" and (blk * 22 + idx) % 37 == 5:
                wire, rx = "altered", "refused"
            rows.append([t, "fwd", kind, seq, blk, idx, 1024 if wire != "dropped" else 0, wire, rx])
            seq += 1
            if idx % 4 == 3:
                rows.append([t, "bwd", "data" if busy else "fill", seq // 4, blk, idx // 4, 256, "ok", "accepted"])
        level = max(0, level - (900 if attack else 200))
        if blk % 4 == 3:
            level = 4096
        points.append([t, level])
        if not quiet and hit and len(log) < 58:
            log.append({"t": t, "level": "attack", "text": "Synthetic adversary removed %d packets of block %d" % (len(hit), blk)})
            if len(hit) > 6:
                log.append({"t": t, "level": "alarm", "text": "Synthetic block %d reported lost" % blk})
            elif rebuilt:
                log.append({"t": t, "level": "good", "text": "Synthetic block %d rebuilt from repair packets" % blk})
    if not quiet:
        log.append({"t": t, "level": "info", "text": "Synthetic lane ends after %s rows" % "{:,}".format(len(rows))})

    def n(**where):
        return sum(1 for r in rows if all(r[fields.index(k)] == v for k, v in where.items()))
    counters = [
        {"id": "sent", "label": "Packets sent", "where": {"ch": ["fwd", "bwd"]}, "final": len(rows)},
        {"id": "accepted", "label": "Accepted", "where": {"rx": "accepted"}, "final": n(rx="accepted")},
        {"id": "rebuilt", "label": "Rebuilt from repair", "where": {"rx": "rebuilt"}, "final": n(rx="rebuilt")},
        {"id": "refused", "label": "Refused", "where": {"rx": "refused"}, "final": n(rx="refused")},
        {"id": "bytes", "label": "Bytes on the wire", "where": {"ch": "fwd"}, "sum": "bytes",
         "final": sum(r[6] for r in rows if r[1] == "fwd")},
    ]
    result = {"id": lane_id, "role": role, "label": label, "note": "Synthetic data for testing the kit.",
              "events": {"fields": fields, "rows": rows}, "counters": counters, "log": log}
    if not quiet:
        cap.append([t, 3072])
        result["series"] = [{"id": "budget", "label": "Synthetic budget", "unit": "bytes", "points": points},
                            {"id": "cap", "label": "Synthetic cap", "unit": "bytes", "points": cap}]
        result["summary"] = [{"label": "Rows", "value": "{:,}".format(len(rows))},
                             {"label": "Synthetic figure", "value": "{:,} bytes".format(n(ch="fwd") * 1024)}]
    return result, t


BASE = [
    # id, group, title, blurb, outcome, attack, blocks
    ("fixture-drop", "tamper", "Synthetic: drops within budget", "Synthetic data: a few packets go missing and are rebuilt. Not a recording.", "held", "drop", 14),
    ("fixture-burst", "tamper", "Synthetic: bursts", "Synthetic data: long bursts are lost and reported. Not a recording.", "contained", "burst", 12),
    ("fixture-alter", "tamper", "Synthetic: altered packets", "Synthetic data: altered packets are refused. Not a recording.", "held", "alter", 10),
    ("fixture-watch", "watch", "Synthetic: idle beside busy", "Synthetic data: two compared runs. Not a recording.", "held", "watch", 8),
    ("fixture-gap", "keys", "Synthetic: a documented gap", "Synthetic data: the outcome is a stated limit. Not a recording.", "gap", "drop", 6),
    ("fixture-long", "keys", "Synthetic: a long run with a long title to test how the cards wrap", "Synthetic data with a long blurb, written to test how a card wraps its text when the sentence runs on. Not a recording.", "contained", "burst", 40),
    ("fixture-quiet", "watch", "Synthetic: no log, no series, no markers", "Synthetic data with the optional parts left out. Not a recording.", "held", "quiet", 5),
    ("fixture-dense", "tamper", "Synthetic: the row limit", "Synthetic data with close to six thousand rows per lane. Not a recording.", "contained", "drop", 215),
]


def main():
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        return 2
    out = args.pop(0)
    demo = "edge"
    count = 8
    single = False
    while args:
        arg = args.pop(0)
        if arg in ("edge", "guard"):
            demo = arg
        elif arg == "--count":
            count = max(6, min(12, int(args.pop(0))))
        elif arg == "--single-group":
            single = True
        else:
            print("unknown argument: " + arg)
            return 2
    os.makedirs(out, exist_ok=True)
    for name in os.listdir(out):
        if name.endswith(".js"):
            os.remove(os.path.join(out, name))
    spec = "SPEC/PROTOCOL-%s.md, no section (synthetic)" % demo
    plan = list(BASE[:count])
    extra = 1
    while len(plan) < count:
        plan.append(("fixture-extra-%d" % extra, "keys", "Synthetic: extra card %d" % extra,
                     "Synthetic data to test a full picker. Not a recording.", "held", "alter", 6))
        extra += 1
    if single:
        plan = [(p[0], "tamper") + p[2:] for p in plan]
    scenarios = []
    for sid, group, title, blurb, outcome, attack, blocks in plan:
        rng = random.Random(sid)
        quiet = attack == "quiet"
        if attack == "watch":
            a, dur = lane(rng, "idle", "compare", "Idle link", blocks, None, busy=False)
            b, _ = lane(rng, "busy", "compare", "Busy link", blocks, None, busy=True)
        else:
            a, dur = lane(rng, "reference", "reference", "Untouched wire", blocks, None, quiet=quiet)
            b, _ = lane(rng, "attacked", "attacked", "Attacked wire", blocks, None if quiet else attack, quiet=quiet)
        checks = [{"ok": True, "text": "Synthetic check one passed."}]
        if outcome == "gap":
            checks.append({"ok": False, "text": "Synthetic check two fails, and this states the synthetic gap."})
        else:
            checks.append({"ok": True, "text": "Synthetic check two passed."})
        headline = {"held": "Synthetic verdict: the synthetic attack changed nothing.",
                    "contained": "Synthetic verdict: the synthetic attack cost something bounded.",
                    "gap": "Synthetic verdict: the synthetic attack works under stated conditions."}[outcome]
        trace = {"format": "cds-demo-trace/1", "demo": demo, "id": sid, "group": group, "title": title, "blurb": blurb,
                 "explain": {"attacker": "Synthetic text about the adversary. Nothing here was recorded.",
                             "defense": "Synthetic text about the receiving end. Nothing here was recorded.",
                             "why": "Synthetic text about why it is enough. Nothing here was recorded.", "spec": spec},
                 "recorded": {"seed": None if quiet else 1, "mode": "synthetic",
                              "params": [{"label": "Blocks", "value": str(blocks)},
                                         {"label": "Packet size", "value": "1,024 bytes"}]},
                 "time": {"unit": "ms", "label": "synthetic time", "duration": dur, "playback_s": 12 if blocks < 30 else 30},
                 "legend": {"ch": [{"id": "fwd", "label": "Forward"}, {"id": "bwd", "label": "Backward"}],
                            "kind": [{"id": "data", "label": "data"}, {"id": "repair", "label": "repair"}, {"id": "fill", "label": "filler"}],
                            "wire": [{"id": "ok", "label": "untouched"}, {"id": "dropped", "label": "dropped"}, {"id": "altered", "label": "altered"}],
                            "rx": [{"id": "accepted", "label": "accepted"}, {"id": "rebuilt", "label": "rebuilt"}, {"id": "refused", "label": "refused"}]},
                 "lanes": [a, b],
                 "verdict": {"outcome": outcome, "headline": headline,
                             "detail": "Synthetic detail with a figure of 12,345 that means nothing.", "checks": checks}}
        if not quiet:
            trace["markers"] = [{"t": round(dur * 0.25, 3), "label": "synthetic attack starts", "kind": "attack"},
                                {"t": round(dur * 0.45, 3), "label": "synthetic alarm", "kind": "alarm"},
                                {"t": round(dur * 0.6, 3), "label": "synthetic key change", "kind": "key"},
                                {"t": round(dur * 0.7, 3), "label": "synthetic note", "kind": "note"}]
            trace["verdict"]["at"] = round(dur * 0.9, 3)
        with open(os.path.join(out, sid + ".js"), "w", encoding="utf-8") as handle:
            handle.write(dump("addTrace", trace))
        scenarios.append({"id": sid, "group": group, "title": title, "blurb": blurb, "outcome": outcome})
    groups = [{"id": "tamper", "title": "Synthetic tampering", "note": "Synthetic group one."},
              {"id": "watch", "title": "Synthetic watching", "note": "Synthetic group two."},
              {"id": "keys", "title": "Synthetic keys", "note": "Synthetic group three."}]
    if single:
        groups = groups[:1]
    index = {"format": "cds-demo-index/1", "demo": demo, "title": "Kit fixture (synthetic data)", "protocol": "no protocol",
             "recorded": {"program": "demos/shared/fixture/make_fixture.py",
                          "harness": "Synthetic data written by a script; nothing was recorded.",
                          "source": "fixture", "date": "2026-01-01",
                          "limits": ["Every figure here is made up.", "The fixture exists to test the replay kit and is never published."]},
             "default": "fixture-drop", "groups": groups, "scenarios": scenarios}
    with open(os.path.join(out, "index.js"), "w", encoding="utf-8") as handle:
        handle.write(dump("addIndex", index))
    print("wrote %d synthetic traces to %s" % (len(scenarios), out))
    return 0


if __name__ == "__main__":
    sys.exit(main())

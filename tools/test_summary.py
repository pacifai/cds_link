#!/usr/bin/env python3
"""test_summary.py -- the summary report at the end of `make tests`.

    python3 tools/test_summary.py [--title TITLE] LOG_DIR TARGET...

TITLE names the run in the report, "make tests" unless given (`make fpga-sim` gives "make sim").
`make tests` runs each target with its output saved to LOG_DIR/TARGET.log, its exit status to
LOG_DIR/TARGET.status and its wall-clock time in seconds to LOG_DIR/TARGET.seconds.  This script
reads them back and prints, for each target, whether it passed, and what it ran, counted from the
lines the suites print:

  tests      "[PASS] name", "[FAIL] name", "[SKIP] name" -- one per test of a C test program
             (test_main.h, test_link.c) or of the Python reference's suites
  scenarios  "  PASS  name", "  GAP   name", "  FAIL  name" -- the threat suites (GAP: a weakness
             the specification documents, expected)
  checks     "ok   ..." / "FAIL ..." (edge/tests/interop.sh), "   ok: ..." / "   MISMATCH: ..."
             (guard/tests/demo.sh)

A target that counts none of these (a benchmark, a measurement, the trace validator) is judged by
its exit status alone.  The lines of LOG_DIR/notes, if it exists (the run's seed, for example), are
printed before the verdict.  The report is also written to LOG_DIR/summary.txt.  The exit status is 1 if
any target failed or has no log, 0 otherwise.  Standard library only.
"""

from __future__ import annotations

import os
import re
import sys

TEST_RE = re.compile(r"^\[(PASS|FAIL|SKIP)\] (.+?)\s*$")
SCENARIO_RE = re.compile(r"^  (PASS|GAP|FAIL)\s+(\S.*?)\s*$")
CHECK_OK_RE = re.compile(r"^(?:ok   |   ok: )")
CHECK_FAIL_RE = re.compile(r"^(?:FAIL |   MISMATCH: )")
CHECK_SKIP_RE = re.compile(r"^   \(skipped")


def read(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def parse(log: str) -> dict:
    c = {k: 0 for k in ("t_pass", "t_fail", "t_skip", "s_pass", "s_gap", "s_fail", "c_ok", "c_fail", "c_skip")}
    failed: list[str] = []
    gaps: list[str] = []
    for line in log.splitlines():
        m = TEST_RE.match(line)
        if m:
            c["t_" + m.group(1).lower()] += 1
            if m.group(1) == "FAIL":
                failed.append(m.group(2))
            continue
        m = SCENARIO_RE.match(line)
        if m:
            c["s_" + m.group(1).lower()] += 1
            if m.group(1) == "FAIL":
                failed.append("scenario: " + m.group(2))
            elif m.group(1) == "GAP":
                gaps.append(m.group(2))
            continue
        if CHECK_OK_RE.match(line):
            c["c_ok"] += 1
        elif CHECK_FAIL_RE.match(line):
            c["c_fail"] += 1
            failed.append("check: " + line.strip())
        elif CHECK_SKIP_RE.match(line):
            c["c_skip"] += 1
    c["failed"], c["gaps"] = failed, gaps
    return c


def cell(passed: int, failed: int, other: int, other_name: str) -> str:
    if passed + failed + other == 0:
        return "-"
    text = f"{passed} passed"
    if failed:
        text += f", {failed} failed"
    if other:
        text += f", {other} {other_name[:-1] if other == 1 and other_name.endswith('s') else other_name}"
    return text


def duration(seconds: str | None) -> str:
    try:
        s = int((seconds or "").strip())
    except ValueError:
        return "?"
    return f"{s // 60}m{s % 60:02d}s" if s >= 60 else f"{s}s"


def main(argv: list[str]) -> int:
    title = "make tests"
    if len(argv) >= 3 and argv[1] == "--title":
        title = argv[2]
        argv = argv[:1] + argv[3:]
    if len(argv) < 3:
        print(__doc__.strip().splitlines()[2].strip(), file=sys.stderr)
        return 2
    log_dir, targets = argv[1], argv[2:]
    rows, details = [], []
    total = {k: 0 for k in ("t_pass", "t_fail", "t_skip", "s_pass", "s_gap", "s_fail", "c_ok", "c_fail", "c_skip")}
    bad_targets: list[str] = []
    seconds_total = 0
    for t in targets:
        log = read(os.path.join(log_dir, t + ".log"))
        status_text = read(os.path.join(log_dir, t + ".status"))
        secs = read(os.path.join(log_dir, t + ".seconds"))
        try:
            seconds_total += int((secs or "0").strip())
        except ValueError:
            pass
        if log is None or status_text is None:
            rows.append((t, "NOT RUN", "-", "-", "-", duration(secs)))
            bad_targets.append(t)
            continue
        status = int(status_text.strip() or 1)
        c = parse(log)
        for k in total:
            total[k] += c[k]
        counted = any(c[k] for k in total)
        # A target fails if make failed, or if any test, scenario or check it printed failed.
        ok = status == 0 and not c["failed"]
        result = "ok" if ok else f"FAILED (exit {status})" if status else "FAILED"
        if ok and not counted:
            result = "ok (exit status only)"
        if not ok:
            bad_targets.append(t)
        rows.append((t, result,
                     cell(c["t_pass"], c["t_fail"], c["t_skip"], "skipped"),
                     cell(c["s_pass"], c["s_fail"], c["s_gap"], "documented gaps"),
                     cell(c["c_ok"], c["c_fail"], c["c_skip"], "skipped"),
                     duration(secs)))
        for name in c["failed"]:
            details.append(f"  {t}: FAILED {name}")
        for name in c["gaps"]:
            details.append(f"  {t}: gap    {name}")

    header = ("Target", "Result", "Tests", "Threat scenarios", "Checks", "Time")
    rows.append(("TOTAL", f"{len(targets) - len(bad_targets)}/{len(targets)} targets ok",
                 cell(total["t_pass"], total["t_fail"], total["t_skip"], "skipped"),
                 cell(total["s_pass"], total["s_fail"], total["s_gap"], "documented gaps"),
                 cell(total["c_ok"], total["c_fail"], total["c_skip"], "skipped"),
                 duration(str(seconds_total))))
    # A count column empty in every row (as threat scenarios and checks are for `make sim`) is left out.
    keep = [i for i in range(len(header)) if i not in (2, 3, 4) or any(r[i] != "-" for r in rows)]
    header = tuple(header[i] for i in keep)
    rows = [tuple(r[i] for i in keep) for r in rows]
    widths = [max(len(r[i]) for r in [header] + rows) for i in range(len(header))]

    def fmt(r):
        return "| " + " | ".join(v.ljust(w) for v, w in zip(r, widths)) + " |"

    out = ["", f"======== {title}: summary (logs in {log_dir})", "", fmt(header),
           "|" + "|".join("-" * (w + 2) for w in widths) + "|"]
    out += [fmt(r) for r in rows[:-1]]
    out.append("|" + "|".join("-" * (w + 2) for w in widths) + "|")
    out.append(fmt(rows[-1]))
    if details:
        out += ["", "Failures and documented gaps:"] + details
    out.append("")
    try:
        with open(os.path.join(log_dir, "notes"), encoding="utf-8") as f:
            notes = [line.rstrip() for line in f if line.strip()]
    except OSError:
        notes = []
    if notes:
        out += notes + [""]
    out.append(f"{title}: all targets passed" if not bad_targets
               else f"{title}: failed: " + " ".join(bad_targets))
    report = "\n".join(out) + "\n"
    sys.stdout.write(report)
    try:
        with open(os.path.join(log_dir, "summary.txt"), "w", encoding="utf-8") as f:
            f.write(report)
    except OSError as e:
        print(f"(cannot write {log_dir}/summary.txt: {e})", file=sys.stderr)
    return 1 if bad_targets else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

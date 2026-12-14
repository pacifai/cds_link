#!/usr/bin/env python3
"""demo_check.py -- validate the recorded traces of the replay demos.

    python3 tools/demo_check.py demos/edge demos/guard

Each argument is a demo directory holding data/index.js and one data/<id>.js per scenario.  It checks
the rules of demos/README.md, "Trace format", prints one line per scenario and every problem found, and
exits 1 if there was any problem (warnings do not count).

It needs nothing outside the Python standard library and reads nothing but the files it is given.
"""

import json
import os
import re
import sys

MAX_ROWS = 6000
MAX_POINTS = 2000
MAX_LOG = 60
MAX_MARKERS = 16
MAX_TRACE_BYTES = 700_000
MAX_DEMO_BYTES = 6_000_000
MIN_SCENARIOS = 6

OUTCOMES = ("held", "contained", "gap")
LOG_LEVELS = ("info", "attack", "alarm", "good")
MARKER_KINDS = ("attack", "alarm", "key", "note")
RESERVED_IDS = ("settings", "sidebar", "customize", "upgrade", "downloads")
ID_PATTERN = re.compile(r"^[a-z][a-z0-9-]{1,39}$")
WRAPPER = re.compile(r"^\s*CDSDemo\.(addIndex|addTrace)\(\s*(.*)\)\s*;\s*$", re.S)
PLACEHOLDER = re.compile(r"\b(todo|tbd|fixme|lorem|ipsum|placeholder)\b|\?\?\?|xxx", re.I)
BARE_NUMBER = re.compile(r"(?<![\w.,#/-])\d{5,}(?![\w/-])")


class Report:
    def __init__(self):
        self.errors = []
        self.warnings = []

    def error(self, where, text):
        self.errors.append("%s: %s" % (where, text))

    def warn(self, where, text):
        self.warnings.append("%s: %s" % (where, text))


def is_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def is_text(value):
    return isinstance(value, str) and value != ""


def within(t, duration):
    """t lies in 0..duration (with a little slack for rounding)."""
    return 0 <= t <= duration + 1e-9


def check_text(report, where, value, sentence=False, numbers=True):
    """A piece of text shown on the page: present, trimmed, finished."""
    if not is_text(value):
        report.error(where, "missing or empty text")
        return
    if value != value.strip():
        report.error(where, "leading or trailing space")
    if "\n" in value or "\t" in value:
        report.error(where, "line break or tab inside text")
    if PLACEHOLDER.search(value):
        report.error(where, "placeholder text: %r" % value[:60])
    if sentence and not value.rstrip(")\"'").endswith((".", "?", "!")):
        report.error(where, "a sentence must end with a period: %r" % value[-40:])
    if numbers and BARE_NUMBER.search(value):
        report.error(where, "number without thousands separators: %r" % BARE_NUMBER.search(value).group(0))
    if "—" in value:
        report.warn(where, "em dash in text (prefer a period or a comma)")
    if "  " in value:
        report.warn(where, "double space in text")


def load_wrapped(report, path, call):
    """Read one data file: a single CDSDemo.<call>( JSON ); and nothing else."""
    try:
        with open(path, "rb") as handle:
            raw = handle.read()
    except OSError as failure:
        report.error(path, "cannot read: %s" % failure)
        return None, 0
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as failure:
        report.error(path, "not UTF-8: %s" % failure)
        return None, len(raw)
    match = WRAPPER.match(text)
    if not match or match.group(1) != call:
        report.error(path, "must be exactly one call CDSDemo.%s({...}); and nothing else" % call)
        return None, len(raw)
    body = match.group(2)
    for character in "<>&":
        if character in body:
            report.error(path, "raw %r in the data: write it as \\u%04x" % (character, ord(character)))
            break
    try:
        value = json.loads(body)
    except ValueError as failure:
        report.error(path, "not valid JSON inside the call: %s" % failure)
        return None, len(raw)
    if not isinstance(value, dict):
        report.error(path, "the call must wrap one JSON object")
        return None, len(raw)
    return value, len(raw)


def find_root(start):
    """The repository root: the nearest directory above start that holds SPEC/."""
    here = os.path.abspath(start)
    for _ in range(8):
        if os.path.isdir(os.path.join(here, "SPEC")):
            return here
        parent = os.path.dirname(here)
        if parent == here:
            break
        here = parent
    return None


def check_id(report, where, value):
    if not isinstance(value, str) or not ID_PATTERN.match(value):
        report.error(where, "id %r must match [a-z][a-z0-9-]{1,39}" % (value,))
        return False
    if value in RESERVED_IDS or value.startswith("comment-") or value == "index":
        report.error(where, "id %r is reserved" % value)
        return False
    return True


def check_pairs(report, where, value, need=0):
    """A list of {label, value} facts."""
    if not isinstance(value, list) or len(value) < need:
        report.error(where, "must be a list of at least %d {label, value} entries" % need)
        return
    for number, entry in enumerate(value):
        spot = "%s[%d]" % (where, number)
        if not isinstance(entry, dict):
            report.error(spot, "must be an object")
            continue
        check_text(report, spot + ".label", entry.get("label"))
        check_text(report, spot + ".value", entry.get("value"), numbers=False)


def check_index(report, path, index, root):
    where = path
    if index.get("format") != "cds-demo-index/1":
        report.error(where, "format must be cds-demo-index/1")
    if index.get("demo") not in ("edge", "guard"):
        report.error(where, "demo must be edge or guard")
    check_text(report, where + " title", index.get("title"))
    check_text(report, where + " protocol", index.get("protocol"), numbers=False)
    recorded = index.get("recorded")
    if not isinstance(recorded, dict):
        report.error(where, "recorded must be an object")
    else:
        program = recorded.get("program")
        check_text(report, where + " recorded.program", program, numbers=False)
        if root and is_text(program) and not os.path.isfile(os.path.join(root, program)):
            report.error(where, "recorded.program %r is not a file of this repository" % program)
        check_text(report, where + " recorded.harness", recorded.get("harness"), sentence=True)
        check_text(report, where + " recorded.source", recorded.get("source"), numbers=False)
        date = recorded.get("date")
        if not isinstance(date, str) or not re.match(r"^\d{4}-\d{2}-\d{2}$", date):
            report.error(where, "recorded.date must be YYYY-MM-DD")
        limits = recorded.get("limits")
        if not isinstance(limits, list) or not limits:
            report.error(where, "recorded.limits must list at least one limit")
        else:
            for number, limit in enumerate(limits):
                check_text(report, "%s recorded.limits[%d]" % (where, number), limit, sentence=True)

    groups = index.get("groups")
    group_ids = []
    if not isinstance(groups, list) or not groups:
        report.error(where, "groups must be a non-empty list")
        groups = []
    for number, group in enumerate(groups):
        spot = "%s groups[%d]" % (where, number)
        if not isinstance(group, dict):
            report.error(spot, "must be an object")
            continue
        if check_id(report, spot, group.get("id")):
            if group["id"] in group_ids:
                report.error(spot, "duplicate group id %r" % group["id"])
            group_ids.append(group["id"])
        check_text(report, spot + ".title", group.get("title"))
        if "note" in group:
            check_text(report, spot + ".note", group.get("note"), sentence=True)

    scenarios = index.get("scenarios")
    entries = {}
    if not isinstance(scenarios, list):
        report.error(where, "scenarios must be a list")
        scenarios = []
    if len(scenarios) < MIN_SCENARIOS:
        report.error(where, "at least %d scenarios are needed, found %d" % (MIN_SCENARIOS, len(scenarios)))
    if len(scenarios) > 12:
        report.warn(where, "%d scenarios: more than a visitor will try" % len(scenarios))
    used_groups = set()
    for number, scenario in enumerate(scenarios):
        spot = "%s scenarios[%d]" % (where, number)
        if not isinstance(scenario, dict):
            report.error(spot, "must be an object")
            continue
        if not check_id(report, spot, scenario.get("id")):
            continue
        if scenario["id"] in entries:
            report.error(spot, "duplicate scenario id %r" % scenario["id"])
        entries[scenario["id"]] = scenario
        if scenario.get("group") not in group_ids:
            report.error(spot, "group %r is not in groups" % (scenario.get("group"),))
        used_groups.add(scenario.get("group"))
        check_text(report, spot + ".title", scenario.get("title"))
        check_text(report, spot + ".blurb", scenario.get("blurb"), sentence=True)
        if scenario.get("outcome") not in OUTCOMES:
            report.error(spot, "outcome must be one of %s" % ", ".join(OUTCOMES))
    for group_id in group_ids:
        if group_id not in used_groups:
            report.error(where, "group %r has no scenario" % group_id)
    if index.get("default") not in entries:
        report.error(where, "default %r is not a scenario" % (index.get("default"),))
    return entries


def check_legend(report, where, legend):
    """Returns {field: set of ids}."""
    result = {}
    if not isinstance(legend, dict):
        report.error(where, "legend must be an object")
        return result
    for field, items in legend.items():
        spot = "%s legend.%s" % (where, field)
        ids = set()
        if not isinstance(items, list) or not items:
            report.error(spot, "must be a non-empty list of {id, label}")
            continue
        for number, item in enumerate(items):
            if not isinstance(item, dict) or not is_text(item.get("id")):
                report.error("%s[%d]" % (spot, number), "needs an id")
                continue
            if item["id"] in ids:
                report.error("%s[%d]" % (spot, number), "duplicate id %r" % item["id"])
            ids.add(item["id"])
            check_text(report, "%s[%d].label" % (spot, number), item.get("label"))
        result[field] = ids
    return result


def check_events(report, where, events, legend, duration):
    """Returns (fields, rows) when usable, else (None, None)."""
    if not isinstance(events, dict):
        report.error(where, "events must be an object with fields and rows")
        return None, None
    fields = events.get("fields")
    rows = events.get("rows")
    if not isinstance(fields, list) or not fields or fields[0] != "t" or len(set(fields)) != len(fields) \
            or not all(is_text(field) for field in fields):
        report.error(where, "events.fields must be a list of distinct names starting with \"t\"")
        return None, None
    if not isinstance(rows, list) or not rows:
        report.error(where, "events.rows must be a non-empty list")
        return None, None
    if len(rows) > MAX_ROWS:
        report.error(where, "%d rows, the limit is %d" % (len(rows), MAX_ROWS))
    for field in legend:
        if field not in fields:
            report.warn(where, "legend has %r, which is not an event field" % field)
    last = 0.0
    complaints = 0
    for number, row in enumerate(rows):
        spot = "%s row %d" % (where, number)
        if not isinstance(row, list) or len(row) != len(fields):
            report.error(spot, "must hold %d values" % len(fields))
            complaints += 1
        else:
            t = row[0]
            if not is_number(t):
                report.error(spot, "t must be a number")
                complaints += 1
            else:
                if t < last:
                    report.error(spot, "rows are not sorted by t (%s after %s)" % (t, last))
                    complaints += 1
                if not within(t, duration):
                    report.error(spot, "t = %s lies outside 0..%s" % (t, duration))
                    complaints += 1
                last = max(last, t)
            for field, value in zip(fields[1:], row[1:]):
                if value is None:
                    continue
                if field in legend:
                    if value not in legend[field]:
                        report.error(spot, "%s = %r is not in the legend" % (field, value))
                        complaints += 1
                elif not is_number(value):
                    report.error(spot, "%s = %r must be a number or null (or give the field a legend)" % (field, value))
                    complaints += 1
        if complaints > 12:
            report.error(where, "further row problems not listed")
            return None, None
    return (fields, rows) if complaints == 0 else (None, None)


def count(fields, rows, counter):
    """Recompute a counter from the rows."""
    where = counter.get("where") or {}
    tests = []
    for field, wanted in where.items():
        tests.append((fields.index(field), wanted if isinstance(wanted, list) else [wanted]))
    column = fields.index(counter["sum"]) if counter.get("sum") else None
    total = 0
    for row in rows:
        if all(row[index] in wanted for index, wanted in tests):
            total += (row[column] or 0) if column is not None else 1
    return total


def check_counters(report, where, counters, fields, rows, legend):
    shape = []
    if not isinstance(counters, list) or not counters:
        report.error(where, "counters must be a non-empty list")
        return shape
    seen = set()
    for number, counter in enumerate(counters):
        spot = "%s counters[%d]" % (where, number)
        if not isinstance(counter, dict) or not is_text(counter.get("id")):
            report.error(spot, "needs an id")
            continue
        if counter["id"] in seen:
            report.error(spot, "duplicate id %r" % counter["id"])
        seen.add(counter["id"])
        check_text(report, spot + ".label", counter.get("label"))
        shape.append((counter["id"], counter.get("label")))
        usable = fields is not None
        conditions = counter.get("where", {})
        if not isinstance(conditions, dict):
            report.error(spot, "where must be an object")
            continue
        for field, wanted in conditions.items():
            values = wanted if isinstance(wanted, list) else [wanted]
            if fields is not None and field not in fields:
                report.error(spot, "where names %r, which is not an event field" % field)
                usable = False
            elif field in legend:
                for value in values:
                    if value is not None and value not in legend[field]:
                        report.error(spot, "where.%s = %r is not in the legend" % (field, value))
                        usable = False
        if counter.get("sum") is not None:
            if fields is not None and (counter["sum"] not in fields or counter["sum"] in legend or counter["sum"] == "t"):
                report.error(spot, "sum must name a numeric event field")
                usable = False
        if not is_number(counter.get("final")):
            report.error(spot, "final must be a number (the receiver's own figure)")
            continue
        if usable:
            recomputed = count(fields, rows, counter)
            if abs(recomputed - counter["final"]) > 1e-6:
                report.error(spot, "%r: the rows give %s, final says %s" % (counter["id"], recomputed, counter["final"]))
    return shape


def check_lane(report, where, lane, legend, duration):
    if not isinstance(lane, dict):
        report.error(where, "must be an object")
        return None
    check_text(report, where + ".label", lane.get("label"))
    if "note" in lane:
        check_text(report, where + ".note", lane.get("note"), sentence=True)
    fields, rows = check_events(report, where, lane.get("events"), legend, duration)
    shape = check_counters(report, where, lane.get("counters"), fields, rows, legend)
    series_ids = []
    series = lane.get("series", [])
    if not isinstance(series, list):
        report.error(where, "series must be a list")
        series = []
    for number, one in enumerate(series):
        spot = "%s series[%d]" % (where, number)
        if not isinstance(one, dict) or not is_text(one.get("id")):
            report.error(spot, "needs an id")
            continue
        series_ids.append(one["id"])
        check_text(report, spot + ".label", one.get("label"))
        points = one.get("points")
        if not isinstance(points, list) or not points or len(points) > MAX_POINTS:
            report.error(spot, "points must hold 1 to %d [t, value] pairs" % MAX_POINTS)
            continue
        last = 0.0
        for point in points:
            if not isinstance(point, list) or len(point) != 2 or not is_number(point[0]) or not is_number(point[1]):
                report.error(spot, "each point is [t, value]")
                break
            if point[0] < last or not within(point[0], duration):
                report.error(spot, "points must be sorted by t and lie in 0..duration")
                break
            last = point[0]
    log = lane.get("log", [])
    if not isinstance(log, list) or len(log) > MAX_LOG:
        report.error(where, "log must be a list of at most %d entries" % MAX_LOG)
        log = []
    last = 0.0
    for number, entry in enumerate(log):
        spot = "%s log[%d]" % (where, number)
        if not isinstance(entry, dict) or not is_number(entry.get("t")):
            report.error(spot, "needs a numeric t")
            continue
        if entry["t"] < last or not within(entry["t"], duration):
            report.error(spot, "log must be sorted by t and lie in 0..duration")
        last = max(last, entry["t"])
        if entry.get("level") not in LOG_LEVELS:
            report.error(spot, "level must be one of %s" % ", ".join(LOG_LEVELS))
        check_text(report, spot + ".text", entry.get("text"))
    if "summary" in lane:
        check_pairs(report, where + ".summary", lane.get("summary"))
    return {"fields": fields, "rows": len(rows) if rows else 0, "counters": shape, "series": series_ids,
            "declared_fields": (lane.get("events") or {}).get("fields") if isinstance(lane.get("events"), dict) else None}


def check_trace(report, path, trace, entry, demo, root):
    where = os.path.basename(path)
    if trace.get("format") != "cds-demo-trace/1":
        report.error(where, "format must be cds-demo-trace/1")
    if trace.get("demo") != demo:
        report.error(where, "demo is %r, the index says %r" % (trace.get("demo"), demo))
    for key in ("id", "group", "title", "blurb"):
        if trace.get(key) != entry.get(key):
            report.error(where, "%s differs from the index entry" % key)

    explain = trace.get("explain")
    if not isinstance(explain, dict):
        report.error(where, "explain must be an object")
    else:
        for key in ("attacker", "defense", "why"):
            check_text(report, "%s explain.%s" % (where, key), explain.get(key), sentence=True)
        spec = explain.get("spec")
        check_text(report, where + " explain.spec", spec, numbers=False)
        if root and is_text(spec):
            target = re.split(r"[,\s]", spec, maxsplit=1)[0]
            if not os.path.isfile(os.path.join(root, target)):
                report.error(where, "explain.spec must start with a file of this repository, got %r" % target)

    recorded = trace.get("recorded")
    if not isinstance(recorded, dict):
        report.error(where, "recorded must be an object")
    else:
        if recorded.get("seed") is not None and not isinstance(recorded.get("seed"), int):
            report.error(where, "recorded.seed must be an integer or null")
        if "seed" not in recorded:
            report.error(where, "recorded.seed is missing (null if the run uses no randomness)")
        if "mode" in recorded:
            check_text(report, where + " recorded.mode", recorded.get("mode"), numbers=False)
        check_pairs(report, where + " recorded.params", recorded.get("params"), need=1)

    time = trace.get("time")
    duration = 0.0
    if not isinstance(time, dict):
        report.error(where, "time must be an object")
    else:
        check_text(report, where + " time.unit", time.get("unit"))
        check_text(report, where + " time.label", time.get("label"))
        if not is_number(time.get("duration")) or time["duration"] <= 0:
            report.error(where, "time.duration must be a positive number")
        else:
            duration = float(time["duration"])
        if not is_number(time.get("playback_s")) or not 5 <= time["playback_s"] <= 90:
            report.error(where, "time.playback_s must lie between 5 and 90 seconds")

    legend = check_legend(report, where, trace.get("legend"))

    lanes = trace.get("lanes")
    shapes = []
    if not isinstance(lanes, list) or len(lanes) != 2:
        report.error(where, "there must be exactly two lanes")
        lanes = []
    else:
        roles = [lane.get("role") if isinstance(lane, dict) else None for lane in lanes]
        if roles not in (["reference", "attacked"], ["compare", "compare"]):
            report.error(where, "lane roles must be reference then attacked, or compare twice; got %r" % (roles,))
        ids = [lane.get("id") if isinstance(lane, dict) else None for lane in lanes]
        if not all(is_text(one) for one in ids) or ids[0] == ids[1]:
            report.error(where, "lanes need two distinct ids")
        for number, lane in enumerate(lanes):
            shapes.append(check_lane(report, "%s lane %s" % (where, ids[number] or number), lane, legend, duration))
        if all(shapes):
            if shapes[0]["declared_fields"] != shapes[1]["declared_fields"]:
                report.error(where, "the two lanes must use the same event fields")
            if shapes[0]["counters"] != shapes[1]["counters"]:
                report.error(where, "the two lanes must carry the same counters, in the same order")
            if shapes[0]["series"] != shapes[1]["series"]:
                report.error(where, "the two lanes must carry the same series")

    markers = trace.get("markers", [])
    if not isinstance(markers, list) or len(markers) > MAX_MARKERS:
        report.error(where, "markers must be a list of at most %d" % MAX_MARKERS)
        markers = []
    for number, marker in enumerate(markers):
        spot = "%s markers[%d]" % (where, number)
        if not isinstance(marker, dict) or not is_number(marker.get("t")) or not within(marker["t"], duration):
            report.error(spot, "needs t in 0..duration")
            continue
        if marker.get("kind") not in MARKER_KINDS:
            report.error(spot, "kind must be one of %s" % ", ".join(MARKER_KINDS))
        check_text(report, spot + ".label", marker.get("label"))

    verdict = trace.get("verdict")
    outcome = None
    if not isinstance(verdict, dict):
        report.error(where, "verdict must be an object")
    else:
        outcome = verdict.get("outcome")
        if outcome not in OUTCOMES:
            report.error(where, "verdict.outcome must be one of %s" % ", ".join(OUTCOMES))
        elif outcome != entry.get("outcome"):
            report.error(where, "verdict.outcome is %r, the index says %r" % (outcome, entry.get("outcome")))
        check_text(report, where + " verdict.headline", verdict.get("headline"), sentence=True)
        check_text(report, where + " verdict.detail", verdict.get("detail"), sentence=True)
        if "at" in verdict and (not is_number(verdict["at"]) or not within(verdict["at"], duration)):
            report.error(where, "verdict.at must lie in 0..duration")
        checks = verdict.get("checks")
        if not isinstance(checks, list) or not checks:
            report.error(where, "verdict.checks must not be empty")
        else:
            oks = []
            for number, check in enumerate(checks):
                spot = "%s verdict.checks[%d]" % (where, number)
                if not isinstance(check, dict) or not isinstance(check.get("ok"), bool):
                    report.error(spot, "needs ok: true or false")
                    continue
                oks.append(check["ok"])
                check_text(report, spot + ".text", check.get("text"), sentence=True)
            if outcome in ("held", "contained") and not all(oks):
                report.error(where, "outcome %r with a failed check" % outcome)
            if outcome == "gap" and all(oks):
                report.error(where, "outcome gap needs the check that states the gap, with ok: false")
    return {"outcome": outcome, "rows": [shape["rows"] if shape else 0 for shape in shapes], "duration": duration,
            "unit": time.get("unit") if isinstance(time, dict) else "?"}


def check_demo(directory, quiet=False):
    report = Report()
    data = os.path.join(directory, "data")
    root = find_root(directory)
    index, size = load_wrapped(report, os.path.join(data, "index.js"), "addIndex")
    lines = []
    total = size
    if index is not None:
        entries = check_index(report, os.path.join(data, "index.js"), index, root)
        expected = set(name + ".js" for name in entries) | {"index.js"}
        try:
            present = set(name for name in os.listdir(data) if not name.startswith("."))
        except OSError:
            present = set()
        for stray in sorted(present - expected):
            report.error(os.path.join(data, stray), "not named in the index")
        for name, entry in entries.items():
            path = os.path.join(data, name + ".js")
            if not os.path.isfile(path):
                report.error(path, "missing trace file")
                continue
            trace, size = load_wrapped(report, path, "addTrace")
            total += size
            if size > MAX_TRACE_BYTES:
                report.error(path, "%d bytes, the limit is %d" % (size, MAX_TRACE_BYTES))
            if trace is None:
                continue
            facts = check_trace(report, path, trace, entry, index.get("demo"), root)
            lines.append("  %-22s %-10s rows %5d + %5d   %9.1f %-10s %6.1f kB" % (
                name, facts["outcome"] or "?", (facts["rows"] + [0, 0])[0], (facts["rows"] + [0, 0])[1],
                facts["duration"], facts["unit"], size / 1000.0))
        if total > MAX_DEMO_BYTES:
            report.error(data, "%d bytes in all, the limit is %d" % (total, MAX_DEMO_BYTES))
    if not quiet:
        print("%s: %d scenario(s), %.0f kB" % (directory, len(lines), total / 1000.0))
        for line in lines:
            print(line)
    for warning in report.warnings:
        print("  warning: " + warning)
    for error in report.errors:
        print("  PROBLEM: " + error)
    return len(report.errors)


def main(arguments):
    quiet = "--quiet" in arguments
    directories = [argument for argument in arguments if not argument.startswith("--")]
    if not directories:
        print(__doc__)
        return 2
    problems = sum(check_demo(directory, quiet) for directory in directories)
    print("demo_check: %s" % ("%d problem(s)" % problems if problems else "all traces valid"))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

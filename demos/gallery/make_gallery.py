#!/usr/bin/env python3
"""make_gallery.py -- write the GitHub-browsable gallery of the replay demos.

    python3 demos/gallery/make_gallery.py [--no-shots] [--chrome PATH]

GitHub shows a directory's README.md and renders Markdown and images, but runs no HTML.  This script turns
the recorded traces into Markdown pages that read like the interactive demos, laid out like demo.pacif.ai:

  demos/gallery/README.md      the landing page: the five demos, the three of demo.pacif.ai first
  demos/gallery/edge-link.md   every edge-link attack: screenshot, verdict, checks, story, counters
  demos/gallery/guard.md       the same for the guard
  demos/gallery/img/*.png      one screenshot per attack, the replay at its end (unless --no-shots)

Every figure and sentence about a run comes from the traces in demos/<demo>/data/, as on the pages
themselves; the landing text comes from demos/index.html and demos/pacifai-tabs.json.  Screenshots are taken
with headless Chrome from a bundle built by tools/demo_bundle.py.  Re-run after `make demo-data`.
Standard library only.
"""

import html.parser
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
DEMOS = os.path.dirname(HERE)
ROOT = os.path.dirname(DEMOS)
IMG = os.path.join(HERE, "img")
# The interactive demos, published on demo.pacif.ai by tools/demo_publish.py --into public/cds-link
SITE = "https://demo.pacif.ai/cds-link/"
CHROME_DEFAULTS = ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                   "google-chrome", "google-chrome-stable", "chromium", "chromium-browser"]

# demo id -> (gallery page, screenshot height in CSS pixels: the page down to the end of the lanes)
DEMO_PAGES = {"edge": ("edge-link.md", 1150), "guard": ("guard.md", 1100)}
VERDICT_MARK = {"held": "✅", "contained": "🟨", "gap": "⚠️", "known-gap": "⚠️"}


# ------------------------------------------------------------------ reading

def load_js(path):
    """A data file is one call, CDSDemo.addIndex(...) or CDSDemo.addTrace(...), around a JSON object."""
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    return json.loads(text[text.index("(") + 1:text.rindex(")")])


class LandingParser(html.parser.HTMLParser):
    """Pulls the lead and the demo cards out of demos/index.html."""

    def __init__(self):
        super().__init__()
        self.lead = {"tag": "", "title": "", "question": "", "paras": []}
        self.cards = []
        self.note = ""
        self.stack = []        # (tag, classes) of open elements
        self.buf = None        # text being collected, and where it goes
        self.where = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        classes = (a.get("class") or "").split()
        self.stack.append((tag, classes))
        in_lead = any("cds-lead" in c for _, c in self.stack)
        in_card = any("cds-demo" in c for t, c in self.stack if t == "section")
        if tag == "section" and "cds-demo" in classes:
            self.cards.append({"demo": a.get("data-demo"), "num": "", "title": "", "text": ""})
        target = None
        if in_card and tag == "p" and "cds-num" in classes:
            target = ("card", "num")
        elif in_card and tag == "h2":
            target = ("card", "title")
        elif in_card and tag == "p":
            target = ("card", "text")
        elif in_lead and tag == "p" and "cds-tag" in classes:
            target = ("lead", "tag")
        elif in_lead and tag == "h1":
            target = ("lead", "title")
        elif in_lead and tag == "p" and "cds-question" in classes:
            target = ("lead", "question")
        elif in_lead and tag == "p":
            target = ("lead", "paras")
        elif tag == "p" and "cds-landing-note" in classes:
            target = ("note", None)
        if target:
            self.buf, self.where = [], target

    def handle_endtag(self, tag):
        if self.buf is not None and self.stack and self.stack[-1][0] == tag and tag in ("p", "h1", "h2"):
            text = " ".join("".join(self.buf).split())
            kind, key = self.where
            if kind == "card":
                self.cards[-1][key] = text
            elif kind == "lead" and key == "paras":
                self.lead["paras"].append(text)
            elif kind == "lead":
                self.lead[key] = text
            else:
                self.note = text
            self.buf = self.where = None
        if self.stack:
            self.stack.pop()

    def handle_data(self, data):
        if self.buf is not None:
            self.buf.append(data)


# ------------------------------------------------------------------ markdown helpers

def cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ")


def anchor(title):
    """GitHub's heading anchor: lower case, punctuation dropped, spaces to hyphens."""
    out = []
    for ch in title.lower():
        if ch.isalnum() or ch in "-_":
            out.append(ch)
        elif ch == " ":
            out.append("-")
    return "".join(out)


def number(x):
    """A counter's value: integers with thousands separators."""
    return "{:,}".format(x) if isinstance(x, int) else str(x)


def verdict_word(outcome):
    return {"gap": "known gap", "known-gap": "known gap"}.get(outcome, outcome)


def nav_line(tabs, current):
    parts = []
    for i, tab in enumerate(tabs):
        label = "%02d %s" % (i + 1, tab["name"])
        parts.append("**%s**" % label if tab["name"] == current else "[%s](%s)" % (label, tab["href"]))
    return " · ".join(parts)


# ------------------------------------------------------------------ screenshots

def find_chrome(given):
    for candidate in ([given] if given else []) + CHROME_DEFAULTS:
        if os.path.isabs(candidate) and os.path.isfile(candidate):
            return candidate
        found = shutil.which(candidate)
        if found:
            return found
    return None


def take_shots(chrome, demos):
    """Bundles the demos as the Pages site is built, then shoots every scenario at the end of its replay."""
    os.makedirs(IMG, exist_ok=True)
    work = tempfile.mkdtemp(prefix="cds_gallery_")
    try:
        bundle = [sys.executable, os.path.join(ROOT, "tools", "demo_bundle.py"), "--out", work,
                  "--extra-tabs", os.path.join(DEMOS, "pacifai-tabs.json")]
        subprocess.run(bundle, check=True, stdout=subprocess.DEVNULL)
        for demo, (_, height) in DEMO_PAGES.items():
            for sc in demos[demo]["index"]["scenarios"]:
                out = os.path.join(IMG, "%s-%s.png" % (demo, sc["id"]))
                url = "file://%s/%s/index.html#%s" % (work, demo, sc["id"])
                subprocess.run([chrome, "--headless=new", "--disable-gpu", "--hide-scrollbars",
                                "--force-prefers-reduced-motion", "--window-size=1400,%d" % height,
                                "--virtual-time-budget=10000", "--screenshot=%s" % out, url],
                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               check=True, timeout=120)
                print("make_gallery: shot %s" % os.path.relpath(out, ROOT))
    finally:
        shutil.rmtree(work, ignore_errors=True)


# ------------------------------------------------------------------ pages

def demo_page(demo, data, tabs, title):
    index, traces = data["index"], data["traces"]
    rec = index.get("recorded", {})
    groups = {g["id"]: g for g in index.get("groups", [])}
    live = "%s%s/" % (SITE, demo)
    lines = [
        "<!-- Generated by demos/gallery/make_gallery.py from demos/%s/data/. Do not edit; re-run the script. -->" % demo,
        "",
        nav_line(tabs, title),
        "",
        "# %s under attack" % title,
        "",
        "%s · recorded %s from source `%s`" % (index.get("protocol", "").capitalize(), rec.get("date", ""), rec.get("source", "")),
        "",
        "**[▶ Play the interactive replay](%s)** · [all demos](README.md)" % live,
        "",
        "Each attack is two runs of the project's own C code with the same seed and traffic: the untouched wire, "
        "and the same wire with an attacker. The pictures show each replay at its end. Squares are packets or "
        "cells; the interactive page explains each one when you point at it.",
        "",
        "| # | Attack | Verdict | What happened |",
        "|---|---|---|---|",
    ]
    for n, sc in enumerate(index["scenarios"], 1):
        t = traces[sc["id"]]
        v = t["verdict"]
        lines.append("| %d | [%s](#%s) | %s %s | %s |" % (
            n, cell(sc["title"]), anchor("%d. %s" % (n, sc["title"])), VERDICT_MARK.get(v["outcome"], ""),
            verdict_word(v["outcome"]), cell(v["headline"])))
    lines.append("")
    current_group = None
    for n, sc in enumerate(index["scenarios"], 1):
        t = traces[sc["id"]]
        v, ex = t["verdict"], t.get("explain", {})
        if sc.get("group") != current_group:
            current_group = sc.get("group")
            g = groups.get(current_group, {})
            lines += ["---", "", "## %s" % g.get("title", current_group), ""]
            if g.get("note"):
                lines += ["_%s_" % g["note"], ""]
        lines += [
            "### %d. %s" % (n, sc["title"]),
            "",
            "**%s %s.** %s" % (VERDICT_MARK.get(v["outcome"], ""), verdict_word(v["outcome"]).capitalize(), v["headline"]),
            "",
            "[![%s, replay at its end](img/%s-%s.png)](%s#%s)" % (cell(sc["title"]), demo, sc["id"], live, sc["id"]),
            "",
            "<sub>[▶ Replay this attack](%s#%s)</sub>" % (live, sc["id"]),
            "",
            v.get("detail", ""),
            "",
        ]
        for label, key in (("What the attacker does", "attacker"), ("How the link responds", "defense"),
                           ("Why that is enough", "why")):
            if ex.get(key):
                lines += ["**%s.** %s" % (label, ex[key]), ""]
        if v.get("checks"):
            lines += ["**Checks tested during the recording:**", ""]
            lines += ["- %s %s" % ("✔" if c.get("ok") else "✘", c["text"]) for c in v["checks"]]
            lines.append("")
        lanes = t.get("lanes", [])
        if len(lanes) == 2:
            ref, att = lanes
            ref_final = {c["id"]: c for c in ref.get("counters", [])}
            rows = []
            for c in att.get("counters", []):
                r = ref_final.get(c["id"])
                if r is None:
                    continue
                a_val, r_val = c.get("final"), r.get("final")
                mark = " ◀" if a_val != r_val else ""
                rows.append("| %s | %s | %s%s |" % (cell(c["label"]), number(r_val), number(a_val), mark))
            if rows:
                lines += ["| Counter | %s | %s |" % (cell(ref["label"]), cell(att["label"])), "|---|---:|---:|"] + rows
                lines += ["", "<sub>◀ differs from the untouched run.</sub>", ""]
        details = ["<details><summary>How this run was recorded</summary>", ""]
        r = t.get("recorded", {})
        details.append("- Seed %s, %s" % (r.get("seed", "?"), r.get("mode", "")))
        details += ["- %s: %s" % (p["label"], p["value"]) for p in r.get("params", [])]
        if ex.get("spec"):
            details.append("- Specification: `%s`" % ex["spec"])
        details += ["", "</details>", ""]
        lines += details
    lines += ["---", "", "## How these recordings are made", "", rec.get("harness", ""), ""]
    lines += ["- %s" % limit for limit in rec.get("limits", [])]
    lines += ["", "Recorder: `%s` · source `%s` · %s. Regenerate with `make demo-data`, then "
              "`python3 demos/gallery/make_gallery.py`." % (rec.get("program", ""), rec.get("source", ""), rec.get("date", "")), ""]
    return "\n".join(lines)


def landing_page(landing, tabs, demos, titles):
    lead = landing.lead
    lines = [
        "<!-- Generated by demos/gallery/make_gallery.py from demos/index.html, demos/pacifai-tabs.json and the "
        "traces. Do not edit; re-run the script. -->",
        "",
        nav_line(tabs, None),
        "",
        "`%s`" % lead["tag"].upper() if lead["tag"] else "",
        "",
        "# %s" % lead["title"],
        "",
        "### %s" % lead["question"] if lead["question"] else "",
        "",
    ]
    lines += [p for para in lead["paras"] for p in (para, "")]
    lines += ["**[▶ Open the interactive site](%s)** — the replays below run there in your browser." % SITE, ""]
    for i, tab in enumerate(tabs):
        num = "%02d" % (i + 1)
        card = next((c for c in landing.cards if titles.get(c["demo"]) == tab["name"]), None)
        lines += ["---", ""]
        if card:
            demo = card["demo"]
            index = demos[demo]["index"]
            counts = {}
            for sc in index["scenarios"]:
                counts[sc.get("outcome")] = counts.get(sc.get("outcome"), 0) + 1
            tally = ", ".join("%d %s" % (counts[k], verdict_word(k)) for k in ("held", "contained", "gap", "known-gap") if k in counts)
            sub = card["num"].split("·", 1)[-1].strip()
            lines += [
                "## %s · %s" % (num, tab["name"]),
                "",
                "<sub>%s · %s, recorded %s</sub>" % (sub, index.get("protocol", ""), index.get("recorded", {}).get("date", "")),
                "",
                card["text"],
                "",
                "[![%s demo](img/%s-%s.png)](%s)" % (tab["name"], demo, index["default"], tab["href"]),
                "",
                "**[%d attacks, step by step](%s)** (%s) · [▶ interactive replay](%s%s/)" % (
                    len(index["scenarios"]), tab["href"], tally, SITE, demo),
                "",
            ]
        else:
            host = tab["href"].split("//", 1)[-1].split("/", 1)[0]
            lines += ["## %s · %s" % (num, tab["name"]), "", "<sub>%s</sub>" % host, "", tab.get("note", ""), "",
                      "**[▶ Open the %s demo](%s)**" % (tab["name"].lower(), tab["href"]), ""]
    lines += ["---", ""]
    if landing.note:
        lines += ["_%s_" % landing.note, ""]
    lines += [
        "### Know what your GPUs are actually doing.",
        "",
        "We check training and inference down to the hardware: which data went in, which model ran, and that "
        "nothing else did. Email [hello@pacif.ai](mailto:hello@pacif.ai) · [pacif.ai](https://pacif.ai/)",
        "",
    ]
    return "\n".join(lines)


# ------------------------------------------------------------------ main

def main(argv):
    shots, chrome_arg = True, None
    args = list(argv)
    while args:
        arg = args.pop(0)
        if arg == "--no-shots":
            shots = False
        elif arg == "--chrome" and args:
            chrome_arg = args.pop(0)
        elif arg in ("-h", "--help"):
            print(__doc__)
            return 0
        else:
            print("make_gallery: unknown option %s" % arg)
            return 2

    demos = {}
    titles = {}
    for demo in DEMO_PAGES:
        data_dir = os.path.join(DEMOS, demo, "data")
        index = load_js(os.path.join(data_dir, "index.js"))
        traces = {sc["id"]: load_js(os.path.join(data_dir, sc["id"] + ".js")) for sc in index["scenarios"]}
        demos[demo] = {"index": index, "traces": traces}
        titles[demo] = index.get("title", demo)

    with open(os.path.join(DEMOS, "pacifai-tabs.json"), encoding="utf-8") as handle:
        extra = json.load(handle)
    landing = LandingParser()
    with open(os.path.join(DEMOS, "index.html"), encoding="utf-8") as handle:
        landing.feed(handle.read())
    tabs = [{"name": t["name"], "href": t["href"], "note": t.get("note", "")} for t in extra]
    tabs += [{"name": titles[d], "href": DEMO_PAGES[d][0]} for d in DEMO_PAGES]

    if shots:
        chrome = find_chrome(chrome_arg)
        if not chrome:
            print("make_gallery: no Chrome found (give --chrome PATH, or --no-shots to keep the old pictures)")
            return 1
        take_shots(chrome, demos)

    for demo, (page, _) in DEMO_PAGES.items():
        path = os.path.join(HERE, page)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(demo_page(demo, demos[demo], tabs, titles[demo]))
        print("make_gallery: wrote %s" % os.path.relpath(path, ROOT))
    path = os.path.join(HERE, "README.md")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(landing_page(landing, tabs, demos, titles))
    print("make_gallery: wrote %s" % os.path.relpath(path, ROOT))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

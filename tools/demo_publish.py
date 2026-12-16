#!/usr/bin/env python3
"""demo_publish.py -- copy the replay demos into another site as an unlisted folder.

    python3 tools/demo_publish.py --into DIR [--tabs FILE] [--no-noindex]

Bundles demos/edge and demos/guard as one site with tools/demo_bundle.py (the landing page, edge/ and guard/,
with the tabs of --tabs, default demos/pacifai-tabs.json), adds <meta name="robots" content="noindex, nofollow">
to every page so search engines leave it out, and replaces DIR with the result.

DIR must be new, empty, or written by this tool: an index.html carrying MARK (below) or demo_bundle.py's
site.js header, and otherwise only demo folders.  This is checked again just before the old entries are
removed.  Anything else is refused and left alone, as are the home directory, the repository and any
folder above either.

For demo.pacif.ai, DIR is public/<folder>/ in a checkout of pacifai/compute-verification-demo: Vite copies
public/ into the site unchanged, so the demos are served at https://demo.pacif.ai/<folder>/ and linked from
nowhere.  Unlisted is not private: anyone given the address can open it.  Standard library only.

demo.pacif.ai's public/cross-domain/ is no longer unlisted: its /cross-domain/ page shows the two replays in
a frame (?embed), and that folder holds site-only pieces this script doesn't write:
  - frame/ (the Pacifai fonts, logos and frame.css)
  - in edge/ and guard/ index.html: the head script that turns on embedded mode and sends direct visits to
    /cross-domain/, and the Pacifai header, contact band, footer, title and favicons
  - in both shared/site.js: brand false, theme false, nums A and B, and the Cross-domain solution tab
So this tool refuses to replace that folder.  To update it, publish to a new folder and copy over only
shared/demo.*, the lane views (edge.js, guard.js, guard.css) and data/.
"""

import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NOINDEX = '<meta name="robots" content="noindex, nofollow">'
MARK = "<!-- written by tools/demo_publish.py, which replaces this folder when it runs again -->"


def load_bundle():
    """tools/demo_bundle.py as a module, found by its path (python3 -I leaves this folder off sys.path)."""
    spec = importlib.util.spec_from_file_location("demo_bundle", os.path.join(ROOT, "tools", "demo_bundle.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BUNDLE = load_bundle()


read = BUNDLE.read


def add_to_head(path, tag):
    """Put `tag` after the page's <meta charset> or, failing that, its <head>."""
    html = read(path)
    html, count = re.subn(r'(<meta charset="[^"]*">)', lambda m: m.group(1) + "\n" + tag, html, count=1, flags=re.I)
    if not count:
        html, count = re.subn(r"(<head[^>]*>)", lambda m: m.group(1) + "\n" + tag, html, count=1, flags=re.I)
    if not count:
        raise SystemExit("demo_publish: %s has no <head> to put %s in" % (path, tag))
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(html)


def add_noindex(path):
    if 'name="robots"' in read(path):
        return False
    add_to_head(path, NOINDEX)
    return True


def is_demo_folder(path):
    site = os.path.join(path, "shared", "site.js")
    return (os.path.isdir(path) and not os.path.islink(path) and os.path.isfile(site)
            and read(site).startswith(BUNDLE.SIGNATURE))


def written_here(into):
    """(why DIR must not be replaced or None, the entries of DIR this tool wrote)."""
    why = BUNDLE.refuse_folder(into, "DIR")
    if why or not os.path.lexists(into):
        return why, []
    if os.path.islink(into) or not os.path.isdir(into):
        return "DIR is not a folder", []
    entries = sorted(os.listdir(into))
    if not entries:
        return None, []
    index = os.path.join(into, "index.html")
    if os.path.islink(index) or not os.path.isfile(index) or not (MARK in read(index) or BUNDLE.SIGNATURE in read(index)):
        return "DIR is not empty and has no index.html written by this tool: name a new or empty folder", []
    for name in entries:
        if name != "index.html" and not is_demo_folder(os.path.join(into, name)):
            return "DIR holds %s, which this tool did not write: name a new or empty folder" % name, []
    return None, entries


def main(argv):
    into, tabs, noindex = None, os.path.join(ROOT, "demos", "pacifai-tabs.json"), True
    args = list(argv)
    while args:
        arg = args.pop(0)
        if arg == "--into" and args:
            into = os.path.abspath(args.pop(0))
        elif arg == "--tabs" and args:
            tabs = os.path.abspath(args.pop(0))
        elif arg == "--no-noindex":
            noindex = False
        elif arg in ("-h", "--help"):
            print(__doc__)
            return 0
        else:
            print("demo_publish: unknown option %s (see --help)" % arg)
            return 2
    if not into:
        print("demo_publish: --into DIR is required (see --help)")
        return 2
    why, _ = written_here(into)
    if why:
        print("demo_publish: refusing to replace %s: %s" % (into, why))
        return 2

    check = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "demo_check.py"),
                            os.path.join(ROOT, "demos", "edge"), os.path.join(ROOT, "demos", "guard")])
    if check.returncode:
        return 1
    work = tempfile.mkdtemp(prefix="cds_publish_")
    try:
        bundle = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "demo_bundle.py"), "--out", work,
                                 "--extra-tabs", tabs], stdout=subprocess.DEVNULL)
        if bundle.returncode:
            return 1
        # The folder site only: the landing page and one folder per demo (the single-file pages stay out).
        stage = os.path.join(work, "site")
        os.makedirs(stage)
        for name in os.listdir(work):
            if name == "index.html" or os.path.isdir(os.path.join(work, name)) and name != "site":
                shutil.move(os.path.join(work, name), os.path.join(stage, name))
        landing = os.path.join(stage, "index.html")
        if not os.path.isfile(landing):
            print("demo_publish: the bundle has no landing page (demos/index.html) to carry this tool's mark")
            return 1
        add_to_head(landing, MARK)
        tagged = 0
        if noindex:
            for folder, _, files in os.walk(stage):
                for name in files:
                    if name.endswith(".html") and add_noindex(os.path.join(folder, name)):
                        tagged += 1
        why, old = written_here(into)                # again: the bundle took a while
        if why:
            print("demo_publish: refusing to replace %s: %s" % (into, why))
            return 2
        for name in old:
            path = os.path.join(into, name)
            if os.path.isdir(path):
                shutil.rmtree(path)
            else:
                os.remove(path)
        os.makedirs(into, exist_ok=True)
        shutil.copyfile(landing, os.path.join(into, "index.html"))      # the mark first
        for name in sorted(os.listdir(stage)):
            if name != "index.html":
                shutil.copytree(os.path.join(stage, name), os.path.join(into, name))
        count = sum(len(files) for _, _, files in os.walk(into))
        print("demo_publish: wrote %d files to %s (%d pages tagged noindex)" % (count, into, tagged))
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

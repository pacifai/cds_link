#!/usr/bin/env python3
"""demo_publish.py -- copy the replay demos into another site as an unlisted folder.

    python3 tools/demo_publish.py --into DIR [--tabs FILE] [--no-noindex]

Bundles demos/edge and demos/guard as one site with tools/demo_bundle.py (the landing page, edge/ and guard/,
with the tabs of --tabs, default demos/pacifai-tabs.json), adds <meta name="robots" content="noindex, nofollow">
to every page so search engines leave it out, and replaces DIR with the result.

For demo.pacif.ai, DIR is public/<folder>/ in a checkout of pacifai/compute-verification-demo: Vite copies
public/ into the site unchanged, so the demos are served at https://demo.pacif.ai/<folder>/ and linked from
nowhere.  Unlisted is not private: anyone given the address can open it.  Standard library only.

Caution: DIR is deleted and rebuilt from this project alone, so any change made there by hand is lost.
demo.pacif.ai's public/cross-domain/ is no longer unlisted: its /cross-domain/ page shows the two replays in
a frame (?embed), and that folder holds site-only pieces this script doesn't write:
  - frame/ (the Pacifai fonts, logos and frame.css)
  - in edge/ and guard/ index.html: the head script that turns on embedded mode and sends direct visits to
    /cross-domain/, and the Pacifai header, contact band, footer, title and favicons
  - in both shared/site.js: brand false, theme false, nums A and B, and the Cross-domain solution tab
Publishing there also adds noindex back.  Before publishing into it, copy those pieces aside and put them back
afterwards (git diff shows what to restore), or publish elsewhere and copy over only shared/demo.*, the lane
views (edge.js, guard.js, guard.css) and data/.
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NOINDEX = '<meta name="robots" content="noindex, nofollow">'


def add_noindex(path):
    with open(path, encoding="utf-8") as handle:
        html = handle.read()
    if 'name="robots"' in html:
        return False
    html, count = re.subn(r'(<meta charset="[^"]*">)', r"\1\n" + NOINDEX, html, count=1, flags=re.I)
    if not count:
        html, count = re.subn(r"(<head[^>]*>)", r"\1\n" + NOINDEX, html, count=1, flags=re.I)
    if not count:
        raise SystemExit("demo_publish: %s has no <head> to put the noindex tag in" % path)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(html)
    return True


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
    if os.path.realpath(into) == os.path.realpath(os.path.dirname(into)) or len(os.path.realpath(into)) < 8:
        print("demo_publish: refusing to replace %s" % into)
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
        tagged = 0
        if noindex:
            for folder, _, files in os.walk(stage):
                for name in files:
                    if name.endswith(".html") and add_noindex(os.path.join(folder, name)):
                        tagged += 1
        if os.path.isdir(into):
            shutil.rmtree(into)
        shutil.copytree(stage, into)
        count = sum(len(files) for _, _, files in os.walk(into))
        print("demo_publish: wrote %d files to %s (%d pages tagged noindex)" % (count, into, tagged))
        print("demo_publish: note: %s was replaced, so any site-only pieces in it are gone; for demo.pacif.ai's\n"
              "  public/cross-domain/ that is frame/, the head script and Pacifai frame in edge/ and guard/\n"
              "  index.html, and the shared/site.js settings.  See --help, and restore them with git." % into)
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

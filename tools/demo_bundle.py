#!/usr/bin/env python3
"""demo_bundle.py -- package the replay demos for hosting.

    python3 tools/demo_bundle.py [--out demos/dist] [--brand TEXT]
                                 [--edge-url URL] [--guard-url URL] [--home-url URL]
                                 [--demo NAME=DIR ...] [--extra-tabs FILE]

For each demo directory that holds index.html and data/index.js (by default demos/edge and demos/guard;
with --demo, only the ones named) it writes

  OUT/<name>/                   index.html at the root, shared/ beside it, the page's own scripts and data/;
                                a folder for any static host
  OUT/cds_link-<name>-demo.html the same page as one file: stylesheet, scripts, index and every trace inline

and copies the landing page demos/index.html to OUT/index.html with its stylesheet and scripts inline.

In every output shared/site.js is rewritten from the options: --brand (default cds_link) and the three
links.  Without options OUT is one site: the folder pages point at their neighbours (../index.html and
../<name>/index.html) and each single-file page points at the other single file.  A URL given on the
command line replaces that link in every page, for demos hosted at separate addresses; the word none
removes it.  A link with no target is null and shows as plain text.

--extra-tabs FILE adds demos hosted elsewhere (a JSON list of {"name", "href", "note"}, e.g.
demos/pacifai-tabs.json) to every site.js: the header lists them first, and the landing page gives each a card.

The page may reference files in its own directory and in demos/shared only; anything else is an error.
The single file is refused (not written) if inlined text contains "</script", "<!--" or "</style".
Standard library only.  Exit status 1 if anything was refused or missing.
"""

import json
import os
import re
import shutil
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEMOS = os.path.join(ROOT, "demos")
SHARED = os.path.join(DEMOS, "shared")

ATTR = re.compile(r'''(\b(?:src|href)\s*=\s*)(["'])([^"']*)\2''', re.I)
SCRIPT_TAG = re.compile(r'''<script\b[^>]*\bsrc\s*=\s*(["'])([^"']*)\1[^>]*>\s*</script\s*>''', re.I)
LINK_TAG = re.compile(r'''<link\b[^>]*>''', re.I)
WRAPPER = re.compile(r"^\s*CDSDemo\.addIndex\(\s*(.*)\)\s*;\s*$", re.S)


class Refused(Exception):
    pass


def is_remote(ref):
    return re.match(r"^[a-z][a-z0-9+.-]*:", ref, re.I) is not None or ref.startswith("//") or ref.startswith("#") or ref == ""


def inside(path, folder):
    path, folder = os.path.realpath(path), os.path.realpath(folder)
    return path == folder or path.startswith(folder + os.sep)


def map_ref(ref, page_dir):
    """A local reference of the page -> (source file, path inside the output folder)."""
    clean = ref.split("#")[0].split("?")[0]
    source = os.path.normpath(os.path.join(page_dir, clean))
    if inside(source, page_dir):
        return source, os.path.relpath(source, page_dir).replace(os.sep, "/")
    if inside(source, SHARED):
        return source, "shared/" + os.path.relpath(source, SHARED).replace(os.sep, "/")
    raise Refused("the page references %r, which is outside its own folder and demos/shared" % ref)


def js_string(value):
    text = json.dumps(value, ensure_ascii=False)
    return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


# Demos hosted elsewhere, shown before this project's own (--extra-tabs FILE): [{name, href, note}, ...]
EXTRA_TABS = []


def site_js(brand, links):
    before = (", before: %s" % js_string(EXTRA_TABS)) if EXTRA_TABS else ""
    return ("/* site.js -- written by tools/demo_bundle.py */\n"
            "CDSDemo.site = { brand: %s, links: { home: %s, edge: %s, guard: %s }%s };\n"
            % (js_string(brand), js_string(links.get("home")), js_string(links.get("edge")), js_string(links.get("guard")),
               before))


def load_extra_tabs(path):
    """The JSON file of --extra-tabs: a list of {"name", "href", "note"}, each href an absolute http(s) URL."""
    with open(path, "r", encoding="utf-8") as handle:
        tabs = json.load(handle)
    if not isinstance(tabs, list):
        raise ValueError("%s: expected a JSON list of tabs" % path)
    for tab in tabs:
        if not isinstance(tab, dict) or not tab.get("name") or not re.match(r"^https?://", tab.get("href") or ""):
            raise ValueError("%s: each tab needs a name and an absolute http(s) href: %r" % (path, tab))
    return [{"name": t["name"], "href": t["href"], "note": t.get("note") or ""} for t in tabs]


def read(path):
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)


def guard_inline(kind, name, text):
    lower = text.lower()
    if kind == "script":
        for bad in ("</script", "<!--"):
            if bad in lower:
                raise Refused("%s contains %r and cannot be inlined in a <script>" % (name, bad))
    else:
        if "</style" in lower:
            raise Refused("%s contains '</style' and cannot be inlined in a <style>" % name)


def scenario_ids(index_path):
    match = WRAPPER.match(read(index_path))
    if not match:
        raise Refused("%s is not one CDSDemo.addIndex({...}); call" % index_path)
    index = json.loads(match.group(1))
    return [scenario["id"] for scenario in index.get("scenarios", [])]


def file_text(source, out_rel, site_text):
    if out_rel == "shared/site.js":
        return site_text
    if not os.path.isfile(source):
        raise Refused("missing file %s" % os.path.relpath(source, ROOT))
    return read(source)


def check_folder(html_path, folder):
    """Every local reference of a written page must exist inside the output folder."""
    problems = []
    for _, _, ref in ATTR.findall(read(html_path)):
        if is_remote(ref):
            continue
        target = os.path.normpath(os.path.join(os.path.dirname(html_path), ref.split("#")[0].split("?")[0]))
        if not inside(target, folder):
            problems.append("%s references %r, outside %s" % (html_path, ref, folder))
        elif not os.path.exists(target):
            problems.append("%s references %r, which is missing" % (html_path, ref))
    return problems


def bundle_folder(name, page_dir, out, site_text):
    folder = os.path.join(out, name)
    if os.path.isdir(folder):
        shutil.rmtree(folder)
    html = read(os.path.join(page_dir, "index.html"))
    copies = {}

    def rewrite(match):
        ref = match.group(3)
        if is_remote(ref):
            return match.group(0)
        source, out_rel = map_ref(ref, page_dir)
        copies[out_rel] = source
        return match.group(1) + match.group(2) + out_rel + match.group(2)

    html = ATTR.sub(rewrite, html)
    write(os.path.join(folder, "index.html"), html)
    for out_rel, source in sorted(copies.items()):
        write(os.path.join(folder, out_rel), file_text(source, out_rel, site_text))
    data = os.path.join(page_dir, "data")
    for entry in sorted(os.listdir(data)):
        if entry.endswith(".js"):
            write(os.path.join(folder, "data", entry), read(os.path.join(data, entry)))
    problems = check_folder(os.path.join(folder, "index.html"), folder)
    if problems:
        raise Refused("; ".join(problems))
    return folder


def inline_page(html, page_dir, site_text, data_dir=None, ids=()):
    """Replace every local stylesheet and script of a page by its text."""
    def link(match):
        tag = match.group(0)
        if not re.search(r'''\brel\s*=\s*(["'])stylesheet\1''', tag, re.I):
            return tag
        href = re.search(r'''\bhref\s*=\s*(["'])([^"']*)\1''', tag, re.I)
        if not href or is_remote(href.group(2)):
            return tag
        source, out_rel = map_ref(href.group(2), page_dir)
        css = file_text(source, out_rel, site_text)
        guard_inline("style", out_rel, css)
        return "<style>\n" + css + "</style>"

    def script(match):
        ref = match.group(2)
        if is_remote(ref):
            raise Refused("the page loads a script from another host: %s" % ref)
        source, out_rel = map_ref(ref, page_dir)
        parts = [(out_rel, file_text(source, out_rel, site_text))]
        if data_dir and out_rel == "data/index.js":
            for scenario in ids:
                path = os.path.join(data_dir, scenario + ".js")
                if not os.path.isfile(path):
                    raise Refused("missing trace %s" % os.path.relpath(path, ROOT))
                parts.append(("data/%s.js" % scenario, read(path)))
        out = []
        for part_name, text in parts:
            guard_inline("script", part_name, text)
            out.append("<script>\n" + text.rstrip("\n") + "\n</script>")
        return "\n".join(out)

    html = LINK_TAG.sub(link, html)
    html = SCRIPT_TAG.sub(script, html)
    for _, _, ref in ATTR.findall(html):
        if not is_remote(ref):
            raise Refused("after inlining, the page still references the local file %r" % ref)
    return html


def bundle_single(name, page_dir, out, site_text):
    data = os.path.join(page_dir, "data")
    ids = scenario_ids(os.path.join(data, "index.js"))
    html = inline_page(read(os.path.join(page_dir, "index.html")), page_dir, site_text, data, ids)
    path = os.path.join(out, "cds_link-%s-demo.html" % name)
    write(path, html)
    return path, len(ids)


def bundle_landing(out, brand, built):
    source = os.path.join(DEMOS, "index.html")
    if not os.path.isfile(source):
        return None
    html = read(source)

    def unbuilt(match):
        demo = match.group(1)
        if demo in built:
            return match.group(0)
        return '<span class="cds-demo-link" data-demo="%s">Not in this build</span>' % demo

    html = re.sub(r'<a class="cds-demo-link" data-demo="([a-z0-9-]+)" href="[^"]*">.*?</a>', unbuilt, html, flags=re.S)
    # The links to built demos point at folders written beside this page: keep them out of the local-file check.
    kept = []

    def hide(match):
        kept.append(match.group(0))
        return "\x00DEMOLINK%d\x00" % (len(kept) - 1)

    html = re.sub(r'<a class="cds-demo-link" data-demo="[a-z0-9-]+" href="[^"]*">.*?</a>', hide, html, flags=re.S)
    html = inline_page(html, DEMOS, site_js(brand, {}))
    html = re.sub("\x00DEMOLINK([0-9]+)\x00", lambda m: kept[int(m.group(1))], html)
    path = os.path.join(out, "index.html")
    write(path, html)
    return path


def shown(path):
    relative = os.path.relpath(path)
    return path if relative.startswith("..") else relative


def main(argv):
    out = os.path.join(DEMOS, "dist")
    brand = "cds_link"
    links = {"home": None, "edge": None, "guard": None}
    given = set()
    demos = []
    args = list(argv)
    while args:
        arg = args.pop(0)
        if arg in ("-h", "--help"):
            print(__doc__)
            return 0
        if not args:
            print("demo_bundle: %s needs a value" % arg)
            return 2
        value = args.pop(0)
        if arg == "--out":
            out = os.path.abspath(value)
        elif arg == "--brand":
            brand = value
        elif arg == "--extra-tabs":
            try:
                EXTRA_TABS[:] = load_extra_tabs(value)
            except (OSError, ValueError) as why:
                print("demo_bundle: --extra-tabs: %s" % why)
                return 2
        elif arg in ("--edge-url", "--guard-url", "--home-url"):
            links[arg[2:-4]] = value
            given.add(arg[2:-4])
        elif arg == "--demo":
            if "=" not in value:
                print("demo_bundle: --demo NAME=DIR")
                return 2
            name, directory = value.split("=", 1)
            if not re.match(r"^[a-z][a-z0-9-]*$", name):
                print("demo_bundle: demo name %r must be lower-case letters, digits and hyphens" % name)
                return 2
            demos.append((name, os.path.abspath(directory)))
        else:
            print("demo_bundle: unknown option %s" % arg)
            return 2
    if not demos:
        demos = [("edge", os.path.join(DEMOS, "edge")), ("guard", os.path.join(DEMOS, "guard"))]

    def ready(page_dir):
        return os.path.isfile(os.path.join(page_dir, "index.html")) and os.path.isfile(os.path.join(page_dir, "data", "index.js"))

    # Links between the pages.  A URL given on the command line wins.  Otherwise the folder pages point at their
    # neighbours in OUT (../index.html, ../<demo>/index.html) and each single-file page at the other single file.
    present = [name for name, page_dir in demos if ready(page_dir)]
    has_landing = os.path.isfile(os.path.join(DEMOS, "index.html"))
    folder_links = dict(links)
    single_links = dict(links)
    for key in given:
        if links[key].lower() in ("none", "null", ""):
            links[key] = folder_links[key] = single_links[key] = None
    if "home" not in given and has_landing:
        folder_links["home"] = "../index.html"
    for other in ("edge", "guard"):
        if other not in given and other in present:
            folder_links[other] = "../%s/index.html" % other
            single_links[other] = "cds_link-%s-demo.html" % other

    failures = 0
    built = []
    for name, page_dir in demos:
        if not ready(page_dir):
            print("demo_bundle: %s: skipped, %s has no index.html and data/index.js" % (name, page_dir))
            continue
        site_text = site_js(brand, folder_links)
        try:
            folder = bundle_folder(name, page_dir, out, site_text)
            built.append(name)
            print("demo_bundle: %s: wrote %s/" % (name, shown(folder)))
        except Refused as why:
            failures += 1
            print("demo_bundle: %s: folder REFUSED: %s" % (name, why))
        single = os.path.join(out, "cds_link-%s-demo.html" % name)
        try:
            path, count = bundle_single(name, page_dir, out, site_js(brand, single_links))
            print("demo_bundle: %s: wrote %s (%d traces, %.0f kB)" % (name, shown(path), count, os.path.getsize(path) / 1000.0))
        except Refused as why:
            failures += 1
            if os.path.isfile(single):
                os.remove(single)
            print("demo_bundle: %s: single file REFUSED: %s" % (name, why))
    try:
        landing = bundle_landing(out, brand, built)
        if landing:
            print("demo_bundle: wrote %s" % shown(landing))
    except Refused as why:
        failures += 1
        print("demo_bundle: landing page REFUSED: %s" % why)
    print("demo_bundle: %s" % ("%d problem(s)" % failures if failures else "done"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

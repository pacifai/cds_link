/* guard.js -- the lane view of the guard replay demo.
 *
 * The cell tape: one square per cell time and direction, wrapped into lines.  Each line has a band on top,
 * a track for each direction (cells placed at the cell time their sender sent them) and, when the attacker
 * added cells in a direction, a second track for those (placed at the cell time they arrived).  The margin
 * names each track and gives the cell time a line starts at.
 *
 * The same tape has two views:
 *   wire    the page's opening view.  Every sealed cell is one grey, as it is from outside, and a HELLO
 *           (sent in the clear) is gold; magenta is what the attacker did, a red cross a cell the receiver
 *           refused, and the band carries the scenario's markers as short flags.
 *   inside  the X-ray.  What each cell carried, the runs as a band over each line, key and run changes.
 * In the wire view the pointer carries a lens (api.reveal) that shows the inside view of what lies under it.
 *
 * Under the tape, when the scenario has them: the host's requests or the accelerator's writes (a strip of
 * marks in the wire view, a table in the inside view), and the governor's budget as step charts.
 *
 * Every figure drawn comes from the trace.  render(t) is a pure function of t.
 */
(function () {
  "use strict";

  var INSIDE = "inside";
  var SIZES = [9, 8, 7, 6, 5];
  var MAX_LINES = 10;
  var MARGIN_SHORT = 40;   /* the left margin with short track names (H→A) */
  var MARGIN_LONG = 80;    /* and with the names written out, where that costs no cells */
  var BAND = 12;
  var NOTCH = 3;
  var DIR_GAP = 4;
  var LINE_GAP = 10;
  var REFUSED = { ended: 1, closed: 1, early: 1, badhello: 1, limit: 1, protocol: 1 };
  var ADDED = { repeated: 1, injected: 1, replayed: 1 };
  var KIND_TOKEN = { hello: "k-key", data: "k-data", ctrl: "k-ctrl", fill: "k-fill" };
  var DIRS = ["h2a", "a2h"];
  var MARK_TOKEN = { restart: "ink-2", wiped: "warn" };
  var FLAG_TOKEN = { attack: "attack", alarm: "bad" };
  var DIR_SHORT = { h2a: "H→A", a2h: "A→H" };
  var DIR_LONG = { h2a: "to accelerator", a2h: "to host" };
  /* what the attacker did to a cell, in a word, for the legend */
  var WIRE_WORD = { altered: "altered", repeated: "repeated", swapped: "swapped", delayed: "held back", injected: "forged", replayed: "played back" };

  function hex(v) { return "0x" + Number(v).toString(16).toUpperCase(); }

  /* "dropped by the attacker" -> "Dropped by the attacker." */
  function sentence(text) {
    text = String(text === null || text === undefined ? "" : text);
    if (!text) return "";
    return text.charAt(0).toUpperCase() + text.slice(1) + (/[.!?]$/.test(text) ? "" : ".");
  }

  function createLane(host, api) {
    var trace = null, lane = null, view = "wire";
    var C = {};
    var cells = [];                 /* { row, dir, track, x, ... } */
    var order = [];                 /* indices of cells in keyboard order */
    var at = {};                    /* "dir:track:x" -> cell index */
    var runEvents = [];             /* host guard: { t, kind: "start"|"end", run } */
    var endMarks = [];              /* { t, what, guard } */
    var flags = [];                 /* the trace's markers, for a lane they happened on */
    var addedAt = [];               /* { dir, x } of every cell the attacker added, in either lane */
    var duration = 0, layout = null, focused = -1, hovered = -1;
    var GUTTER = MARGIN_SHORT;      /* set by place() from the width */
    var ledger = [], ledgerMode = null;
    var stripMax = { offered: 1, arrived: 1 }, stripSum = null;
    var series = {}, chartMax = { seen: 0, bucket: 0 };

    var scroller = api.el("div", { class: "guard-tape" });
    host.appendChild(scroller);
    var tape = api.canvas(scroller, { height: function (w) { layout = place(w); return layout.height; } });

    /* the requests or writes: a strip of marks in the wire view ... */
    var stripBox = api.el("div", { class: "guard-panel guard-strip" });
    host.appendChild(stripBox);

    /* ... and one table row each in the inside view */
    var ledgerBox = api.el("div", { class: "guard-panel" });
    var ledgerCaption = api.el("p", { class: "cds-small guard-caption" });
    var ledgerWrap = api.el("div", { class: "cds-view-scroll" });
    var ledgerTable = api.el("table", { class: "guard-ledger" });
    ledgerWrap.appendChild(ledgerTable);
    ledgerBox.appendChild(ledgerCaption);
    ledgerBox.appendChild(ledgerWrap);
    host.appendChild(ledgerBox);

    var chartBox = api.el("div", { class: "guard-panel" });
    var chartSeen = api.canvas(chartBox, { height: 150, label: "Readable bytes the host has received, against the cap." });
    var chartLegend = api.el("ul", { class: "cds-legend guard-chart-legend" });
    chartBox.appendChild(chartLegend);
    var bucketBox = api.el("div", { class: "guard-bucket" });
    chartBox.appendChild(bucketBox);
    var chartBucket = api.canvas(bucketBox, { height: 96, label: "The governor's bucket." });
    host.appendChild(chartBox);

    /* ---- layout: a function of the width and of what both lanes share ---- */

    /* a line is a band, then a track for each direction; a direction gets a second track, for the cells the
       attacker added, on the lines where either lane has such a cell (so both lanes keep one layout) */
    function lineHeight(pitch, extra) {
      var h = BAND + 3;
      DIRS.forEach(function (d, i) {
        if (i) h += DIR_GAP;
        h += pitch + NOTCH;
        if (extra[d]) h += pitch + NOTCH;
      });
      return h + LINE_GAP;
    }

    function fit(w, gutter) {
      var avail = Math.max(80, w - gutter), choice = null;
      for (var i = 0; i < SIZES.length; i++) {
        var size = SIZES[i], pitch = size + (size >= 8 ? 2 : 1);
        var per = Math.floor(avail / pitch);
        if (per >= 16) per -= per % 8;
        per = Math.max(8, per);
        choice = { size: size, pitch: pitch, per: per, lines: Math.max(1, Math.ceil(duration / per)), gutter: gutter };
        if (choice.lines <= MAX_LINES) break;
      }
      choice.extra = []; choice.top = [];
      for (var line = 0; line < choice.lines; line++) choice.extra.push({ h2a: false, a2h: false });
      addedAt.forEach(function (a) {
        var at = Math.floor(a.x / choice.per);
        if (at < choice.lines) choice.extra[at][a.dir] = true;
      });
      var y = 0;
      for (line = 0; line < choice.lines; line++) { choice.top.push(y); y += lineHeight(choice.pitch, choice.extra[line]); }
      choice.height = y - LINE_GAP + 2;
      return choice;
    }

    /* the track names are written out when the wider margin does not cost the cells their size */
    function place(w) {
      var short = fit(w, MARGIN_SHORT), long = fit(w, MARGIN_LONG);
      var choice = long.size === short.size && long.lines <= MAX_LINES ? long : short;
      var changed = choice.gutter !== GUTTER;
      GUTTER = choice.gutter;
      if (changed && trace) setCaption();     /* the caption spells out the short names */
      return choice;
    }

    /* y offset, inside a line, of a direction's track */
    function trackY(dir, track, line) {
      var y = BAND + 3, extra = layout.extra[line] || {};
      for (var i = 0; i < DIRS.length; i++) {
        var d = DIRS[i];
        if (i) y += DIR_GAP;
        if (d === dir && track === 0) return y;
        y += layout.pitch + NOTCH;
        if (extra[d]) {
          if (d === dir && track === 1) return y;
          y += layout.pitch + NOTCH;
        }
      }
      return y;
    }

    function lineOf(x) { return Math.max(0, Math.min(layout.lines - 1, Math.floor(x / layout.per))); }

    function xy(x, dir, track) {
      var line = lineOf(x);
      return { x: GUTTER + (x - line * layout.per) * layout.pitch, y: layout.top[line] + trackY(dir, track, line) };
    }

    /* ---- words for the tooltip: what the cell is, then what happened to it, a short line each ---- */

    function describe(cell, n) {
      var r = lane.events.rows[cell.row], wire = r[C.wire];
      var where = api.label(trace, "dir", cell.dir) + ", cell time " + api.fmt(cell.track ? r[C.t] : cell.sent) + ".";
      if (cell.row >= n) return "Not sent yet\n" + where;
      var lines = [r[C.kind] === null ? "A cell" : api.label(trace, "kind", r[C.kind]), where];
      if (wire !== "ok") lines.push(sentence(api.label(trace, "wire", wire)));
      if (wire !== "dropped") {
        if (r[C.sent] !== null && r[C.sent] !== r[C.t]) lines.push("Arrived at cell time " + api.fmt(r[C.t]) + ".");
        lines.push(sentence(r[C.rx] === null ? "nothing arrived" : api.label(trace, "rx", r[C.rx])));
      }
      if (r[C.pos] !== null) {
        lines.push("Run " + api.fmt(r[C.run]) + ", " + (r[C.key] === 0 ? "bootstrap key" : "era key " + api.fmt(r[C.key])) +
                   ", position " + api.fmt(r[C.pos]) + ".");
      }
      return lines.join("\n");
    }

    /* the margin names the tracks; where it has room only for the short names, the caption spells them out */
    function setCaption() {
      api.info(GUTTER === MARGIN_LONG ? "" : "H→A is host to accelerator, A→H the reverse. Each line starts with its cell time.");
    }

    /* ---- hover and keyboard ---- */

    function setHover(k) {
      if (k === hovered) return;
      hovered = k;
      api.redraw();
    }

    api.hover(tape, {
      label: "Cell tape. Arrow keys move between cells; up and down move by one line.",
      hit: function (px, py) {
        if (!layout || !lane) return null;
        var line = layout.lines - 1, col = Math.floor((px - GUTTER) / layout.pitch);
        while (line > 0 && py < layout.top[line]) line--;
        var found = -1;
        if (px >= GUTTER && col < layout.per) {
          var x = line * layout.per + col, yIn = py - layout.top[line];
          for (var i = 0; i < DIRS.length && found < 0; i++) {
            for (var tr = 0; tr < 2; tr++) {
              if (tr === 1 && !layout.extra[line][DIRS[i]]) continue;
              var ty = trackY(DIRS[i], tr, line);
              if (yIn >= ty - 1 && yIn < ty + layout.pitch + NOTCH - 1) {
                var k = at[DIRS[i] + ":" + tr + ":" + x];
                if (k !== undefined) found = k;
                break;
              }
            }
          }
        }
        setHover(found);
        if (found < 0) return null;
        var c = cells[found], p = xy(c.x, c.dir, c.track);
        return { text: describe(c, api.upto(lane, api.t)), x: p.x + layout.size / 2, y: p.y };
      },
      leave: function () { setHover(-1); },
      items: function () {
        var n = api.upto(lane, api.t), list = [];
        for (var i = 0; i < order.length; i++) {
          var c = cells[order[i]];
          if (c.row >= n) continue;
          var p = xy(c.x, c.dir, c.track);
          list.push({ x: p.x + layout.size / 2, y: p.y, dy: layout.size / 2, text: describe(c, n), index: order[i] });
        }
        return list;
      },
      row: function () { return layout ? 2 * layout.per : 2; },
      empty: "No cell has crossed yet.",
      focusItem: function (item) { focused = item ? item.index : -1; api.redraw(); }
    });

    /* ---- loading ---- */

    function index(newTrace, newLane) {
      trace = newTrace; lane = newLane; focused = -1; hovered = -1;
      ["t", "ev", "dir", "guard", "run", "key", "pos", "sent", "kind", "wire", "rx", "flags", "size", "what", "n",
       "bytes", "addr", "req"].forEach(function (f) { C[f] = api.col(lane, f); });
      duration = Math.max(1, Math.ceil(trace.time.duration));
      addedAt = [];
      trace.lanes.forEach(function (l) {
        l.events.rows.forEach(function (r) {
          if (r[C.ev] === "cell" && ADDED[r[C.wire]]) addedAt.push({ dir: r[C.dir], x: r[C.t] });
        });
      });
      cells = []; at = {}; runEvents = []; endMarks = [];
      var rows = lane.events.rows;
      var last = { h2a: null, a2h: null };
      rows.forEach(function (r, i) {
        if (r[C.ev] === "cell") {
          var track = ADDED[r[C.wire]] ? 1 : 0;
          var x = track ? r[C.t] : r[C.sent];
          if (x === null || x >= duration) x = r[C.t];
          var key = cells.length;
          cells.push({ row: i, dir: r[C.dir], track: track, x: x, sent: r[C.sent] === null ? r[C.t] : r[C.sent], rule: 0 });
          var id = r[C.dir] + ":" + track + ":" + x;
          if (at[id] === undefined) at[id] = key;
        } else if (r[C.ev] === "run") {
          var w = r[C.what];
          if (r[C.guard] === "host" && w === "run-start") runEvents.push({ t: r[C.t], kind: "start", run: r[C.run] });
          if (/^end-|^restart$/.test(w)) {
            endMarks.push({ t: r[C.t], what: w, guard: r[C.guard] });
            if (r[C.guard] === "host") runEvents.push({ t: r[C.t], kind: "end", run: r[C.run] });
          }
          if (w === "wiped") endMarks.push({ t: r[C.t], what: w, guard: r[C.guard] });
        }
      });
      /* rules between sender-track cells where the key or the run changes */
      var bySent = cells.filter(function (c) { return c.track === 0; }).sort(function (a, b) { return a.x - b.x; });
      bySent.forEach(function (c) {
        var r = rows[c.row];
        if (r[C.pos] === null) { last[c.dir] = null; return; }
        var prev = last[c.dir];
        if (prev && prev.run !== r[C.run]) c.rule = 2;
        else if (!prev || prev.key !== r[C.key]) c.rule = 1;
        last[c.dir] = { run: r[C.run], key: r[C.key] };
      });
      order = cells.map(function (c, i) { return i; }).sort(function (a, b) {
        var p = cells[a], q = cells[b];
        return p.x - q.x || (p.dir < q.dir ? -1 : p.dir > q.dir ? 1 : 0) || p.track - q.track;
      });
      /* the scenario's markers tell the story of the lane they happened on: not of the reference lane */
      flags = lane.role === "reference" ? [] : (trace.markers || []).filter(function (m) { return m.t < duration; })
        .map(function (m) { return { t: m.t, kind: m.kind, label: m.label }; })
        .sort(function (a, b) { return a.t - b.t; });
      buildLedger();
      buildStrip();
      buildCharts();
      setCaption();
      showPanels();
    }

    /* which panels the view shows: the strip from outside, the table and the bucket inside */
    function showPanels() {
      var inside = view === INSIDE;
      stripBox.hidden = !ledger.length || inside;
      ledgerBox.hidden = !ledger.length || !inside;
      bucketBox.hidden = !series.bucket || !inside;
    }

    function buildLedger() {
      ledger = []; ledgerMode = null;
      var byReq = {};
      var rows = lane.events.rows;
      rows.forEach(function (r, i) {
        if (r[C.ev] !== "tlp" || r[C.req] === null) return;
        var e = byReq[r[C.req]];
        if (!e) { e = byReq[r[C.req]] = { req: r[C.req], sent: -1, results: [] }; ledger.push(e); }
        if (r[C.what] === "offered") e.sent = i;
        else e.results.push(i);
        if (r[C.what] === "reached" || r[C.what] === "refused") ledgerMode = "requests";
        if (r[C.what] === "arrived" && !ledgerMode) ledgerMode = "records";
      });
      ledger.sort(function (a, b) { return a.req - b.req; });
      while (ledgerTable.firstChild) ledgerTable.removeChild(ledgerTable.firstChild);
      if (!ledger.length) return;
      ledgerCaption.textContent = ledgerMode === "requests"
        ? "The host's requests, and what the accelerator guard did with each. UR is Unsupported Request, the guard's own answer to a refused read."
        : "Each write the accelerator made into the sealed window, and the record the host received for it.";
      var head = api.el("tr", null, [
        api.el("th", { scope: "col", text: "#" }),
        api.el("th", { scope: "col", text: ledgerMode === "requests" ? "Request" : "Written by the accelerator" }),
        api.el("th", { scope: "col", text: ledgerMode === "requests" ? "Outcome" : "Seen by the host" })
      ]);
      ledgerTable.appendChild(api.el("thead", null, head));
      var body = api.el("tbody");
      ledger.forEach(function (e) {
        e.left = api.el("td");
        e.right = api.el("td");
        body.appendChild(api.el("tr", null, [api.el("td", { class: "cds-fig", text: api.fmt(e.req) }), e.left, e.right]));
      });
      ledgerTable.appendChild(body);
    }

    var REQ_WORDS = { read: "Read", write: "Write" };

    function tlpText(r) {
      if (ledgerMode === "requests") {
        return (REQ_WORDS[r[C.kind]] || api.label(trace, "kind", r[C.kind])) + " " + hex(r[C.addr]);
      }
      var parts = [api.fmt(r[C.bytes]) + " bytes"];
      if (r[C.addr] !== null) parts.push("at " + hex(r[C.addr]));
      return parts.join(" ");
    }

    var RESULT_WORDS = { refused: "refused", reached: "reached the accelerator", answered: "guard answered UR" };
    var RESULT_SHAPE = {
      refused: ["crossed", "bad"], reached: ["filled", "good"], answered: ["dot", "ink-2"], arrived: ["filled", "k-data"]
    };

    function renderLedger(n) {
      if (ledgerBox.hidden) return;
      var rows = lane.events.rows;
      ledger.forEach(function (e) {
        var left = e.sent >= 0 && e.sent < n ? tlpText(rows[e.sent]) : "";
        var key = String(left);
        if (e.leftKey !== key) {
          e.leftKey = key;
          e.left.textContent = left;
          e.left.className = left ? "" : "guard-pending";
          if (!left) e.left.textContent = e.sent >= 0 ? "Not sent yet" : "";
        }
        var shown = e.results.filter(function (i) { return i < n; });
        var rkey = shown.join(",");
        if (e.rightKey === rkey) return;
        e.rightKey = rkey;
        while (e.right.firstChild) e.right.removeChild(e.right.firstChild);
        if (!shown.length) {
          e.right.appendChild(api.el("span", { class: "guard-pending", text: e.sent >= 0 && e.sent < n ? "In flight" : "" }));
          return;
        }
        shown.forEach(function (i) {
          var r = rows[i], s = RESULT_SHAPE[r[C.what]] || ["filled", "ink-2"];
          var words = ledgerMode === "records" ? tlpText(r) : (RESULT_WORDS[r[C.what]] || api.label(trace, "what", r[C.what]));
          e.right.appendChild(api.el("span", { class: "guard-result" }, [api.swatch(s[0], s[1]), " " + words]));
        });
      });
    }

    /* ---- the strip: the ledger as marks.  Requests: a square each, green when it reached the accelerator,
       a red cross when the guard refused it.  Writes: a bar each, as tall as the write is long, over the
       bar of the record the host received for it. ---- */

    /* a mark's tooltip: text() gives the words as they stand at the moment */
    function stripTip(node, text) {
      node.addEventListener("mouseenter", function () { var words = text(); if (words) api.tip(node, words); });
      node.addEventListener("mouseleave", function () { api.hideTip(); });
    }

    function buildStrip() {
      while (stripBox.firstChild) stripBox.removeChild(stripBox.firstChild);
      stripSum = null;
      if (!ledger.length) return;
      if (ledgerMode === "requests") {
        stripSum = api.el("span", { class: "guard-strip-sum" });
        var marks = api.el("div", { class: "guard-marks" });
        ledger.forEach(function (e) {
          e.mark = api.el("span", { class: "guard-mark" });
          e.markKey = null;
          stripTip(e.mark, function () { return e.tip; });
          marks.appendChild(e.mark);
        });
        stripBox.appendChild(api.el("p", { class: "guard-strip-head" }, [api.el("b", { text: "Requests from the host:" }), stripSum]));
        stripBox.appendChild(marks);
        return;
      }
      /* one scale for both lanes, so a bar means the same length in each */
      stripMax = { offered: 1, arrived: 1 };
      trace.lanes.forEach(function (l) {
        l.events.rows.forEach(function (r) {
          if (r[C.ev] !== "tlp" || r[C.req] === null || r[C.bytes] === null) return;
          if (r[C.what] === "offered") stripMax.offered = Math.max(stripMax.offered, r[C.bytes]);
          if (r[C.what] === "arrived") stripMax.arrived = Math.max(stripMax.arrived, r[C.bytes]);
        });
      });
      function barRow(name, field, cls) {
        var bars = api.el("div", { class: "guard-bars " + cls });
        ledger.forEach(function (e) {
          var bar = api.el("span", { class: "guard-bar" });
          e[field] = bar;
          e[field + "Key"] = null;
          stripTip(bar, function () { return field === "barIn" ? e.tipIn : e.tipOut; });
          bars.appendChild(bar);
        });
        return api.el("div", { class: "guard-bars-row" }, [api.el("span", { class: "guard-bars-name", text: name }), bars]);
      }
      stripBox.appendChild(barRow("Written by the accelerator", "barIn", lane.role === "attacked" ? "guard-bars-attack" : ""));
      stripBox.appendChild(barRow("Seen by the host", "barOut", ""));
    }

    function renderStrip(n) {
      if (stripBox.hidden || !ledger.length) return;
      var rows = lane.events.rows;
      if (ledgerMode === "requests") {
        var sent = 0, reached = 0, refused = 0;
        ledger.forEach(function (e) {
          var state = "pending", words = [];
          if (e.sent >= 0 && e.sent < n) {
            sent++; state = "sent";
            words.push(tlpText(rows[e.sent]));
            e.results.forEach(function (i) {
              if (i >= n) return;
              var what = rows[i][C.what];
              if (what === "reached") { state = "reached"; reached++; }
              if (what === "refused") { state = "refused"; refused++; }
              words.push(sentence(api.label(trace, "what", what)));
            });
            if (state === "sent") words.push("In flight.");
          }
          e.tip = words.join("\n");
          if (e.markKey === state) return;
          e.markKey = state;
          while (e.mark.firstChild) e.mark.removeChild(e.mark.firstChild);
          var s = state === "reached" ? ["filled", "good"] : state === "refused" ? ["crossed", "bad"] : state === "sent" ? ["filled", "sealed"] : ["slot", "line-2"];
          e.mark.appendChild(api.swatch(s[0], s[1], 16));
        });
        var text = " " + api.fmt(sent) + " sent";
        if (sent) text += " · " + api.fmt(reached) + " let through · " + api.fmt(refused) + " refused";
        if (stripSum && stripSum.textContent !== text) stripSum.textContent = text;
        return;
      }
      ledger.forEach(function (e) {
        var inRow = e.sent >= 0 && e.sent < n ? rows[e.sent] : null, outRow = null;
        e.results.forEach(function (i) { if (i < n && rows[i][C.what] === "arrived") outRow = rows[i]; });
        var inKey = inRow ? String(inRow[C.bytes]) : "", outKey = outRow ? String(outRow[C.bytes]) : "";
        e.tipIn = inRow ? "Write " + api.fmt(e.req) + "\n" + sentence(tlpText(inRow)) : "";
        e.tipOut = outRow ? "Record " + api.fmt(e.req) + "\n" + sentence(tlpText(outRow)) : "";
        if (e.barInKey !== inKey) {
          e.barInKey = inKey;
          e.barIn.style.setProperty("--h", inRow ? String(Math.max(0.1, inRow[C.bytes] / stripMax.offered)) : "0");
          e.barIn.setAttribute("data-on", inRow ? "true" : "false");
        }
        if (e.barOutKey !== outKey) {
          e.barOutKey = outKey;
          e.barOut.style.setProperty("--h", outRow ? String(Math.max(0.1, outRow[C.bytes] / stripMax.arrived)) : "0");
          e.barOut.setAttribute("data-on", outRow ? "true" : "false");
        }
      });
    }

    function seriesById(l, id) {
      var list = l.series || [];
      for (var i = 0; i < list.length; i++) if (list[i].id === id) return list[i];
      return null;
    }

    function buildCharts() {
      series = { seen: seriesById(lane, "seen"), bound: seriesById(lane, "bound"), bucket: seriesById(lane, "bucket") };
      var any = !!(series.seen || series.bucket);
      chartBox.hidden = !any;
      if (!any) return;
      chartMax = { seen: 0, bucket: 0 };
      trace.lanes.forEach(function (l) {
        ["seen", "bound"].forEach(function (id) {
          var s = seriesById(l, id);
          if (s) s.points.forEach(function (p) { chartMax.seen = Math.max(chartMax.seen, p[1]); });
        });
        var b = seriesById(l, "bucket");
        if (b) b.points.forEach(function (p) { chartMax.bucket = Math.max(chartMax.bucket, p[1]); });
      });
      while (chartLegend.firstChild) chartLegend.removeChild(chartLegend.firstChild);
      if (series.seen) chartLegend.appendChild(api.el("li", null, [api.swatch("line", "k-data"), series.seen.label]));
      if (series.bound) chartLegend.appendChild(api.el("li", null, [api.swatch("dashed", "bad"), series.bound.label]));
    }

    function renderCharts(t) {
      if (chartBox.hidden) return;
      chartSeen.clear();
      if (series.seen) {
        var m = api.stepChart(chartSeen, series.seen, t, {
          label: series.seen.label, unit: series.seen.unit, token: "k-data", yMax: chartMax.seen * 1.08
        });
        if (series.bound && m && m.x) {
          var ctx = chartSeen.ctx, pts = series.bound.points, started = false, lastY = 0;
          ctx.save();
          ctx.strokeStyle = api.color("bad");
          ctx.lineWidth = 1.5;
          ctx.setLineDash([4, 3]);
          ctx.beginPath();
          for (var i = 0; i < pts.length && pts[i][0] <= t; i++) {
            var x = m.x(pts[i][0]), y = m.y(pts[i][1]);
            if (!started) { ctx.moveTo(x, y); started = true; } else { ctx.lineTo(x, lastY); ctx.lineTo(x, y); }
            lastY = y;
          }
          if (started) ctx.lineTo(m.x(t), lastY);
          ctx.stroke();
          ctx.restore();
        }
      }
      if (bucketBox.hidden) return;
      chartBucket.clear();
      if (series.bucket) {
        api.stepChart(chartBucket, series.bucket, t, {
          label: series.bucket.label, unit: series.bucket.unit, token: "ink-2", yMax: chartMax.bucket * 1.12
        });
      }
    }

    /* ---- drawing the tape.  style is "wire" or "inside": the view on the page, or the inside view under
       the lens ---- */

    function isHello(r) {
      var fl = r[C.flags];
      return fl !== null && fl !== undefined ? !!(fl & 4) : r[C.kind] === "hello";
    }

    function cellState(r, visible, style) {
      if (!visible) return { shape: "slot", token: "line-2" };
      var wire = r[C.wire], refused = !!REFUSED[r[C.rx]];
      if (wire === "dropped") return { shape: "hollow", token: "attack" };
      if (style !== INSIDE) {
        /* from outside: one grey for every sealed cell, gold for a HELLO, which travels in the clear;
           magenta where the attacker altered, added or held a cell; a cross where the receiver refused one */
        if (wire !== "ok") return { shape: refused ? "crossed" : "filled", token: "attack" };
        if (refused) return { shape: "crossed", token: "bad" };
        return { shape: "filled", token: isHello(r) ? "k-key" : "sealed" };
      }
      if (refused) return { shape: "crossed", token: "bad" };
      return { shape: "filled", token: KIND_TOKEN[r[C.kind]] || "ink-2" };
    }

    function diamond(ctx, x, y, s, colour) {
      ctx.fillStyle = colour;
      ctx.beginPath();
      ctx.moveTo(x, y - s); ctx.lineTo(x + s, y); ctx.lineTo(x, y + s); ctx.lineTo(x - s, y);
      ctx.closePath();
      ctx.fill();
    }

    /* inside: the runs of the host guard as a band over each line, as they stand at t, and where a run ended */
    function drawBand(ctx, t) {
      var segs = [], open = null;
      runEvents.forEach(function (e) {
        if (e.t > t) return;
        if (e.kind === "start") { if (open) segs.push({ a: open.t, b: e.t, run: open.run }); open = e; }
        else if (open) { segs.push({ a: open.t, b: e.t, run: open.run, ended: true }); open = null; }
      });
      if (open) segs.push({ a: open.t, b: Math.min(t + 1, duration), run: open.run });
      var fill = api.color("lilac"), ink = api.color("ink");
      ctx.font = api.font(9, 500, "mono");
      ctx.textBaseline = "middle";
      ctx.textAlign = "left";
      segs.forEach(function (s) {
        for (var a = s.a; a < s.b;) {
          var line = Math.floor(a / layout.per), end = Math.min(s.b, (line + 1) * layout.per);
          var x0 = GUTTER + (a % layout.per) * layout.pitch, x1 = GUTTER + ((end - 1) % layout.per) * layout.pitch + layout.size;
          var y = layout.top[line];
          ctx.fillStyle = fill;
          ctx.fillRect(x0, y, x1 - x0, BAND - 2);
          ctx.fillStyle = api.color("on");
          if (a === s.a) ctx.fillRect(x0, y, 2, BAND - 2);
          if (x1 - x0 > 44) {
            ctx.fillStyle = ink;
            ctx.fillText("run " + api.fmt(s.run), x0 + 5, y + (BAND - 2) / 2 + 0.5);
          }
          a = end;
        }
      });
      endMarks.forEach(function (e) {
        if (e.t > t) return;
        var line = lineOf(e.t);
        var x = GUTTER + (e.t - line * layout.per) * layout.pitch + layout.size / 2, y = layout.top[line] + (BAND - 2) / 2;
        diamond(ctx, x, y, 4, api.color(MARK_TOKEN[e.what] || "bad"));
      });
    }

    /* from outside: the scenario's markers as flags in the band, a tick at the cell time and a few words.
       Flags too close to stand apart share a tick and a line of words, in the order they happened.  The
       words stand to the right of the tick or, where the line ends too soon, to its left. */
    function drawFlags(ctx, t) {
      if (!flags.length) return;
      ctx.font = api.font(11, 600, "body");
      ctx.textBaseline = "middle";
      ctx.textAlign = "left";
      var right = GUTTER + (layout.per - 1) * layout.pitch + layout.size;
      var SEP = "  ·  ", sepW = ctx.measureText(SEP).width;
      var groups = [], cur = null;
      flags.forEach(function (f) {
        if (f.t > t) return;
        var line = lineOf(f.t);
        var tick = GUTTER + (f.t - line * layout.per) * layout.pitch + layout.size / 2, w = ctx.measureText(f.label).width;
        if (cur && cur.line === line && tick + 5 < cur.tick + 5 + cur.w + 14) { cur.parts.push(f); cur.w += sepW + w; return; }
        cur = { line: line, tick: tick, w: w, parts: [f] };
        groups.push(cur);
      });
      var lastLine = -1, lastEnd = 0;
      groups.forEach(function (g) {
        if (g.line !== lastLine) { lastLine = g.line; lastEnd = GUTTER - 12; }
        var y = layout.top[g.line], x = g.tick + 5;
        if (x + g.w > right) x = g.tick - 5 - g.w >= lastEnd + 12 ? g.tick - 5 - g.w : Math.max(lastEnd + 12, right - g.w);
        ctx.fillStyle = api.color(FLAG_TOKEN[g.parts[0].kind] || "ink-2");
        ctx.fillRect(Math.round(g.tick) - 1, y, 2, BAND + 1);
        g.parts.forEach(function (f, i) {
          if (i) { ctx.fillStyle = api.color("ink-2"); ctx.fillText(SEP, x, y + (BAND - 2) / 2 + 0.5); x += sepW; }
          ctx.fillStyle = api.color(FLAG_TOKEN[f.kind] || "ink-2");
          ctx.fillText(f.label, x, y + (BAND - 2) / 2 + 0.5);
          x += ctx.measureText(f.label).width;
        });
        lastEnd = x;
      });
    }

    /* the margin: the cell time each line starts at; the name of each track, on the first line (the lines
       below repeat its tracks); and the attacker's own track, named on the lines where it holds a cell */
    function drawMargin(ctx, n) {
      var long = GUTTER === MARGIN_LONG, names = long ? DIR_LONG : DIR_SHORT, mid = layout.size / 2 + 0.5;
      var nameFont = long ? api.font(Math.min(10.5, layout.pitch + NOTCH - 1.5), 500, "body") : api.font(10, 500, "mono");
      ctx.textBaseline = "middle";
      ctx.textAlign = "right";
      ctx.fillStyle = api.color("ink-2");
      ctx.font = api.font(10, 500, "mono");
      for (var line = 0; line < layout.lines; line++) {
        ctx.fillText(api.fmt(line * layout.per), GUTTER - 8, layout.top[line] + (BAND - 2) / 2 + 0.5);
      }
      ctx.font = nameFont;
      DIRS.forEach(function (d) { ctx.fillText(names[d], GUTTER - 8, layout.top[0] + trackY(d, 0, 0) + mid); });
      var named = {};
      for (var i = 0; i < cells.length; i++) {
        var c = cells[i];
        if (c.track !== 1 || c.row >= n) continue;
        var at = lineOf(c.x), id = at + ":" + c.dir;
        if (named[id]) continue;
        named[id] = true;
        ctx.fillText(long ? "+ attacker" : "+att", GUTTER - 8, layout.top[at] + trackY(c.dir, 1, at) + mid);
      }
      ctx.textAlign = "left";
    }

    /* box, when given, is the lens's bounding box: cells outside it are skipped */
    function paint(ctx, t, n, style, box) {
      var rows = lane.events.rows, inside = style === INSIDE;
      drawMargin(ctx, n);
      if (inside) drawBand(ctx, t); else drawFlags(ctx, t);
      var touched = api.color("attack"), ruleInk = api.color("ink");
      for (var i = 0; i < cells.length; i++) {
        var c = cells[i], r = rows[c.row], visible = c.row < n;
        if (c.track === 1 && !visible) continue;
        var p = xy(c.x, c.dir, c.track), st = cellState(r, visible, style);
        if (box && (p.x + layout.pitch < box.x0 || p.x - 2 > box.x1 || p.y + layout.pitch + NOTCH < box.y0 || p.y - 2 > box.y1)) continue;
        api.shape(ctx, st.shape, p.x, p.y, layout.size, layout.size, api.color(st.token));
        if (!visible || !inside) continue;
        if (r[C.wire] !== "ok" && r[C.wire] !== "dropped") {
          ctx.fillStyle = touched;
          ctx.fillRect(p.x, p.y + layout.size + 1, layout.size, 2);
        }
        if (c.rule) {
          ctx.fillStyle = ruleInk;
          var gx = p.x - Math.max(1, Math.round((layout.pitch - layout.size) / 2)) - (c.rule === 2 ? 1 : 0);
          ctx.fillRect(gx, p.y - 2, c.rule === 2 ? 2 : 1, layout.size + 4);
        }
      }
      [[hovered, false], [focused, true]].forEach(function (pair) {
        var k = pair[0];
        if (k < 0 || k >= cells.length) return;
        var f = cells[k], q = xy(f.x, f.dir, f.track);
        ctx.strokeStyle = api.color(pair[1] ? "focus" : "ink");
        ctx.lineWidth = pair[1] ? 2 : 1.5;
        ctx.strokeRect(q.x - 2, q.y - 2, layout.size + 4, layout.size + 4);
      });
    }

    function render(t) {
      if (!lane || !layout) return;
      var ctx = tape.ctx, n = api.upto(lane, t);
      tape.clear();
      paint(ctx, t, n, view);
      /* under the lens, the same tape as the inside view draws it */
      if (view !== INSIDE) api.reveal(tape, function (box) { paint(ctx, t, n, INSIDE, box); });
      renderStrip(n);
      renderLedger(n);
      renderCharts(t);
    }

    return {
      load: function (newTrace, newLane) { index(newTrace, newLane); },
      setView: function (id) { view = id || "wire"; if (trace) { showPanels(); setCaption(); } },
      resize: function () { layout = place(tape.width); },
      render: render
    };
  }

  /* ---- Legends: only what occurs in the scenario on screen ---- */

  function occursIn(trace) {
    if (trace._guardOccurs) return trace._guardOccurs;
    var o = { wire: {}, what: {}, refusedPlain: false, attackRefused: false };
    trace.lanes.forEach(function (l) {
      var f = l.events.fields, ev = f.indexOf("ev"), wire = f.indexOf("wire"), rx = f.indexOf("rx"), what = f.indexOf("what");
      l.events.rows.forEach(function (r) {
        if (r[what] !== null) o.what[r[what]] = true;
        if (r[ev] !== "cell") return;
        if (r[wire] !== null) o.wire[r[wire]] = true;
        if (REFUSED[r[rx]]) { if (r[wire] === "ok") o.refusedPlain = true; else o.attackRefused = true; }
      });
    });
    trace._guardOccurs = o;
    return o;
  }

  function list(words) { return words.join(", ").replace(/, ([^,]*)$/, " or $1"); }

  /* the opening view: grey is sealed traffic, gold a HELLO, magenta the attacker, a red cross a refusal */
  function wireLegend(trace) {
    var o = occursIn(trace), words = [];
    var items = [
      { shape: "filled", token: "sealed", label: "sealed cell" },
      { shape: "filled", token: "k-key", label: "HELLO (starts a run)" }
    ];
    if (o.wire.dropped) items.push({ shape: "hollow", token: "attack", label: "dropped by the attacker" });
    Object.keys(WIRE_WORD).forEach(function (w) { if (o.wire[w]) words.push(WIRE_WORD[w]); });
    if (words.length) items.push({ shape: o.attackRefused ? "crossed" : "filled", token: "attack", label: list(words) + " by the attacker" });
    if (o.refusedPlain) items.push({ shape: "crossed", token: "bad", label: "refused by the receiver" });
    return items;
  }

  /* the X-ray: what a cell carried and what became of it; the marks a scenario does not use are left out */
  function insideLegend(trace) {
    var o = occursIn(trace), touched = false;
    var items = [
      { shape: "filled", token: "k-key", label: "HELLO (starts a run)" },
      { shape: "filled", token: "k-data", label: "data" },
      { shape: "filled", token: "k-ctrl", label: "control" },
      { shape: "filled", token: "k-fill", label: "padding" }
    ];
    if (o.refusedPlain || o.attackRefused) items.push({ shape: "crossed", token: "bad", label: "refused" });
    if (o.wire.dropped) items.push({ shape: "hollow", token: "attack", label: "dropped" });
    Object.keys(WIRE_WORD).forEach(function (w) { if (o.wire[w]) touched = true; });
    if (touched) items.push({ shape: "line", token: "attack", label: "touched by the attacker" });
    items.push({ shape: "rule", token: "ink", label: "new key (thin), new run (thick)" });
    if (Object.keys(o.what).some(function (w) { return /^end-/.test(w); })) {
      items.push({ shape: "diamond", token: "bad", label: "run ended" });
    }
    if (o.what.restart) items.push({ shape: "diamond", token: "ink-2", label: "guard restarted" });
    if (o.what.wiped) items.push({ shape: "diamond", token: "warn", label: "key wiped at its limit" });
    return items;
  }

  CDSDemo.start({
    demo: "guard",
    view: "wire",
    lens: INSIDE,
    views: [
      { id: "wire", label: "On the wire",
        note: "The traffic from outside: one cell each way in every cell time, all alike except a HELLO. Magenta marks what the attacker did, a red cross a cell the receiver refused.",
        legend: wireLegend },
      { id: INSIDE, label: "X-ray",
        note: "What each cell carried, and what the receiver did with it. The band over a line is a run: one session with its own keys.",
        legend: insideLegend }
    ],
    createLane: createLane,
    commands: ["make -C guard demo-data", "python3 tools/demo_check.py demos/guard"]
  });
})();

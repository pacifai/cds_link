/* guard.js -- the lane view of the guard replay demo.
 *
 * The cell tape: one square per cell time and direction, wrapped into lines.  Each line has a band for
 * the host guard's runs, a track for each direction (cells placed at the cell time their sender sent
 * them) and, when the adversary added cells in a direction, a second track for those (placed at the
 * cell time they arrived).  Under the tape, when the scenario has them: a ledger of requests or writes,
 * and the governor's budget as step charts.
 *
 * Every figure drawn comes from the trace.  render(t) is a pure function of t.
 */
(function () {
  "use strict";

  var SIZES = [9, 8, 7, 6, 5];
  var MAX_LINES = 10;
  var GUTTER = 40;
  var BAND = 12;
  var NOTCH = 3;
  var DIR_GAP = 4;
  var LINE_GAP = 10;
  var REFUSED = { ended: 1, closed: 1, early: 1, badhello: 1, limit: 1, protocol: 1 };
  var ADDED = { repeated: 1, injected: 1, replayed: 1 };
  var KIND_TOKEN = { hello: "k-key", data: "k-data", ctrl: "k-ctrl", fill: "k-fill" };
  var DIRS = ["h2a", "a2h"];
  var MARK_TOKEN = { restart: "ink-2", wiped: "warn" };
  var DIR_SHORT = { h2a: "H→A", a2h: "A→H" };

  function hex(v) { return "0x" + Number(v).toString(16).toUpperCase(); }

  function createLane(host, api) {
    var trace = null, lane = null, view = "inside";
    var C = {};
    var cells = [];                 /* { row, dir, track, x, ... } */
    var order = [];                 /* indices of cells in keyboard order */
    var at = {};                    /* "dir:track:x" -> cell index */
    var runEvents = [];             /* host guard: { t, kind: "start"|"end", run } */
    var endMarks = [];              /* { t, what, guard } */
    var hasAdded = { h2a: false, a2h: false };
    var duration = 0, layout = null, focused = -1;
    var ledger = [], ledgerMode = null;
    var series = {}, chartMax = { seen: 0, bucket: 0 };

    /* the tape's caption goes to the lane head's "i" (api.info), so the paper holds only the drawing */
    var caption = { set textContent(text) { api.info(text); } };
    var scroller = api.el("div", { class: "guard-tape" });
    host.appendChild(scroller);
    var tape = api.canvas(scroller, { height: function (w) { layout = place(w); return layout.height; } });

    var ledgerBox = api.el("div", { class: "guard-panel" });
    var ledgerCaption = api.el("p", { class: "cds-small guard-caption" });
    var ledgerWrap = api.el("div", { class: "cds-view-scroll" });
    var ledgerTable = api.el("table", { class: "guard-ledger" });
    ledgerWrap.appendChild(ledgerTable);
    ledgerBox.appendChild(ledgerCaption);
    ledgerBox.appendChild(ledgerWrap);
    host.appendChild(ledgerBox);

    var chartBox = api.el("div", { class: "guard-panel" });
    var chartCaption = api.el("p", { class: "cds-small guard-caption" });
    chartBox.appendChild(chartCaption);
    var chartSeen = api.canvas(chartBox, { height: 150, label: "Readable bytes the host has received, against the bound." });
    var chartLegend = api.el("ul", { class: "cds-legend guard-chart-legend" });
    chartBox.appendChild(chartLegend);
    var chartBucket = api.canvas(chartBox, { height: 96, label: "The governor's bucket." });
    host.appendChild(chartBox);

    /* ---- layout: a function of the width and of what both lanes share ---- */

    function lineHeight(pitch) {
      var h = BAND + 3;
      DIRS.forEach(function (d, i) {
        if (i) h += DIR_GAP;
        h += pitch + NOTCH;
        if (hasAdded[d]) h += pitch + NOTCH;
      });
      return h + LINE_GAP;
    }

    function place(w) {
      var avail = Math.max(80, w - GUTTER), choice = null;
      for (var i = 0; i < SIZES.length; i++) {
        var size = SIZES[i], pitch = size + (size >= 8 ? 2 : 1);
        var per = Math.floor(avail / pitch);
        if (per >= 16) per -= per % 8;
        per = Math.max(8, per);
        var lines = Math.max(1, Math.ceil(duration / per));
        choice = { size: size, pitch: pitch, per: per, lines: lines, lh: lineHeight(pitch) };
        choice.height = lines * choice.lh;
        if (lines <= MAX_LINES) break;
      }
      return choice;
    }

    /* y offset, inside a line, of a direction's track */
    function trackY(dir, track) {
      var y = BAND + 3;
      for (var i = 0; i < DIRS.length; i++) {
        var d = DIRS[i];
        if (i) y += DIR_GAP;
        if (d === dir && track === 0) return y;
        y += layout.pitch + NOTCH;
        if (hasAdded[d]) {
          if (d === dir && track === 1) return y;
          y += layout.pitch + NOTCH;
        }
      }
      return y;
    }

    function xy(x, dir, track) {
      var line = Math.floor(x / layout.per);
      return { x: GUTTER + (x % layout.per) * layout.pitch, y: line * layout.lh + trackY(dir, track) };
    }

    /* ---- words ---- */

    function dirName(d) { return api.label(trace, "dir", d); }

    function describe(cell, n) {
      var r = lane.events.rows[cell.row];
      var where = dirName(cell.dir) + ", cell time " + api.fmt(cell.track ? r[C.t] : cell.sent);
      if (cell.row >= n) return where + "\nNot sent yet.";
      var lines = [where];
      if (view === "wire") {
        lines.push(api.fmt(r[C.size]) + " bytes on the wire");
        var fl = r[C.flags];
        if (fl === null) lines.push("No cell header");
        else if (fl & 4) lines.push("HELLO flag set: the contents are in the clear");
        else lines.push("Sealed; epoch bit " + (fl & 1));
        if (r[C.wire] === "dropped") lines.push(api.label(trace, "wire", "dropped"));
        else if (ADDED[r[C.wire]]) lines.push(api.label(trace, "wire", r[C.wire]));
        return lines.join("\n");
      }
      if (r[C.sent] !== null && r[C.sent] !== r[C.t] && r[C.wire] !== "dropped") {
        lines[0] += ", arrived at cell time " + api.fmt(r[C.t]);
      }
      if (r[C.kind] === "hello") lines.push("Run " + api.fmt(r[C.run] === null ? 0 : r[C.run]) + ", " + api.label(trace, "kind", "hello"));
      else if (r[C.pos] !== null) {
        lines.push("Run " + api.fmt(r[C.run]) + ", " + (r[C.key] === 0 ? "bootstrap key K0" : "era key " + api.fmt(r[C.key])) +
                   ", position " + api.fmt(r[C.pos]));
        lines.push(api.label(trace, "kind", r[C.kind]));
      } else if (r[C.kind] !== null) lines.push(api.label(trace, "kind", r[C.kind]));
      lines.push("Wire: " + api.label(trace, "wire", r[C.wire]));
      lines.push("Receiver: " + (r[C.rx] === null ? "nothing arrived" : api.label(trace, "rx", r[C.rx])));
      return lines.join("\n");
    }

    function setCaption() {
      var adv = hasAdded.h2a || hasAdded.a2h;
      if (view === "wire") {
        caption.textContent = "What an observer on the link sees: one square per cell time, host to accelerator above, " +
          "accelerator to host below. Only the HELLO flag and the epoch bit are in the clear." +
          (adv ? " The second track holds cells the adversary added." : "");
      } else {
        caption.textContent = "One square per cell time, placed when its sender sent it: host to accelerator above, " +
          "accelerator to host below. The band marks each run of the host guard." +
          (adv ? " The second track holds cells the adversary added, placed when they arrived." : "") +
          " Point at a cell, or focus the tape and use the arrow keys.";
      }
    }

    /* ---- hover and keyboard ---- */

    api.hover(tape, {
      label: "Cell tape. Arrow keys move between cells; up and down move by one line.",
      hit: function (px, py) {
        if (!layout) return null;
        var line = Math.floor(py / layout.lh), col = Math.floor((px - GUTTER) / layout.pitch);
        if (px < GUTTER || col >= layout.per) return null;
        var x = line * layout.per + col, yIn = py - line * layout.lh;
        for (var i = 0; i < DIRS.length; i++) {
          for (var tr = 0; tr < 2; tr++) {
            if (tr === 1 && !hasAdded[DIRS[i]]) continue;
            var ty = trackY(DIRS[i], tr);
            if (yIn >= ty && yIn < ty + layout.pitch + NOTCH) {
              var k = at[DIRS[i] + ":" + tr + ":" + x];
              if (k === undefined) return null;
              var p = xy(x, DIRS[i], tr);
              return { text: describe(cells[k], api.upto(lane, api.t)), x: p.x + layout.size / 2, y: p.y };
            }
          }
        }
        return null;
      },
      items: function () {
        var n = api.upto(lane, api.t), list = [];
        for (var i = 0; i < order.length; i++) {
          var c = cells[order[i]];
          if (c.row >= n) continue;
          var p = xy(c.x, c.dir, c.track);
          list.push({ x: p.x + layout.size / 2, y: p.y, text: describe(c, n), index: order[i] });
        }
        return list;
      },
      row: function () { return layout ? 2 * layout.per : 2; },
      empty: "No cell has crossed yet.",
      focusItem: function (item) { focused = item ? item.index : -1; api.redraw(); }
    });

    /* ---- loading ---- */

    function index(newTrace, newLane) {
      trace = newTrace; lane = newLane; focused = -1;
      ["t", "ev", "dir", "guard", "run", "key", "pos", "sent", "kind", "wire", "rx", "flags", "size", "what", "n",
       "bytes", "addr", "req"].forEach(function (f) { C[f] = api.col(lane, f); });
      duration = Math.max(1, Math.ceil(trace.time.duration));
      hasAdded = { h2a: false, a2h: false };
      trace.lanes.forEach(function (l) {
        l.events.rows.forEach(function (r) {
          if (r[C.ev] === "cell" && ADDED[r[C.wire]]) hasAdded[r[C.dir]] = true;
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
      buildLedger();
      buildCharts();
      setCaption();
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
      ledgerBox.hidden = !ledger.length;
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
      chartCaption.textContent = "Readable output reaching the host, against the cap.";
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
      chartBucket.clear();
      if (series.bucket) {
        api.stepChart(chartBucket, series.bucket, t, {
          label: series.bucket.label, unit: series.bucket.unit, token: "ink-2", yMax: chartMax.bucket * 1.12
        });
      }
    }

    /* ---- drawing the tape ---- */

    function cellState(r, visible) {
      if (!visible) return { shape: "slot", token: "line-2" };
      if (r[C.wire] === "dropped") return { shape: "hollow", token: "attack" };
      if (view === "wire") {
        var fl = r[C.flags];
        if (fl !== null && (fl & 4)) return { shape: "filled", token: "k-key" };
        return { shape: "filled", token: "ink-2", alpha: 0.55 };
      }
      if (REFUSED[r[C.rx]]) return { shape: "crossed", token: "bad" };
      return { shape: "filled", token: KIND_TOKEN[r[C.kind]] || "ink-2" };
    }

    function diamond(ctx, x, y, s, colour) {
      ctx.fillStyle = colour;
      ctx.beginPath();
      ctx.moveTo(x, y - s); ctx.lineTo(x + s, y); ctx.lineTo(x, y + s); ctx.lineTo(x - s, y);
      ctx.closePath();
      ctx.fill();
    }

    function drawBand(ctx, t) {
      if (view === "wire") return;
      /* runs of the host guard, as they stand at t */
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
      segs.forEach(function (s) {
        for (var a = s.a; a < s.b;) {
          var line = Math.floor(a / layout.per), end = Math.min(s.b, (line + 1) * layout.per);
          var x0 = GUTTER + (a % layout.per) * layout.pitch, x1 = GUTTER + ((end - 1) % layout.per) * layout.pitch + layout.size;
          var y = line * layout.lh;
          ctx.fillStyle = fill;
          ctx.fillRect(x0, y, x1 - x0, BAND - 2);
          ctx.fillStyle = api.color("on");
          if (a === s.a) ctx.fillRect(x0, y, 2, BAND - 2);
          if (x1 - x0 > 44) {
            ctx.fillStyle = ink;
            ctx.fillText((a === s.a ? "run " : "run ") + api.fmt(s.run), x0 + 5, y + (BAND - 2) / 2 + 0.5);
          }
          a = end;
        }
      });
      endMarks.forEach(function (e) {
        if (e.t > t) return;
        var line = Math.floor(e.t / layout.per);
        var x = GUTTER + (e.t % layout.per) * layout.pitch + layout.size / 2, y = line * layout.lh + (BAND - 2) / 2;
        diamond(ctx, x, y, 4, api.color(MARK_TOKEN[e.what] || "bad"));
      });
    }

    function render(t) {
      if (!lane || !layout) return;
      var ctx = tape.ctx, n = api.upto(lane, t), rows = lane.events.rows;
      tape.clear();
      /* gutter labels */
      ctx.font = api.font(10, 500, "mono");
      ctx.textBaseline = "top";
      ctx.fillStyle = api.color("ink-2");
      for (var line = 0; line < layout.lines; line++) {
        var y0 = line * layout.lh;
        ctx.fillText(api.fmt(line * layout.per), 0, y0);
        DIRS.forEach(function (d) {
          ctx.fillText(DIR_SHORT[d], 0, y0 + trackY(d, 0) - 1);
          if (hasAdded[d]) ctx.fillText("+adv", 0, y0 + trackY(d, 1) - 1);
        });
      }
      drawBand(ctx, t);
      var touched = api.color("attack"), ruleInk = api.color("ink");
      for (var i = 0; i < cells.length; i++) {
        var c = cells[i], r = rows[c.row], visible = c.row < n;
        if (c.track === 1 && !visible) continue;
        var p = xy(c.x, c.dir, c.track), st = cellState(r, visible);
        var colour = api.color(st.token);
        if (st.alpha) colour = api.alpha(colour, st.alpha);
        api.shape(ctx, st.shape, p.x, p.y, layout.size, layout.size, colour);
        if (!visible) continue;
        if (view === "wire") {
          var fl = r[C.flags];
          if (fl !== null && !(fl & 4) && (fl & 1)) {
            ctx.fillStyle = api.color("ink-2");
            ctx.fillRect(p.x, p.y + layout.size + 1, layout.size, 2);
          }
        } else {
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
      }
      if (focused >= 0 && focused < cells.length) {
        var f = cells[focused], q = xy(f.x, f.dir, f.track);
        ctx.strokeStyle = api.color("focus");
        ctx.lineWidth = 2;
        ctx.strokeRect(q.x - 2, q.y - 2, layout.size + 4, layout.size + 4);
      }
      renderLedger(n);
      renderCharts(t);
    }

    return {
      load: function (newTrace, newLane) { index(newTrace, newLane); },
      setView: function (id) { view = id || "inside"; if (trace) setCaption(); },
      resize: function () { layout = place(tape.width); },
      render: render
    };
  }

  /* The inside view's legend: the marks a scenario does not use are left out. */
  function insideLegend(trace) {
    var seen = {};
    trace.lanes.forEach(function (l) {
      var what = l.events.fields.indexOf("what");
      l.events.rows.forEach(function (r) { if (r[what] !== null) seen[r[what]] = true; });
    });
    var items = [
      { shape: "filled", token: "k-key", label: "HELLO (opens a run)" },
      { shape: "filled", token: "k-data", label: "Data" },
      { shape: "filled", token: "k-ctrl", label: "Control" },
      { shape: "filled", token: "k-fill", label: "Padding" },
      { shape: "crossed", token: "bad", label: "Refused" },
      { shape: "hollow", token: "attack", label: "Dropped" },
      { shape: "line", token: "attack", label: "Tampered" },
      { shape: "line", token: "ink", label: "New key (thin), new run (thick)" }
    ];
    if (Object.keys(seen).some(function (w) { return /^end-/.test(w); })) {
      items.push({ shape: "diamond", token: "bad", label: "Run ended" });
    }
    if (seen.restart) items.push({ shape: "diamond", token: "ink-2", label: "Guard restarted" });
    if (seen.wiped) items.push({ shape: "diamond", token: "warn", label: "Key wiped at its limit" });
    items.push({ shape: "slot", token: "line-2", label: "Not sent yet" });
    return items;
  }

  CDSDemo.start({
    demo: "guard",
    views: [
      { id: "inside", label: "Inside view", note: "What each cell carried, and what the receiver did with it.",
        legend: insideLegend },
      { id: "wire", label: "Wire view", note: "What an eavesdropper sees: identical cells, one per time slot.",
        legend: [
          { shape: "filled", token: "k-key", label: "HELLO (visible)" },
          { shape: "filled", token: "ink-2", label: "Encrypted cell" },
          { shape: "line", token: "ink-2", label: "Key-change bit" },
          { shape: "hollow", token: "attack", label: "Dropped" },
          { shape: "slot", token: "line-2", label: "Not sent yet" }
        ] }
    ],
    createLane: createLane,
    commands: ["make -C guard demo-data", "python3 tools/demo_check.py demos/guard"]
  });
})();

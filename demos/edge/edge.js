/* edge.js -- the lane view of the edge link demo: the block grid.
 *
 * One lane of a recorded trace (edge/tests/demo_record.c) is drawn as a grid of blocks.  Each column is one
 * block, in the order sent; each cell in it is one packet, the repair rows below a small gap.  Under every
 * column a mark gives the block's fate as the receiver decided it.  Packets that belong to no block of the
 * run (forgeries, copies, packets of an earlier run) go to a tray under the grid.
 *
 * The same grid has two views:
 *   wire    the page's opening view.  Every packet is one grey, as it is from outside; magenta is what the
 *           attacker did to it; the row under the grid is green where a block was delivered.
 *   inside  the X-ray.  What each packet carried and what the receiver did with it, the backward channel
 *           (Enclave to External) as a second grid, and the receiver's reasons for refusing.
 * In the wire view the pointer carries a lens (api.reveal) that shows the inside view of what lies under it.
 *
 * Every figure drawn comes from the trace: block and row counts from the rows, labels from the legend,
 * states from the recorded outcomes.  render(t) is a pure function of t.
 */
(function () {
  "use strict";

  var INSIDE = "inside";
  var TRAY = { injected: 1, forged: 1, replayed: 1, "earlier-run": 1 };
  var REFUSED = { "bad-tag": 1, "no-key": 1, "old-run": 1, untried: 1, "own-run": 1, "wrong-size": 1,
                  "bad-version": 1, "bad-reserved": 1 };
  var ACCEPTED = { accepted: 1, duplicate: 1, "late-opened": 1 };
  var KIND_TOKEN = { data: "k-data", key: "k-key", fill: "k-fill", repair: "k-repair" };
  var MARGIN = 38;        /* the left margin that names the rows of a grid; a narrow lane goes without */
  var MARGIN_FROM = 300;  /* the narrowest drawing that gets the margin */
  var BESIDE_GAP = 28;    /* between the backward grid and the refusals beside it */
  var BESIDE_MIN = 210;   /* the narrowest column the refusals may take beside that grid */
  var TITLE = 20;         /* a line of words over a grid or the tray */

  /* "dropped by the attacker" -> "Dropped by the attacker." */
  function sentence(text) {
    text = String(text === null || text === undefined ? "" : text);
    if (!text) return "";
    return text.charAt(0).toUpperCase() + text.slice(1) + (/[.!?]$/.test(text) ? "" : ".");
  }
  function capital(text) { return sentence(text).replace(/\.$/, ""); }

  /* ---- What a trace holds, shared by both lanes (so both lanes get the same layout) ---------------- */

  function shapeOf(trace, api) {
    if (trace._edgeShape) return trace._edgeShape;
    var s = { fwd: { blocks: 0, m: 0, k: 0, keys: 0 }, bwd: { blocks: 0, m: 0, k: 0, keys: 0 }, tray: 0, refusals: false,
              reasonChars: 0, spy: false };
    trace.lanes.forEach(function (lane) {
      var C = cols(lane, api), tray = 0, reasons = {};
      lane.events.rows.forEach(function (r) {
        var ch = r[C.ch];
        if (C.spy >= 0 && r[C.spy] !== null) s.spy = true;
        if (r[C.fate] === null && r[C.rx] !== null && REFUSED[r[C.rx]]) {
          s.refusals = true;
          if (ch === "fwd") reasons[r[C.rx]] = (reasons[r[C.rx]] || 0) + 1;
        }
        if (r[C.fate] === null && TRAY[r[C.wire]]) { tray++; return; }
        if (r[C.blk] === null || r[C.blk] < 0) return;
        var g = s[ch];
        g.blocks = Math.max(g.blocks, r[C.blk] + 1);
        if (r[C.idx] !== null) {
          g.m = Math.max(g.m, r[C.idx] + 1);
          if (r[C.kind] !== "repair") g.k = Math.max(g.k, r[C.idx] + 1);
          if (r[C.kind] === "key") g.keys = Math.max(g.keys, r[C.idx] + 1);
        }
      });
      s.tray = Math.max(s.tray, tray);
      s.reasonChars = Math.max(s.reasonChars, reasonText(trace, api, reasons, Object.keys(reasons)).length);
    });
    trace._edgeShape = s;
    return s;
  }

  /* "117 wrong version byte; 116 authentication failed": the refusals of a lane so far, by reason */
  function reasonText(trace, api, counts, order) {
    return order.map(function (rx) {
      return api.fmt(counts[rx]) + " " + api.label(trace, "rx", rx).replace(/^refused( unopened| before decryption)?: /, "");
    }).join("; ");
  }

  function cols(lane, api) {
    var C = {};
    ["t", "ch", "kind", "blk", "idx", "wire", "rx", "aead", "fate", "held", "rebuilt", "out", "sent", "spy", "size"]
      .forEach(function (f) { C[f] = api.col(lane, f); });
    return C;
  }

  /* ---- Layout: a pure function of the host width, the trace's shape and the view ------------------- */

  /* The forward grid, the attacker's count and the tray sit in the same place in both views, so switching
     views recolours the picture without moving it; the inside view (full) adds the backward grid and the
     refusals below. */
  function layoutFor(w, S, full) {
    var L = { regions: [], height: 0, size: 8, pitch: 10, margin: 0 };
    if (!S) return L;
    var margin = w >= MARGIN_FROM ? MARGIN : 0, gw = Math.max(1, w - margin);
    L.margin = margin;
    var maxBlocks = Math.max(S.fwd.blocks, 1);
    var bands = 1, pitch = 0;
    for (bands = 1; bands <= 4; bands++) {
      pitch = Math.floor(gw / Math.ceil(maxBlocks / bands));
      if (pitch >= 9) break;
    }
    pitch = Math.max(7, Math.min(16, pitch));
    L.size = pitch - (pitch >= 10 ? 2 : 1); L.pitch = pitch;
    var y = 0, AXIS = 13, SPLIT = Math.max(3, Math.round(pitch / 2));
    var bwdTop = 0, bwdRight = -1;

    function channel(ch) {
      var g = S[ch];
      if (!g.blocks) return;
      if (ch === "bwd") bwdTop = y;
      L.regions.push({ type: "title", ch: ch, y: y, x0: margin, w: gw });
      y += TITLE;
      var chBands = 1;
      while (chBands < bands && Math.floor(gw / Math.ceil(g.blocks / chBands)) < Math.min(9, pitch)) chBands++;
      var per = Math.ceil(g.blocks / chBands);
      var p = ch === "fwd" ? pitch : Math.max(7, Math.min(pitch, Math.floor(gw / per)));
      var sz = p - (p >= 10 ? 2 : 1);
      for (var b = 0; b < chBands; b++) {
        var from = b * per, to = Math.min(g.blocks, from + per);
        if (from >= to) break;
        var gridH = g.m * p + (g.m > g.k ? SPLIT : 0);
        L.regions.push({ type: "grid", ch: ch, y: y, x0: margin, from: from, to: to, pitch: p, size: sz, split: SPLIT,
                         m: g.m, k: g.k, keys: g.keys, fateY: y + gridH + 2, axisY: y + gridH + p + 4 });
        y += gridH + p + 4 + AXIS + 6;
      }
      if (ch === "bwd" && chBands === 1) bwdRight = margin + per * p;
      y += 4;
    }

    channel("fwd");
    /* how much of the traffic a listening attacker could read: one line, where a lane records it */
    if (S.spy) { L.regions.push({ type: "spy", y: y, x0: margin, w: gw }); y += TITLE + 4; }
    /* the tray: its size comes from the trace (the larger tray of the two lanes), so both lanes agree */
    if (S.tray > 0) {
      var tp = Math.max(7, Math.min(pitch, 10)), tper = Math.max(1, Math.floor(gw / tp)), trows = Math.ceil(S.tray / tper);
      L.regions.push({ type: "tray", y: y, x0: margin, w: gw, pitch: tp, size: tp - 1, per: tper, rows: trows });
      y += TITLE + trows * tp + 12;
    }
    if (full) {
      channel("bwd");
      /* the refusals by reason: beside the backward grid when that leaves them a column, below it otherwise */
      if (S.refusals) {
        var beside = bwdRight >= 0 && w - bwdRight - BESIDE_GAP >= BESIDE_MIN;
        var ex = beside ? bwdRight + BESIDE_GAP : margin, ew = w - ex, ey = beside ? bwdTop : y;
        /* a heading line, then the reasons wrapped to the column (about 6.3 px a character at 12 px) */
        var lines = 1 + Math.max(1, Math.ceil((S.reasonChars + 4) * 6.3 / Math.max(ew, 1)));
        L.regions.push({ type: "reasons", y: ey, x0: ex, w: ew, lines: lines });
        y = Math.max(y, ey + lines * 16 + 8);
      }
    }
    L.height = Math.max(40, y - 6);
    return L;
  }

  /* ---- The lane view ------------------------------------------------------------------------------ */

  function createLane(host, api) {
    var trace = null, lane = null, view = "wire", S = null, C = null, layout = null;
    var cells = { fwd: [], bwd: [] };   /* cells[ch][blk * m + idx] = { row, kind, ... } */
    var fates = { fwd: [], bwd: [] };   /* fates[ch][blk] = row index */
    var touchedAt = { fwd: [], bwd: [] };
    var tray = [];                      /* row indexes, in arrival order */
    var refusalRows = [];               /* row indexes of refused forward packets */
    var eraMarks = [];                  /* { blk, t, label } */
    var spyTried = null, spyOpened = null, spyLabel = "";   /* prefix counts over the rows */
    var focusKey = null, hoverKey = null;
    var captionMargin = null;

    var grid = api.canvas(host, { height: function (w) { layout = layoutFor(w, S, view === INSIDE); return layout.height; } });

    function cellAt(ch, blk, idx) {
      var g = S[ch];
      return cells[ch][blk * g.m + idx] || null;
    }

    function cellXY(region, blk, idx) {
      var col = blk - region.from;
      var x = region.x0 + col * region.pitch;
      var y = region.y + idx * region.pitch + (idx >= region.k ? region.split : 0);
      return { x: x, y: y };
    }

    function regionFor(ch, blk) {
      for (var i = 0; i < layout.regions.length; i++) {
        var r = layout.regions[i];
        if (r.type === "grid" && r.ch === ch && blk >= r.from && blk < r.to) return r;
      }
      return null;
    }

    /* ---- Words for the tooltip: what the mark is, then what happened to it, a short line each ---- */

    function place(ch, blk, idx) {
      return (ch === "fwd" ? "" : api.label(trace, "ch", ch) + ": ") + "block " + api.fmt(blk) +
        (idx === null ? "" : ", packet " + api.fmt(idx + 1));
    }

    function describeCell(ch, blk, idx, n) {
      var c = cellAt(ch, blk, idx), rows = lane.events.rows;
      if (!c) return "No packet · " + place(ch, blk, idx);
      var r = rows[c.row], wire = r[C.wire];
      var lines = [capital(api.label(trace, "kind", r[C.kind])) + " · " + place(ch, blk, idx)];
      if (c.row >= n) {
        lines.push(wire === "delayed" && c.sendRow < n ? sentence(api.label(trace, "wire", wire)) + " Sent at " + api.time(r[C.sent]) + ", not yet let go."
                                                       : "Not sent yet.");
        return lines.join("\n");
      }
      if (wire !== "ok") lines.push(sentence(api.label(trace, "wire", wire)));
      if (wire === "delayed") lines.push("Sent at " + api.time(r[C.sent]) + ", arrived at " + api.time(r[C.t]) + ".");
      if (wire !== "dropped") lines.push(sentence(r[C.rx] === null ? "nothing arrived" : api.label(trace, "rx", r[C.rx])));
      if (c.rebuiltRow >= 0 && c.rebuiltRow < n) lines.push("Rebuilt from the block's repair packets.");
      if (C.spy >= 0 && r[C.spy] !== null) lines.push(sentence(api.label(trace, "spy", r[C.spy])));
      return lines.join("\n");
    }

    function describeFate(ch, blk, f, n) {
      var head = capital(place(ch, blk, null));
      if (f === undefined || f >= n) return head + "\nNot decided yet.";
      var r = lane.events.rows[f], fate = r[C.fate];
      var lines = [head + " · " + api.label(trace, "fate", fate)];
      if (fate === "rebuilt") lines.push(api.fmt(r[C.rebuilt]) + " of its first " + api.fmt(S[ch].k) + " packets were rebuilt.");
      if (fate === "lost") lines.push("Only " + api.fmt(r[C.held]) + " of its " + api.fmt(S[ch].m) + " packets arrived.");
      if (r[C.out] !== null) lines.push(api.fmt(r[C.out]) + " bytes delivered from it.");
      return lines.join("\n");
    }

    function describeTray(i, n) {
      var r = lane.events.rows[tray[i]];
      if (tray[i] >= n) return "Not sent yet.";
      var lines = [capital(api.label(trace, "wire", r[C.wire]))];
      if (r[C.blk] !== null) lines.push("A copy of block " + api.fmt(r[C.blk]) + ", packet " + api.fmt(r[C.idx] + 1) + ".");
      lines.push(sentence(r[C.rx] === null ? "nothing arrived" : api.label(trace, "rx", r[C.rx])));
      lines.push(r[C.aead] > 0 ? "Cost the receiver one decryption check." : "Cost the receiver no decryption.");
      return lines.join("\n");
    }

    /* ---- Hover and keyboard route ---- */

    function hitAt(x, y) {
      if (!layout || !lane) return null;
      var n = api.upto(lane, api.t);
      for (var i = 0; i < layout.regions.length; i++) {
        var R = layout.regions[i];
        if (R.type === "grid") {
          var blk = R.from + Math.floor((x - R.x0) / R.pitch);
          if (blk >= R.to || x < R.x0) continue;
          var bx = R.x0 + (blk - R.from) * R.pitch + R.size / 2;
          if (y >= R.fateY - 1 && y < R.fateY + R.pitch) {
            return { text: describeFate(R.ch, blk, fates[R.ch][blk], n), x: bx, y: R.fateY, key: "fate:" + R.ch + ":" + blk };
          }
          if (y < R.y || y >= R.fateY) continue;
          var yy = y - R.y, idx = Math.floor(yy / R.pitch);
          if (idx >= R.k) idx = Math.floor((yy - R.split) / R.pitch);
          if (idx < 0 || idx >= R.m) continue;
          var p = cellXY(R, blk, idx);
          return { text: describeCell(R.ch, blk, idx, n), x: bx, y: p.y, key: R.ch + ":" + blk + ":" + idx };
        }
        if (R.type === "tray") {
          var ty = R.y + TITLE, tc = Math.floor((x - R.x0) / R.pitch);
          if (y < ty || y >= ty + R.rows * R.pitch || tc < 0 || tc >= R.per) continue;
          var k = Math.floor((y - ty) / R.pitch) * R.per + tc;
          if (k >= 0 && k < tray.length) {
            return { text: describeTray(k, n), x: R.x0 + tc * R.pitch + R.size / 2, y: ty + Math.floor(k / R.per) * R.pitch, key: "tray:" + k };
          }
        }
      }
      return null;
    }

    function setHover(key) {
      if (key === hoverKey) return;
      hoverKey = key;
      api.redraw();
    }

    api.hover(grid, {
      label: "Block grid of this lane. Arrow keys move between packets; up and down move by one block.",
      empty: "Nothing sent yet.",
      hit: function (x, y) {
        var found = hitAt(x, y);
        setHover(found ? found.key : null);
        return found;
      },
      leave: function () { setHover(null); },
      items: function () {
        if (!layout || !lane) return [];
        var n = api.upto(lane, api.t), list = [], g = S.fwd;
        for (var blk = 0; blk < g.blocks; blk++) {
          var R = regionFor("fwd", blk);
          if (!R) continue;
          for (var idx = 0; idx < g.m; idx++) {
            var c = cellAt("fwd", blk, idx);
            if (!c || (c.row >= n && c.sendRow >= n)) continue;
            var p = cellXY(R, blk, idx);
            list.push({ x: p.x + R.size / 2, y: p.y, dy: R.size / 2, text: describeCell("fwd", blk, idx, n), key: "fwd:" + blk + ":" + idx });
          }
        }
        return list;
      },
      row: function () { return S ? S.fwd.m : 1; },
      focusItem: function (item) { focusKey = item ? item.key : null; api.redraw(); }
    });

    /* ---- Loading ---- */

    function load(newTrace, newLane) {
      trace = newTrace; lane = newLane; focusKey = null; hoverKey = null;
      S = shapeOf(trace, api);
      C = cols(lane, api);
      cells = { fwd: [], bwd: [] }; fates = { fwd: [], bwd: [] }; touchedAt = { fwd: [], bwd: [] };
      tray = []; refusalRows = []; eraMarks = [];
      var rows = lane.events.rows;
      spyTried = new Int32Array(rows.length + 1); spyOpened = new Int32Array(rows.length + 1);
      rows.forEach(function (r, i) {
        var ch = r[C.ch], spy = C.spy >= 0 ? r[C.spy] : null;
        spyTried[i + 1] = spyTried[i] + (spy !== null ? 1 : 0);
        spyOpened[i + 1] = spyOpened[i] + (spy === "opened" ? 1 : 0);
        if (r[C.fate] !== null) {
          if (r[C.blk] !== null && r[C.blk] >= 0) fates[ch][r[C.blk]] = i;
          return;
        }
        if (r[C.rx] !== null && REFUSED[r[C.rx]] && ch === "fwd") refusalRows.push(i);
        if (TRAY[r[C.wire]]) { tray.push(i); return; }
        if (r[C.blk] === null || r[C.blk] < 0 || r[C.idx] === null) return;
        var g = S[ch];
        /* sendRow: the row at whose time the packet was sent (for a delayed one, the first row at or after
           its send time); row: the row of its arrival, or of its loss */
        var sendRow = i;
        if (r[C.wire] === "delayed" && r[C.sent] !== null) sendRow = api.upto(lane, r[C.sent]) - 1;
        cells[ch][r[C.blk] * g.m + r[C.idx]] = { row: i, sendRow: Math.max(0, sendRow), kind: r[C.kind], rebuiltRow: -1 };
        if (r[C.wire] !== "ok") {
          var b = r[C.blk];
          if (touchedAt[ch][b] === undefined || touchedAt[ch][b] > sendRow) touchedAt[ch][b] = Math.max(0, sendRow);
        }
      });
      /* Which source packets of a rebuilt block came from the repairs: those not accepted before the block
         was decided (dropped, refused, or still on their way). */
      ["fwd", "bwd"].forEach(function (ch) {
        var g = S[ch];
        fates[ch].forEach(function (f, blk) {
          if (f === undefined || rows[f][C.fate] !== "rebuilt") return;
          for (var idx = 0; idx < g.k; idx++) {
            var c = cells[ch][blk * g.m + idx];
            if (!c) continue;
            var got = c.row < f && ACCEPTED[rows[c.row][C.rx]];
            if (!got) c.rebuiltRow = f;
          }
        });
      });
      /* Era changes, from the trace's markers, placed before the first forward block sent after them.
         (Era markers come from the first lane, so its rows place them in both lanes alike.) */
      var firstRows = trace.lanes[0].events.rows, C0 = cols(trace.lanes[0], api);
      (trace.markers || []).forEach(function (mk) {
        if (mk.kind !== "key") return;
        for (var i = 0; i < firstRows.length; i++) {
          var r = firstRows[i];
          if (r[C0.t] >= mk.t && r[C0.ch] === "fwd" && r[C0.fate] === null && r[C0.blk] !== null && !TRAY[r[C0.wire]]) {
            eraMarks.push({ blk: r[C0.blk], t: mk.t, label: mk.label });
            break;
          }
        }
      });
      /* the words for the attacker's count are the recorder's: the label of its counter */
      spyLabel = "";
      (lane.counters || []).forEach(function (counter) { if (counter.where && counter.where.spy === "opened") spyLabel = counter.label; });
      setCaption();
    }

    /* The caption (api.info).  The margin names the rows; where the drawing is too narrow for it, the
       caption names them instead. */
    function setCaption() {
      if (!S) return;
      captionMargin = !!(layout && layout.margin > 0);
      if (captionMargin) { api.info(""); return; }
      api.info(view === INSIDE
        ? "Each column is a block, sent left to right: key rows on top, then data, then repair below the gap. The last row is what became of the block."
        : "Each column is a block, sent left to right: data on top, repair below the gap. The last row is what became of the block.");
    }

    /* ---- Drawing.  style is "wire" or "inside": the view on the page, or the inside view under the lens ---- */

    function cornerMark(ctx, x, y, s, colour) {
      var d = Math.max(3, Math.round(s * 0.45));
      ctx.fillStyle = colour;
      ctx.beginPath();
      ctx.moveTo(x - 1, y - 1); ctx.lineTo(x - 1 + d, y - 1); ctx.lineTo(x - 1, y - 1 + d);
      ctx.closePath(); ctx.fill();
    }

    function notYet(c, n) {
      var r = lane.events.rows[c.row];
      return { shape: "slot", token: "line-2", corner: r[C.wire] === "delayed" && c.sendRow < n };
    }

    /* from outside: one grey for every packet; magenta where the attacker dropped, altered, held or read one */
    function wireState(c, n) {
      if (c.row >= n) return notYet(c, n);
      var r = lane.events.rows[c.row], wire = r[C.wire];
      if (wire === "dropped") return { shape: "hollow", token: "attack" };
      if (wire === "altered") return { shape: r[C.rx] === "accepted" ? "ringed" : "crossed", token: "attack" };
      if (C.spy >= 0 && r[C.spy] === "opened") return { shape: "filled", token: "attack" };
      return { shape: "filled", token: "sealed", corner: wire === "delayed" };
    }

    /* inside: what the packet carried, and what the receiver did with it */
    function insideState(c, n, fateRow) {
      if (c.row >= n) return notYet(c, n);
      var rows = lane.events.rows, r = rows[c.row];
      var kindTok = KIND_TOKEN[c.kind] || "k-ctrl";
      var wire = r[C.wire], rx = r[C.rx];
      var corner = wire === "altered" || wire === "delayed";
      if (c.rebuiltRow >= 0 && c.rebuiltRow < n) return { shape: "ringed", token: kindTok, corner: corner || wire === "dropped" };
      if (wire === "dropped") return { shape: "hollow", token: "attack" };
      if (rx !== null && REFUSED[rx]) return { shape: "crossed", token: "bad", corner: corner };
      if (rx === "late" || rx === "late-opened") return { shape: "filled", token: "line", corner: corner, quiet: true };
      var lost = fateRow !== undefined && fateRow < n && rows[fateRow][C.fate] === "lost";
      return { shape: "filled", token: kindTok, corner: corner, faded: lost };
    }

    function outline(ctx, x, y, size, focus) {
      ctx.strokeStyle = api.color(focus ? "focus" : "ink");
      ctx.lineWidth = focus ? 2 : 1.5;
      ctx.strokeRect(x - 2, y - 2, size + 4, size + 4);
    }

    /* box, when given, is the lens's bounding box: columns and cells outside it are skipped */
    function drawGrid(ctx, R, n, style, box) {
      var rows = lane.events.rows, g = S[R.ch], inside = style === INSIDE;
      var attackTint = api.alpha(api.color("attack"), 0.09), lostTint = api.alpha(api.color("bad"), 0.12);
      if (box && (box.y1 < R.y - 2 || box.y0 > R.fateY + R.pitch)) return;
      for (var blk = R.from; blk < R.to; blk++) {
        var x0 = R.x0 + (blk - R.from) * R.pitch, f = fates[R.ch][blk];
        if (box && (x0 + R.pitch < box.x0 || x0 - 2 > box.x1)) continue;
        var colH = R.fateY - R.y - 2;
        var decided = f !== undefined && f < n, fate = decided ? rows[f][C.fate] : null;
        if (fate === "lost") {
          ctx.fillStyle = lostTint; ctx.fillRect(x0 - 1, R.y - 1, R.pitch, colH + 2);
        } else if (inside && touchedAt[R.ch][blk] !== undefined && touchedAt[R.ch][blk] < n) {
          ctx.fillStyle = attackTint; ctx.fillRect(x0 - 1, R.y - 1, R.pitch, colH + 2);
        }
        for (var idx = 0; idx < g.m; idx++) {
          var c = cellAt(R.ch, blk, idx);
          var p = cellXY(R, blk, idx);
          if (box && (p.y + R.pitch < box.y0 || p.y - 2 > box.y1)) continue;
          if (!c) { api.shape(ctx, "slot", p.x, p.y, R.size, R.size, api.color("line-2")); continue; }
          var st = inside ? insideState(c, n, f) : wireState(c, n);
          var colour = api.color(st.token);
          if (st.faded) colour = api.alpha(colour, 0.35);
          if (st.quiet) {
            ctx.fillStyle = api.alpha(api.color("ink-2"), 0.45);
            ctx.beginPath(); ctx.arc(p.x + R.size / 2, p.y + R.size / 2, Math.max(1.2, R.size * 0.18), 0, Math.PI * 2); ctx.fill();
          } else {
            api.shape(ctx, st.shape, p.x, p.y, R.size, R.size, colour,
              st.token === "k-repair" ? { edge: st.faded ? api.alpha(api.color("k-repair-edge"), 0.35) : api.color("k-repair-edge") } : null);
          }
          if (st.corner) cornerMark(ctx, p.x, p.y, R.size, api.color("attack"));
          /* inside, a packet the listening attacker could read keeps its kind and gets a dot (one it could
             not read stays as it is) */
          if (inside && C.spy >= 0 && c.row < n && rows[c.row][C.spy] === "opened") {
            ctx.fillStyle = api.color("attack");
            ctx.beginPath(); ctx.arc(p.x + R.size / 2, p.y + R.size / 2, Math.max(2, R.size * 0.3), 0, Math.PI * 2); ctx.fill();
            ctx.strokeStyle = api.color("surface"); ctx.lineWidth = 1; ctx.stroke();
          }
          var key = R.ch + ":" + blk + ":" + idx;
          if (focusKey === key || hoverKey === key) outline(ctx, p.x, p.y, R.size, focusKey === key);
        }
        /* the block's fate: from outside, delivered or not; inside, also whether it had to be rebuilt */
        if (decided) {
          var mark = fate === "lost" ? "crossed" : fate === "rebuilt" && inside ? "ringed" : "filled";
          api.shape(ctx, mark, x0, R.fateY, R.size, R.size, api.color(fate === "lost" ? "bad" : "good"));
        } else {
          api.shape(ctx, "slot", x0 + R.size * 0.3, R.fateY + R.size * 0.3, R.size * 0.4, R.size * 0.4, api.color("line"));
        }
        if (hoverKey === "fate:" + R.ch + ":" + blk) outline(ctx, x0, R.fateY, R.size, false);
      }
    }

    /* what does not change with the view or under the lens: the era changes, the block numbers, the row names */
    function drawFrame(ctx, R) {
      if (view === INSIDE) {
        eraMarks.forEach(function (e) {
          if (R.ch !== "fwd" || e.blk < R.from || e.blk >= R.to) return;
          var x = R.x0 + (e.blk - R.from) * R.pitch - 1.5;
          ctx.strokeStyle = api.color("k-key"); ctx.lineWidth = 1.5;
          ctx.setLineDash([3, 2]);
          ctx.beginPath(); ctx.moveTo(x, R.y - 4); ctx.lineTo(x, R.fateY + R.pitch); ctx.stroke();
          ctx.setLineDash([]);
        });
      }
      ctx.fillStyle = api.color("ink-2");
      ctx.font = api.font(10, 400, "mono");
      ctx.textBaseline = "top";
      var step = R.pitch >= 12 ? 8 : 12;
      for (var b = R.from; b < R.to; b++) {
        if (b % step !== 0 && b !== R.to - 1 && b !== R.from) continue;
        if (b !== R.from && b % step !== 0 && b - R.from < 3) continue;
        if (b === R.to - 1 && (b - R.from) % step < 3 && b !== R.from) continue;
        ctx.textAlign = "left";
        ctx.fillText(api.fmt(b), R.x0 + (b - R.from) * R.pitch, R.axisY);
      }
      /* the margin names the bands of rows and the row of block marks; from outside the key rows are data
         rows like the others */
      if (!R.x0) return;
      ctx.font = api.font(10.5, 500, "body");
      ctx.textBaseline = "middle"; ctx.textAlign = "right";
      var x = R.x0 - 7;
      function band(from, to, word) {
        if (to <= from) return;
        var top = R.y + from * R.pitch + (from >= R.k ? R.split : 0);
        var bottom = R.y + (to - 1) * R.pitch + (to - 1 >= R.k ? R.split : 0) + R.size;
        ctx.fillText(word, x, (top + bottom) / 2 + 0.5);
      }
      if (view === INSIDE) {
        band(0, R.keys, R.keys > 1 ? "keys" : "key");
        band(R.keys, R.k, "data");
      } else band(0, R.k, "data");
      band(R.k, R.m, "repair");
      ctx.fillText("block", x, R.fateY + R.size / 2 + 0.5);
    }

    /* "External to Enclave  48 blocks of 22 packets, sent left to right" */
    function drawTitle(ctx, R) {
      var g = S[R.ch], name = api.label(trace, "ch", R.ch);
      ctx.textBaseline = "top"; ctx.textAlign = "left";
      ctx.fillStyle = api.color("ink");
      ctx.font = api.font(12, 600, "body");
      ctx.fillText(name, R.x0, R.y + 1);
      var x = R.x0 + ctx.measureText(name).width + 10;
      ctx.font = api.font(12, 400, "body");
      ctx.fillStyle = api.color("ink-2");
      var mark = view === INSIDE && R.ch === "fwd" && eraMarks.length ? eraMarks[0].label : "";
      var markW = mark ? ctx.measureText(mark).width + 26 : 0;
      var words = [api.fmt(g.blocks) + " blocks of " + api.fmt(g.m) + " packets" + (R.ch === "fwd" ? ", sent left to right" : ""),
                   api.fmt(g.blocks) + " blocks of " + api.fmt(g.m) + " packets", api.fmt(g.blocks) + " blocks", ""];
      var text = "";
      for (var i = 0; i < words.length; i++) {
        text = words[i];
        if (x + ctx.measureText(text).width + markW <= R.x0 + R.w) break;
      }
      ctx.fillText(text, x, R.y + 1);
      if (mark) {
        x += ctx.measureText(text).width + (text ? 16 : 4);
        ctx.strokeStyle = api.color("k-key"); ctx.lineWidth = 1.5; ctx.setLineDash([3, 2]);
        ctx.beginPath(); ctx.moveTo(x, R.y + 2); ctx.lineTo(x, R.y + 13); ctx.stroke(); ctx.setLineDash([]);
        ctx.fillText(mark, x + 6, R.y + 1);
      }
    }

    /* "Read by the attacker: 0 of 1,056 packets" */
    function drawSpy(ctx, R, n) {
      var tried = spyTried[n], opened = spyOpened[n];
      if (!spyTried[spyTried.length - 1]) return;          /* nobody listens on this lane */
      ctx.textBaseline = "top"; ctx.textAlign = "left";
      ctx.font = api.font(13, 600, "body");
      ctx.fillStyle = api.color("ink");
      var head = (spyLabel || "Read by the attacker") + ": ", x = R.x0;
      ctx.fillText(head, x, R.y + 1);
      x += ctx.measureText(head).width;
      ctx.font = api.font(13, 700, "body");
      ctx.fillStyle = api.color(opened ? "attack" : "good");
      ctx.fillText(api.fmt(opened), x, R.y + 1);
      x += ctx.measureText(api.fmt(opened)).width;
      ctx.font = api.font(13, 400, "body");
      ctx.fillStyle = api.color("ink-2");
      ctx.fillText(" of the " + api.fmt(tried) + " packets it tried", x, R.y + 1);
    }

    function drawTray(ctx, R, n, style) {
      var rows = lane.events.rows, inside = style === INSIDE;
      var shown = 0, taken = 0;
      for (var i = 0; i < tray.length; i++) if (tray[i] < n) { shown++; if (rows[tray[i]][C.rx] === "accepted") taken++; }
      ctx.textBaseline = "top"; ctx.textAlign = "left";
      if (!tray.length) {
        ctx.font = api.font(13, 400, "body");
        ctx.fillStyle = api.color("ink-2");
        ctx.fillText("Nothing added on this wire.", R.x0, R.y + 1);
      } else {
        ctx.font = api.font(13, 600, "body");
        ctx.fillStyle = api.color("ink");
        var head = "Added by the attacker: " + api.fmt(shown);
        ctx.fillText(head, R.x0, R.y + 1);
        if (shown) {
          var x = R.x0 + ctx.measureText(head).width;
          ctx.font = api.font(13, 400, "body");
          ctx.fillStyle = api.color("ink-2");
          ctx.fillText(" · accepted by the receiver: ", x, R.y + 1);
          x += ctx.measureText(" · accepted by the receiver: ").width;
          ctx.font = api.font(13, 700, "body");
          ctx.fillStyle = api.color(taken ? "attack" : "good");
          ctx.fillText(api.fmt(taken), x, R.y + 1);
        }
      }
      var ty = R.y + TITLE;
      for (var k = 0; k < tray.length; k++) {
        var px = R.x0 + (k % R.per) * R.pitch, py = ty + Math.floor(k / R.per) * R.pitch;
        if (tray[k] >= n) { api.shape(ctx, "slot", px, py, R.size, R.size, api.color("line-2")); continue; }
        var rx = rows[tray[k]][C.rx];
        if (!inside) {
          /* from outside: the attacker's packet, crossed unless the receiver took it */
          api.shape(ctx, rx === "accepted" ? "ringed" : "crossed", px, py, R.size, R.size, api.color("attack"));
        } else {
          if (REFUSED[rx]) api.shape(ctx, "crossed", px, py, R.size, R.size, api.color("bad"));
          else if (rx === "accepted") api.shape(ctx, "filled", px, py, R.size, R.size, api.color("bad"));
          else api.shape(ctx, "crossed", px, py, R.size, R.size, api.color("ink-2"));
          cornerMark(ctx, px, py, R.size, api.color("attack"));
        }
        if (hoverKey === "tray:" + k) outline(ctx, px, py, R.size, false);
      }
    }

    function drawReasons(ctx, R, n) {
      var rows = lane.events.rows, counts = {}, order = [];
      for (var i = 0; i < refusalRows.length && refusalRows[i] < n; i++) {
        var rx = rows[refusalRows[i]][C.rx];
        if (!counts[rx]) { counts[rx] = 0; order.push(rx); }
        counts[rx]++;
      }
      ctx.textBaseline = "top"; ctx.textAlign = "left";
      ctx.fillStyle = api.color("ink");
      ctx.font = api.font(12, 600, "body");
      ctx.fillText("Refused by the receiver, by reason", R.x0, R.y + 1);
      ctx.font = api.font(12, 400, "body");
      ctx.fillStyle = api.color("ink-2");
      var text = order.length ? reasonText(trace, api, counts, order) : (n >= rows.length ? "None." : "None so far.");
      /* wrapped by words into the lines layoutFor reserved under the heading */
      var words = text.split(" "), cur = "", y = R.y + 17, line = 2;
      for (var w = 0; w < words.length; w++) {
        var trial = cur ? cur + " " + words[w] : words[w];
        if (cur && ctx.measureText(trial).width > R.w) {
          if (line >= R.lines) { cur = cur + " ..."; break; }
          ctx.fillText(cur, R.x0, y); y += 16; line++; cur = words[w];
        } else cur = trial;
      }
      ctx.fillText(cur, R.x0, y);
    }

    function paint(ctx, n, style, box) {
      for (var i = 0; i < layout.regions.length; i++) {
        var R = layout.regions[i];
        if (R.type === "title") drawTitle(ctx, R);
        else if (R.type === "grid") { drawGrid(ctx, R, n, style, box); drawFrame(ctx, R); }
        else if (R.type === "spy") drawSpy(ctx, R, n);
        else if (R.type === "tray") drawTray(ctx, R, n, style);
        else if (R.type === "reasons") drawReasons(ctx, R, n);
      }
    }

    function render(t) {
      if (!lane || !layout || !S) return;
      var n = api.upto(lane, t), ctx = grid.ctx;
      grid.clear();
      paint(ctx, n, view);
      /* under the lens, the same picture as the inside view draws it */
      if (view !== INSIDE) api.reveal(grid, function (box) { paint(ctx, n, INSIDE, box); });
    }

    return {
      load: load,
      setView: function (id) { view = id || "wire"; setCaption(); },
      resize: function () {
        layout = layoutFor(grid.width, S, view === INSIDE);
        if (S && (layout.margin > 0) !== captionMargin) setCaption();
      },
      render: render
    };
  }

  /* ---- Legends: only what occurs in the scenario on screen --------------------------------------- */

  function occursIn(trace) {
    if (trace._edgeOccurs) return trace._edgeOccurs;
    var o = { kind: {}, wire: {}, rx: {}, fate: {}, spy: {}, trayRx: {}, taken: false };
    trace.lanes.forEach(function (lane) {
      var f = lane.events.fields, ix = {};
      ["kind", "wire", "rx", "fate", "spy"].forEach(function (k) { ix[k] = f.indexOf(k); });
      lane.events.rows.forEach(function (r) {
        for (var k in ix) if (ix[k] >= 0 && r[ix[k]] !== null) o[k][r[ix[k]]] = 1;
        if (r[ix.fate] !== null) return;
        if (TRAY[r[ix.wire]] && r[ix.rx] !== null) o.trayRx[r[ix.rx]] = 1;
        if ((TRAY[r[ix.wire]] || r[ix.wire] === "altered") && r[ix.rx] === "accepted") o.taken = true;
      });
    });
    trace._edgeOccurs = o;
    return o;
  }

  function hasTray(o) { for (var k in TRAY) if (o.wire[k]) return true; return false; }
  function anyRefused(o) { for (var k in REFUSED) if (o.rx[k]) return true; return false; }
  function list(words) { return words.join(", ").replace(/, ([^,]*)$/, " or $1"); }

  /* the opening view: grey is traffic, magenta is the attacker, the row under the grid is the result */
  function wireLegend(trace) {
    var o = occursIn(trace), items = [{ shape: "filled", token: "sealed", label: "sealed packet" }], marked = [];
    if (o.wire.dropped) items.push({ shape: "hollow", token: "attack", label: "dropped by the attacker" });
    if (o.wire.altered) marked.push("altered");
    if (hasTray(o)) marked.push("added");
    if (marked.length) items.push({ shape: "crossed", token: "attack", label: list(marked) + " by the attacker" });
    if (o.taken) items.push({ shape: "ringed", token: "attack", label: "the attacker's, accepted" });
    if (o.wire.delayed) items.push({ shape: "corner", token: "attack", label: "held back by the attacker" });
    if (o.spy.opened) items.push({ shape: "filled", token: "attack", label: "read by the attacker" });
    if (o.fate.complete || o.fate.rebuilt) items.push({ shape: "filled", token: "good", label: "block delivered" });
    if (o.fate.lost) items.push({ shape: "crossed", token: "bad", label: "block lost" });
    return items;
  }

  /* the X-ray: what a packet carried, what the receiver did with it, what became of its block */
  function insideLegend(trace) {
    var o = occursIn(trace), items = [], touched = [];
    ["data", "key", "fill", "repair"].forEach(function (k) {
      if (o.kind[k]) items.push({ shape: "filled", token: KIND_TOKEN[k], edge: k === "repair" ? "k-repair-edge" : null, field: "kind", id: k });
    });
    if (o.rx.late || o.rx["late-opened"]) items.push({ shape: "dot", token: "ink-2", label: "not needed" });
    if (o.wire.dropped) items.push({ shape: "hollow", token: "attack", label: "dropped" });
    if (o.wire.altered) touched.push("altered");
    if (o.wire.delayed) touched.push("held back");
    if (hasTray(o)) touched.push("added");
    if (touched.length) items.push({ shape: "corner", token: "attack", label: list(touched) });
    if (anyRefused(o)) items.push({ shape: "crossed", token: "bad", label: "refused" });
    if (o.fate.rebuilt) items.push({ shape: "ringed", token: "k-data", label: "rebuilt" });
    if (o.trayRx.duplicate || o.trayRx.late || o.trayRx["late-opened"]) items.push({ shape: "crossed", token: "ink-2", label: "copy discarded" });
    if (o.spy.opened) items.push({ shape: "dot", token: "attack", label: "read by the attacker" });
    if (o.fate.complete) items.push({ shape: "filled", token: "good", label: "block complete" });
    if (o.fate.rebuilt) items.push({ shape: "ringed", token: "good", label: "block rebuilt" });
    if (o.fate.lost) items.push({ shape: "crossed", token: "bad", label: "block lost" });
    return items;
  }

  CDSDemo.start({
    demo: "edge",
    view: "wire",
    lens: INSIDE,
    views: [
      { id: "wire", label: "On the wire",
        note: "The traffic from outside: every packet sealed and alike. Magenta marks what the attacker did; the row under the grid shows whether each block was delivered.",
        legend: wireLegend },
      { id: INSIDE, label: "X-ray",
        note: "What each packet carried, and what the receiver did with it.",
        legend: insideLegend }
    ],
    createLane: createLane,
    commands: ["make -C edge/tests demo-data", "python3 tools/demo_check.py demos/edge"]
  });
})();

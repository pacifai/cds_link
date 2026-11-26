/* edge.js -- the lane view of the edge link demo: the block grid.
 *
 * One lane of a recorded trace (edge/tests/demo_record.c) is drawn as grids of blocks.  Each column is one
 * block, in the order sent; each cell in it is one packet: the data rows on top, the repair rows below a
 * small gap.  The forward channel (External to Enclave) is the large grid, the backward channel a shorter
 * one under it.  Under every column a mark gives the block's fate as the receiver decided it.  Packets that
 * belong to no block of the run (forgeries, copies, packets of an earlier run) go to a tray below.
 *
 * Every figure drawn comes from the trace: block and row counts from the rows, labels from the legend,
 * states from the recorded outcomes.  render(t) is a pure function of t.
 */
(function () {
  "use strict";

  var TRAY = { injected: 1, forged: 1, replayed: 1, "earlier-run": 1 };
  var TOUCHED = { altered: 1, delayed: 1 };
  var REFUSED = { "bad-tag": 1, "no-key": 1, "old-run": 1, untried: 1, "own-run": 1, "wrong-size": 1,
                  "bad-version": 1, "bad-reserved": 1 };
  var ACCEPTED = { accepted: 1, duplicate: 1, "late-opened": 1 };
  var NOT_NEEDED = { late: 1, "late-opened": 1, duplicate: 1 };
  var KIND_TOKEN = { data: "k-data", key: "k-key", fill: "k-fill", repair: "k-repair" };
  var KIND_WORD = { data: "data packet", key: "key row", fill: "filler packet", repair: "repair packet" };
  var KIND_SHORT = { data: "data", key: "key row", fill: "filler", repair: "repair" };
  var CHANNEL_NAME = { fwd: "External to Enclave", bwd: "Enclave to External" };
  var GRID_KEY = "Each column is one block, sent left to right: data packets above the gap, repair packets below " +
                 "(used only to rebuild lost data). The mark under a column is what became of the block.";

  /* ---- What a trace holds, shared by both lanes (so both lanes get the same height) ---------------- */

  function shapeOf(trace, api) {
    if (trace._edgeShape) return trace._edgeShape;
    var s = { fwd: { blocks: 0, m: 0, k: 0 }, bwd: { blocks: 0, m: 0, k: 0 }, tray: 0, refusals: false,
              occurs: { kind: {}, wire: {}, rx: {}, fate: {}, spy: {} } };
    trace.lanes.forEach(function (lane) {
      var C = cols(lane, api), tray = 0;
      lane.events.rows.forEach(function (r) {
        var ch = r[C.ch], o = s.occurs;
        if (r[C.kind] !== null) o.kind[r[C.kind]] = 1;
        if (r[C.wire] !== null) o.wire[r[C.wire]] = 1;
        if (r[C.rx] !== null) o.rx[r[C.rx]] = 1;
        if (r[C.fate] !== null) o.fate[r[C.fate]] = 1;
        if (C.spy >= 0 && r[C.spy] !== null) o.spy[r[C.spy]] = 1;
        if (r[C.rx] !== null && REFUSED[r[C.rx]]) s.refusals = true;
        if (r[C.fate] === null && TRAY[r[C.wire]]) { tray++; return; }
        if (r[C.blk] === null || r[C.blk] < 0) return;
        var g = s[ch];
        g.blocks = Math.max(g.blocks, r[C.blk] + 1);
        if (r[C.idx] !== null) {
          g.m = Math.max(g.m, r[C.idx] + 1);
          if (r[C.kind] !== "repair") g.k = Math.max(g.k, r[C.idx] + 1);
        }
      });
      s.tray = Math.max(s.tray, tray);
    });
    trace._edgeShape = s;
    return s;
  }

  function cols(lane, api) {
    var C = {};
    ["t", "ch", "kind", "blk", "idx", "wire", "rx", "aead", "fate", "held", "rebuilt", "out", "sent", "spy"]
      .forEach(function (f) { C[f] = api.col(lane, f); });
    return C;
  }

  /* ---- Layout: a pure function of the host width and the trace's shape ------------------------------ */

  function layoutFor(w, S) {
    var L = { regions: [], height: 0, size: 8, pitch: 10 };
    if (!S) return L;
    var maxBlocks = Math.max(S.fwd.blocks, 1);
    var bands = 1, pitch = 0;
    for (bands = 1; bands <= 4; bands++) {
      pitch = Math.floor(w / Math.ceil(maxBlocks / bands));
      if (pitch >= 9) break;
    }
    pitch = Math.max(7, Math.min(16, pitch));
    var size = pitch - (pitch >= 10 ? 2 : 1);
    L.size = size; L.pitch = pitch;
    var y = 0, TITLE = 18, AXIS = 13, SPLIT = Math.max(3, Math.round(pitch / 2));
    /* how to read the grid, wrapped to the width (about 6.3 px a character at 12 px) */
    var keyLines = Math.max(1, Math.ceil(GRID_KEY.length * 6.3 / Math.max(w, 1)));
    L.regions.push({ type: "key", y: y, lines: keyLines });
    y += keyLines * 16 + 8;
    ["fwd", "bwd"].forEach(function (ch) {
      var g = S[ch];
      if (!g.blocks) return;
      L.regions.push({ type: "title", ch: ch, y: y });
      y += TITLE;
      var chBands = 1;
      while (chBands < bands && Math.floor(w / Math.ceil(g.blocks / chBands)) < Math.min(9, pitch)) chBands++;
      var per = Math.ceil(g.blocks / chBands);
      var p = ch === "fwd" ? pitch : Math.max(7, Math.min(pitch, Math.floor(w / per)));
      var sz = p - (p >= 10 ? 2 : 1);
      for (var b = 0; b < chBands; b++) {
        var from = b * per, to = Math.min(g.blocks, from + per);
        if (from >= to) break;
        var gridH = g.m * p + (g.m > g.k ? SPLIT : 0);
        L.regions.push({ type: "grid", ch: ch, y: y, from: from, to: to, pitch: p, size: sz, split: SPLIT,
                         m: g.m, k: g.k, fateY: y + gridH + 2, axisY: y + gridH + p + 4 });
        y += gridH + p + 4 + AXIS + 6;
      }
      y += 4;
    });
    if (S.tray > 0) {
      var tp = Math.max(7, Math.min(pitch, 10)), per = Math.max(1, Math.floor(w / tp));
      L.regions.push({ type: "tray", y: y, pitch: tp, size: tp - 1, per: per, rows: Math.ceil(S.tray / per) });
      y += TITLE + Math.ceil(S.tray / per) * tp + 6;
    }
    if (S.refusals) {
      L.regions.push({ type: "reasons", y: y });
      y += 52;
    }
    L.height = Math.max(40, y);
    return L;
  }

  /* ---- The lane view ------------------------------------------------------------------------------ */

  function createLane(host, api) {
    var trace = null, lane = null, view = "inside", S = null, C = null, layout = null;
    var cells = { fwd: [], bwd: [] };   /* cells[ch][blk * m + idx] = { row, kind, ... } */
    var fates = { fwd: [], bwd: [] };   /* fates[ch][blk] = row index */
    var touchedAt = { fwd: [], bwd: [] };
    var tray = [];                      /* row indexes, in arrival order */
    var refusalRows = [];               /* row indexes of refused forward packets */
    var eraMarks = [];                  /* { blk, t, label } */
    var focusKey = null;
    var captions = { inside: "", wire: "" };

    /* the caption goes to the lane head's "i" (api.info), so the paper holds only the drawing */
    var grid = api.canvas(host, { height: function (w) { layout = layoutFor(w, S); return layout.height; } });

    function cellAt(ch, blk, idx) {
      var g = S[ch];
      return cells[ch][blk * g.m + idx] || null;
    }

    function cellXY(region, blk, idx) {
      var col = blk - region.from;
      var x = col * region.pitch;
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

    /* ---- Words for the tooltip ---- */

    function rxWords(code) {
      return code === null ? "nothing arrived" : api.label(trace, "rx", code);
    }

    function describeCell(ch, blk, idx, n) {
      var c = cellAt(ch, blk, idx), rows = lane.events.rows;
      var head = CHANNEL_NAME[ch] + ", block " + api.fmt(blk) + ", packet " + api.fmt(idx + 1) + " of " + api.fmt(S[ch].m);
      if (!c) return head + "\nNo packet recorded here.";
      var r = rows[c.row];
      if (view === "wire") {
        if (c.sendRow >= n && c.row >= n) return head + "\nNot sent yet.";
        var w = head + "\nOn the wire: one sealed packet of " + api.fmt(r[C.size] || 0) + " bytes";
        if (r[C.wire] === "dropped") w += "\nDropped by the adversary.";
        return w;
      }
      var lines = [head + ": " + (KIND_WORD[r[C.kind]] || r[C.kind])];
      if (c.row >= n) {
        lines.push(r[C.wire] === "delayed" && r[C.sent] !== null && api.t >= r[C.sent]
          ? "Sent at " + api.time(r[C.sent]) + ", held back by the adversary." : "Not sent yet.");
        return lines.join("\n");
      }
      if (r[C.wire] === "delayed") lines.push("Sent at " + api.time(r[C.sent]) + ", arrived at " + api.time(r[C.t]) + ".");
      else lines.push("Sent at " + api.time(r[C.t]) + ".");
      if (r[C.wire] !== "ok") lines.push("Wire: " + api.label(trace, "wire", r[C.wire]) + ".");
      lines.push("Receiver: " + rxWords(r[C.rx]) + ".");
      if (C.spy >= 0 && r[C.spy] !== null) lines.push("Attacker: " + api.label(trace, "spy", r[C.spy]) + ".");
      if (c.rebuiltRow >= 0 && c.rebuiltRow < n) lines.push("Its contents were rebuilt from the block's repair packets.");
      var f = fates[ch][blk];
      if (f !== undefined && f < n) lines.push(describeFate(ch, blk, f));
      return lines.join("\n");
    }

    function describeFate(ch, blk, f) {
      var r = lane.events.rows[f], fate = r[C.fate];
      var s = "Block " + api.fmt(blk) + ": " + api.label(trace, "fate", fate);
      if (fate === "rebuilt") s += " (" + api.fmt(r[C.rebuilt]) + " of its first " + api.fmt(S[ch].k) + " packets rebuilt)";
      if (fate === "lost") s += " (" + api.fmt(r[C.held]) + " of " + api.fmt(S[ch].m) + " packets arrived)";
      if (r[C.out] !== null) s += ", " + api.fmt(r[C.out]) + " bytes delivered from it";
      return s + " at " + api.time(r[C.t]) + ".";
    }

    function describeTray(i, n) {
      var r = lane.events.rows[tray[i]];
      if (tray[i] >= n) return "Not yet.";
      if (view === "wire") return "A packet of " + api.fmt(r[C.size] || 0) + " bytes at " + api.time(r[C.t]) + ", like any other on the wire.";
      var s = "Extra packet " + api.fmt(i + 1) + ": " + api.label(trace, "wire", r[C.wire]);
      if (r[C.blk] !== null) s += " (a copy of block " + api.fmt(r[C.blk]) + ", packet " + api.fmt(r[C.idx] + 1) + ")";
      s += ", at " + api.time(r[C.t]) + ".\nReceiver: " + rxWords(r[C.rx]) + ".";
      s += r[C.aead] > 0 ? "\nIt cost the receiver one decryption check." : "\nIt cost the receiver no decryption.";
      return s;
    }

    /* ---- Hover and keyboard route ---- */

    api.hover(grid, {
      label: "Block grid of this lane. Arrow keys move between packets; up and down move by one block.",
      empty: "Nothing sent yet.",
      hit: function (x, y) {
        if (!layout || !lane) return null;
        var n = api.upto(lane, api.t);
        for (var i = 0; i < layout.regions.length; i++) {
          var R = layout.regions[i];
          if (R.type === "grid") {
            var blk = R.from + Math.floor(x / R.pitch);
            if (blk >= R.to || x < 0) continue;
            if (y >= R.fateY && y < R.fateY + R.pitch) {
              var f = fates[R.ch][blk];
              if (view === "wire") return { text: "An observer cannot see what became of a block.", x: x, y: R.fateY };
              return { text: f !== undefined && f < n ? describeFate(R.ch, blk, f) : "Block " + api.fmt(blk) + ": not decided yet.",
                       x: (blk - R.from) * R.pitch + R.size / 2, y: R.fateY };
            }
            if (y < R.y || y >= R.fateY) continue;
            var yy = y - R.y, idx = Math.floor(yy / R.pitch);
            if (idx >= R.k) idx = Math.floor((yy - R.split) / R.pitch);
            if (idx < 0 || idx >= R.m) continue;
            var p = cellXY(R, blk, idx);
            return { text: describeCell(R.ch, blk, idx, n), x: p.x + R.size / 2, y: p.y };
          }
          if (R.type === "tray") {
            var ty = R.y + 18;
            if (y < ty || y >= ty + R.rows * R.pitch) continue;
            var k = Math.floor((y - ty) / R.pitch) * R.per + Math.floor(x / R.pitch);
            if (k >= 0 && k < tray.length) return { text: describeTray(k, n), x: (k % R.per) * R.pitch + R.size / 2, y: ty + Math.floor(k / R.per) * R.pitch };
          }
        }
        return null;
      },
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
            list.push({ x: p.x + R.size / 2, y: p.y, text: describeCell("fwd", blk, idx, n), key: "fwd:" + blk + ":" + idx });
          }
        }
        return list;
      },
      row: function () { return S ? S.fwd.m : 1; },
      focusItem: function (item) { focusKey = item ? item.key : null; api.redraw(); }
    });

    /* ---- Loading ---- */

    function load(newTrace, newLane) {
      trace = newTrace; lane = newLane; focusKey = null;
      S = shapeOf(trace, api);
      C = cols(lane, api);
      C.size = api.col(lane, "size");
      cells = { fwd: [], bwd: [] }; fates = { fwd: [], bwd: [] }; touchedAt = { fwd: [], bwd: [] };
      tray = []; refusalRows = []; eraMarks = [];
      var rows = lane.events.rows;
      rows.forEach(function (r, i) {
        var ch = r[C.ch];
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
      /* Era changes, from the trace's markers, placed before the first forward block sent after them. */
      /* (era markers come from the first lane, so its rows place them in both lanes alike) */
      var firstRows = trace.lanes[0].events.rows, C0 = cols(trace.lanes[0], api);
      (trace.markers || []).forEach(function (mk) {
        if (mk.kind !== "key") return;
        for (var i = 0; i < firstRows.length; i++) {
          var r = firstRows[i], C = C0;
          if (r[C.t] >= mk.t && r[C.ch] === "fwd" && r[C.fate] === null && r[C.blk] !== null && !TRAY[r[C.wire]]) {
            eraMarks.push({ blk: r[C.blk], t: mk.t, label: mk.label });
            break;
          }
        }
      });
      var g = S.fwd, keyRows = 0;
      cells.fwd.forEach(function (c, i) { if (c && c.kind === "key") keyRows = Math.max(keyRows, i % g.m + 1); });
      captions.inside = "Each column is one block of " + api.fmt(g.m) + " packets, in the order sent: " +
        (keyRows ? api.fmt(keyRows) + (keyRows === 1 ? " key row and " : " key rows and ") + api.fmt(g.k - keyRows) : api.fmt(g.k)) +
        " data rows on top, " + api.fmt(g.m - g.k) + " repair packets below. The mark under a column is what the receiver made of the block. Point at a packet, or focus the grid and use the arrow keys.";
      captions.wire = "The same packets as an observer on the wire sees them: each column is " + api.fmt(g.m) +
        " packets in a row, every one sealed, of one size, at the fixed rate. What they carry and what the receiver made of them cannot be seen.";
      api.info(captions[view] || captions.inside);
    }

    /* ---- Drawing ---- */

    function cornerMark(ctx, x, y, s, colour) {
      var d = Math.max(3, Math.round(s * 0.45));
      ctx.fillStyle = colour;
      ctx.beginPath();
      ctx.moveTo(x - 1, y - 1); ctx.lineTo(x - 1 + d, y - 1); ctx.lineTo(x - 1, y - 1 + d);
      ctx.closePath(); ctx.fill();
    }

    function cellState(c, n, fateRow) {
      var rows = lane.events.rows, r = rows[c.row];
      var kindTok = KIND_TOKEN[c.kind] || "k-ctrl";
      if (c.row >= n) {
        return { shape: "slot", token: "line-2", corner: r[C.wire] === "delayed" && c.sendRow < n };
      }
      var wire = r[C.wire], rx = r[C.rx];
      if (view === "wire") {
        return { shape: wire === "dropped" ? "hollow" : "filled", token: wire === "dropped" ? "attack" : "ink-2" };
      }
      var corner = !!TOUCHED[wire];
      if (c.rebuiltRow >= 0 && c.rebuiltRow < n) return { shape: "ringed", token: kindTok, corner: corner || wire === "dropped", ring: true };
      if (wire === "dropped") return { shape: "hollow", token: "attack" };
      if (rx !== null && REFUSED[rx]) return { shape: "crossed", token: "bad", corner: corner };
      if (rx === "late" || rx === "late-opened") return { shape: "filled", token: "line", corner: corner, quiet: true };
      var lost = fateRow !== undefined && fateRow < n && rows[fateRow][C.fate] === "lost";
      return { shape: "filled", token: kindTok, corner: corner, faded: lost };
    }

    function drawGrid(ctx, R, n) {
      var rows = lane.events.rows, g = S[R.ch];
      var attackTint = api.alpha(api.color("attack"), 0.09), lostTint = api.alpha(api.color("bad"), 0.12);
      for (var blk = R.from; blk < R.to; blk++) {
        var x0 = (blk - R.from) * R.pitch, f = fates[R.ch][blk];
        var colH = R.fateY - R.y - 2;
        if (view === "inside" && f !== undefined && f < n && rows[f][C.fate] === "lost") {
          ctx.fillStyle = lostTint; ctx.fillRect(x0 - 1, R.y - 1, R.pitch, colH + 2);
        } else if (touchedAt[R.ch][blk] !== undefined && touchedAt[R.ch][blk] < n) {
          ctx.fillStyle = attackTint; ctx.fillRect(x0 - 1, R.y - 1, R.pitch, colH + 2);
        }
        for (var idx = 0; idx < g.m; idx++) {
          var c = cellAt(R.ch, blk, idx);
          var p = cellXY(R, blk, idx);
          if (!c) { api.shape(ctx, "slot", p.x, p.y, R.size, R.size, api.color("line-2")); continue; }
          var st = cellState(c, n, f);
          var colour = api.color(st.token);
          if (st.faded) colour = api.alpha(colour, 0.35);
          if (st.quiet) {
            ctx.fillStyle = api.alpha(api.color("ink-2"), 0.45);
            ctx.beginPath(); ctx.arc(p.x + R.size / 2, p.y + R.size / 2, Math.max(1.2, R.size * 0.18), 0, Math.PI * 2); ctx.fill();
          } else {
            api.shape(ctx, st.shape, p.x, p.y, R.size, R.size, colour,
              st.token === "k-repair" ? { edge: st.faded ? api.alpha(api.color("k-repair-edge"), 0.35) : api.color("k-repair-edge") } : null);
          }
          if (st.corner && view === "inside") cornerMark(ctx, p.x, p.y, R.size, api.color("attack"));
          if (C.spy >= 0 && c.row < n) {
            var sp = rows[c.row][C.spy];
            if (sp === "opened") {
              ctx.fillStyle = api.color("attack");
              ctx.beginPath(); ctx.arc(p.x + R.size / 2, p.y + R.size / 2, Math.max(2, R.size * 0.3), 0, Math.PI * 2); ctx.fill();
              ctx.strokeStyle = api.color("surface"); ctx.lineWidth = 1; ctx.stroke();
            } else if (sp === "failed") {
              ctx.fillStyle = api.color("surface");
              ctx.fillRect(p.x + R.size * 0.2 - 0.5, p.y + R.size / 2 - 1.5, R.size * 0.6 + 1, 3);
              ctx.fillStyle = api.color("attack");
              ctx.fillRect(p.x + R.size * 0.2, p.y + R.size / 2 - 0.75, R.size * 0.6, 1.5);
            }
          }
          if (focusKey === R.ch + ":" + blk + ":" + idx) {
            ctx.strokeStyle = api.color("focus"); ctx.lineWidth = 2;
            ctx.strokeRect(p.x - 2, p.y - 2, R.size + 4, R.size + 4);
          }
        }
        /* the block's fate */
        var fx = x0, fy = R.fateY;
        if (view === "inside" && f !== undefined && f < n) {
          var fate = rows[f][C.fate];
          var shape = fate === "complete" ? "filled" : fate === "rebuilt" ? "ringed" : "crossed";
          api.shape(ctx, shape, fx, fy, R.size, R.size, api.color(fate === "lost" ? "bad" : "good"));
        } else {
          api.shape(ctx, "slot", fx + R.size * 0.3, fy + R.size * 0.3, R.size * 0.4, R.size * 0.4, api.color("line"));
        }
      }
      /* era changes */
      eraMarks.forEach(function (e) {
        if (R.ch !== "fwd" || e.blk < R.from || e.blk >= R.to) return;
        var x = (e.blk - R.from) * R.pitch - 1.5;
        ctx.strokeStyle = api.color("k-key"); ctx.lineWidth = 1.5;
        ctx.setLineDash([3, 2]);
        ctx.beginPath(); ctx.moveTo(x, R.y - 4); ctx.lineTo(x, R.fateY + R.pitch); ctx.stroke();
        ctx.setLineDash([]);
      });
      /* block numbers */
      ctx.fillStyle = api.color("ink-2");
      ctx.font = api.font(10, 400, "mono");
      ctx.textBaseline = "top";
      var step = R.pitch >= 12 ? 8 : 12;
      for (var b = R.from; b < R.to; b++) {
        if (b % step !== 0 && b !== R.to - 1 && b !== R.from) continue;
        if (b !== R.from && b % step !== 0 && b - R.from < 3) continue;
        if (b === R.to - 1 && (b - R.from) % step < 3 && b !== R.from) continue;
        ctx.textAlign = "left";
        ctx.fillText(api.fmt(b), (b - R.from) * R.pitch, R.axisY);
      }
    }

    function drawTitle(ctx, R, n) {
      ctx.fillStyle = api.color("ink");
      ctx.font = api.font(12, 600, "body");
      ctx.textBaseline = "top"; ctx.textAlign = "left";
      var g = S[R.ch];
      var text = CHANNEL_NAME[R.ch] + " (" + api.fmt(g.blocks) + " blocks)";
      ctx.fillText(text, 0, R.y + 1);
      if (R.ch === "fwd" && eraMarks.length) {
        var w = ctx.measureText(text).width + 14;
        ctx.strokeStyle = api.color("k-key"); ctx.lineWidth = 1.5; ctx.setLineDash([3, 2]);
        ctx.beginPath(); ctx.moveTo(w, R.y + 2); ctx.lineTo(w, R.y + 13); ctx.stroke(); ctx.setLineDash([]);
        ctx.fillStyle = api.color("ink-2"); ctx.font = api.font(11, 400, "body");
        ctx.fillText(eraMarks[0].label, w + 6, R.y + 2);
      }
    }

    /* the reading key above the grids, wrapped by words; layoutFor reserved R.lines lines for it */
    function drawKey(ctx, R) {
      ctx.fillStyle = api.color("ink-2");
      ctx.font = api.font(12, 400, "body");
      ctx.textBaseline = "top"; ctx.textAlign = "left";
      var words = GRID_KEY.split(" "), cur = "", y = R.y, line = 1;
      for (var i = 0; i < words.length; i++) {
        var trial = cur ? cur + " " + words[i] : words[i];
        if (cur && ctx.measureText(trial).width > grid.width && line < R.lines) {
          ctx.fillText(cur, 0, y); y += 16; line++; cur = words[i];
        } else cur = trial;
      }
      ctx.fillText(cur, 0, y);
    }

    function drawTray(ctx, R, n) {
      var rows = lane.events.rows;
      var shown = 0;
      for (var i = 0; i < tray.length; i++) if (tray[i] < n) shown++;
      ctx.fillStyle = api.color("ink");
      ctx.font = api.font(12, 600, "body");
      ctx.textBaseline = "top"; ctx.textAlign = "left";
      var head = tray.length ? "Extra packets from the adversary: " + api.fmt(shown)
                             : "No extra packets on this wire.";
      ctx.fillText(head, 0, R.y + 1);
      var ty = R.y + 18;
      for (var k = 0; k < tray.length; k++) {
        var x = (k % R.per) * R.pitch, y = ty + Math.floor(k / R.per) * R.pitch;
        if (tray[k] >= n) { api.shape(ctx, "slot", x, y, R.size, R.size, api.color("line-2")); continue; }
        var r = rows[tray[k]];
        if (view === "wire") { api.shape(ctx, "filled", x, y, R.size, R.size, api.color("ink-2")); continue; }
        if (REFUSED[r[C.rx]]) api.shape(ctx, "crossed", x, y, R.size, R.size, api.color("bad"));
        else if (ACCEPTED[r[C.rx]] && r[C.rx] === "accepted") api.shape(ctx, "filled", x, y, R.size, R.size, api.color("bad"));
        else api.shape(ctx, "crossed", x, y, R.size, R.size, api.color("ink-2"));
        cornerMark(ctx, x, y, R.size, api.color("attack"));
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
      var head = "Refused by the receiver, by reason: ";
      ctx.fillText(head, 0, R.y);
      ctx.font = api.font(12, 400, "body");
      ctx.fillStyle = api.color("ink-2");
      var parts = order.map(function (rx) { return api.fmt(counts[rx]) + " " + api.label(trace, "rx", rx).replace(/^refused( unopened| before decryption)?: /, ""); });
      var text = parts.length ? parts.join("; ") : (n >= rows.length ? "none" : "none so far");
      var max = grid.width;
      /* wrap over two lines after the heading */
      ctx.font = api.font(12, 600, "body");
      var hw = ctx.measureText(head).width;
      ctx.font = api.font(12, 400, "body");
      var words = text.split(" "), cur = "", y = R.y, startX = hw;
      for (var w = 0; w < words.length; w++) {
        var trial = cur ? cur + " " + words[w] : words[w];
        if (!cur && startX > 0 && startX + ctx.measureText(trial).width > max) { y += 16; startX = 0; }
        if (startX + ctx.measureText(trial).width > max && cur) {
          ctx.fillText(cur, startX, y); y += 16; startX = 0; cur = words[w];
          if (y > R.y + 32) { cur = cur + " ..."; break; }
        } else cur = trial;
      }
      ctx.fillText(cur, startX, y);
    }

    function render(t) {
      if (!lane || !layout || !S) return;
      var n = api.upto(lane, t);
      var ctx = grid.ctx;
      grid.clear();
      for (var i = 0; i < layout.regions.length; i++) {
        var R = layout.regions[i];
        if (R.type === "key") drawKey(ctx, R);
        else if (R.type === "title") drawTitle(ctx, R, n);
        else if (R.type === "grid") drawGrid(ctx, R, n);
        else if (R.type === "tray") drawTray(ctx, R, n);
        else if (R.type === "reasons") drawReasons(ctx, R, n);
      }
    }

    return {
      load: load,
      setView: function (id) { view = id || "inside"; if (captions[view]) api.info(captions[view]); },
      resize: function () { layout = layoutFor(grid.width, S); },
      render: render
    };
  }

  /* ---- Legends: only what occurs in the scenario on screen --------------------------------------- */

  function insideLegend(trace) {
    var o = occursIn(trace), items = [];
    ["data", "key", "fill", "repair"].forEach(function (k) {
      if (o.kind[k]) items.push({ shape: "filled", token: KIND_TOKEN[k], edge: k === "repair" ? "k-repair-edge" : null, label: KIND_SHORT[k] });
    });
    if (o.rx.late || o.rx["late-opened"]) items.push({ shape: "dot", token: "ink-2", label: "not needed" });
    if (o.wire.dropped) items.push({ shape: "hollow", token: "attack", label: "dropped" });
    if (o.wire.altered || o.wire.delayed || hasTray(o)) items.push({ shape: "diamond", token: "attack", label: touchedWords(o) });
    if (anyRefused(o)) items.push({ shape: "crossed", token: "bad", label: "refused" });
    if (o.fate.rebuilt) items.push({ shape: "ringed", token: "k-data", label: "rebuilt" });
    if (o.trayRx.duplicate || o.trayRx.late || o.trayRx["late-opened"]) items.push({ shape: "crossed", token: "ink-2", label: "copy discarded" });
    if (o.fate.complete) items.push({ shape: "filled", token: "good", label: "block complete" });
    if (o.fate.rebuilt) items.push({ shape: "ringed", token: "good", label: "block rebuilt" });
    if (o.fate.lost) items.push({ shape: "crossed", token: "bad", label: "block lost" });
    if (o.spy.opened) items.push({ shape: "dot", token: "attack", field: "spy", id: "opened" });
    if (o.spy.failed) items.push({ shape: "line", token: "attack", field: "spy", id: "failed" });
    items.push({ shape: "slot", token: "line-2", label: "not yet" });
    return items;
  }

  function wireLegend(trace) {
    var o = occursIn(trace), items = [{ shape: "filled", token: "ink-2", label: "encrypted packet" }];
    if (o.wire.dropped) items.push({ shape: "hollow", token: "attack", label: "dropped" });
    if (o.spy.opened) items.push({ shape: "dot", token: "attack", field: "spy", id: "opened" });
    if (o.spy.failed) items.push({ shape: "line", token: "attack", field: "spy", id: "failed" });
    items.push({ shape: "slot", token: "line-2", label: "not yet" });
    return items;
  }

  function occursIn(trace) {
    if (trace._edgeOccurs) return trace._edgeOccurs;
    var o = { kind: {}, wire: {}, rx: {}, fate: {}, spy: {}, trayRx: {} };
    trace.lanes.forEach(function (lane) {
      var f = lane.events.fields, ix = {};
      ["kind", "wire", "rx", "fate", "spy"].forEach(function (k) { ix[k] = f.indexOf(k); });
      lane.events.rows.forEach(function (r) {
        for (var k in ix) if (ix[k] >= 0 && r[ix[k]] !== null) o[k][r[ix[k]]] = 1;
        if (r[ix.fate] === null && TRAY[r[ix.wire]] && r[ix.rx] !== null) o.trayRx[r[ix.rx]] = 1;
      });
    });
    trace._edgeOccurs = o;
    return o;
  }

  function hasTray(o) { for (var k in TRAY) if (o.wire[k]) return true; return false; }
  function anyRefused(o) { for (var k in REFUSED) if (o.rx[k]) return true; return false; }
  function touchedWords(o) {
    var w = [];
    if (o.wire.altered) w.push("altered");
    if (o.wire.delayed) w.push("delayed");
    if (hasTray(o)) w.push("added");
        return w.join(", ").replace(/, ([^,]*)$/, " or $1");
  }

  CDSDemo.start({
    demo: "edge",
    views: [
      { id: "inside", label: "Inside view",
        note: "What each packet carried, and what the receiver did with it. Magenta marks the attacker's work.",
        legend: insideLegend },
      { id: "wire", label: "Wire view",
        note: "What an eavesdropper sees: identical packets at a fixed rate.",
        legend: wireLegend }
    ],
    createLane: createLane,
    commands: ["make -C edge/tests demo-data", "python3 tools/demo_check.py demos/edge"]
  });
})();

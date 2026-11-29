/* fixture.js -- the lane view of the kit's fixture page, and the worked example in demos/shared/KIT.md.
 *
 * It draws one lane of a SYNTHETIC trace: a grid with one row per block (the forward channel's packets in
 * order), and under it a step chart of the lane's "budget" series with the "cap" series as its limit.
 * Every number it draws comes from the trace: positions from the rows, the limit from a series.
 *
 * Two views, as on the demo pages: "wire", the opening view (every packet one grey, a missing one in the
 * attacker's colour), and "inside" (what each packet carried and what the receiver did with it).  In the
 * wire view the pointer carries a lens, and api.reveal draws the inside view under it.
 */
(function () {
  "use strict";

  var INSIDE = "inside";
  var GRID_MAX_HEIGHT = 300;   /* CSS pixels: the grid shrinks its cells to fit */
  var CHART_HEIGHT = 120;
  var SIZES = [12, 10, 8, 7, 6, 5, 4];

  function sentence(text) { return text.charAt(0).toUpperCase() + text.slice(1) + "."; }

  function createLane(host, api) {
    var trace = null, lane = null, view = "wire";
    var cells = [];            /* one per forward-channel row: { row, blk, idx } */
    var blocks = 0, width = 0; /* blocks in the trace; packets per block (from the rows) */
    var layout = null;
    var focused = -1;

    var grid = api.canvas(host, { height: function (w) { layout = place(w); return layout.height; } });
    var chartBox = api.el("div", { style: "margin-top:12px" });
    host.appendChild(chartBox);
    var chart = api.canvas(chartBox, { height: CHART_HEIGHT });

    /* which cell size fits the blocks into the width without passing GRID_MAX_HEIGHT */
    function place(w) {
      var choice = null;
      for (var i = 0; i < SIZES.length; i++) {
        var size = SIZES[i], pitch = size + (size >= 8 ? 2 : 1);
        var split = Math.round(pitch / 2);                   /* a small gap before the repair packets */
        var blockW = width * pitch + split;
        var colGap = pitch * 2;
        var cols = Math.max(1, Math.floor((w + colGap) / (blockW + colGap)));
        var rows = Math.ceil(blocks / cols);
        choice = { size: size, pitch: pitch, split: split, blockW: blockW, colGap: colGap, cols: cols, rows: rows,
                   height: Math.max(pitch, rows * pitch) };
        if (choice.height <= GRID_MAX_HEIGHT) break;
      }
      return choice || { size: 8, pitch: 10, split: 5, blockW: 0, colGap: 20, cols: 1, rows: 0, height: 10 };
    }

    function cellXY(cell) {
      var col = Math.floor(cell.blk / layout.rows), row = cell.blk % layout.rows;
      var x = col * (layout.blockW + layout.colGap) + cell.idx * layout.pitch + (cell.repair ? layout.split : 0);
      return { x: x, y: row * layout.pitch };
    }

    /* a tooltip: what the mark is (the engine sets the first line in bold), then a short line for each
       thing that happened to it */
    function describe(cell, n) {
      var r = lane.events.rows[cell.row];
      var lines = [sentence(api.label(trace, "kind", r[cols.kind])).slice(0, -1) + " · block " + api.fmt(cell.blk) + ", packet " + api.fmt(cell.idx)];
      if (cell.row >= n) return lines[0] + "\nNot sent yet.";
      if (r[cols.wire] !== "ok") lines.push(sentence(api.label(trace, "wire", r[cols.wire])));
      lines.push(r[cols.rx] === null ? "Nothing arrived." : sentence(api.label(trace, "rx", r[cols.rx])));
      return lines.join("\n");
    }

    var cols = {};

    api.hover(grid, {
      label: "Block grid. Arrow keys move between packets; up and down move by one block.",
      hit: function (x, y) {
        if (!layout) return null;
        for (var i = 0; i < cells.length; i++) {
          var p = cellXY(cells[i]);
          if (x >= p.x && x < p.x + layout.pitch && y >= p.y && y < p.y + layout.pitch) {
            return { text: describe(cells[i], api.upto(lane, api.t)), x: p.x + layout.size / 2, y: p.y };
          }
        }
        return null;
      },
      items: function () {
        var n = api.upto(lane, api.t), list = [];
        for (var i = 0; i < cells.length && cells[i].row < n; i++) {
          var p = cellXY(cells[i]);
          list.push({ x: p.x + layout.size / 2, y: p.y, dy: layout.size / 2, text: describe(cells[i], n), index: i });
        }
        return list;
      },
      row: function () { return width; },   /* up and down move by one block */
      empty: "Nothing sent yet.",
      focusItem: function (item) { focused = item ? item.index : -1; api.redraw(); }
    });

    /* style is the view on the page or, under the lens, the inside view */
    function state(r, sent, style) {
      if (!sent) return { shape: "slot", token: "line-2" };
      if (style !== INSIDE) {
        /* from outside every packet is one grey: only what the attacker did to it stands out */
        if (r[cols.wire] === "dropped") return { shape: "hollow", token: "attack" };
        return r[cols.wire] === "ok" ? { shape: "filled", token: "sealed" } : { shape: "crossed", token: "attack" };
      }
      var kindToken = { data: "k-data", repair: "k-repair", fill: "k-fill" }[r[cols.kind]] || "k-ctrl";
      if (r[cols.rx] === "refused") return { shape: "crossed", token: "bad" };
      if (r[cols.rx] === "rebuilt") return { shape: "ringed", token: kindToken };
      if (r[cols.wire] === "dropped") return { shape: "hollow", token: "attack" };
      return { shape: "filled", token: kindToken };
    }

    return {
      load: function (newTrace, newLane) {
        trace = newTrace; lane = newLane; focused = -1;
        ["ch", "kind", "blk", "idx", "wire", "rx"].forEach(function (f) { cols[f] = api.col(lane, f); });
        cells = []; blocks = 0; width = 0;
        lane.events.rows.forEach(function (r, i) {
          if (r[cols.ch] !== "fwd") return;
          cells.push({ row: i, blk: r[cols.blk], idx: r[cols.idx], repair: r[cols.kind] === "repair" });
          blocks = Math.max(blocks, r[cols.blk] + 1);
          width = Math.max(width, r[cols.idx] + 1);
        });
        api.info("Forward channel, one row per block, in the order sent.");
        var series = lane.series || [];
        chartBox.hidden = !series.length;
      },
      setView: function (id) { view = id; },
      resize: function () { layout = place(grid.width); },
      render: function (t) {
        if (!lane || !layout) return;
        var n = api.upto(lane, t);
        var ctx = grid.ctx;
        grid.clear();
        var rows = lane.events.rows;
        function paint(style, box) {
          for (var i = 0; i < cells.length; i++) {
            var cell = cells[i], p = cellXY(cell);
            if (box && (p.x + layout.pitch < box.x0 || p.x > box.x1 || p.y + layout.pitch < box.y0 || p.y > box.y1)) continue;
            var st = state(rows[cell.row], cell.row < n, style);
            api.shape(ctx, st.shape, p.x, p.y, layout.size, layout.size, api.color(st.token),
              st.token === "k-repair" ? { edge: api.color("k-repair-edge") } : null);
          }
        }
        paint(view);
        /* under the lens (the engine clips to it and wipes the paper), the same cells as the inside view */
        if (view !== INSIDE) api.reveal(grid, function (box) { paint(INSIDE, box); });
        if (focused >= 0 && focused < cells.length) {
          var f = cellXY(cells[focused]);
          ctx.strokeStyle = api.color("focus");
          ctx.lineWidth = 2;
          ctx.strokeRect(f.x - 2, f.y - 2, layout.size + 4, layout.size + 4);
        }
        var series = lane.series || [];
        if (series.length) {
          var budget = series[0], cap = series[1];
          chart.clear();
          var limit = cap ? api.valueAt(cap, t) : null;
          api.stepChart(chart, budget.points, t, {
            label: budget.label, unit: budget.unit, token: "k-data",
            limit: limit === null ? undefined : limit,
            limitLabel: cap && limit !== null ? cap.label + " " + api.fmt(limit) : undefined
          });
        }
      }
    };
  }

  CDSDemo.start({
    demo: "edge",
    current: null,                       /* the fixture is neither demo: mark none in the masthead */
    view: "wire",                        /* the page opens on the wire view ... */
    lens: INSIDE,                        /* ... and the pointer carries a lens that shows this one */
    views: [
      { id: "wire", label: "On the wire", note: "What an observer on the wire sees: packets of one size at one rate.",
        legend: [
          { shape: "filled", token: "sealed", label: "a packet" },
          { shape: "hollow", token: "attack", label: "missing" },
          { shape: "crossed", token: "attack", label: "altered" }
        ] },
      { id: INSIDE, label: "X-ray", note: "What each packet carries and what the receiver did with it.",
        legend: [
          { shape: "filled", token: "k-data", field: "kind", id: "data" },
          { shape: "filled", token: "k-repair", edge: "k-repair-edge", field: "kind", id: "repair" },
          { shape: "filled", token: "k-fill", field: "kind", id: "fill" },
          { shape: "hollow", token: "attack", label: "dropped" },
          { shape: "ringed", token: "k-data", label: "rebuilt" },
          { shape: "crossed", token: "bad", label: "refused" }
        ] }
    ],
    createLane: createLane
  });
})();

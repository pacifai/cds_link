/* demo.js -- the replay kit's engine, shared by the edge and guard demo pages.
 *
 * One global, CDSDemo: addIndex, addTrace, start, landing, site.  The page supplies its lead and a lane view
 * (createLane); the engine builds everything else from the recorded index and traces.  demos/shared/KIT.md
 * is the reference for page authors.  Plain ES2017, no library, no network, runs from file://.
 */
(function (global) {
  "use strict";

  var doc = global.document;
  var SVGNS = "http://www.w3.org/2000/svg";
  var SPEEDS = [1, 2, 4];
  var THEMES = ["auto", "light", "dark"];
  var OUTCOME_WORD = { held: "Held", contained: "Contained", gap: "Known gap" };
  var OUTCOME_MEANS = {
    held: "Nothing got through.",
    contained: "A brief, reported disruption. Nothing false delivered, nothing leaked.",
    gap: "A known weakness, shown openly."
  };
  var ROLE_WORD = { reference: "Reference", attacked: "Attacked", compare: "Compared" };
  var LEVEL_GLYPH = { info: "○", attack: "◆", alarm: "▲", good: "✓" };

  var registry = { index: null, traces: {} };
  var CDSDemo = global.CDSDemo || {};
  global.CDSDemo = CDSDemo;
  CDSDemo.version = "1";
  CDSDemo.site = CDSDemo.site || { brand: "cds_link", links: { home: null, edge: null, guard: null } };
  CDSDemo.registry = registry;

  /* Embedded: the page sits in a frame on a host site, which asks with ?embed in the page's address.  The
     host shows its own header, lead and footer, so the engine leaves those out and keeps the light theme.
     It tells the host its height, so the frame grows to fit and never scrolls, and its recorded line, as
     messages { source: "cds-demo", type: "height" | "recorded", ... } to the parent window. */
  var EMBED = /[?&]embed(=|&|$)/.test(global.location.search || "");
  CDSDemo.embedded = EMBED;
  if (EMBED) doc.documentElement.classList.add("cds-embedded");

  function tellHost(type, fields) {
    if (!EMBED || global.parent === global) return;
    try { global.parent.postMessage(Object.assign({ source: "cds-demo", type: type }, fields), "*"); } catch (e) { /* no host */ }
  }

  function reportHeight() {
    if (!EMBED) return;
    var last = 0;
    function send() {
      /* the root's own box, not scrollHeight: scrollHeight is never less than the frame, so it could not shrink */
      var height = Math.ceil(doc.documentElement.getBoundingClientRect().height);
      if (height !== last) { last = height; tellHost("height", { height: height }); }
    }
    if (global.ResizeObserver) new global.ResizeObserver(send).observe(doc.documentElement);
    else global.addEventListener("resize", send);
    global.addEventListener("load", send);
    send();
  }
  CDSDemo.addIndex = function (index) { registry.index = index; };
  CDSDemo.addTrace = function (trace) { if (trace && typeof trace.id === "string") registry.traces[trace.id] = trace; };

  /* ------------------------------------------------------------------ small helpers */

  function h(tag, attrs, kids) {
    var node = doc.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (key) {
        var value = attrs[key];
        if (value === null || value === undefined || value === false) return;
        if (key === "text") node.textContent = value;
        else if (key === "class") node.className = value;
        else node.setAttribute(key, value === true ? "" : String(value));
      });
    }
    append(node, kids);
    return node;
  }

  function append(node, kids) {
    if (kids === null || kids === undefined) return node;
    if (!Array.isArray(kids)) kids = [kids];
    kids.forEach(function (kid) {
      if (kid === null || kid === undefined || kid === false) return;
      node.appendChild(typeof kid === "string" ? doc.createTextNode(kid) : kid);
    });
    return node;
  }

  function s(tag, attrs) {
    var node = doc.createElementNS(SVGNS, tag);
    Object.keys(attrs || {}).forEach(function (key) { node.setAttribute(key, attrs[key]); });
    return node;
  }

  function svgBox(size, kids, label) {
    var box = s("svg", { width: size, height: size, viewBox: "0 0 16 16", "aria-hidden": "true", focusable: "false" });
    if (label) { box.removeAttribute("aria-hidden"); box.setAttribute("role", "img"); box.setAttribute("aria-label", label); }
    kids.forEach(function (kid) { box.appendChild(kid); });
    return box;
  }

  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); return node; }

  /* "dropped by the attacker" -> "Dropped by the attacker" (capital) or "Dropped by the attacker." (sentence) */
  function capital(text) {
    text = text === null || text === undefined ? "" : String(text);
    return text.charAt(0).toUpperCase() + text.slice(1);
  }
  function sentence(text) {
    text = capital(text);
    return !text || /[.!?]$/.test(text) ? text : text + ".";
  }

  /* ["altered", "repeated", "added"] -> "altered, repeated or added" */
  function orList(words) { return words.join(", ").replace(/, ([^,]*)$/, " or $1"); }

  function store(key, value) {
    try {
      if (value === undefined) return global.localStorage.getItem(key);
      if (value === null) global.localStorage.removeItem(key); else global.localStorage.setItem(key, value);
    } catch (e) { /* storage may be refused; the page works without it */ }
    return null;
  }

  function reducedMotion() {
    try { return global.matchMedia("(prefers-reduced-motion: reduce)").matches; } catch (e) { return false; }
  }

  function fmt(n, digits) {
    if (typeof n !== "number" || !isFinite(n)) return n === null || n === undefined ? "" : String(n);
    if (typeof digits === "number") {
      return n.toLocaleString("en-US", { minimumFractionDigits: digits, maximumFractionDigits: digits });
    }
    return n.toLocaleString("en-US", { maximumFractionDigits: Number.isInteger(n) ? 0 : 3 });
  }

  /* first index whose value is greater than t: the number of entries at or before t */
  function upperBound(arr, t) {
    var lo = 0, hi = arr.length;
    while (lo < hi) { var mid = (lo + hi) >> 1; if (arr[mid] <= t) lo = mid + 1; else hi = mid; }
    return lo;
  }

  var timesCache = new WeakMap();
  function laneTimes(lane) {
    var times = timesCache.get(lane);
    if (!times) {
      var rows = (lane && lane.events && lane.events.rows) || [];
      times = new Float64Array(rows.length);
      for (var i = 0; i < rows.length; i++) times[i] = rows[i][0];
      timesCache.set(lane, times);
    }
    return times;
  }

  function valueAt(points, t) {
    if (points && !Array.isArray(points)) points = points.points;
    if (!points || !points.length || t < points[0][0]) return null;
    var lo = 0, hi = points.length;
    while (lo < hi) { var mid = (lo + hi) >> 1; if (points[mid][0] <= t) lo = mid + 1; else hi = mid; }
    return points[lo - 1][1];
  }

  /* ------------------------------------------------------------------ colors, fonts, theme */

  var colorCache = {};
  function color(token) {
    var name = token.charAt(0) === "-" ? token : "--" + token;
    if (!(name in colorCache)) {
      colorCache[name] = global.getComputedStyle(doc.documentElement).getPropertyValue(name).trim() || "#888888";
    }
    return colorCache[name];
  }

  function alpha(value, a) {
    var m = /^#([0-9a-f]{3}|[0-9a-f]{6})$/i.exec(value);
    if (m) {
      var hex = m[1].length === 3 ? m[1].replace(/(.)/g, "$1$1") : m[1];
      return "rgba(" + parseInt(hex.slice(0, 2), 16) + "," + parseInt(hex.slice(2, 4), 16) + "," +
        parseInt(hex.slice(4, 6), 16) + "," + a + ")";
    }
    m = /^rgba?\(([^)]+)\)$/.exec(value);
    if (m) { var p = m[1].split(","); return "rgba(" + p[0] + "," + p[1] + "," + p[2] + "," + a + ")"; }
    return value;
  }

  function font(px, weight, face) {
    var stack = color(face === "body" ? "font-body" : face === "display" ? "font-display" : "font-mono");
    return (weight || 400) + " " + px + "px " + stack;
  }

  function currentTheme() {
    var t = doc.documentElement.getAttribute("data-theme");
    return t === "light" || t === "dark" ? t : "auto";
  }

  function applyTheme(theme) {
    if (theme === "light" || theme === "dark") doc.documentElement.setAttribute("data-theme", theme);
    else doc.documentElement.removeAttribute("data-theme");
  }

  var themeListeners = [];
  function themeChanged() {
    colorCache = {};
    themeListeners.forEach(function (fn) { fn(); });
  }
  try {
    global.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", function () {
      if (currentTheme() === "auto") themeChanged();
    });
  } catch (e) { /* old engines: the theme still follows on reload */ }

  applyTheme(store("cds-demo-theme") || "auto");

  function themeButton() {
    var button = h("button", { type: "button", class: "cds-chip", id: "cds-theme" });
    function label() {
      var theme = currentTheme();
      clear(button);
      append(button, [svgBox(12, [
        s("circle", { cx: 8, cy: 8, r: 6.5, fill: "none", stroke: "currentColor", "stroke-width": 1.5 }),
        s("path", { d: theme === "light" ? "M8 1.5 A6.5 6.5 0 0 0 8 14.5 Z" : theme === "dark" ? "M8 1.5 A6.5 6.5 0 1 1 7.99 1.5 Z" : "M8 1.5 A6.5 6.5 0 0 1 8 14.5 Z", fill: "currentColor" })
      ]), "Theme: " + theme]);
      button.setAttribute("aria-label", "Theme: " + theme + ". Change the theme.");
    }
    button.addEventListener("click", function () {
      var next = THEMES[(THEMES.indexOf(currentTheme()) + 1) % THEMES.length];
      applyTheme(next);
      store("cds-demo-theme", next === "auto" ? null : next);
      label();
      themeChanged();
    });
    label();
    return button;
  }

  /* ------------------------------------------------------------------ marks and swatches */

  function outcomeMark(outcome, size) {
    var c = "currentColor";
    var kids;
    if (outcome === "held") {
      kids = [s("circle", { cx: 8, cy: 8, r: 7, fill: c }),
              s("path", { d: "M4.6 8.2 L7 10.6 L11.6 5.6", fill: "none", style: "stroke: var(--surface)", "stroke-width": 2, "stroke-linecap": "round", "stroke-linejoin": "round" })];
    } else if (outcome === "contained") {
      kids = [s("rect", { x: 1.5, y: 1.5, width: 13, height: 13, fill: "none", stroke: c, "stroke-width": 2 }),
              s("rect", { x: 5, y: 5, width: 6, height: 6, fill: c })];
    } else if (outcome === "gap") {
      kids = [s("circle", { cx: 8, cy: 8, r: 6.5, fill: "none", stroke: c, "stroke-width": 2 }),
              s("path", { d: "M8 1.5 A6.5 6.5 0 0 0 8 14.5 Z", fill: c })];
    } else {
      kids = [s("circle", { cx: 8, cy: 8, r: 6.5, fill: "none", stroke: c, "stroke-width": 1.5, "stroke-dasharray": "2 2.2" })];
    }
    return svgBox(size || 16, kids);
  }

  function outcomeTag(outcome) {
    return h("span", { class: "cds-outcome", "data-outcome": outcome }, [outcomeMark(outcome, 14), OUTCOME_WORD[outcome] || outcome]);
  }

  function roleMark(role) {
    var c = "currentColor";
    if (role === "attacked") return svgBox(11, [s("path", { d: "M8 1 L15 8 L8 15 L1 8 Z", fill: c })]);
    if (role === "compare") return svgBox(11, [s("path", { d: "M8 1.5 L14.5 8 L8 14.5 L1.5 8 Z", fill: "none", stroke: c, "stroke-width": 2 })]);
    return svgBox(11, [s("circle", { cx: 8, cy: 8, r: 6, fill: "none", stroke: c, "stroke-width": 2 })]);
  }

  var SHAPES = ["filled", "hollow", "crossed", "ringed", "striped", "slot"];

  function swatch(kind, token, size, edgeToken) {
    size = size || 14;
    var paint = "var(--" + String(token || "ink").replace(/^--/, "") + ")";
    var edgePaint = edgeToken ? "var(--" + String(edgeToken).replace(/^--/, "") + ")" : null;
    var box = s("svg", { width: kind === "line" || kind === "dashed" ? size + 6 : size, height: size, class: "cds-swatch", "aria-hidden": "true", focusable: "false",
      viewBox: kind === "line" || kind === "dashed" ? "0 0 20 14" : "0 0 14 14" });
    function stroke(width) { return "stroke:" + paint + ";fill:none;stroke-width:" + (width || 2); }
    var fill = "fill:" + paint;
    function add(tag, attrs, style) { var n = s(tag, attrs); n.setAttribute("style", style); box.appendChild(n); }
    switch (kind) {
      case "filled": add("rect", { x: 0, y: 0, width: 14, height: 14 }, fill); break;
      case "hollow": add("rect", { x: 1, y: 1, width: 12, height: 12 }, stroke()); break;
      case "crossed":
        add("rect", { x: 1, y: 1, width: 12, height: 12 }, stroke());
        add("path", { d: "M3 3 L11 11 M11 3 L3 11" }, stroke()); break;
      case "ringed":
        add("rect", { x: 1, y: 1, width: 12, height: 12 }, stroke(1.5));
        add("rect", { x: 4, y: 4, width: 6, height: 6 }, fill); break;
      case "striped":
        add("rect", { x: 1, y: 1, width: 12, height: 12 }, stroke(1.5));
        add("path", { d: "M1 8 L8 1 M1 13 L13 1 M6 13 L13 6" }, stroke(1.5)); break;
      case "slot": add("rect", { x: 1.5, y: 1.5, width: 11, height: 11 }, stroke(1) + ";opacity:0.6"); break;
      case "line": add("path", { d: "M1 7 L19 7" }, stroke(2.5)); break;
      case "dashed": add("path", { d: "M1 7 L19 7" }, stroke() + ";stroke-dasharray:4 3"); break;
      case "dot": add("circle", { cx: 7, cy: 7, r: 5 }, fill); break;
      case "ring": add("circle", { cx: 7, cy: 7, r: 5 }, stroke()); break;
      case "diamond": add("path", { d: "M7 1 L13 7 L7 13 L1 7 Z" }, fill); break;
      /* a cell with a marked corner, and an upright rule between cells: marks a lane view draws on its cells */
      case "corner":
        add("rect", { x: 1.5, y: 1.5, width: 11, height: 11 }, "fill:none;stroke-width:1;stroke:var(--rule)");
        add("path", { d: "M0 0 L8 0 L0 8 Z" }, fill); break;
      case "rule": add("path", { d: "M7 0.5 L7 13.5" }, stroke(2)); break;
      default: add("rect", { x: 0, y: 0, width: 14, height: 14 }, fill);
    }
    if (edgePaint && (kind === "filled" || kind === "ringed")) {
      add("rect", { x: 0.75, y: 0.75, width: 12.5, height: 12.5 }, "fill:none;stroke-width:1.5;stroke:" + edgePaint);
    }
    return box;
  }

  /* the ring around a cell of side `size` at x, y: ink under the pointer, the focus color (thicker) under
     the keyboard */
  function outline(ctx, x, y, size, focused) {
    ctx.strokeStyle = color(focused ? "focus" : "ink");
    ctx.lineWidth = focused ? 2 : 1.5;
    ctx.strokeRect(x - 2, y - 2, size + 4, size + 4);
  }

  function shape(ctx, kind, x, y, w, hgt, paint, opts) {
    opts = opts || {};
    var lw = opts.line || Math.max(1, Math.round(Math.min(w, hgt) / 7));
    ctx.save();
    ctx.fillStyle = paint;
    ctx.strokeStyle = paint;
    ctx.lineWidth = lw;
    if (Math.min(w, hgt) < 4 && kind !== "filled") {
      /* too small to draw an outline: a faint fill keeps it visible; give such views a larger cell */
      ctx.globalAlpha = kind === "slot" ? 0.25 : 0.55;
      ctx.fillRect(x, y, w, hgt);
      ctx.restore();
      return;
    }
    var half = lw / 2;
    switch (kind) {
      case "hollow":
        ctx.strokeRect(x + half, y + half, w - lw, hgt - lw); break;
      case "crossed":
        ctx.strokeRect(x + half, y + half, w - lw, hgt - lw);
        ctx.beginPath();
        ctx.moveTo(x + lw, y + lw); ctx.lineTo(x + w - lw, y + hgt - lw);
        ctx.moveTo(x + w - lw, y + lw); ctx.lineTo(x + lw, y + hgt - lw);
        ctx.stroke(); break;
      case "ringed":
        ctx.strokeRect(x + half, y + half, w - lw, hgt - lw);
        var g = lw * 2;
        if (w - 2 * g > 0 && hgt - 2 * g > 0) ctx.fillRect(x + g, y + g, w - 2 * g, hgt - 2 * g);
        break;
      case "striped":
        ctx.beginPath(); ctx.rect(x, y, w, hgt); ctx.clip();
        ctx.strokeRect(x + half, y + half, w - lw, hgt - lw);
        var gap = Math.max(3, lw * 3);
        ctx.beginPath();
        for (var k = -hgt; k < w; k += gap) { ctx.moveTo(x + k, y + hgt); ctx.lineTo(x + k + hgt, y); }
        ctx.stroke(); break;
      case "slot":
        ctx.globalAlpha = 0.6; ctx.lineWidth = 1;
        ctx.strokeRect(x + 0.5, y + 0.5, w - 1, hgt - 1); break;
      default:
        ctx.fillRect(x, y, w, hgt);
    }
    /* an edge for a pale fill (a repair packet's lilac): the edge carries the contrast against the paper */
    if (opts.edge && (kind === "filled" || kind === "ringed")) {
      ctx.globalAlpha = 1;
      ctx.strokeStyle = opts.edge;
      ctx.lineWidth = 1;
      ctx.strokeRect(x + 0.5, y + 0.5, w - 1, hgt - 1);
    }
    ctx.restore();
  }

  /* ------------------------------------------------------------------ tooltip */

  /* One tooltip for the page.  tip(target, text, opts): target is an event, an element, { x, y } in viewport
     pixels, or { c, x, y } in a canvas; text may hold line breaks.  opts.head sets the first line in bold
     (a lane view's tips: what the mark is, then what happened to it); opts.beside is a radius around the
     target to keep clear, so the tip stands next to the lens rather than over it. */
  var tipNode = null;
  function tip(target, text, opts) {
    opts = opts || {};
    if (!tipNode) {
      tipNode = h("div", { class: "cds-tip", id: "cds-tip", role: "tooltip", hidden: true });
      doc.body.appendChild(tipNode);
    }
    if (text === null || text === undefined || text === "") { hideTip(); return; }
    var x, y, below;
    if (target && typeof target.getBoundingClientRect === "function" && !(target.c)) {
      var r = target.getBoundingClientRect();
      x = r.left + r.width / 2; y = r.top; below = r.bottom;
    } else if (target && target.c && target.c.el) {
      var cr = target.c.el.getBoundingClientRect();
      x = cr.left + target.x; y = cr.top + target.y; below = y + 6;
    } else if (target && typeof target.clientX === "number") {
      x = target.clientX; y = target.clientY; below = y + 18;
    } else if (target && typeof target.x === "number") {
      x = target.x; y = target.y; below = y + 6;
    } else { return; }
    if (tipNode.getAttribute("data-text") !== text || tipNode.getAttribute("data-head") !== String(!!opts.head)) {
      tipNode.setAttribute("data-text", text);
      tipNode.setAttribute("data-head", String(!!opts.head));
      clear(tipNode);
      String(text).split("\n").forEach(function (line, i) {
        tipNode.appendChild(h(i === 0 && opts.head ? "b" : "span", { class: "cds-tip-line", text: line || " " }));
      });
    }
    tipNode.hidden = false;
    var tw = tipNode.offsetWidth, th = tipNode.offsetHeight;
    var vw = doc.documentElement.clientWidth, vh = global.innerHeight;
    var left, top;
    if (opts.beside) {
      /* to the right of the circle, or to its left where the window ends; level with its center */
      left = x + opts.beside + 12;
      if (left + tw > vw - 8) left = x - opts.beside - 12 - tw;
      if (left < 8) { left = Math.max(8, Math.min(vw - tw - 8, x - tw / 2)); top = y - opts.beside - th - 10; if (top < 8) top = y + opts.beside + 10; }
      else top = y - th / 2;
      top = Math.max(8, Math.min(vh - th - 8, top));
    } else {
      left = Math.max(8, Math.min(vw - tw - 8, x - tw / 2));
      top = y - th - 10;
      if (top < 8) top = Math.min(vh - th - 8, below + 10);
    }
    tipNode.style.left = Math.round(left) + "px";
    tipNode.style.top = Math.round(top) + "px";
  }
  function hideTip() { if (tipNode) tipNode.hidden = true; }

  /* ------------------------------------------------------------------ engine state */

  var S = null;   /* set by start() */

  function eps() { return S && S.trace ? Math.max(1e-9, S.duration * 1e-9) : 1e-9; }

  function timeDigits(duration) {
    if (duration < 10) return 3;
    if (duration < 100) return 2;
    if (duration < 10000) return 1;
    return 0;
  }
  /* a trace whose times are all whole numbers (cell times) shows whole numbers: the slot the clock is in */
  function fmtT(t) { return S && S.whole ? fmt(Math.floor(t + 1e-9), 0) : fmt(t, S ? S.digits : 1); }
  function timeText(t) { return fmtT(t) + " " + (S && S.trace ? S.trace.time.unit : ""); }

  /* precompute, per lane, the prefix sums of every counter and the log times, and the event times of both */
  function prepare(trace) {
    var lanes = trace.lanes.map(function (lane) {
      var fields = (lane.events && lane.events.fields) || ["t"];
      var rows = (lane.events && lane.events.rows) || [];
      var times = laneTimes(lane);
      var n = rows.length;
      var counters = (lane.counters || []).map(function (counter) {
        var where = counter.where || {};
        var tests = Object.keys(where).map(function (field) {
          var wanted = where[field];
          return [fields.indexOf(field), Array.isArray(wanted) ? wanted : [wanted]];
        });
        var sumCol = counter.sum ? fields.indexOf(counter.sum) : -1;
        var pre = new Float64Array(n + 1);
        for (var i = 0; i < n; i++) {
          var row = rows[i], ok = true;
          for (var j = 0; j < tests.length && ok; j++) ok = tests[j][1].indexOf(row[tests[j][0]]) >= 0;
          pre[i + 1] = pre[i] + (ok ? (sumCol >= 0 ? (row[sumCol] || 0) : 1) : 0);
        }
        return { counter: counter, pre: pre };
      });
      var log = lane.log || [];
      var logTimes = new Float64Array(log.length);
      for (var k = 0; k < log.length; k++) logTimes[k] = log[k].t;
      return { lane: lane, times: times, counters: counters, log: log, logTimes: logTimes };
    });
    /* distinct event times across both lanes, for stepping */
    var merged = [];
    var a = lanes[0] ? lanes[0].times : [], b = lanes[1] ? lanes[1].times : [];
    var i = 0, j = 0, last = -Infinity;
    while (i < a.length || j < b.length) {
      var v = j >= b.length || (i < a.length && a[i] <= b[j]) ? a[i++] : b[j++];
      if (v !== last) { merged.push(v); last = v; }
    }
    return { lanes: lanes, steps: Float64Array.from(merged) };
  }

  /* ------------------------------------------------------------------ the API given to lane views */

  function makeApi(L) {
    var api = {
      index: L.index,
      el: h,
      clear: clear,
      fmt: fmt,
      capital: capital,
      sentence: sentence,
      orList: orList,
      time: function (t) { return timeText(t); },
      color: color,
      alpha: alpha,
      font: font,
      upto: function (lane, t) { return upperBound(laneTimes(lane), t); },
      col: function (laneOrTrace, field) {
        var lane = laneOrTrace && laneOrTrace.lanes ? laneOrTrace.lanes[0] : laneOrTrace;
        return lane && lane.events && lane.events.fields ? lane.events.fields.indexOf(field) : -1;
      },
      label: legendLabel,
      valueAt: valueAt,
      tip: function (target, text) { tip(target, text, { head: true }); },
      hideTip: hideTip,
      shape: shape,
      outline: outline,
      shapes: SHAPES.slice(),
      swatch: swatch,
      canvas: function (parent, opts) { return makeCanvas(L, parent, opts); },
      hover: function (c, opts) { return hover(L, c, opts); },
      reveal: function (c, draw) { return reveal(L, c, draw); },
      stepChart: function (c, points, t, opts) { return stepChart(c, points, t, opts); },
      redraw: function () { if (S && S.trace) safeRender(L, S.t); },
      info: function (text) { L.caption = text || ""; renderKey(); }
    };
    Object.defineProperty(api, "reduced", { get: reducedMotion });
    Object.defineProperty(api, "trace", { get: function () { return S ? S.trace : null; } });
    Object.defineProperty(api, "lane", { get: function () { return S && S.trace ? S.trace.lanes[L.index] : null; } });
    Object.defineProperty(api, "other", { get: function () { return S && S.trace ? S.trace.lanes[1 - L.index] : null; } });
    Object.defineProperty(api, "view", { get: function () { return S ? S.view : null; } });
    Object.defineProperty(api, "lensView", { get: function () { return S ? S.lensView : null; } });
    Object.defineProperty(api, "t", { get: function () { return S ? S.t : 0; } });
    Object.defineProperty(api, "duration", { get: function () { return S ? S.duration : 0; } });
    Object.defineProperty(api, "unit", { get: function () { return S && S.trace ? S.trace.time.unit : ""; } });
    return api;
  }

  function makeCanvas(L, parent, opts) {
    opts = opts || {};
    var el = doc.createElement("canvas");
    if (opts.label) { el.setAttribute("role", "img"); el.setAttribute("aria-label", opts.label); }
    parent.appendChild(el);
    var c = { el: el, ctx: el.getContext("2d"), width: 0, height: 0, ratio: 1 };
    c.fit = function () {
      var cs = global.getComputedStyle(parent);
      var w = Math.max(1, Math.floor(parent.clientWidth - parseFloat(cs.paddingLeft || 0) - parseFloat(cs.paddingRight || 0)));
      if (typeof opts.width === "function") w = Math.max(1, Math.floor(opts.width(w)));
      var hh = typeof opts.height === "function" ? opts.height(w) : (opts.height || 160);
      hh = Math.max(1, Math.round(hh));
      var ratio = global.devicePixelRatio || 1;
      if (w === c.width && hh === c.height && ratio === c.ratio) return false;
      c.width = w; c.height = hh; c.ratio = ratio;
      el.style.width = w + "px";
      el.style.height = hh + "px";
      el.width = Math.round(w * ratio);
      el.height = Math.round(hh * ratio);
      c.ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
      return true;
    };
    c.setHeight = function (value) { opts.height = value; return c.fit(); };
    c.clear = function () { c.ctx.clearRect(0, 0, c.width, c.height); };
    L.canvases.push(c);
    c.fit();
    return c;
  }

  /* ---- The lens.  A page that names a lens view (start's `lens`) opens on its plain view, and the pointer
     carries a round lens over a canvas: inside it the lane view draws the lens view (api.reveal).  The other
     lane shows the same lens at the same place, so the two wires can be compared spot for spot. ---- */

  function lensOn() { return !!(S && S.lensView && S.view !== S.lensView && S.trace); }

  var lensFrame = 0;
  function lensRedraw() {
    if (lensFrame || !S) return;
    lensFrame = global.requestAnimationFrame(function () {
      lensFrame = 0;
      if (S.trace && !S.playing) S.lanes.forEach(function (L) { safeRender(L, S.t); });   /* a playing replay redraws anyway */
    });
  }

  function setLens(L, c, x, y) {
    var ci = L.canvases.indexOf(c);
    if (ci < 0) return;
    S.lens = { lane: L.index, ci: ci, x: x, y: y };
    lensRedraw();
  }

  function clearLens() {
    if (!S || !S.lens) return;
    S.lens = null;
    lensRedraw();
  }

  /* the lens over canvas c of lane L, if any: { x, y, r, own } in the canvas's CSS pixels */
  function lensFor(L, c) {
    if (!lensOn() || !S.lens || L.canvases.indexOf(c) !== S.lens.ci) return null;
    var r = Math.max(34, Math.min(S.lensR, c.width / 5));
    return { x: S.lens.x, y: S.lens.y, r: r, own: L.index === S.lens.lane };
  }

  /* api.reveal(c, draw): under the lens, wipe the paper and let the lane view draw its lens view there.
     draw gets the lens's bounding box { x0, y0, x1, y1 } so that it can skip what lies outside. */
  function reveal(L, c, draw) {
    var z = lensFor(L, c);
    if (!z || typeof draw !== "function") return false;
    var ctx = c.ctx;
    ctx.save();
    ctx.beginPath(); ctx.arc(z.x, z.y, z.r, 0, Math.PI * 2); ctx.clip();
    ctx.fillStyle = color("paper");
    ctx.fillRect(z.x - z.r - 1, z.y - z.r - 1, 2 * z.r + 2, 2 * z.r + 2);
    try { draw({ x0: z.x - z.r, y0: z.y - z.r, x1: z.x + z.r, y1: z.y + z.r }); }
    catch (e) { report(e); }
    ctx.restore();
    /* the rim: a light halo, then the ring; the other lane's echo is drawn lighter */
    ctx.save();
    ctx.beginPath(); ctx.arc(z.x, z.y, z.r + 1.5, 0, Math.PI * 2);
    ctx.lineWidth = 3; ctx.strokeStyle = alpha(color("paper"), 0.9); ctx.stroke();
    ctx.beginPath(); ctx.arc(z.x, z.y, z.r, 0, Math.PI * 2);
    ctx.lineWidth = z.own ? 2 : 1.5; ctx.strokeStyle = color(z.own ? "ink" : "ink-2");
    if (!z.own) ctx.setLineDash([4, 3]);
    ctx.stroke();
    ctx.restore();
    return true;
  }

  /* api.hover(c, opts): tooltips for a canvas, by pointer (opts.hit) and by keyboard (opts.items).  While
     the lens is in use the pointer carries it over this canvas too, unless opts.lens is false (a canvas
     that draws one picture for every view).  opts.leave is called when the pointer or the focus goes. */
  function hover(L, c, opts) {
    var el = c.el, current = -1;
    opts = opts || {};
    function lensHere() { return opts.lens !== false && lensOn(); }
    function localPoint(event) {
      var r = el.getBoundingClientRect();
      return { x: event.clientX - r.left, y: event.clientY - r.top };
    }
    var at = null, said = null;           /* where the pointer rests, and the tooltip it has */
    function gone() {
      at = null; said = null;
      if (S.hot === again) S.hot = null;
      hideTip(); clearLens();
      if (opts.leave) opts.leave();
    }
    L.putDown.push(gone);                 /* a tap or click away from the drawings calls it too */
    /* say what is under the resting pointer: on every move, and again as the replay plays on under it */
    function say(moved) {
      var lens = lensHere();
      if (lens && moved) setLens(L, c, at.x, at.y);
      var hit = opts.hit ? opts.hit(at.x, at.y) : null, text = hit && hit.text ? hit.text : "";
      if (!moved && text === said) return;
      said = text;
      if (!text) hideTip();
      else if (lens) tip({ c: c, x: at.x, y: at.y }, text, { head: true, beside: lensFor(L, c).r });
      else tip(typeof hit.x === "number" ? { c: c, x: hit.x, y: hit.y } : { x: at.cx, y: at.cy }, text, { head: true });
    }
    function again() { if (at) say(false); }
    function show(event) {
      var p = localPoint(event);
      /* under a finger the lens would be hidden: it rides just above the touch */
      if (lensHere() && event.pointerType === "touch") p.y = Math.max(0, p.y - S.lensR - 12);
      at = { x: p.x, y: p.y, cx: event.clientX, cy: event.clientY };
      S.hot = again;
      say(true);
    }
    el.addEventListener("pointermove", show);
    el.addEventListener("pointerdown", show);
    el.addEventListener("pointerleave", function (event) { if (event.pointerType === "mouse") gone(); });
    el.addEventListener("pointercancel", gone);
    if (opts.items) {
      el.tabIndex = 0;
      if (opts.label) { el.setAttribute("aria-label", opts.label); el.setAttribute("role", "img"); }
      var showItem = function () {
        var items = opts.items() || [];
        if (!items.length) { tip({ c: c, x: c.width / 2, y: 12 }, opts.empty || "Nothing to show yet."); return; }
        current = Math.max(0, Math.min(items.length - 1, current < 0 ? items.length - 1 : current));
        var item = items[current];
        at = null; said = null;             /* the keyboard has the tooltip now, not a resting pointer */
        if (lensHere()) {
          /* the lens sits on the item, so the item is in its middle */
          setLens(L, c, item.x, item.y + (item.dy || 0));
          tip({ c: c, x: item.x, y: item.y + (item.dy || 0) }, item.text, { head: true, beside: lensFor(L, c).r });
        } else tip({ c: c, x: item.x, y: item.y }, item.text, { head: true });
        if (opts.focusItem) opts.focusItem(item, current);
      };
      /* only focus that came from the keyboard shows an item: a click has the pointer's own tip */
      el.addEventListener("focus", function () {
        var byKey = true;
        try { byKey = el.matches(":focus-visible"); } catch (e) { /* old engines: treat as keyboard */ }
        if (byKey) { current = -1; showItem(); }
      });
      el.addEventListener("blur", function () { hideTip(); clearLens(); if (opts.focusItem) opts.focusItem(null, -1); if (opts.leave) opts.leave(); });
      el.addEventListener("keydown", function (event) {
        var row = (typeof opts.row === "function" ? opts.row() : opts.row) || 10, items = opts.items() || [];
        var moves = { ArrowRight: 1, ArrowLeft: -1, ArrowDown: row, ArrowUp: -row };
        if (event.key in moves) current += moves[event.key];
        else if (event.key === "Home") current = 0;
        else if (event.key === "End") current = items.length - 1;
        else if (event.key === "Escape") { gone(); return; }
        else return;
        event.preventDefault();
        showItem();
      });
    }
    return { hide: hideTip };
  }

  function stepChart(c, points, t, o) {
    o = o || {};
    if (points && !Array.isArray(points)) points = points.points;
    points = points || [];
    var ctx = c.ctx;
    var x0 = o.x || 0, y0 = o.y || 0, w = o.w || c.width, hgt = o.h || c.height;
    var tMax = o.tMax || (S ? S.duration : 1) || 1;
    var unit = o.unit ? " " + o.unit : "";
    var max = -Infinity, min = Infinity;
    points.forEach(function (p) { if (p[1] > max) max = p[1]; if (p[1] < min) min = p[1]; });
    if (typeof o.limit === "number") max = Math.max(max, o.limit);
    if (!isFinite(max)) { max = 1; min = 0; }
    var yMin = typeof o.yMin === "number" ? o.yMin : Math.min(0, min);
    var yTop = typeof o.yMax === "number" ? o.yMax : max + (max - yMin) * 0.12 || 1;
    var ink2 = color("ink-2"), line = color("line"), paint = color(o.token || "on");
    ctx.save();
    ctx.font = font(11, 400, "mono");
    ctx.textBaseline = "alphabetic";
    var head = o.label ? 16 : 4;
    var maxText = fmt(max);
    var gutter = Math.ceil(Math.max(ctx.measureText(maxText).width, ctx.measureText(fmt(yMin)).width)) + 8;
    var px = x0 + gutter, py = y0 + head, pw = Math.max(10, w - gutter - 2), ph = Math.max(10, hgt - head - 6);
    function X(tt) { return px + Math.max(0, Math.min(1, tt / tMax)) * pw; }
    function Y(v) { return py + ph - (v - yMin) / (yTop - yMin || 1) * ph; }
    var value = valueAt(points, t);
    if (o.label) {
      ctx.fillStyle = ink2;
      ctx.textAlign = "left";
      ctx.font = font(11, 500, "mono");
      ctx.fillText(o.label, x0, y0 + 11);
      ctx.textAlign = "right";
      ctx.fillStyle = color("ink");
      ctx.fillText(value === null ? "" : fmt(value) + unit, x0 + w, y0 + 11);
      ctx.font = font(11, 400, "mono");
    }
    /* axis: baseline and the largest recorded value */
    ctx.strokeStyle = line;
    ctx.lineWidth = 1;
    ctx.beginPath(); ctx.moveTo(px, Math.round(Y(yMin)) + 0.5); ctx.lineTo(px + pw, Math.round(Y(yMin)) + 0.5); ctx.stroke();
    ctx.setLineDash([2, 3]);
    ctx.beginPath(); ctx.moveTo(px, Math.round(Y(max)) + 0.5); ctx.lineTo(px + pw, Math.round(Y(max)) + 0.5); ctx.stroke();
    ctx.setLineDash([]);
    ctx.fillStyle = ink2;
    ctx.textAlign = "right";
    ctx.fillText(maxText, px - 6, Y(max) + 4);
    ctx.fillText(fmt(yMin), px - 6, Y(yMin) + 4);
    if (typeof o.limit === "number") {
      var lc = color(o.limitToken || "bad");
      ctx.strokeStyle = lc;
      ctx.setLineDash([5, 3]);
      ctx.lineWidth = 1.5;
      ctx.beginPath(); ctx.moveTo(px, Math.round(Y(o.limit)) + 0.5); ctx.lineTo(px + pw, Math.round(Y(o.limit)) + 0.5); ctx.stroke();
      ctx.setLineDash([]);
    }
    /* the step line, up to t */
    if (points.length && t >= points[0][0]) {
      ctx.beginPath();
      var startX = X(points[0][0]), lastY = Y(points[0][1]);
      ctx.moveTo(startX, lastY);
      for (var i = 1; i < points.length && points[i][0] <= t; i++) {
        var xx = X(points[i][0]);
        ctx.lineTo(xx, lastY);
        lastY = Y(points[i][1]);
        ctx.lineTo(xx, lastY);
      }
      var endX = X(t);
      ctx.lineTo(endX, lastY);
      if (o.fill !== false) {
        ctx.save();
        ctx.lineTo(endX, Y(yMin)); ctx.lineTo(startX, Y(yMin)); ctx.closePath();
        ctx.fillStyle = alpha(paint, 0.14);
        ctx.fill();
        ctx.restore();
        /* redraw the outline without the closing edges */
        ctx.beginPath();
        ctx.moveTo(startX, Y(points[0][1]));
        lastY = Y(points[0][1]);
        for (i = 1; i < points.length && points[i][0] <= t; i++) {
          xx = X(points[i][0]); ctx.lineTo(xx, lastY); lastY = Y(points[i][1]); ctx.lineTo(xx, lastY);
        }
        ctx.lineTo(endX, lastY);
      }
      ctx.strokeStyle = paint;
      ctx.lineWidth = 2;
      ctx.lineJoin = "miter";
      ctx.stroke();
    }
    if (typeof o.limit === "number" && o.limitLabel) {
      /* the limit's label goes on top of everything, on a patch of the surface color */
      var lw = ctx.measureText(o.limitLabel).width;
      var ly = Y(o.limit) - 5 < py + 10 ? Y(o.limit) + 14 : Y(o.limit) - 5;
      ctx.fillStyle = alpha(color("paper"), 0.88);
      ctx.fillRect(px + pw - lw - 6, ly - 10, lw + 6, 13);
      ctx.fillStyle = color(o.limitToken || "bad");
      ctx.textAlign = "right";
      ctx.fillText(o.limitLabel, px + pw - 2, ly);
    }
    if (o.cursor !== false) {
      ctx.strokeStyle = ink2;
      ctx.lineWidth = 1;
      ctx.beginPath(); ctx.moveTo(Math.round(X(t)) + 0.5, py); ctx.lineTo(Math.round(X(t)) + 0.5, py + ph); ctx.stroke();
    }
    ctx.restore();
    return { value: value, x: X, y: Y, plot: { x: px, y: py, w: pw, h: ph } };
  }

  /* ------------------------------------------------------------------ masthead */

  /* A small round "i" button that shows a note in the tooltip on hover, focus or click.  The note is also
     its accessible description, so a screen reader hears it without the tooltip. */
  var infoCount = 0;
  function infoButton(id, label) {
    var noteId = (id || "cds-info-" + (++infoCount)) + "-text";
    var text = h("span", { class: "cds-vh", id: noteId });
    var b = h("button", { type: "button", class: "cds-info", id: id || null, "aria-label": label, "aria-describedby": noteId, "aria-expanded": "false" }, [
      h("span", { "aria-hidden": "true", text: "i" }), text]);
    function show() { if (text.textContent) { tip(b, text.textContent); b.setAttribute("aria-expanded", "true"); } }
    function hide() { if (doc.activeElement !== b) { hideTip(); b.setAttribute("aria-expanded", "false"); } }
    b.addEventListener("mouseenter", show);
    b.addEventListener("mouseleave", hide);
    b.addEventListener("focus", show);
    b.addEventListener("blur", function () { hideTip(); b.setAttribute("aria-expanded", "false"); });
    b.addEventListener("click", function () { if (b.getAttribute("aria-expanded") === "true" && tipNode && !tipNode.hidden) { hideTip(); b.setAttribute("aria-expanded", "false"); } else show(); });
    b.addEventListener("keydown", function (event) { if (event.key === "Escape") { hideTip(); b.setAttribute("aria-expanded", "false"); } });
    return { el: b, set: function (value) { text.textContent = value || ""; b.hidden = !value; } };
  }

  function goToProvenance() {
    var row = doc.getElementById("cds-provenance");
    var target = doc.getElementById("cds-provenance-h");
    if (!row || !target) return;
    row.open = true;
    target.scrollIntoView({ behavior: reducedMotion() ? "auto" : "smooth", block: "start" });
    target.focus({ preventScroll: true });
  }

  /* the header, one row: the brand, the demos (the sub-nav), the line that leads to the provenance, the theme.
     A host site with its own header sets site.brand to false (no brand, a "Demos" label instead) and
     site.theme to false (light only, no theme control). */
  function buildMasthead(current, withRecorded, demoLinks) {
    var host = doc.getElementById("cds-masthead");
    if (EMBED) applyTheme("light");
    if (!host) return;
    if (EMBED) { host.hidden = true; return; }
    var site = CDSDemo.site || {};
    var links = site.links || {};
    var navLinks = demoLinks || links;
    var names = site.names || { edge: "Edge link", guard: "Guard" };
    host.classList.add("cds-masthead");
    var old = doc.getElementById("cds-subnav");
    if (old) old.parentNode.removeChild(old);
    var row = h("div", { class: "cds-page cds-masthead-row" });
    if (site.brand === false) row.appendChild(h("span", { class: "cds-nav-label", "aria-hidden": "true", text: "Demos" }));
    else row.appendChild(links.home && !demoLinks ? h("a", { class: "cds-brand", href: links.home, text: site.brand || "cds_link" })
                                                  : h("span", { class: "cds-brand", text: site.brand || "cds_link" }));
    var sub = h("nav", { class: "cds-subnav", id: "cds-subnav", "aria-label": "Demos" });
    var list = h("ul", { class: "cds-nav" });
    /* demos hosted elsewhere (site.before, written by the bundler's --extra-tabs) come first, numbered from 01 */
    var before = extraTabs();
    before.forEach(function (tab, i) {
      list.appendChild(h("li", null, h("a", { href: tab.href }, [h("span", { class: "cds-nav-num", text: navNumber(i) }), " " + tab.name])));
    });
    ["edge", "guard"].forEach(function (id, i) {
      var num = h("span", { class: "cds-nav-num", text: ownNumber(id, before.length + i) });
      var item;
      if (id === current) item = h("span", { "aria-current": "page", class: "cds-nav-current" }, [num, " " + names[id]]);
      else if (navLinks[id]) item = h("a", { href: navLinks[id] }, [num, " " + names[id]]);
      else item = h("span", null, [num, " " + names[id]]);
      list.appendChild(h("li", null, item));
    });
    sub.appendChild(list);
    row.appendChild(sub);
    var tools = h("div", { class: "cds-mast-tools" });
    if (withRecorded) {
      var rec = h("button", { type: "button", class: "cds-recorded", id: "cds-recorded" }, [
        h("span", { class: "cds-dot", "aria-hidden": "true" }), h("span", { class: "cds-recorded-text", id: "cds-recorded-text", text: "Recorded run" })]);
      rec.addEventListener("click", goToProvenance);
      tools.appendChild(rec);
    }
    if (site.theme === false) applyTheme("light");
    else tools.appendChild(themeButton());
    row.appendChild(tools);
    clear(host).appendChild(row);
  }

  function setRecordedLine(index) {
    var node = doc.getElementById("cds-recorded-text"), button = doc.getElementById("cds-recorded");
    var rec = (index && index.recorded) || {};
    var protocol = index ? capital(index.protocol) : "";
    if (index) tellHost("recorded", { text: (protocol ? protocol + " · " : "") + "recorded " + (rec.date || "") });
    if (!node || !index) return;
    clear(node);
    append(node, [protocol ? h("span", { class: "cds-recorded-proto", text: protocol + " · " }) : null, "recorded " + (rec.date || "")]);
    button.setAttribute("aria-label", (protocol ? protocol + ", recorded " : "Recorded ") + (rec.date || "") + ". Go to what was recorded and how.");
  }

  /* site.before: demos hosted elsewhere, each { name, href, note }; absent on a plain build */
  function extraTabs() {
    var list = (CDSDemo.site && CDSDemo.site.before) || [];
    return list.filter(function (tab) { return tab && tab.name && tab.href; });
  }

  function navNumber(i) { return (i < 9 ? "0" : "") + (i + 1); }

  /* site.nums: fixed labels for this page's own demos (A, B when they sit under a host site's demo),
     otherwise they number on from site.before */
  function ownNumber(id, i) {
    var nums = (CDSDemo.site && CDSDemo.site.nums) || {};
    return nums[id] || navNumber(i);
  }

  /* the landing page: its sub-nav takes the demos' addresses from the page's own demo links (site.js links
     are relative to a demo page, and the bundler rewrites the landing page's links) */
  CDSDemo.landing = function () {
    var found = {};
    Array.prototype.forEach.call(doc.querySelectorAll(".cds-demo-link[data-demo]"), function (node) {
      found[node.getAttribute("data-demo")] = node.tagName === "A" ? node.getAttribute("href") : null;
    });
    buildMasthead(null, false, found);
    /* with demos hosted elsewhere: a card for each before this page's own, and the own cards renumbered */
    var before = extraTabs();
    var grid = doc.querySelector(".cds-demos");
    if (!before.length || !grid) return;
    Array.prototype.forEach.call(grid.querySelectorAll(".cds-demo .cds-num"), function (node, i) {
      node.textContent = node.textContent.replace(/^\d+/, navNumber(before.length + i));
    });
    before.slice().reverse().forEach(function (tab, r) {
      var i = before.length - 1 - r;
      var host = tab.href.replace(/^https?:\/\//, "").split("/")[0];
      grid.insertBefore(h("section", { class: "cds-demo cds-demo-elsewhere" }, [
        h("p", { class: "cds-num", text: navNumber(i) + " · " + host }),
        h("h2", { text: tab.name }),
        tab.note ? h("p", { text: tab.note }) : null,
        h("a", { class: "cds-demo-link", href: tab.href, text: "Open the " + tab.name.toLowerCase() + " demo" })]), grid.firstChild);
    });
  };

  /* ------------------------------------------------------------------ start */

  CDSDemo.start = function (options) {
    var opts = Object.assign({ data: "data/", views: [], commands: ["make demo-data", "make demo-check"] }, options || {});
    var app = doc.getElementById("cds-app");
    if (!app) { throw new Error("CDSDemo.start: the page has no element with id cds-app"); }
    var index = registry.index;
    S = {
      opts: opts, index: index, trace: null, prep: null, id: null, t: 0, duration: 1, digits: 1,
      playing: false, raf: 0, last: null, view: (opts.view || (opts.views[0] && opts.views[0].id) || null),
      speed: 1, lanes: [], loadToken: 0, verdictShown: null, dom: {},
      lensView: null, lens: null, lensR: 56, hot: null
    };
    /* a lens view: the page opens on its plain view, the pointer carries a lens that shows this one, and one
       button shows it everywhere */
    if (opts.lens && opts.lens !== S.view && opts.views.some(function (v) { return v.id === opts.lens; })) {
      S.lensView = opts.lens;
      S.baseView = S.view;
    }
    var stored = parseFloat(store("cds-demo-speed"));
    if (SPEEDS.indexOf(stored) >= 0) S.speed = stored;

    buildMasthead(opts.current !== undefined ? opts.current : (opts.demo || null), !!index);
    if (EMBED) { var lead = doc.getElementById("cds-lead"); if (lead) lead.hidden = true; }
    clear(app);
    reportHeight();

    if (!index || !Array.isArray(index.scenarios) || !index.scenarios.length) {
      app.appendChild(h("div", { class: "cds-status", "data-kind": "error", role: "alert" },
        [h("strong", { text: "No recordings. " }), "The index of recordings (" + opts.data + "index.js) did not load, so there is nothing to replay."]));
      return;
    }
    if (opts.demo && index.demo && opts.demo !== index.demo && global.console) {
      global.console.warn("CDSDemo.start: the page says demo " + opts.demo + ", the index says " + index.demo);
    }

    setRecordedLine(index);
    var tag = doc.getElementById("cds-tag");
    if (tag && !tag.textContent.trim() && (index.title || index.protocol)) tag.textContent = [index.title, index.protocol].filter(Boolean).join(", ");

    buildStage(app, index);
    buildVerdict(app);
    buildQA(app);

    themeListeners.push(function () {
      S.lanes.forEach(function (L) { if (L.view && typeof L.view.theme === "function") L.view.theme(); });
      if (S.trace) renderAll(true);
    });

    /* a tap or click away from the drawings puts the lens down, with its tooltip and the mark it outlined */
    doc.addEventListener("pointerdown", function (event) {
      if (event.target && event.target.tagName === "CANVAS") return;
      S.lanes.forEach(function (L) { L.putDown.forEach(function (fn) { fn(); }); });
    });
    doc.addEventListener("visibilitychange", function () {
      if (doc.hidden) { if (S.raf) global.cancelAnimationFrame(S.raf); S.raf = 0; }
      else if (S.playing) { S.last = null; schedule(); }
    });
    global.addEventListener("hashchange", function () {
      var id = hashId();
      if (id && id !== S.id) choose(id, "pick", false);
    });

    var first = hashId() || index.default;
    if (!scenarioEntry(first)) first = index.scenarios[0].id;
    choose(first, "pick", false);           /* plays from the start; still and finished with reduced motion */
  };

  function hashId() {
    var raw = (global.location.hash || "").replace(/^#/, "");
    try { raw = decodeURIComponent(raw); } catch (e) { return null; }
    return scenarioEntry(raw) ? raw : null;
  }

  function scenarioEntry(id) {
    var list = (S && S.index && S.index.scenarios) || [];
    for (var i = 0; i < list.length; i++) if (list[i].id === id) return list[i];
    return null;
  }

  /* ------------------------------------------------------------------ picker */

  /* The scenario picker, first in the control bar: one <select>, options grouped as in the index, with a
     button on each side of it for the attack before and the attack after.  Choosing writes #<id> and replays
     it; the keyboard works as for any select. */
  function buildPicker(index) {
    var select = h("select", { class: "cds-select-input", id: "cds-picker", "aria-describedby": "cds-picker-blurb" });
    var groupList = (index.groups || []).slice();
    index.scenarios.forEach(function (sc) {
      if (!groupList.some(function (g) { return g.id === sc.group; })) groupList.push({ id: sc.group, title: sc.group });
    });
    groupList.forEach(function (group) {
      var members = index.scenarios.filter(function (sc) { return sc.group === group.id; });
      if (!members.length) return;
      var og = h("optgroup", { label: group.title, id: "cds-group-" + group.id });
      members.forEach(function (sc) {
        og.appendChild(h("option", { value: sc.id, id: "cds-option-" + sc.id, text: sc.title }));          /* no verdict here: the replay reveals it */
      });
      select.appendChild(og);
    });
    select.addEventListener("change", function () { if (select.value && select.value !== S.id) choose(select.value, "pick", true); });
    S.dom.picker = select;
    /* the order of the options, which is the order the two buttons walk through */
    var order = Array.prototype.map.call(select.options, function (o) { return o.value; });
    function neighbor(step) {
      var b = h("button", { type: "button", class: "cds-btn cds-btn-step", id: step < 0 ? "cds-prev" : "cds-next" }, icon(step < 0 ? "back" : "fwd"));
      var word = step < 0 ? "Previous attack" : "Next attack";
      b.setAttribute("aria-label", word);
      b.setAttribute("title", word);
      b.addEventListener("click", function () {
        var at = order.indexOf(S.id);
        choose(order[(at + step + order.length) % order.length], "pick", true);
      });
      return b;
    }
    S.dom.pickLabel = h("label", { class: "cds-kicker cds-pick-label", for: "cds-picker", text: "Attack" });
    S.dom.pickOrder = order;
    var steps = order.length > 1 ? [neighbor(-1), neighbor(1)] : [];
    return h("div", { class: "cds-pick" }, [
      S.dom.pickLabel,
      h("div", { class: "cds-pick-row" }, [h("span", { class: "cds-select" }, select)].concat(steps))
    ]);
  }

  function markCard(id) {
    var d = S.dom;
    if (d.picker && d.picker.value !== id) d.picker.value = id;
    var at = (d.pickOrder || []).indexOf(id);
    if (d.pickLabel) d.pickLabel.textContent = at >= 0 && d.pickOrder.length > 1 ? "Attack " + (at + 1) + " of " + d.pickOrder.length : "Attack";
  }

  /* ------------------------------------------------------------------ stage */

  function icon(name) {
    var c = "currentColor";
    var paths = {
      play: [s("path", { d: "M4.5 2.5 L13 8 L4.5 13.5 Z", fill: c })],
      pause: [s("rect", { x: 3.5, y: 2.5, width: 3, height: 11, fill: c }), s("rect", { x: 9.5, y: 2.5, width: 3, height: 11, fill: c })],
      replay: [s("path", { d: "M12.6 5.2 A5.4 5.4 0 1 0 13.3 9", fill: "none", stroke: c, "stroke-width": 1.8 }), s("path", { d: "M13.6 1.8 L13.6 6 L9.4 6 Z", fill: c })],
      back: [s("path", { d: "M10 3.5 L5.5 8 L10 12.5", fill: "none", stroke: c, "stroke-width": 1.8, "stroke-linejoin": "round" })],
      fwd: [s("path", { d: "M6 3.5 L10.5 8 L6 12.5", fill: "none", stroke: c, "stroke-width": 1.8, "stroke-linejoin": "round" })],
      /* a lens with something to see in it */
      lens: [s("circle", { cx: 6.8, cy: 6.8, r: 4.7, fill: "none", stroke: c, "stroke-width": 1.7 }),
             s("path", { d: "M10.5 10.5 L14 14", fill: "none", stroke: c, "stroke-width": 2, "stroke-linecap": "round" }),
             s("rect", { x: 5.3, y: 5.3, width: 3, height: 3, fill: c })]
    };
    return svgBox(14, paths[name]);
  }

  function buildStage(app, index) {
    var d = S.dom;
    var stage = h("section", { class: "cds-page cds-stage", id: "cds-stage", tabindex: -1, "aria-labelledby": "cds-stage-h", "data-state": "ready" });
    d.stage = stage;
    d.title = h("h2", { id: "cds-stage-h", class: "cds-vh" });
    stage.appendChild(d.title);
    /* How to read the drawing, said once for both lanes, in one row that stays in view with the control bar:
       the legend, the lane views' caption if they give one, and how to use the lens. */
    d.legend = h("ul", { class: "cds-legend", id: "cds-legend", "aria-label": "Legend" });
    d.keyText = h("p", { class: "cds-key-text", id: "cds-key-text" });
    d.keyHint = h("p", { class: "cds-key-hint", id: "cds-key-hint", hidden: true }, [
      icon("lens"),
      h("span", { class: "cds-hint-hover", text: "Point at the traffic to see inside" }),
      h("span", { class: "cds-hint-touch", text: "Tap the traffic to see inside" })]);
    d.key = h("div", { class: "cds-key", id: "cds-key" }, [d.legend, d.keyText, d.keyHint]);
    stage.appendChild(buildTransport(buildPicker(index), d.key));
    if (d.barMark) stage.insertBefore(d.barMark, stage.firstChild);
    d.status = h("div", { class: "cds-status", id: "cds-status", role: "status", hidden: true });
    stage.appendChild(d.status);

    var lanes = h("div", { class: "cds-lanes" });
    for (var i = 0; i < 2; i++) {
      var L = { index: i, canvases: [], putDown: [], dom: {}, view: null, width: 0, logIdx: -1, statusIdx: -1, values: [], caption: "" };
      var role = h("span", { class: "cds-role cds-vh" });   /* the label says it; kept for screen readers */
      var label = h("h3", { id: "cds-lane-" + i + "-h" });
      var note = h("p", { class: "cds-lane-note" });
      var host = h("div", { class: "cds-view", id: "cds-lane-" + i + "-view" });
      var statusLine = h("p", { class: "cds-lane-status", id: "cds-lane-" + i + "-status" });
      var paper = h("div", { class: "cds-paper" }, [host, statusLine]);
      var lane = h("article", { class: "cds-lane", id: "cds-lane-" + i, "aria-labelledby": "cds-lane-" + i + "-h" }, [
        h("header", { class: "cds-lane-head" }, [label, role, note]),
        h("div", { class: "cds-lane-draw" }, paper)
      ]);
      L.dom = { lane: lane, role: role, label: label, note: note, host: host, status: statusLine };
      lanes.appendChild(lane);
      S.lanes.push(L);
    }
    stage.appendChild(lanes);
    d.lanes = lanes;
    /* the counters of both lanes in one table, a lane to a row, so that each figure sits over its twin */
    d.counts = h("div", { class: "cds-counts", id: "cds-counts", role: "table", "aria-label": "Counts, lane by lane" });
    stage.appendChild(d.counts);
    app.appendChild(stage);

    /* the lane views: created once each, then fed a trace per scenario */
    S.lanes.forEach(function (L) {
      L.api = makeApi(L);
      if (typeof S.opts.createLane === "function") {
        try { L.view = S.opts.createLane(L.dom.host, L.api) || null; }
        catch (e) { report(e); L.view = null; }
      }
    });

    /* keyboard: Space plays or pauses, Left and Right step, anywhere in the stage that is not a control */
    stage.addEventListener("keydown", function (event) {
      if (event.defaultPrevented || event.altKey || event.ctrlKey || event.metaKey) return;
      var target = event.target;
      var tag = target.tagName;
      if (tag === "SELECT" || tag === "OPTION") return;
      var control = tag === "BUTTON" || tag === "A" || tag === "INPUT" && target !== d.range;
      if (event.key === " " || event.key === "Spacebar") {
        if (control) return;
        event.preventDefault();
        togglePlay();
      } else if (event.key === "ArrowRight" || event.key === "ArrowLeft") {
        if (tag === "INPUT" && target !== d.range) return;
        event.preventDefault();
        step(event.key === "ArrowRight" ? 1 : -1);
      }
    });

    /* resizing: refit the canvases, tell the lane views, redraw */
    var pending = 0;
    var onResize = function () {
      if (pending) return;
      pending = global.requestAnimationFrame(function () {
        pending = 0;
        S.lanes.forEach(function (L) {
          var width = L.dom.host.clientWidth;
          var ratio = global.devicePixelRatio || 1;
          if (width === L.width && ratio === L.ratio) return;
          L.width = width; L.ratio = ratio;
          fitLane(L);
          if (S.trace) safeRender(L, S.t);
        });
      });
    };
    if (global.ResizeObserver) {
      var observer = new global.ResizeObserver(onResize);
      S.lanes.forEach(function (L) { observer.observe(L.dom.host); });
    }
    global.addEventListener("resize", onResize);
  }

  /* The key beside the legend: the lane views' caption (api.info; shown once if both lanes give the same one,
     else each after its lane's label) and, on the plain view, how to use the lens. */
  function renderKey() {
    var d = S.dom, a = S.lanes[0], b = S.lanes[1];
    if (!d.keyText) return;
    clear(d.keyText);
    var same = !b || !b.caption || a.caption === b.caption;
    var parts = same ? [[null, a.caption || (b && b.caption) || ""]] : [[a.dom.label.textContent, a.caption], [b.dom.label.textContent, b.caption]];
    parts.forEach(function (p) {
      if (!p[1]) return;
      if (d.keyText.firstChild) d.keyText.appendChild(doc.createTextNode(" "));
      if (p[0]) d.keyText.appendChild(h("b", { text: p[0] + ": " }));
      d.keyText.appendChild(doc.createTextNode(p[1]));
    });
    d.keyText.hidden = !d.keyText.firstChild;
    d.keyHint.hidden = !(S.lensView && S.view !== S.lensView);
    d.key.hidden = d.keyText.hidden && d.keyHint.hidden && d.legend.hidden;
  }

  function fitLane(L) {
    L.canvases = L.canvases.filter(function (c) { return c.el.isConnected; });
    L.canvases.forEach(function (c) { c.fit(); });
    if (L.view && typeof L.view.resize === "function") {
      try { L.view.resize(); } catch (e) { report(e); }
    }
    L.canvases.forEach(function (c) { c.fit(); });
  }

  var reported = 0;
  function report(error) {
    if (reported++ < 5 && global.console) global.console.error("CDSDemo lane view:", error);
  }

  function safeRender(L, t) {
    if (!L.view || typeof L.view.render !== "function") return;
    try { L.view.render(t); } catch (e) { report(e); }
  }

  /* The control bar, which stays in view: the attack picker and the replay controls, the clock strip, and
     one line that says what the attack is and, once the replay reaches it, the verdict.  The key row (the
     legend, the caption, the lens hint) rides under it, so the key to the drawing is on screen wherever
     the drawing is. */
  function buildTransport(picker, keyRow) {
    var d = S.dom;
    var bar = h("div", { class: "cds-transport", id: "cds-transport", role: "group", "aria-label": "Replay controls" });
    var panel = h("div", { class: "cds-bar" });
    bar.appendChild(panel);
    d.play = h("button", { type: "button", class: "cds-btn cds-btn-play", id: "cds-play" });
    d.play.addEventListener("click", togglePlay);

    /* speed: one button that steps through the speeds */
    d.speed = h("button", { type: "button", class: "cds-btn cds-btn-speed", id: "cds-speed", title: "Playback speed" });
    d.speed.addEventListener("click", function () { setSpeed(SPEEDS[(SPEEDS.indexOf(S.speed) + 1) % SPEEDS.length]); });

    var row = h("div", { class: "cds-buttons" }, [
      picker,
      h("div", { class: "cds-btn-group" }, [d.play, d.speed])   /* the scrubber goes to any moment; Left and Right step */
    ]);
    var views = S.opts.views || [];
    d.viewButtons = [];
    if (S.lensView) {
      /* one button for the lens view: off, the pointer carries the lens; on, the whole drawing is shown that way */
      var lensDef = views.filter(function (v) { return v.id === S.lensView; })[0];
      d.lensButton = h("button", { type: "button", class: "cds-btn cds-btn-lens", id: "cds-lens", "aria-pressed": "false", title: lensDef.note || lensDef.label }, [
        icon("lens"), h("span", { class: "cds-btn-text", text: lensDef.label })]);
      d.lensButton.addEventListener("click", function () { setView(S.view === S.lensView ? S.baseView : S.lensView); });
      row.appendChild(d.lensButton);
    } else if (views.length > 1) {
      /* opts.viewsLabel names the switch for screen readers when its views are not views ("Direction") */
      var seg = h("div", { class: "cds-seg cds-views", role: "group", "aria-label": S.opts.viewsLabel || "View" });
      d.viewButtons = views.map(function (view) {
        var b = h("button", { type: "button", id: "cds-view-" + view.id, "aria-pressed": "false", text: view.label });
        b.addEventListener("click", function () { setView(view.id); });
        seg.appendChild(b);
        return b;
      });
      d.viewInfo = infoButton("cds-view-info", "About the " + (S.opts.viewsLabel || "View").toLowerCase() + "s");
      d.viewInfo.set(views.filter(function (v) { return v.note; }).map(function (v) { return v.label + ". " + v.note; }).join("\n\n"));
      row.appendChild(h("div", { class: "cds-btn-group" }, [seg, d.viewInfo.el]));
    } else if (views.length === 1 && views[0].note) {
      d.viewInfo = infoButton("cds-view-info", "About the drawing");
      d.viewInfo.set(views[0].note);
      row.appendChild(d.viewInfo.el);
    }
    /* the view's note, for screen readers and as the text of the "i" */
    d.viewNote = h("p", { class: "cds-vh", id: "cds-view-note", "aria-live": "off" });
    row.appendChild(d.viewNote);
    panel.appendChild(row);

    /* the clock strip: link time, and the scrubber as a thin ink bar with the trace's markers */
    d.clockTime = h("span", { class: "cds-clock-time" });
    d.clock = h("p", { class: "cds-clock", id: "cds-clock" }, [d.clockTime]);
    d.ticks = h("div", { class: "cds-ticks" });
    d.range = h("input", { type: "range", class: "cds-range", id: "cds-scrubber", min: 0, max: 1, step: "any", value: 0, "aria-label": "Replay position" });
    d.range.addEventListener("input", function () { pause(); seek(parseFloat(d.range.value)); });
    d.range.addEventListener("keydown", function (event) {
      var big = S.duration / 10;
      var handled = true;
      if (event.key === "ArrowRight" || event.key === "ArrowUp") step(1);
      else if (event.key === "ArrowLeft" || event.key === "ArrowDown") step(-1);
      else if (event.key === "PageUp") { pause(); seek(Math.min(S.duration, S.t + big)); }
      else if (event.key === "PageDown") { pause(); seek(Math.max(0, S.t - big)); }
      else if (event.key === "Home") { pause(); seek(0); }
      else if (event.key === "End") { pause(); seek(S.duration); }
      else if (event.key === " " || event.key === "Spacebar") togglePlay();
      else handled = false;
      if (handled) event.preventDefault();
    });
    panel.appendChild(h("div", { class: "cds-clockstrip" }, [d.clock, h("div", { class: "cds-scrub" }, [d.ticks, d.range])]));

    /* the result line: the attack in a sentence and where the verdict falls; from the verdict on, the outcome
       and its headline, which is also the way down to the verdict card (fillVerdict) */
    d.blurb = h("p", { class: "cds-result-blurb", id: "cds-picker-blurb" });
    d.resultWhen = h("p", { class: "cds-result-when" });
    d.resultChip = h("span", { class: "cds-signal" });
    d.resultHead = h("span", { class: "cds-result-head" });
    d.resultLink = h("button", { type: "button", class: "cds-result-link", id: "cds-result-link", hidden: true }, [
      d.resultChip, d.resultHead, h("span", { class: "cds-result-more" }, ["Details ", h("span", { "aria-hidden": "true", text: "↓" })])]);
    d.resultLink.addEventListener("click", function () {
      var card = doc.getElementById("cds-verdict");
      if (!card) return;
      card.scrollIntoView({ behavior: reducedMotion() ? "auto" : "smooth", block: "start" });
      card.focus({ preventScroll: true });
    });
    d.result = h("div", { class: "cds-result", id: "cds-result", "data-outcome": "pending" }, [d.blurb, d.resultWhen, d.resultLink]);
    panel.appendChild(d.result);
    if (keyRow) bar.appendChild(keyRow);

    /* anchors and focus jumps land below the bar while it sticks: tell the stylesheet how tall it is */
    var setHeight = function () { doc.documentElement.style.setProperty("--bar-h", bar.offsetHeight + "px"); };
    if (global.ResizeObserver) new global.ResizeObserver(setHeight).observe(bar);
    /* and mark the bar while it is stuck, so that it can draw an edge over what scrolls under it */
    if (global.IntersectionObserver) {
      d.barMark = h("div", { class: "cds-bar-mark", "aria-hidden": "true" });
      new global.IntersectionObserver(function (entries) {
        var e = entries[entries.length - 1];
        bar.setAttribute("data-stuck", !e.isIntersecting && e.boundingClientRect.top < 0 ? "true" : "false");
      }, { threshold: 0 }).observe(d.barMark);
    }
    setSpeed(S.speed);
    return bar;
  }

  function setSpeed(v) {
    S.speed = v;
    S.dom.speed.textContent = v + "×";
    S.dom.speed.setAttribute("aria-label", "Playback speed: " + v + " times. Change the speed.");
    store("cds-demo-speed", String(v));
    if (S.trace) renderClock();
  }

  function setView(id) {
    S.view = id;
    var views = S.opts.views || [];
    (S.dom.viewButtons || []).forEach(function (b, i) { b.setAttribute("aria-pressed", views[i].id === id ? "true" : "false"); });
    if (S.dom.lensButton) S.dom.lensButton.setAttribute("aria-pressed", id === S.lensView ? "true" : "false");
    if (S.dom.stage) S.dom.stage.setAttribute("data-lens", S.lensView && id !== S.lensView ? "on" : "off");
    S.lens = null;
    hideTip();
    var view = null;
    views.forEach(function (v) { if (v.id === id) view = v; });
    if (S.dom.viewNote) {
      S.dom.viewNote.textContent = view && view.note ? view.note : "";
      S.dom.viewNote.hidden = !(view && view.note);
    }
    renderLegend(view);
    S.lanes.forEach(function (L) {
      if (L.view && typeof L.view.setView === "function") { try { L.view.setView(id); } catch (e) { report(e); } }
    });
    renderKey();
    /* a view may be a different height: refit the canvases before drawing */
    if (S.trace) S.lanes.forEach(function (L) { fitLane(L); safeRender(L, S.t); });
  }

  function renderLegend(view) {
    var ul = S.dom.legend;
    if (!ul) return;
    clear(ul);
    var items = view && view.legend;
    if (typeof items === "function") items = S.trace ? items(S.trace, S.lanes[0] && S.lanes[0].api) : [];
    (items || []).forEach(function (item) {
      var text = item.label || (S.trace && item.field ? legendLabel(S.trace, item.field, item.id) : item.id || "");
      ul.appendChild(h("li", null, [swatch(item.shape || "filled", item.token || "ink-2", 12, item.edge), text]));
    });
    ul.hidden = !ul.firstChild;
  }
  function legendLabel(trace, field, id) {
    var list = trace && trace.legend && trace.legend[field];
    if (list) for (var i = 0; i < list.length; i++) if (list[i].id === id) return list[i].label;
    return id === null || id === undefined ? "" : String(id);
  }

  /* ------------------------------------------------------------------ verdict, explanation, provenance */

  /* One card under the lanes: the verdict chip and what it means, then the headline, the detail and the
     checks.  (The lanes' counters carry the figures; a trace's "summary" pairs are not shown.  Both lanes'
     logs live in "About this attack", built here and placed by fillQA.) */
  function buildVerdict(app) {
    var d = S.dom;
    var section = h("section", { class: "cds-page cds-cards", id: "cds-verdict-section", "aria-labelledby": "cds-verdict-h" });
    section.appendChild(h("h2", { id: "cds-verdict-h", class: "cds-vh", text: "Verdict" }));
    d.verdictWait = h("p", { class: "cds-verdict-wait" });
    d.verdictBody = h("div", { class: "cds-verdict-body", id: "cds-verdict-body", "aria-live": "polite" });
    d.logs = h("div", { class: "cds-logs", id: "cds-logs" });
    S.lanes.forEach(function (L) {
      var head = h("h3", { class: "cds-log-head" });
      var list = h("ol", { class: "cds-log-list", id: "cds-lane-" + L.index + "-log" });
      L.dom.logHead = head;
      L.dom.log = list;
      d.logs.appendChild(h("div", { class: "cds-log" }, [head, list]));
    });
    d.chip = h("p", { class: "cds-signal", id: "cds-signal" });
    d.chipMeaning = h("p", { class: "cds-signal-meaning", id: "cds-signal-meaning" });
    d.verdict = h("div", { class: "cds-card cds-verdict", id: "cds-verdict", "data-shown": "false", tabindex: -1 }, [
      h("div", { class: "cds-verdict-top" }, [d.chip, d.chipMeaning]), d.verdictWait, d.verdictBody]);
    section.appendChild(d.verdict);
    app.appendChild(section);
  }

  function setChip(outcome) {
    var d = S.dom, shown = !!OUTCOME_WORD[outcome];
    d.chip.setAttribute("data-outcome", shown ? outcome : "pending");
    clear(d.chip);
    append(d.chip, [outcomeMark(shown ? outcome : "pending", 14), shown ? OUTCOME_WORD[outcome] : "Not yet"]);
    d.chipMeaning.textContent = shown ? OUTCOME_MEANS[outcome] : "";
  }

  /* the result line of the control bar: the attack in a sentence until the verdict, then the verdict */
  function setResult(outcome, headline) {
    var d = S.dom, shown = !!OUTCOME_WORD[outcome];
    d.result.setAttribute("data-outcome", shown ? outcome : "pending");
    d.blurb.hidden = shown;
    d.resultWhen.hidden = shown;
    d.resultLink.hidden = !shown;
    if (!shown) return;
    d.resultChip.setAttribute("data-outcome", outcome);
    clear(d.resultChip);
    append(d.resultChip, [outcomeMark(outcome, 14), OUTCOME_WORD[outcome]]);
    d.resultHead.textContent = headline || OUTCOME_MEANS[outcome];
    d.resultLink.setAttribute("aria-label", "Verdict: " + OUTCOME_WORD[outcome] + ". " + (headline || "") + " Go to the details.");
  }

  function fillVerdict(show) {
    var d = S.dom, trace = S.trace, v = trace.verdict || {};
    d.verdict.setAttribute("data-shown", show ? "true" : "false");
    d.verdict.setAttribute("data-outcome", show ? v.outcome : "pending");
    setChip(show ? v.outcome : null);
    setResult(show ? v.outcome : null, v.headline);
    clear(d.verdictBody);
    if (!show) return;
    var checks = h("ul", { class: "cds-checks" });
    (v.checks || []).forEach(function (check) {
      checks.appendChild(h("li", { class: "cds-check", "data-ok": check.ok ? "true" : "false" }, [
        h("span", { class: "cds-check-mark" }, [h("span", { "aria-hidden": "true", text: check.ok ? "✓" : "✕" }), h("span", { class: "cds-vh", text: check.ok ? "Holds. " : "Fails. " })]),
        h("span", { text: check.text })
      ]));
    });
    /* the checks are the evidence, one click away: headline and figures first */
    var n = (v.checks || []).length;
    var box = h("details", { class: "cds-checks-box" }, [
      h("summary", { class: "cds-kicker cds-checks-label", text: n + (n === 1 ? " check" : " checks") + " tested in the run" }), checks]);
    append(d.verdictBody, [
      h("p", { class: "cds-vh", text: "Verdict: " + (OUTCOME_WORD[v.outcome] || v.outcome) + "." }),
      h("h3", { class: "cds-verdict-head", text: v.headline || "" }),
      h("p", { class: "cds-verdict-detail", text: v.detail || "" }),
      box
    ]);
  }

  /* ------------------------------------------------------------------ Q&A: explanation, provenance, limits */

  function buildQA(app) {
    var d = S.dom;
    var section = h("section", { class: "cds-page cds-qa", id: "cds-explain", "aria-labelledby": "cds-explain-h" });
    section.appendChild(h("h2", { id: "cds-explain-h", text: "About this attack" }));
    d.story = h("div", { class: "cds-story", id: "cds-story" });
    section.appendChild(d.story);
    d.qa = h("div", { class: "cds-qa-list" });
    section.appendChild(d.qa);
    app.appendChild(section);
    var site = CDSDemo.site || {};
    var idx = S.index || {};
    if (EMBED) return;
    app.appendChild(h("footer", { class: "cds-page cds-foot" }, [
      site.brand === false ? null : h("span", { text: site.brand || "cds_link" }),
      h("span", { text: [idx.title, idx.protocol].filter(Boolean).join(", ") }),
      h("span", { text: "Recorded runs of the project's code. Every figure comes from the recording." })
    ]));
  }

  function facts(pairs) {
    var dl = h("dl", { class: "cds-facts" });
    pairs.forEach(function (p) {
      if (p[1] === undefined || p[1] === "") return;
      append(dl, [h("dt", { text: p[0] }), h("dd", null, p[1])]);
    });
    return dl;
  }

  function qaRow(id, question, body, open) {
    var row = h("details", { class: "cds-qa-row", id: id });
    if (open) row.open = true;
    row.appendChild(h("summary", { id: id + "-h" }, [h("span", { text: question }), h("span", { class: "cds-plus", "aria-hidden": "true" })]));
    row.appendChild(h("div", { class: "cds-qa-body" }, body));
    return row;
  }

  function fillQA() {
    var d = S.dom, trace = S.trace, ex = trace.explain || {}, gap = trace.verdict && trace.verdict.outcome === "gap";
    var idx = S.index || {}, rec = idx.recorded || {}, tr = trace.recorded || {};
    var opened = {};
    Array.prototype.forEach.call(d.qa.querySelectorAll("details"), function (row) { opened[row.id] = row.open; });
    var keep = function (id, dflt) { return id in opened ? opened[id] : dflt; };
    clear(d.qa);
    /* the story in three short parts, read without a click: the attack, the response, why it holds */
    clear(d.story);
    [["cds-qa-attacker", "What the attacker does", ex.attacker],
     ["cds-qa-defense", "How the link responds", ex.defense],
     ["cds-qa-why", gap ? "Why it works, and what would stop it" : "Why that is enough", ex.why]].forEach(function (part) {
      if (!part[2]) return;
      d.story.appendChild(h("div", { class: "cds-story-part", id: part[0] }, [
        h("h3", null, [h("span", { class: "cds-story-num", "aria-hidden": "true", text: String(d.story.childNodes.length + 1) }), part[1]]),
        h("p", { text: part[2] })]));
    });
    d.story.hidden = !d.story.firstChild;
    /* then two questions, closed: the log and how it was recorded.  Both lanes' logs are drawn only while
       open (renderLog) */
    var logRow = qaRow("cds-qa-log", "What happened, step by step?", d.logs, keep("cds-qa-log", false));
    d.qa.appendChild(logRow);
    S.logOpen = logRow.open;
    logRow.addEventListener("toggle", function () {
      S.logOpen = logRow.open;
      S.lanes.forEach(function (L) { L.logIdx = -1; renderLog(L, S.t); });
    });
    var seed = tr.seed === null || tr.seed === undefined ? "None. The run uses no randomness." : String(tr.seed);
    var recorded = [
      h("p", { text: "Both lanes are recordings of the project's real code, run in a simulator on one computer. These are the exact program, version and settings used." }),
      facts([
        ["Specified in", ex.spec ? h("code", { text: ex.spec }) : ""],
        ["Scenario", h("code", { text: trace.id })],
        ["Program", h("code", { text: rec.program || "" })],
        ["Harness", rec.harness],
        ["Source", h("code", { text: rec.source || "" })],
        ["Recorded", rec.date],
        ["Seed", seed],
        ["Mode", tr.mode],
        ["Clock", trace.time.label + ", in " + trace.time.unit + ", slowed for viewing. Not a measured speed."],
        ["Data", h("code", { text: S.opts.data + trace.id + ".js" })]
      ])];
    var params = (tr.params || []).map(function (p) { return [p.label, p.value]; });
    if (params.length) recorded.push(h("h3", { text: "Parameters" }), facts(params));
    if ((rec.limits || []).length) {
      var limits = h("ul", { class: "cds-limits" });
      rec.limits.forEach(function (text) { limits.appendChild(h("li", { text: text })); });
      recorded.push(h("h3", { text: "Limits" }), limits);
    }
    var cmds = (S.opts.commands || []).join("\n");
    if (cmds) recorded.push(h("h3", { text: "Reproduce (from the repository root)" }), h("code", { class: "cds-cmd", text: cmds }));
    d.qa.appendChild(qaRow("cds-provenance", "How was this recorded, and what are its limits?", recorded, keep("cds-provenance", false)));
  }

  /* ------------------------------------------------------------------ choosing and loading a scenario */

  function choose(id, how, fromUser) {
    var entry = scenarioEntry(id);
    if (!entry) return;
    if (fromUser) { try { global.history.replaceState(null, "", "#" + id); } catch (e) { /* sandboxed */ } }
    if (how === "pick" && reducedMotion()) how = "rest";
    markCard(id);
    pause();
    S.id = id;
    var token = ++S.loadToken;
    var d = S.dom;
    if (registry.traces[id]) { apply(registry.traces[id], how); return; }
    d.stage.setAttribute("data-state", "loading");
    d.stage.setAttribute("aria-busy", "true");
    d.status.hidden = false;
    d.status.removeAttribute("data-kind");
    d.status.textContent = "Loading the recording of " + entry.title + ".";
    var src = S.opts.data + id + ".js";
    var tag = h("script", { src: src, "data-cds-trace": id });
    tag.onload = function () {
      if (token !== S.loadToken) return;
      if (registry.traces[id]) apply(registry.traces[id], how);
      else fail(entry, src, "The file loaded but holds no recording named " + id + ".");
    };
    tag.onerror = function () {
      if (tag.parentNode) tag.parentNode.removeChild(tag);
      if (token !== S.loadToken) return;
      fail(entry, src, "The file is missing or could not be read.");
    };
    doc.body.appendChild(tag);
  }

  function fail(entry, src, why) {
    var d = S.dom;
    S.trace = null;
    d.stage.setAttribute("data-state", "error");
    d.stage.removeAttribute("aria-busy");
    d.title.textContent = entry.title;
    d.blurb.textContent = entry.blurb;
    d.status.hidden = false;
    d.status.setAttribute("data-kind", "error");
    clear(d.status);
    append(d.status, [h("strong", { text: "This recording did not load. " }), "The page asked for ", h("code", { text: src }), ". " + why]);
    d.verdict.setAttribute("data-shown", "false");
    d.verdict.setAttribute("data-outcome", "pending");
    clear(d.verdictBody);
    setChip(null);
    setResult(null);
    d.resultWhen.textContent = "No verdict.";
    d.chipMeaning.textContent = "No verdict. The recording is not available.";
    d.verdictWait.textContent = "No verdict. The recording is not available.";
    clear(d.story);
    d.story.hidden = true;
    clear(d.qa);
    d.qa.appendChild(h("p", { class: "cds-small", text: "Not available. The recording did not load." }));
  }

  function apply(trace, how) {
    var d = S.dom;
    S.trace = trace;
    S.prep = prepare(trace);
    S.duration = trace.time && trace.time.duration > 0 ? trace.time.duration : 1;
    S.digits = timeDigits(S.duration);
    S.verdictAt = trace.verdict && typeof trace.verdict.at === "number" ? trace.verdict.at : S.duration;
    S.whole = Number.isInteger(S.duration) && Number.isInteger(S.verdictAt) &&
      Array.prototype.every.call(S.prep.steps, Number.isInteger) &&
      (trace.markers || []).every(function (m) { return Number.isInteger(m.t); });
    S.verdictShown = null;
    d.stage.setAttribute("data-state", "ready");
    d.stage.removeAttribute("aria-busy");
    d.status.hidden = true;
    d.title.textContent = trace.title;
    d.blurb.textContent = trace.blurb;

    S.lanes.forEach(function (L, i) {
      var lane = trace.lanes[i];
      L.dom.lane.setAttribute("data-role", lane.role);
      L.dom.role.setAttribute("data-role", lane.role);
      clear(L.dom.role);
      append(L.dom.role, [roleMark(lane.role), ROLE_WORD[lane.role] || lane.role]);
      L.dom.label.textContent = lane.label;
      /* the reference lane's row faces the attack picker: say what it is rather than leave it empty */
      var note = lane.note || (lane.role === "reference" ? "No attacker. Here for comparison." : "");
      L.dom.note.textContent = note;
      L.dom.note.hidden = !note;
      L.dom.logHead.textContent = lane.label;
      L.caption = "";
      L.logIdx = -1;
      L.statusIdx = -1;
    });
    buildCounters(trace);

    /* scrubber */
    d.range.max = String(S.duration);
    clear(d.ticks);
    var ticks = (trace.markers || []).map(function (m) { return { t: m.t, label: m.label, kind: m.kind }; });
    ticks.push({ t: S.verdictAt, label: "Verdict", kind: "verdict" });
    ticks.forEach(function (m, i) {
      var b = h("button", { type: "button", class: "cds-tick", id: "cds-marker-" + i, "data-kind": m.kind, style: "--at:" + Math.max(0, Math.min(1, m.t / S.duration)) });
      var text = timeText(m.t) + "  " + m.label;
      b.setAttribute("aria-label", "Marker at " + timeText(m.t) + ": " + m.label + ". Go there.");
      b.addEventListener("mouseenter", function () { tip(b, text); });
      b.addEventListener("mouseleave", function () { if (doc.activeElement !== b) hideTip(); });
      b.addEventListener("focus", function () { tip(b, text); });
      b.addEventListener("blur", hideTip);
      b.addEventListener("click", function () { pause(); seek(m.t); b.focus(); tip(b, text); });
      d.ticks.appendChild(b);
    });
    d.verdictWait.textContent = "";
    append(d.verdictWait, [outcomeMark("pending", 16), "Verdict at " + timeText(S.verdictAt) + "."]);
    /* in the control bar the verdict is pointed at, not timed: the diamond is its mark on the scrubber */
    clear(d.resultWhen);
    append(d.resultWhen, ["Verdict at ", h("span", { class: "cds-result-mark", "aria-hidden": "true" }),
      h("span", { class: "cds-vh", text: timeText(S.verdictAt) })]);

    fillQA();

    /* the lane views: load, view, fit, then draw */
    S.lanes.forEach(function (L, i) {
      if (L.view && typeof L.view.load === "function") { try { L.view.load(trace, trace.lanes[i]); } catch (e) { report(e); } }
    });
    setView(S.view);
    S.lanes.forEach(function (L) { L.width = L.dom.host.clientWidth; L.ratio = global.devicePixelRatio || 1; fitLane(L); });

    S.t = how === "rest" ? S.duration : 0;
    renderAll(true);
    if (how === "pick") play();
  }

  /* The counters of both lanes as one table: a row of labels, then a row per lane.  (The rows are DOM groups
     with table roles; the stylesheet lays them out across on a wide page and down on a narrow one.) */
  function buildCounters(trace) {
    var box = S.dom.counts;
    clear(box);
    var first = (trace.lanes[0] && trace.lanes[0].counters) || [];
    box.hidden = !first.length;
    box.style.setProperty("--n", String(first.length));
    var head = h("div", { role: "row", class: "cds-counts-row" }, h("span", { role: "columnheader", class: "cds-counts-corner" }, h("span", { class: "cds-vh", text: "Lane" })));
    first.forEach(function (counter) { head.appendChild(h("span", { role: "columnheader", class: "cds-counts-label", text: counter.label })); });
    if (first.length) box.appendChild(head);
    S.lanes.forEach(function (L, i) {
      var lane = trace.lanes[i] || {};
      var row = h("div", { role: "row", class: "cds-counts-row", "data-role": lane.role },
        h("span", { role: "rowheader", class: "cds-counts-lane" }, [h("span", { class: "cds-counts-dot", "aria-hidden": "true" }), lane.label]));
      L.values = [];
      L.counterDom = (lane.counters || []).map(function (counter) {
        var value = h("span", { class: "cds-counter-value", text: "" });
        var say = h("span", { class: "cds-vh", text: "" });
        var cell = h("span", { role: "cell", class: "cds-counter", "data-id": counter.id }, [value, say]);
        row.appendChild(cell);
        L.values.push(null);
        return { li: cell, value: value, say: say, differs: null };
      });
      if (first.length) box.appendChild(row);
    });
  }

  /* ------------------------------------------------------------------ time */

  function schedule() {
    if (!S.raf && !doc.hidden) S.raf = global.requestAnimationFrame(frame);
  }

  function frame(ts) {
    S.raf = 0;
    if (!S.playing || !S.trace) return;
    if (S.last !== null) {
      var playback = S.trace.time.playback_s > 0 ? S.trace.time.playback_s : 20;
      var dt = Math.min(0.25, (ts - S.last) / 1000);
      S.t = Math.min(S.duration, S.t + dt * S.speed * S.duration / playback);
    }
    S.last = ts;
    if (S.t >= S.duration) { S.t = S.duration; S.playing = false; }
    renderAll(false);
    if (S.playing) schedule();
  }

  function play() {
    if (!S.trace) return;
    if (S.t >= S.duration - eps()) S.t = 0;
    S.playing = true;
    S.last = null;
    renderAll(false);
    schedule();
  }

  function pause() {
    if (!S) return;
    S.playing = false;
    if (S.raf) global.cancelAnimationFrame(S.raf);
    S.raf = 0;
    if (S.trace) updatePlay();
  }

  function togglePlay() { if (S.playing) pause(); else play(); }

  function seek(t) {
    if (!S.trace) return;
    S.t = Math.max(0, Math.min(S.duration, t));
    renderAll(false);
  }

  function step(direction) {
    if (!S.trace) return;
    pause();
    var steps = S.prep.steps, t = S.t, e = eps(), target;
    if (direction > 0) {
      var i = upperBound(steps, t + e);
      target = i < steps.length ? steps[i] : S.duration;
    } else {
      var j = upperBound(steps, t - e) - 1;
      while (j >= 0 && steps[j] >= t - e) j--;
      target = j >= 0 ? steps[j] : 0;
    }
    seek(target);
  }

  /* ------------------------------------------------------------------ drawing a moment */

  function renderAll(full) {
    var t = S.t;
    S.lanes.forEach(function (L) { safeRender(L, t); });
    renderCounters(t, full);
    S.lanes.forEach(function (L) { renderLog(L, t); });
    var shown = t >= S.verdictAt - eps();
    if (shown !== S.verdictShown) { S.verdictShown = shown; fillVerdict(shown); }
    var d = S.dom;
    if (parseFloat(d.range.value) !== t) d.range.value = String(t);
    d.range.style.setProperty("--p", (t / S.duration * 100).toFixed(3) + "%");
    d.range.setAttribute("aria-valuetext", timeText(t) + " of " + timeText(S.duration));
    renderClock();
    updatePlay();
    if (S.hot) S.hot();                   /* the tooltip under a resting pointer keeps up with the replay */
  }

  function updatePlay() {
    var d = S.dom, atEnd = S.t >= S.duration - eps();
    var mode = S.playing ? "pause" : atEnd ? "replay" : "play";
    if (d.play.getAttribute("data-mode") === mode) return;
    d.play.setAttribute("data-mode", mode);
    var word = mode === "pause" ? "Pause" : mode === "replay" ? "Replay" : "Play";
    d.play.setAttribute("aria-label", word);
    d.play.setAttribute("title", word + " (Space)");
    clear(d.play);
    append(d.play, [icon(mode), h("span", { class: "cds-btn-text", text: word })]);
  }

  /* the clock strip: "<Label> 12.5 of 330.0 ms" */
  function renderClock() {
    var d = S.dom, tm = S.trace.time;
    var label = tm.label ? capital(tm.label) : "Time";
    clear(d.clockTime);
    append(d.clockTime, [label + " ", h("b", { text: fmtT(S.t) }), " of ", h("b", { text: fmtT(S.duration) + " " + tm.unit })]);
  }

  function renderCounters(t, full) {
    var a = S.lanes[0], b = S.lanes[1], pa = S.prep.lanes[0], pb = S.prep.lanes[1];
    var na = upperBound(pa.times, t), nb = upperBound(pb.times, t);
    var count = Math.max(pa.counters.length, pb.counters.length);
    /* Once the verdict is in, mark each second-lane figure that differs from the first lane's.  Not during
       play: the two runs drift apart by a packet or two without meaning anything. */
    var settled = t >= S.verdictAt;
    var other = (S.trace.lanes[0].role === "reference" ? "untouched" : S.trace.lanes[0].label.toLowerCase());
    for (var k = 0; k < count; k++) {
      var va = pa.counters[k] ? pa.counters[k].pre[na] : null;
      var vb = pb.counters[k] ? pb.counters[k].pre[nb] : null;
      var differs = settled && va !== null && vb !== null && Math.abs(va - vb) > 1e-9;
      [[a, va], [b, vb]].forEach(function (pair, side) {
        var L = pair[0], v = pair[1], cd = L.counterDom && L.counterDom[k];
        if (!cd) return;
        if (full || L.values[k] !== v) { L.values[k] = v; cd.value.textContent = fmt(v); }
        var mark = side === 1 && differs;
        if (full || cd.differs !== mark || (mark && cd.diffFor !== va)) {
          cd.differs = mark;
          cd.diffFor = va;
          cd.li.setAttribute("data-differs", mark ? "true" : "false");
          cd.say.textContent = mark ? " (" + other + ": " + fmt(va) + ")" : "";     /* the eye has it in the row above */
        }
      });
    }
  }

  /* the newest line of the lane's log is the status line at the foot of the drawing; the whole log, with
     the lines still to come dimmed, sits in "About this attack" behind "What happened, step by step?" */
  function renderLog(L, t) {
    var P = S.prep && S.prep.lanes[L.index];
    if (!P) return;
    var n = upperBound(P.logTimes, t);
    if (n !== L.statusIdx) {
      L.statusIdx = n;
      var st = L.dom.status, last = n > 0 ? P.log[n - 1] : null;
      clear(st);
      st.setAttribute("data-level", last ? last.level : "none");
      if (last) append(st, [h("span", { class: "cds-level-glyph", "aria-hidden": "true", text: LEVEL_GLYPH[last.level] || "·" }), h("span", { class: "cds-vh", text: last.level + ": " }), last.text]);
      else st.textContent = P.log.length ? "Nothing logged yet." : "This lane has no log.";
    }
    if (!S.logOpen || n === L.logIdx) return;
    L.logIdx = n;
    var ol = L.dom.log;
    clear(ol);
    if (!P.log.length) { ol.appendChild(h("li", { class: "cds-log-empty", text: "This lane has no log." })); return; }
    for (var i = 0; i < P.log.length; i++) {
      var entry = P.log[i], later = i >= n;
      ol.appendChild(h("li", { class: "cds-log-line", "data-level": entry.level, "data-later": later ? "true" : "false" }, [
        h("span", { class: "cds-log-t", text: fmtT(entry.t) }),
        h("span", { class: "cds-level", "data-level": entry.level }, [h("span", { "aria-hidden": "true", text: (LEVEL_GLYPH[entry.level] || "·") + " " }), entry.level]),
        h("span", { class: "cds-log-text" }, [later ? h("span", { class: "cds-vh", text: "Later: " }) : null, entry.text])
      ]));
    }
  }

  /* test hooks: read-only state and a seek, for the kit's own checks */
  CDSDemo.state = function () {
    if (!S) return null;
    var counters = S.lanes.map(function (L) {
      return (L.counterDom || []).map(function (cd) { return cd.value.textContent; });
    });
    return { id: S.id, t: S.t, duration: S.duration, playing: S.playing, view: S.view, speed: S.speed,
             verdict: S.verdictShown, counters: counters };
  };
  CDSDemo.seek = function (t) { if (S) { pause(); seek(t); } };
})(window);

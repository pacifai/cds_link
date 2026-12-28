# The replay kit: reference for page authors

The kit is `demos/shared/`: `demo.css` (every token and component), `demo.js` (the engine, one global `CDSDemo`) and `site.js` (brand text and links).  A demo page supplies a short lead and a **lane view**: the code that draws one lane.  The engine builds everything else from `data/index.js` and the traces (the recording format is in [../README.md](../README.md#recording-format)).  Section 9 lists what it builds.

A page can open on a plain view of the traffic (the *wire*) and carry a **lens** that shows a second, fuller view under the pointer; one button then shows the whole drawing that way (sections 3, 5 and 6). The fixture does this.  The edge and guard pages show only the fuller view.

This file is the whole interface; you should not need to read `demo.js`.  The worked example is the fixture, `demos/shared/fixture/` (`fixture.js` is a complete lane view of about 190 lines).

## Contents

- [1. The page skeleton](#1-the-page-skeleton)
- [2. Script order](#2-script-order)
- [3. `CDSDemo.start(options)`](#3-cdsdemostartoptions)
- [4. The lane view contract](#4-the-lane-view-contract)
- [5. The `api`](#5-the-api)
  - [Properties](#properties)
  - [Data](#data)
  - [Formatting](#formatting)
  - [Drawing](#drawing)
  - [Tooltip and keyboard route](#tooltip-and-keyboard-route)
  - [Other](#other)
- [6. Views, the lens and the legend](#6-views-the-lens-and-the-legend)
- [7. The shared state vocabulary](#7-the-shared-state-vocabulary)
- [8. CSS classes and tokens a lane view may use](#8-css-classes-and-tokens-a-lane-view-may-use)
- [9. Built-in behavior](#9-built-in-behavior)
- [10. Rules for lane views](#10-rules-for-lane-views)
- [11. The fixture](#11-the-fixture)
- [12. The bundler](#12-the-bundler)

## 1. The page skeleton

Copy this to `demos/<demo>/index.html` and fill in the three marked places.  Keep the ids.  Keep every reference relative: the bundler maps `../shared/` and your own folder, and refuses anything else.

```html
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Edge link replay demo | cds_link</title>                       <!-- 1. title -->
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Instrument+Sans:wght@400;500;600;700&amp;family=JetBrains+Mono:wght@400;500;700&amp;family=Newsreader:opsz,wght@6..72,400&amp;display=swap">
<link rel="stylesheet" href="../shared/demo.css">
</head>
<body>
<header id="cds-masthead"></header>
<main>
  <section class="cds-page cds-lead" id="cds-lead">                        <!-- 2. the lead: no numbers -->
    <div class="cds-lead-title">
      <p class="cds-tag" id="cds-tag">Edge link, protocol version 9</p>
      <h1>A short name for the demo</h1>
    </div>
    <div class="cds-lead-text">
      <p class="cds-question">The question the demo answers, with <span class="cds-mark">one highlighted phrase</span>?</p>
      <p>One or two short sentences about what the visitor is looking at.</p>
    </div>
  </section>
  <div id="cds-app"></div>
</main>
<script src="../shared/demo.js"></script>
<script src="../shared/site.js"></script>
<script src="data/index.js"></script>
<script src="edge.js"></script>                                           <!-- 3. your lane view -->
</body>
</html>
```

- `#cds-masthead` is filled by the engine, as one row:
  - at the left, the brand, then the demos (`nav#cds-subnav`: `01 Edge link` and `02 Guard`, the current one underlined);
  - at the right, a green dot and a mono line built from the index (`<protocol> · recorded <date>`); a button (`#cds-recorded`) that opens and focuses the row "How was this recorded, and what are its limits?" (`details#cds-provenance`); then the theme control.

  The header scrolls away with the page; only the control bar stays in view.
- The lead is kept short so that the replay starts high on the page.  `.cds-lead-title` (the tag and the h1) and `.cds-lead-text` (the question and a line under it) sit side by side from 1040 px and stack below; a lead without the two wrappers stacks at every width.
- `#cds-tag` (the mint tag above the h1) keeps the page's own text; if it is empty the engine fills it with the index's title and protocol.
- `.cds-question` is the lead question (18 px, ink); `.cds-mark` gives one phrase the butter highlight.
- `#cds-app` is filled by the engine with everything below the lead.  Do not put anything else in it.
- No inline styles or scripts are needed.  If you add an inline `<script>`, it must not contain `</script` or `<!--`, or the single-file bundle is refused.
- The lead holds no run-specific figure (rule 1 of [the rules the demos follow](../README.md#rules-the-demos-follow)): a protocol version is fine; a packet count is not.

## 2. Script order

1. `../shared/demo.js` defines `CDSDemo` (with `addIndex`, `addTrace`, `start`, `landing`, `site`).
2. `../shared/site.js` sets `CDSDemo.site = { brand, links: { home, edge, guard } }`.  Links are relative to a demo page; `null` shows as plain text.  The bundler rewrites this file.
3. `data/index.js` calls `CDSDemo.addIndex({...})`.
4. Your script, which calls `CDSDemo.start({...})` once, at the end.

Traces (`data/<id>.js`) are **not** included by the page.  The engine adds a `<script>` tag for a trace when it is first needed, unless the trace is already registered (the single-file bundle registers all of them inline after `data/index.js`).

Optional: `CDSDemo.site.names = { edge: "...", guard: "..." }` overrides the header's demo names (default "Edge link" and "Guard").

The landing page calls `CDSDemo.landing()`, which builds the header with demo links taken from the page's own `.cds-demo-link[data-demo]` anchors (so the bundler's rewriting of those anchors carries over), with no provenance line.  Its lead takes the class `cds-lead-home`, which gives it more room.

## 3. `CDSDemo.start(options)`

```js
CDSDemo.start({
  demo: "edge",                   // "edge" or "guard"; marks the current demo in the masthead
  views: [                        // the views of the drawing; see section 6
    { id: "wire",   label: "On the wire", note: "One sentence.", legend: [ /* items */ ] },
    { id: "inside", label: "X-ray",       note: "One sentence.", legend: [ /* items */ ] }
  ],
  createLane: function (host, api) { return { load, render, setView, resize }; },   // section 4
  view: "wire",                   // optional: the view shown first (default: the first in views)
  lens: "inside",                 // optional: the view the lens shows (section 6); its label names the button
  data: "data/",                  // optional: folder of index.js and <id>.js, relative to the page
  current: "edge",                // optional: which demo the masthead marks (default: demo; null marks none)
  commands: ["make demo-data", "make demo-check"]   // optional: shown under "Regenerate and check the data"
});
```

| option       | type                 | default                                | meaning |
|--------------|----------------------|----------------------------------------|---------|
| `demo`       | string               | none                                   | Your demo.  A mismatch with the index's `demo` prints a console warning. |
| `views`      | array of view        | `[]`                                   | The views of the drawing.  With one view, no view switch is shown; with none, `setView` gets `null`. |
| `createLane` | function             | none                                   | Called once per lane, at start, with an empty host and that lane's `api`. |
| `view`       | string               | `views[0].id`                          | The first view.  The choice then persists across scenarios. |
| `lens`       | string               | none                                   | The id of the view the lens shows.  The bar then holds one button for it (`#cds-lens`, labeled with that view's `label`) in place of a view switch.  Without it, two or more views get a segmented switch. |
| `viewsLabel` | string               | `"View"`                               | What the segmented switch is called for screen readers, and in its "i" ("About the …s").  The edge demo's views are its two directions, so it passes `"Direction"`. |
| `data`       | string               | `"data/"`                              | Prefix of the trace files.  Keep the default. |
| `current`    | string or `null`     | `demo`                                 | Masthead mark.  The fixture passes `null`. |
| `commands`   | array of string      | `["make demo-data", "make demo-check"]`| Shell lines shown in the provenance. |

Call `start` once.  It throws only if the page has no `#cds-app`.  If no index was registered it shows a plain error message in `#cds-app`.

## 4. The lane view contract

```js
createLane: function (host, api) {
  // host: an empty <div class="cds-view"> on the lane's paper (.cds-paper, which has the padding);
  // the host itself has none, and the engine puts the lane's status line under it on the same paper.
  // Build your DOM and canvases here, once.  api is this lane's API (section 5).
  return {
    load:    function (trace, lane) {},  // a new scenario: index the rows, build what does not change with time
    render:  function (t) {},            // draw the lane as it stands at time t
    setView: function (id) {},           // the view changed (also called after every load)
    resize:  function () {},             // the host changed width; canvases from api.canvas are already refitted
    theme:   function () {}              // optional: the theme changed; render(t) follows anyway
  };
}
```

Order of calls for each scenario: `load(trace, lane)`, `setView(current)`, the engine refits your canvases, `resize()`, `render(t)`.  After that `render(t)` is called on every frame while playing, after every seek, step, view change, theme change and resize, and whenever the lens moves.  A view change is `setView(id)`, a refit, `resize()`, `render(t)`.  The views may differ in height (return it from the canvas's `height` function), but keep what they share in the same place, so that changing views recolors the picture without moving it.

Rules for `render(t)`:

- **Pure in `t`.**  The visitor scrubs and steps to any `t` in any order.  Derive everything from `t` and the trace: `api.upto(lane, t)` gives the number of rows at or before `t`.  Keep no state that accumulates from frame to frame.
- **Cheap.**  A frame should cost a binary search and one pass over what is on screen.  Index the rows in `load` (for example, a cell position per row), not in `render`.  6,000 rows per lane must stay smooth; the fixture draws 5,805 cells per lane at 55 frames a second in headless Chrome.
- **Read colors in `render`**, through `api.color(token)`.  They change with the theme.
- **Both lanes the same height.**  The two lanes are rows of one grid, so their views line up when the two heights match.  Compute the height from what both lanes share (the trace's layout, the block count, the host width), not from this lane's events.  `api.other` is the other lane if you need it.
- **Never throw.**  The engine catches and logs errors from your methods, but the lane will be blank.

The engine owns the lane head (the label and the lane's `note`), the status line at the foot of the paper (the newest log line at `t`), the counters and the log.  Do not draw those yourself.  Name the rows or tracks of the drawing in the drawing itself (a left margin, as both demos do); where it is too narrow for that, a caption can go to the key under the control bar through `api.info(text)`.

## 5. The `api`

Each lane gets its own `api`.  Properties are live (they read the current state each time).

### Properties

| name          | value |
|---------------|-------|
| `api.index`   | 0 for the first lane, 1 for the second. |
| `api.trace`   | The current trace object, or `null`. |
| `api.lane`    | This lane's object in the trace (`trace.lanes[api.index]`). |
| `api.other`   | The other lane's object. |
| `api.view`    | The current view id. |
| `api.lensView`| The id of the view the lens shows (`start`'s `lens`), or `null`.  The lens is in use while `api.view` is another view. |
| `api.t`       | The current time. |
| `api.duration`| `trace.time.duration`. |
| `api.unit`    | `trace.time.unit`, for example `"ms"`. |
| `api.reduced` | `true` when the visitor prefers reduced motion.  Draw no animation of your own then. |
| `api.shapes`  | `["filled", "hollow", "crossed", "ringed", "striped", "slot"]`. |

### Data

`api.upto(lane, t)` returns the number of rows of `lane` with time at or before `t` (binary search, cached per lane).  Rows `0 .. n-1` have happened at `t`.
```js
var n = api.upto(lane, t);
for (var i = 0; i < n; i++) { /* rows[i] has happened */ }
```

`api.col(laneOrTrace, field)` returns the column index of an event field, or -1.
```js
var RX = api.col(lane, "rx");
if (row[RX] === "refused") { /* ... */ }
```

`api.label(trace, field, id)` returns the legend label of an enumerated value, or the id itself.
```js
api.label(trace, "wire", "dropped");   // "dropped by the attacker"
api.label(trace, "rx", null);          // ""
```

`api.valueAt(seriesOrPoints, t)` returns the value of a step series at `t` (the last point at or before `t`), or `null` before the first point.
```js
var cap = api.valueAt(lane.series[1], t);   // a series object or its points array
if (cap !== null) { /* draw the limit */ }
```

### Formatting

`api.fmt(n [, digits])` formats a number with thousands separators.  Integers print whole; other numbers print up to 3 decimals, or exactly `digits` decimals.
```js
api.fmt(1234567);      // "1,234,567"
api.fmt(12.5, 2);      // "12.50"
```

`api.time(t)` formats a time in the trace's unit, with as many decimals as the clock shows.
```js
api.time(12.5);        // "12.5 ms" for a trace of 330 ms
tipText = "Sent at " + api.time(row[0]);
```

`api.capital(text)` capitalizes the first letter; `api.sentence(text)` also ends it with a full stop unless it already ends in `.`, `!` or `?`.  Both turn `null` into `""`.  `api.orList(words)` joins words with commas and a final "or".  Use them to turn the trace's lowercase legend labels into tooltip lines.
```js
api.sentence(api.label(trace, "wire", "dropped"));   // "Dropped by the attacker."
api.orList(["altered", "repeated", "forged"]);        // "altered, repeated or forged"
```

### Drawing

`api.canvas(parent, { height, width, label })` appends a `<canvas>` to `parent` and returns an object `{ el, ctx, width, height, ratio, fit(), setHeight(h), clear() }`.  The canvas takes the parent's content width and the device pixel ratio; `ctx` is already scaled so that one unit is one CSS pixel, and `width`/`height` are in CSS pixels.  `height` is a number or a function `(width) -> number`; `width` is an optional function `(available) -> number`.  `label` makes it `role="img"` with that `aria-label`.  The engine refits every canvas made this way before `resize()`, so you never call `fit()` yourself unless you change the height outside `resize` (use `setHeight(h)`).
```js
var grid = api.canvas(host, { height: function (w) { return layoutFor(w).height; } });
grid.clear(); grid.ctx.fillRect(0, 0, 10, 10);
```

`api.color(token)` returns the resolved color of a token (with or without the leading `--`), cached until the theme changes.  `api.alpha(color, a)` returns the color with opacity `a` (hex or `rgb()` input).
```js
ctx.fillStyle = api.color("k-data");
ctx.fillStyle = api.alpha(api.color("attack"), 0.3);
```

`api.font(px, weight, face)` returns a canvas font string from the face tokens; `face` is `"mono"` (default), `"body"` or `"display"`.
```js
ctx.font = api.font(11, 500, "mono");
ctx.fillText(api.fmt(count), x, y);
```

`api.shape(ctx, kind, x, y, w, h, color [, { line, edge }])` draws one cell of the shared state vocabulary (section 7) in the rectangle `x, y, w, h`.  `line` overrides the stroke width (default `round(min(w,h)/7)`, at least 1).  `edge` adds a 1 px outline in that color to a `filled` or `ringed` cell: use it for a pale fill, as a repair packet is drawn (`k-repair` fill, `k-repair-edge` edge).  Below 4 px a cell degrades to a faint fill, so give cells at least 6 px.
```js
api.shape(ctx, "crossed", x, y, 10, 10, api.color("bad"));
api.shape(ctx, row[RX] === "rebuilt" ? "ringed" : "filled", x, y, s, s, api.color("k-data"));
```

`api.outline(ctx, x, y, size, focused)` rings the cell of side `size` at `x, y`: in ink for the mark under the pointer, or thicker in the focus color (`focused` true) for the keyboard's current item.
```js
if (k === focused) api.outline(ctx, x, y, s, true);
```

`api.swatch(kind, token [, size, edgeToken])` returns a small inline SVG of the same shape, colored by a token, for legends you build in HTML yourself (the engine's legend uses it).  Extra kinds for legends: `line`, `dashed`, `dot`, `ring`, `diamond`, `corner`, `rule`.
```js
var li = api.el("li", null, [api.swatch("hollow", "attack"), "dropped"]);
legendList.appendChild(li);
```

`api.stepChart(c, points, t, opts)` draws a step line of `points` (`[[t, v], ...]` or a series object) up to `t` into canvas `c`, with a baseline at 0, a dotted line at the largest value (labeled), an optional dashed limit line, and a cursor at `t`.  It returns `{ value, x(t), y(v), plot: { x, y, w, h } }`.  Clear the canvas first.  Options (all optional):

| option       | default            | meaning |
|--------------|--------------------|---------|
| `x, y, w, h` | the whole canvas   | the area to draw in, CSS pixels |
| `tMax`       | `api.duration`     | time at the right edge |
| `yMin, yMax` | 0 (or the minimum), 12 % above the maximum | the vertical range; only recorded values are labeled |
| `label`      | none               | title at top left; the value at `t` (with `unit`) is printed at top right |
| `unit`       | none               | unit after the value |
| `token`      | `"on"`             | color of the line and its light fill |
| `fill`       | `true`             | fill under the line |
| `limit`      | none               | a horizontal limit, **taken from the trace** (a series or a value in the trace) |
| `limitLabel` | none               | text at the right end of the limit line |
| `limitToken` | `"bad"`            | color of the limit line |
| `cursor`     | `true`             | draw the time cursor |
```js
chart.clear();
api.stepChart(chart, lane.series[0], t, { label: lane.series[0].label, unit: "bytes", limit: api.valueAt(lane.series[1], t), limitLabel: "Cap" });
```

`api.reveal(c, draw)` draws the lens.  Call it at the end of `render`, after the plain view is drawn, on each canvas that has a lens view.  If the lens is over that canvas (in this lane, or in the other lane at the same place: the engine shows it in both), the engine clips to the lens, wipes the paper inside it, calls `draw({ x0, y0, x1, y1 })` with the lens's bounding box, and draws the rim; `draw` paints the lens view with the same layout as the plain view, and may skip what lies outside the box.  It returns `true` if it drew.  It does nothing when there is no lens view, when the page is showing the lens view everywhere, or when the pointer is elsewhere, so the call needs no condition beyond the view.
```js
function paint(style) { /* every mark, in the style of the view named */ }
paint(view);
if (view !== "inside") api.reveal(grid, function () { paint("inside"); });
```

### Tooltip and keyboard route

`api.tip(target, text)` shows the single tooltip; `api.hideTip()` hides it.  `target` is a mouse or pointer event, an element (the tip goes above it), `{ x, y }` in viewport pixels, or `{ c, x, y }` with a canvas object from `api.canvas` and coordinates inside it.  Text may contain `\n`: the first line is set in bold, so make it what the mark is, and give each thing that happened to it a short line of its own.
```js
api.tip({ c: grid, x: cx, y: cy }, "Data packet · block 3, packet 7\nRefused: authentication failed.");
api.hideTip();
```

`api.hover(c, { hit, items, row, label, empty, focusItem, leave, lens })` wires a canvas for pointer, touch **and keyboard**.  This is the route that makes canvas details reachable without a mouse; use it on every canvas that has details.  While the lens is in use, the same route carries it: the pointer, a tap, or the keyboard's current item puts the lens there, and the tooltip stands beside it.

- `hit(x, y)` -> `{ text, x?, y? }` or `null`: what is under a canvas point.  Pointer moves and touches show `text` (at `x, y` if given, else at the pointer).  Describe the mark as the lens view shows it: that is the view the visitor is looking at under the pointer.
- `items()` -> `[{ x, y, text, dy? }, ...]`: the things a keyboard user can step through, in order, as of `api.t`.  Giving `items` makes the canvas focusable (`tabindex=0`).  When it is focused, Left and Right move by one item, Up and Down by `row` items (a number or a function), Home and End jump, Escape hides the tip and puts the lens down.  On keyboard focus the last item is shown.  These keys do not reach the transport while the canvas has focus; Space still plays and pauses.  `x, y` is where the tooltip points (the top of the mark); `dy` is how far below that the mark's middle is, where the lens is centered.
- `label`: the canvas's `aria-label`; say how to use it.
- `empty`: the text shown when `items()` is empty.
- `focusItem(item, index)`: called with the item the keyboard is on (or `null` on blur), so you can draw a focus ring in `render`; call `api.redraw()` from it.
- `leave()`: called when the pointer leaves or the focus goes, so you can drop a hover outline.
- `lens: false`: this canvas draws one picture for every view (a chart, say); the pointer carries no lens over it.
```js
api.hover(grid, { hit: cellAt, items: cellsUpToNow, row: function () { return perBlock; },
                  label: "Block grid. Arrow keys move between packets.", focusItem: function (it) { focus = it ? it.index : -1; api.redraw(); } });
```

### Other

`api.info(text)` sets this lane's caption in the key under the control bar, on a line of its own below the legend.  A drawing that names its own rows needs none: both demos give a caption only where the drawing is too narrow for its margin.  Both lanes usually give the same caption, and it is shown once; if they differ, each follows its lane's label.  Call it from `load` and `setView` (and from `resize`, if the caption depends on the layout); the engine clears it at each new scenario; `api.info("")` removes it.  One short sentence or two: how the drawing is ordered.  (The key already says how to use the lens.)
```js
api.info("Each column is a block, sent left to right: data on top, repair below the gap.");
```

`api.el(tag, attrs, children)` creates an element.  `attrs` keys are attribute names, plus `text` and `class`; `null`, `undefined` and `false` values are skipped.  `children` is a node, a string or an array.
```js
var cap = api.el("p", { class: "cds-small", text: "Forward channel, one row per block." });
host.appendChild(cap);
```

`api.clear(node)` removes every child of `node` and returns it.

`api.redraw()` calls this lane's `render(api.t)` again (after a hover change, for example).
```js
focusItem: function (item) { focused = item ? item.index : -1; api.redraw(); }
```

## 6. Views, the lens and the legend

Declare the views in `start`.  The engine draws the current view's `legend` in the key under the control bar (`#cds-legend`), where it stays in view with the bar, and calls `setView(id)` on both lanes.

With `lens: "<id>"` the page opens on the other view, the plain one, and the pointer carries a round lens over every canvas wired with `api.hover`: inside it your lane view draws the lens view (`api.reveal`, section 5), the other lane shows the same lens at the same place, and the tooltip stands beside it.  The key ends with the line that says so ("Point at the traffic to see inside"; "Tap" on a touch screen).  The bar holds one button, `#cds-lens`, labeled with the lens view's `label` and titled with its `note`: pressed (`aria-pressed="true"`), the whole drawing is the lens view and there is no lens; pressed again, the page is back on the plain view.  A tap or click away from a drawing, Escape, or the pointer leaving puts the lens down.

Without `lens`, two or more views get a segmented switch in the bar (buttons `#cds-view-<id>` with `aria-pressed`) and an `i` (`#cds-view-info`) that holds every view's `note`.

Keep the plain view plain: one color for the traffic, the attacker's color for what the attacker did, an outcome color for what became of it, and a legend of three to five items.  The detail belongs to the lens view.

A legend item is `{ shape, token, label }` or `{ shape, token, field, id }`, with an optional `edge` token for a pale fill (as `k-repair` with `edge: "k-repair-edge"`):

- `shape`: one of `filled hollow crossed ringed striped slot` (section 7) or `line dashed dot ring diamond corner rule` (a cell with a marked corner; an upright rule between cells).  Use the shape the drawing uses.
- `token`: a color token without `--`, for example `"sealed"`, `"k-repair"`, `"attack"`, `"ink-2"`.
- `label`: the text; **or** `field` and `id` to take the label from the trace's `legend` (so the wording stays the recorder's).

`legend` may also be a function `(trace, api) -> items` when the legend depends on the scenario (`api` is the first lane's): both demos list only the marks that occur in the scenario on screen.

```js
view: "wire", lens: "inside",
views: [
  { id: "wire", label: "On the wire", note: "What an observer on the wire sees.",
    legend: [ { shape: "filled", token: "sealed", label: "a packet" },
              { shape: "hollow", token: "attack", label: "dropped by the attacker" } ] },
  { id: "inside", label: "X-ray", note: "What each packet carries and what the receiver did with it.",
    legend: [ { shape: "filled", token: "k-data", field: "kind", id: "data" },
              { shape: "hollow", token: "attack", label: "dropped" },
              { shape: "crossed", token: "bad", label: "refused" } ] }
]
```

## 7. The shared state vocabulary

Both demos encode states the same way, so a visitor who learns one page can read the other.  State is never color alone: the shape carries it, the color adds the kind.

| shape     | meaning                                                         | usual color |
|-----------|-----------------------------------------------------------------|--------------|
| `filled`  | sent and accepted (delivered)                                   | the kind: `k-data`, `k-repair`, `k-key`, `k-ctrl`, `k-fill` |
| `hollow`  | sent but missing: dropped or never arrived                      | `attack` when the attacker removed it |
| `crossed` | refused by the receiver (tag failed, replay, old run)           | `bad` |
| `ringed`  | rebuilt, restored or recovered (for example from repair packets)| the kind |
| `striped` | carries nothing readable: filler, padding, a wiped or sealed cell | the kind or `ink-2` |
| `slot`    | not yet: the time has not come                                  | `line-2` |

Repair packets are a pale lilac fill: draw them with an edge (`{ edge: api.color("k-repair-edge") }`) so that they keep 3:1 against the paper.  Filler (`k-fill`) is deliberately faint.

Use `attack` (magenta) only for what the attacker did, and `good`, `warn`, `bad` only for outcomes.  Kinds of traffic use the `k-*` tokens.  In a wire view, draw what an observer sees: every sealed cell alike, in `sealed` (one gray).  The same shapes then say what the attacker did to a cell (`hollow` in `attack`: dropped; `crossed` in `attack`: altered or added, and not accepted) and what became of the data.  Where a wire view does lean on color (a cell the attacker read or held is `filled` in `attack` beside `filled` in `sealed`), say the same thing in words on the drawing, as the edge grid's line "Read by the attacker" does in its X-ray.

## 8. CSS classes and tokens a lane view may use

Tokens (read them with `api.color` in canvas code, or `var(--name)` in CSS):

| group      | tokens |
|------------|--------|
| paper      | `--paper` (the drawing's paper, cards) `--wash` (control bar, code) `--bg` (the page) `--surface` (= paper) `--surface-2` (= wash) `--white` |
| lines      | `--line` (between parts of the page) `--rule` (warm light gray) `--line-2` (= rule) `--grid` (a faint ruling, for a lane view that wants one) `--edge` (hairlines in panels) |
| ink        | `--ink` (text) `--ink-2` (secondary text, 4.5:1 or better on paper and every tint) `--focus` |
| action     | `--tomato` `--tomato-hover` `--accent` (= tomato) `--accent-ink` (text on tomato) |
| tints      | `--mint` `--blush` `--butter` `--lilac` (`--tint` = mint): fills of panels, tags and chips |
| partners   | `--ok` (green) `--off` (ochre) `--on` (violet) `--mag` (magenta): the dark partner of each tint |
| outcomes   | `--good` (= ok) `--warn` (= off) `--bad` (losses and refusals, a red near tomato); text-safe in both themes |
| attacker   | `--attack` (= mag) |
| kinds      | `--k-data` (= on) `--k-repair` (lilac, with `--k-repair-edge`) `--k-key` (= off) `--k-ctrl` `--k-fill` (= rule, deliberately faint) `--sealed` (a sealed packet or cell seen from outside: one gray, 3:1 on the paper) |
| faces      | `--font-display` (Newsreader) `--font-body` (Instrument Sans) `--font-mono` (JetBrains Mono) |
| measures   | `--gap` (16 px) `--gap-s` (8 px) `--gutter` (24 px) `--measure` (65ch) `--radius` (4 px) `--radius-l` (8 px) `--hair` (1 px) `--text` (17 px) `--text-s` (15 px) `--text-xs` (13 px) `--bar-h` (the control bar's height, set by the engine) `--stick` (= `--bar-h` while the bar sticks, unset otherwise) `--subnav-h` (0: nothing sticks above the bar) |

The light palette is the reference.  The dark palette is an ink page (`#221A17`) with darker paper, the on-ink grays for text and lines, darkened tints for the panels and lightened partners for the marks.

Classes for content inside the host:

| class               | use |
|---------------------|-----|
| `cds-small`         | a caption or note in secondary ink, small |
| `cds-kicker`        | a small upper-case mono label |
| `cds-mono`, `cds-fig` | monospaced figures with tabular numerals |
| `cds-view-scroll`   | a wrapper that may scroll sideways (the page never does) |
| `cds-vh`            | visually hidden text for screen readers |
| `cds-chip`          | a secondary button (the theme control) |
| `cds-info`          | the small round `i` button |
| `cds-seg`           | a segmented button group (`<div class="cds-seg"><button aria-pressed="true">`) |
| `cds-btn`           | a transport-style button |
| `cds-legend`        | a legend list, if you need one of your own (`<ul class="cds-legend"><li>` + `api.swatch`) |
| `cds-textbtn`       | a link-styled text button |

Do not style the engine's own elements (`cds-lane`, `cds-paper`, `cds-counts`, `cds-log`, `cds-transport`, `cds-bar`, `cds-result`, `cds-key`, `cds-verdict`, `cds-signal`, `cds-story`, `cds-qa`, ...) from a page; ask the kit owner instead.  The page needs no stylesheet of its own; if you add one, keep every color a token.

## 9. Built-in behavior

- **Opening.**  The page opens on the index's `default` scenario, or the one named in `#<id>`, and plays it from the start, as a picked scenario does.  Under reduced motion it opens at the end with the verdict showing, and the play button reading "Replay".
- **Picking.**  The picker is a `<select id="cds-picker">`, first in the control bar and labeled "Attack N of M", options grouped with `<optgroup>` as in the index, each option reading the title only (the replay reveals the outcome).  A button on each side of it (`#cds-prev`, `#cds-next`) goes to the attack before or after, in the picker's order, and wraps around. Choosing one writes `#<id>` with `history.replaceState`, loads the trace (with a visible loading line, and a plain error in the stage if the file is missing) and replays from the start.  Under reduced motion it shows the end state and waits.  `hashchange` does the same, and the select follows.
- **Time.**  One clock `t` in the trace's unit, `0 .. duration`.  At 1x the whole replay takes `time.playback_s` seconds.  The loop uses `requestAnimationFrame` and stops when paused, at the end, or when the page is hidden.  A trace whose times are all whole numbers (cell times) shows whole numbers.
- **The control bar** (`#cds-transport`), above the lanes, keeps the attack, the clock and the outcome in one place, and in view.  Top to bottom:
  - the buttons: after the picker, play/pause/replay (`#cds-play`, tomato, icon and word), the speed (`#cds-speed`, one button that steps 1x, 2x, 4x; stored) and, at the far end, the lens button (`#cds-lens`, section 6);
  - the clock strip: "<time label> t of duration unit", and the scrubber (`#cds-scrubber`), a thin ink bar with the trace's markers and a verdict tick on it.  Each tick is a button with a tooltip; clicking one jumps to it.  Stepping (Left and Right) moves to the previous or next distinct event time across both lanes;
  - the result line (`#cds-result`): until `verdict.at`, the scenario's blurb (`#cds-picker-blurb`) and "Verdict at" with the verdict tick's diamond; from then on the outcome chip and the verdict's headline, a button (`#cds-result-link`) that goes down to the verdict card.

  Under the bar, and staying in view with it, is the key to the drawing (`#cds-key`): the legend, the line that says how to use the lens, and a lane view's caption if it gives one.
- **Keyboard.**  In the stage and transport: Space plays and pauses (except on a button, which it presses), Left and Right step.  On the scrubber also Up/Down step, PageUp/PageDown move a tenth, Home/End jump. The picker is a native select; arrow keys inside it are its own and do not step the replay.
- **Counters.**  Computed from the rows with the trace's `where` and `sum` rules, up to `t` (prefix sums, one binary search per frame).  At the end they equal `final`.  They are one table under the lanes (`#cds-counts`, with table roles): a row of labels, then one row per lane, so each figure sits over its twin; below 760 px the table is transposed, with one row per counter and one column per lane.  From `verdict.at` on, a second-lane figure that differs from the first lane's is set in bold, and in `--attack` when that lane is the attacked one.  Nothing is marked during play, when two runs drift apart by a packet or two.
- **Log.**  The newest line at or before `t` is the lane's status line at the foot of its paper (in `--bad` when it is an alarm, with the level's glyph).  The whole log of both lanes, side by side, is the question "What happened, step by step?" in "About this attack" (`#cds-qa-log`), drawn only while open: every line with time, glyph and level word (`info`, `attack`, `alarm`, `good`), the lines still to come dimmed.
- **Verdict.**  One card under the lanes (`#cds-verdict`).  Before `verdict.at` it says when the verdict comes ("Verdict at t.").  From `t >= verdict.at` (or the end) it holds a signal chip with the one-line meaning of the outcome (held: mint, filled disk with a check mark; contained: butter, boxed square; known gap: blush, half-filled disk), then the headline, the detail, and the checks (a check mark or cross each) folded behind "N checks tested in the run".  The body is announced politely to screen readers.  A trace's `summary` pairs are not shown; the counts table carries the figures.
- **About this attack.**  The story in three short parts, open and side by side where there is room: what the attacker does (`#cds-qa-attacker`), how the link responds (`#cds-qa-defense`), why that is enough (`#cds-qa-why`; for a gap: why it works, and what would stop it).  Then two `<details>` questions, closed at load: what happened step by step (the log), and how this was recorded and its limits (`#cds-provenance`: where it is specified, the recording's facts and parameters, the limits, the commands that reproduce it).  The two rows keep their state across scenarios.
- **Lane heads** show the label and the lane's `note`; the role word is for screen readers.  A reference lane without a note reads "No attacker. Here for comparison."
- **Theme.**  The theme button cycles auto, light, dark (stored), sets `data-theme` on `<html>` and re-renders the lanes.
- **Lanes.**  Tinted panels: mint for `reference`, blush for `attacked`, lilac for both `compare` lanes.  Side by side from 760 px, stacked below.  On a window of 1060 by 700 px or more (or 760 by 800 px) the control bar and the key stick to the top of the window, and the two lanes fit under them.

Test hooks (for checks, not for pages): `CDSDemo.state()` returns `{ id, t, duration, playing, view, speed, verdict, counters }` (counters as shown, per lane); `CDSDemo.seek(t)` pauses and moves to `t`; `CDSDemo.registry` holds the index and the loaded traces.

## 10. Rules for lane views

- Every number you draw comes from the trace: row values, series values, legend labels, `time.duration`. Never put a run-specific figure in page source.  Protocol constants (16 data packets per block) are figures too; derive them from the rows, as the fixture derives blocks and packets per block.
- Captions are plain sentences in sentence case.  No teaser-colon-reveal phrasing, no exclamation marks, no hype.
- State by shape, not color alone (section 7).  Give every canvas with details an `api.hover` route.
- Keep the opening view to what a newcomer needs: what the traffic is, what the attacker did, what became of it.  Put the rest behind the lens.
- No `fetch`, storage, timers that run while paused, or animation under `api.reduced`.
- Keep `render` pure in `t` and cheap (section 4).

## 11. The fixture

`demos/shared/fixture/` is a test page for the kit with **synthetic** data.  It is never bundled or published.  Its `fixture.js` is the worked example of a lane view: a block grid with hover and keyboard probing, both views and the lens, a step chart whose limit comes from a series, all from the rows.

```
python3 demos/shared/fixture/make_fixture.py demos/shared/fixture/data      # write 8 synthetic traces
python3 tools/demo_check.py demos/shared/fixture                             # all traces valid
chrome --headless=new --hide-scrollbars --force-prefers-reduced-motion --virtual-time-budget=10000 --window-size=1400,1100 \
       --screenshot=/tmp/fixture.png "file://$PWD/demos/shared/fixture/index.html"   # the page at the end of its replay
```

`chrome` stands for your Chrome or Chromium binary (on macOS, `"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"`).  The flags are the ones `demos/gallery/make_gallery.py` takes the gallery's screenshots with: reduced motion opens the page on the finished replay.

The generator also takes `--count N` (6 to 12 scenarios) and `--single-group`, for edge cases; write those into a scratch folder, not into `data/`.

## 12. The bundler

```
python3 tools/demo_bundle.py [--out demos/dist] [--brand TEXT]
                             [--edge-url URL] [--guard-url URL] [--home-url URL]
                             [--demo NAME=DIR ...] [--extra-tabs FILE]
```

For each of `demos/edge` and `demos/guard` that has `index.html` and `data/index.js` (or only the directories named with `--demo`), it writes:

- `OUT/<demo>/`: `index.html` at the root, `shared/` beside it with the `../shared/` references rewritten, the page's own scripts, and `data/`.  Ready for any static host.
- `OUT/cds_link-<demo>-demo.html`: the same page as one file, with the stylesheet, the scripts, the index and every trace inline.  Only the web-font stylesheet is loaded from another host.

It also copies the landing page to `OUT/index.html` with its stylesheet and scripts inline.  A demo that was not built shows "Not in this build" in place of its link.

`site.js` is rewritten in every output from `--brand` (default `cds_link`) and the links.  By default `OUT` is one site: the folder pages link to their neighbors (`../index.html`, `../<demo>/index.html`), and each single-file page links to the other single file.  A URL given on the command line replaces that link everywhere, for demos hosted at separate addresses; the value `none` removes it, and a link with no target shows as plain text.  `--extra-tabs FILE` adds demos hosted elsewhere (a JSON list of `{name, href, note}`, such as `demos/pacifai-tabs.json`): the header lists them first and the landing page gives each a card.

Three more `site.js` keys suit a host site with its own header (the bundler does not write them; set them by hand): `brand: false` replaces the brand with a "Demos" label, `theme: false` keeps the light theme and drops the theme control, and `nums: { edge: "A", guard: "B" }` labels the two demos instead of numbering them on from the extra tabs.

**Embedded.** With `?embed` in its address (`edge/index.html?embed#replay`), a page is ready to sit in a frame on a host site: the engine leaves out the header, the lead and the footer, keeps the light theme, and posts messages to the parent window, `{ source: "cds-demo", type: "height", height }` whenever its height changes (set the frame to it, so the frame never scrolls) and `{ source: "cds-demo", type: "recorded", text }` with the recorded line.  The page keeps a 4 px gutter for focus rings, so widen the frame by 4 px on each side.  The control bar doesn't stick to the top in a frame.  A live example is https://demo.pacif.ai/cross-domain/.

`OUT` must be new, empty, or a folder the bundler wrote before (it keeps a list in `OUT/.demo_bundle`); a run replaces only what it wrote.  The bundler exits 1 when the page references a file outside its own folder or `demos/shared`, or a referenced file is missing.  It refuses to write the single file if any inlined text contains `</script`, `<!--` or `</style`.  A bad command line or an unusable `OUT` exits 2. Test it on the fixture:

```
python3 tools/demo_bundle.py --out /tmp/dist --demo fixture=demos/shared/fixture
chrome ... --screenshot=/tmp/one.png    file:///tmp/dist/cds_link-fixture-demo.html     # flags as in section 11
chrome ... --screenshot=/tmp/folder.png file:///tmp/dist/fixture/index.html
```

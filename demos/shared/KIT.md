# The replay kit: reference for page authors

The kit is `demos/shared/`: `demo.css` (every token and component), `demo.js` (the engine, one global
`CDSDemo`) and `site.js` (brand text and links).  A demo page supplies a short lead and a **lane view**, the
drawing of one lane.  The engine builds everything else from `data/index.js` and the traces: header and
sub-nav, transport with view switch and clock strip, the two lanes as tinted panels (with the attack picker
in the right one), legend, the verdict and stats cards, and "About this attack" (explanation, provenance, limits).

This file is the whole interface.  You should not need to read `demo.js`.  The worked example is the
fixture, `demos/shared/fixture/` (`fixture.js` is a complete lane view of about 170 lines).

Contents: 1 page skeleton, 2 script order, 3 `CDSDemo.start` options, 4 the lane view contract, 5 the `api`,
6 views and legends, 7 the shared state vocabulary, 8 CSS classes and tokens, 9 behaviour you get for free,
10 rules for lane views, 11 fixture, 12 bundler.

## 1. The page skeleton

Copy this to `demos/<demo>/index.html` and fill in the three marked places.  Keep the ids.  Keep every
reference relative: the bundler maps `../shared/` and your own folder, and refuses anything else.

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
    <p class="cds-tag" id="cds-tag">Edge link, protocol version 9</p>
    <h1>A short name for the demo</h1>
    <p class="cds-question">The question the demo answers, with <span class="cds-mark">one highlighted phrase</span>?</p>
    <p>One short paragraph about what the visitor is looking at. Say that these are recorded runs.</p>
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

- `#cds-masthead` is filled by the engine: the brand at the left and the theme control at the right.  The
  engine inserts the sticky sub-nav after it (`nav#cds-subnav`): the mono label DEMOS, `01 Edge link` and
  `02 Guard` with the current one underlined, and at the right a green dot and a mono line built from the
  index (`<protocol> · recorded <date>`), a button (`#cds-recorded`) that opens and focuses the row "How was
  this recorded, and what are its limits?" (`details#cds-provenance`).
- `#cds-tag` (the mint tag above the h1) keeps the page's own text; if it is empty the engine fills it with the
  index's title and protocol.
  `.cds-question` is the lead question (19 px, ink); `.cds-mark` gives one phrase the butter highlight.
- `#cds-app` is filled by the engine with everything below the lead.  Do not put anything else in it.
- No inline styles or scripts are needed.  If you add an inline `<script>`, it must not contain `</script`
  or `<!--`, or the single-file bundle is refused.
- The lead holds no run-specific figure (honesty rule 1).  A protocol version is fine; a packet count is
  not.  Every figure on the page must come from a trace.

## 2. Script order

1. `../shared/demo.js` defines `CDSDemo` (with `addIndex`, `addTrace`, `start`, `landing`, `site`).
2. `../shared/site.js` sets `CDSDemo.site = { brand, links: { home, edge, guard } }`.  Links are relative
   to a demo page; `null` shows as plain text.  The bundler rewrites this file.
3. `data/index.js` calls `CDSDemo.addIndex({...})`.
4. Your script, which calls `CDSDemo.start({...})` once, at the end.

Traces (`data/<id>.js`) are **not** included by the page.  The engine adds a `<script>` tag for a trace when
it is first needed, unless the trace is already registered (the single-file bundle registers all of them
inline after `data/index.js`).

Optional: `CDSDemo.site.names = { edge: "...", guard: "..." }` overrides the sub-nav's demo names (default
"Edge link" and "Guard").

The landing page calls `CDSDemo.landing()`, which builds the header and a sub-nav whose demo links are
taken from the page's own `.cds-demo-link[data-demo]` anchors (so the bundler's rewriting of those anchors
carries over), with no provenance line.

## 3. `CDSDemo.start(options)`

```js
CDSDemo.start({
  demo: "edge",                   // "edge" or "guard"; marks the current demo in the masthead
  views: [                        // the view switch; see section 6
    { id: "inside", label: "Inside view", note: "One sentence.", legend: [ /* items */ ] },
    { id: "wire",   label: "Wire view",   note: "One sentence.", legend: [ /* items */ ] }
  ],
  createLane: function (host, api) { return { load, render, setView, resize }; },   // section 4
  view: "inside",                 // optional: the view shown first (default: the first in views)
  data: "data/",                  // optional: folder of index.js and <id>.js, relative to the page
  current: "edge",                // optional: which demo the masthead marks (default: demo; null marks none)
  commands: ["make demo-data", "make demo-check"]   // optional: shown under "Regenerate and check the data"
});
```

| option       | type                 | default                                | meaning |
|--------------|----------------------|----------------------------------------|---------|
| `demo`       | string               | none                                   | Your demo.  A mismatch with the index's `demo` prints a console warning. |
| `views`      | array of view        | `[]`                                   | One button per view.  With one view no switch is drawn; with none, `setView` gets `null`. |
| `createLane` | function             | none                                   | Called once per lane, at start, with an empty host and that lane's `api`. |
| `view`       | string               | `views[0].id`                          | The first view.  The choice then persists across scenarios. |
| `data`       | string               | `"data/"`                              | Prefix of the trace files.  Keep the default. |
| `current`    | string or `null`     | `demo`                                 | Masthead mark.  The fixture passes `null`. |
| `commands`   | array of string      | `["make demo-data", "make demo-check"]`| Shell lines shown in the provenance. |

Call `start` once.  It throws only if the page has no `#cds-app`.  If no index was registered it shows a
plain error message in `#cds-app`.

## 4. The lane view contract

```js
createLane: function (host, api) {
  // host: an empty <div class="cds-view"> on the lane's graph paper (.cds-paper, which has the padding);
  // the host itself has none, and the engine puts the lane's status line under it on the same paper.
  // Build your DOM and canvases here, once.  api is this lane's API (section 5).
  return {
    load:    function (trace, lane) {},  // a new scenario: index the rows, build what does not change with time
    render:  function (t) {},            // draw the lane as it stands at time t
    setView: function (id) {},           // the view switch changed (also called after every load)
    resize:  function () {},             // the host changed width; canvases from api.canvas are already refitted
    theme:   function () {}              // optional: the theme changed; render(t) follows anyway
  };
}
```

Order of calls for each scenario: `load(trace, lane)`, then `setView(current)`, then the engine refits your
canvases, then `resize()`, then `render(t)`.  After that `render(t)` is called on every frame while playing
and after every seek, step, view change, theme change and resize.

Rules for `render(t)`:

- **Pure in `t`.**  The visitor scrubs and steps to any `t` in any order.  Derive everything from `t` and the
  trace: `api.upto(lane, t)` gives the number of rows at or before `t`.  Keep no state that accumulates from
  frame to frame.
- **Cheap.**  A frame should cost a binary search and one pass over what is on screen.  Index the rows in
  `load` (for example, a cell position per row), not in `render`.  6,000 rows per lane must stay smooth; the
  fixture draws 5,805 cells per lane at 55 frames a second in headless Chrome.
- **Read colours in `render`**, through `api.color(token)`.  They change with the theme.
- **Both lanes the same height.**  The two lanes are rows of one grid, so their views line up when the two
  heights match.  Compute the height from what both lanes share (the trace's layout, the block count, the
  host width), not from this lane's events.  `api.other` is the other lane if you need it.
- **Never throw.**  The engine catches and logs errors from your methods, but the lane will be blank.

The engine owns the lane header (label, role mark and word, the `i` note), the description row (the lane's
`note`; in the right lane also the picker and the scenario's blurb), the status line at the foot of the
paper (the newest log line at `t`), the thin progress bar, the counters and the log.  Do not draw those
yourself.  A caption that explains your drawing goes to the lane head's `i` through `api.info(text)`.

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
| `api.t`       | The current time. |
| `api.duration`| `trace.time.duration`. |
| `api.unit`    | `trace.time.unit`, for example `"ms"`. |
| `api.reduced` | `true` when the visitor prefers reduced motion.  Draw no animation of your own then. |
| `api.shapes`  | `["filled", "hollow", "crossed", "ringed", "striped", "slot"]`. |

### Data

`api.upto(lane, t)` returns the number of rows of `lane` with time at or before `t` (binary search, cached
per lane).  Rows `0 .. n-1` have happened at `t`.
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
api.label(trace, "wire", "dropped");   // "dropped by the adversary"
api.label(trace, "rx", null);          // ""
```

`api.valueAt(seriesOrPoints, t)` returns the value of a step series at `t` (the last point at or before
`t`), or `null` before the first point.
```js
var cap = api.valueAt(lane.series[1], t);   // a series object or its points array
if (cap !== null) { /* draw the limit */ }
```

### Formatting

`api.fmt(n [, digits])` formats a number with thousands separators.  Integers print whole; other numbers
print up to 3 decimals, or exactly `digits` decimals.
```js
api.fmt(1234567);      // "1,234,567"
api.fmt(12.5, 2);      // "12.50"
```

`api.time(t)` formats a time in the trace's unit, with as many decimals as the clock shows.
```js
api.time(12.5);        // "12.5 ms" for a trace of 330 ms
tipText = "Sent at " + api.time(row[0]);
```

### Drawing

`api.canvas(parent, { height, width, label })` appends a `<canvas>` to `parent` and returns an object
`{ el, ctx, width, height, ratio, fit(), setHeight(h), clear() }`.  The canvas takes the parent's content
width and the device pixel ratio; `ctx` is already scaled so that one unit is one CSS pixel, and
`width`/`height` are in CSS pixels.  `height` is a number or a function `(width) -> number`; `width` is an
optional function `(available) -> number`.  `label` makes it `role="img"` with that `aria-label`.  The
engine refits every canvas made this way before `resize()`, so you never call `fit()` yourself unless you
change the height outside `resize` (use `setHeight(h)`).
```js
var grid = api.canvas(host, { height: function (w) { return layoutFor(w).height; } });
grid.clear(); grid.ctx.fillRect(0, 0, 10, 10);
```

`api.color(token)` returns the resolved colour of a token (with or without the leading `--`), cached until
the theme changes.  `api.alpha(colour, a)` returns the colour with opacity `a` (hex or `rgb()` input).
```js
ctx.fillStyle = api.color("k-data");
ctx.fillStyle = api.alpha(api.color("attack"), 0.3);
```

`api.font(px, weight, face)` returns a canvas font string from the face tokens; `face` is `"mono"`
(default), `"body"` or `"display"`.
```js
ctx.font = api.font(11, 500, "mono");
ctx.fillText(api.fmt(count), x, y);
```

`api.shape(ctx, kind, x, y, w, h, colour [, { line, edge }])` draws one cell of the shared state vocabulary
(section 7) in the rectangle `x, y, w, h`.  `line` overrides the stroke width (default `round(min(w,h)/7)`,
at least 1).  `edge` adds a 1 px outline in that colour to a `filled` or `ringed` cell: use it for a pale
fill, as a repair packet is drawn (`k-repair` fill, `k-repair-edge` edge).  Below 4 px a cell degrades to a faint fill, so give cells at least 6 px.
```js
api.shape(ctx, "crossed", x, y, 10, 10, api.color("bad"));
api.shape(ctx, row[RX] === "rebuilt" ? "ringed" : "filled", x, y, s, s, api.color("k-data"));
```

`api.swatch(kind, token [, size, edgeToken])` returns a small inline SVG of the same shape, coloured by a token, for
legends you build in HTML yourself (the engine's legend uses it).  Extra kinds for legends: `line`,
`dashed`, `dot`, `ring`, `diamond`.
```js
var li = api.el("li", null, [api.swatch("hollow", "attack"), "dropped"]);
legendList.appendChild(li);
```

`api.stepChart(c, points, t, opts)` draws a step line of `points` (`[[t, v], ...]` or a series object) up
to `t` into canvas `c`, with a baseline at 0, a dotted line at the largest value (labelled), an optional
dashed limit line, and a cursor at `t`.  It returns `{ value, x(t), y(v), plot: { x, y, w, h } }`.  Clear
the canvas first.  Options (all optional):

| option       | default            | meaning |
|--------------|--------------------|---------|
| `x, y, w, h` | the whole canvas   | the area to draw in, CSS pixels |
| `tMax`       | `api.duration`     | time at the right edge |
| `yMin, yMax` | 0 (or the minimum), 12 % above the maximum | the vertical range; only recorded values are labelled |
| `label`      | none               | title at top left; the value at `t` (with `unit`) is printed at top right |
| `unit`       | none               | unit after the value |
| `token`      | `"on"`             | colour of the line and its light fill |
| `fill`       | `true`             | fill under the line |
| `limit`      | none               | a horizontal limit, **taken from the trace** (a series or a value in the trace) |
| `limitLabel` | none               | text at the right end of the limit line |
| `limitToken` | `"bad"`            | colour of the limit line |
| `cursor`     | `true`             | draw the time cursor |
```js
chart.clear();
api.stepChart(chart, lane.series[0], t, { label: lane.series[0].label, unit: "bytes", limit: api.valueAt(lane.series[1], t), limitLabel: "Cap" });
```

### Tooltip and keyboard route

`api.tip(target, text)` shows the single tooltip; `api.hideTip()` hides it.  `target` is a mouse or pointer
event, an element (the tip goes above it), `{ x, y }` in viewport pixels, or `{ c, x, y }` with a canvas
object from `api.canvas` and coordinates inside it.  Text may contain `\n`.
```js
api.tip({ c: grid, x: cx, y: cy }, "Block 3, packet 7\nRefused by the receiver");
api.hideTip();
```

`api.hover(c, { hit, items, row, label, empty, focusItem })` wires a canvas for pointer, touch **and
keyboard**.  This is the route that makes canvas details reachable without a mouse; use it on every canvas
that has details.

- `hit(x, y)` -> `{ text, x?, y? }` or `null`: what is under a canvas point.  Pointer moves and touches
  show `text` (at `x, y` if given, else at the pointer).
- `items()` -> `[{ x, y, text }, ...]`: the things a keyboard user can step through, in order, as of
  `api.t`.  Giving `items` makes the canvas focusable (`tabindex=0`).  When it is focused, Left and Right
  move by one item, Up and Down by `row` items (a number or a function), Home and End jump, Escape hides
  the tip.  On focus the last item is shown.  These keys do not reach the transport while the canvas has
  focus; Space still plays and pauses.
- `label`: the canvas's `aria-label`; say how to use it.
- `empty`: the text shown when `items()` is empty.
- `focusItem(item, index)`: called with the item the keyboard is on (or `null` on blur), so you can draw a
  focus ring in `render`; call `api.redraw()` from it.
```js
api.hover(grid, { hit: cellAt, items: cellsUpToNow, row: function () { return perBlock; },
                  label: "Block grid. Arrow keys move between packets.", focusItem: function (it) { focus = it ? it.index : -1; api.redraw(); } });
```

### Other

`api.info(text)` sets the note behind the `i` in this lane's head (shown on hover, focus or click, and read
as the button's description).  Call it from `load` and `setView` with your caption; the engine clears it at
each new scenario.
```js
api.info("Each column is one block of " + api.fmt(m) + " packets. Point at a packet, or focus the grid.");
```

`api.el(tag, attrs, children)` creates an element.  `attrs` keys are attribute names, plus `text` and
`class`; `null`, `undefined` and `false` values are skipped.  `children` is a node, a string or an array.
```js
var cap = api.el("p", { class: "cds-small", text: "Forward channel, one row per block." });
host.appendChild(cap);
```

`api.redraw()` calls this lane's `render(api.t)` again (after a hover change, for example).
```js
focusItem: function (item) { focused = item ? item.index : -1; api.redraw(); }
```

## 6. Views and the legend under the switch

Declare the views in `start`.  The engine draws the switch as a second segmented control in the transport
(buttons `#cds-view-<id>` with `aria-pressed`) with an `i` (`#cds-view-info`) that holds every view's
`note`, draws the current view's `legend` as one row under the lanes (`#cds-legend`), and calls
`setView(id)` on both lanes.

A legend item is `{ shape, token, label }` or `{ shape, token, field, id }`, with an optional `edge` token
for a pale fill (as `k-repair` with `edge: "k-repair-edge"`):

- `shape`: one of `filled hollow crossed ringed striped slot` (section 7) or `line dashed dot ring diamond`.
- `token`: a colour token without `--`, for example `"k-repair"`, `"attack"`, `"ink-2"`.
- `label`: the text; **or** `field` and `id` to take the label from the trace's `legend` (so the wording
  stays the recorder's).

`legend` may also be a function `(trace) -> items` when the legend depends on the scenario.

```js
views: [
  { id: "inside", label: "Inside view", note: "What each packet carries and what the receiver did with it.",
    legend: [ { shape: "filled", token: "k-data", field: "kind", id: "data" },
              { shape: "hollow", token: "attack", label: "dropped" },
              { shape: "crossed", token: "bad", label: "refused" } ] },
  { id: "wire", label: "Wire view", note: "What an observer on the wire sees.",
    legend: [ { shape: "filled", token: "ink-2", label: "a packet" } ] }
]
```

## 7. The shared state vocabulary

Both demos encode states the same way, so a visitor who learns one page can read the other.  State is
never colour alone: the shape carries it, the colour adds the kind.

| shape     | meaning                                                         | usual colour |
|-----------|-----------------------------------------------------------------|--------------|
| `filled`  | sent and accepted (delivered)                                   | the kind: `k-data`, `k-repair`, `k-key`, `k-ctrl`, `k-fill` |
| `hollow`  | sent but missing: dropped or never arrived                      | `attack` when the adversary removed it |
| `crossed` | refused by the receiver (tag failed, replay, old run)           | `bad` |
| `ringed`  | rebuilt, restored or recovered (for example from repair packets)| the kind |
| `striped` | carries nothing readable: filler, padding, a wiped or sealed cell | the kind or `ink-2` |
| `slot`    | not yet: the time has not come                                  | `line-2` |

Repair packets are a pale lilac fill: draw them with an edge (`{ edge: api.color("k-repair-edge") }`) so
that they keep 3:1 against the paper.  Filler (`k-fill`) is deliberately faint.

Use `attack` (magenta) only for what the adversary did, and `good`, `warn`, `bad` only for outcomes.  Kinds
of traffic use the `k-*` tokens.  In a wire view, draw what an observer sees: usually every cell alike.

## 8. CSS classes and tokens a lane view may use

Tokens (read them with `api.color` in canvas code, or `var(--name)` in CSS):

| group      | tokens |
|------------|--------|
| paper      | `--paper` (the drawing's paper, cards) `--wash` (clock strip, code) `--bg` (the page) `--surface` (= paper) `--surface-2` (= wash) `--white` |
| lines      | `--line` (between parts of the page) `--rule` (warm light grey) `--line-2` (= rule) `--grid` (graph paper) `--edge` (hairlines in panels) |
| ink        | `--ink` (text) `--ink-2` (secondary text, 4.5:1 or better on paper and every tint) `--focus` |
| action     | `--tomato` `--tomato-hover` `--accent` (= tomato) `--accent-ink` (text on tomato) |
| tints      | `--mint` `--blush` `--butter` `--lilac` (`--tint` = mint): fills of panels, tags and chips |
| partners   | `--ok` (green) `--off` (ochre) `--on` (violet) `--mag` (magenta): the dark partner of each tint |
| outcomes   | `--good` (= ok) `--warn` (= off) `--bad` (losses and refusals, a red near tomato); text-safe in both themes |
| adversary  | `--attack` (= mag) |
| kinds      | `--k-data` (= on) `--k-repair` (lilac, with `--k-repair-edge`) `--k-key` (= off) `--k-ctrl` `--k-fill` (= rule, deliberately faint) |
| faces      | `--font-display` (Newsreader) `--font-body` (Instrument Sans) `--font-mono` (JetBrains Mono) |
| measures   | `--gap` (16 px) `--gap-s` (8 px) `--gutter` (24 px) `--measure` (65ch) `--radius` (4 px) `--radius-l` (8 px) `--hair` (1 px) `--text` (17 px) `--text-s` (15 px) `--text-xs` (13 px) `--subnav-h` (set by the engine) |

The light palette is the reference.  The dark palette is an ink page (`#221A17`) with darker paper, the
on-ink greys for text and lines, darkened tints for the panels and lightened partners for the marks.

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

Do not style the engine's own elements (`cds-lane`, `cds-paper`, `cds-counters`, `cds-log`, `cds-transport`,
`cds-verdict`, `cds-side`, `cds-signal`, `cds-qa`, ...) from a page; ask the kit owner instead.  The page needs no stylesheet of its own; if you
add one, keep every colour a token.

## 9. Behaviour you get for free

- **Opening.**  The page opens on the index's `default` scenario, or the one named in `#<id>`, and plays it
  from the start, as a picked scenario does.  Under reduced motion it opens at the end with the verdict
  showing, and the play button reading "Replay".
- **Picking.**  The picker is a `<select id="cds-picker">` labelled "Pick an attack" in the right lane's
  description row, options grouped with `<optgroup>` as in the index, each option reading the title only (the replay reveals
  the outcome).
  Choosing one writes `#<id>` with `history.replaceState`, loads the trace (with a visible loading line, and
  a plain error in the stage if the file is missing) and replays from the start.  Under reduced motion it
  shows the end state and waits.  `hashchange` does the same, and the select follows.
- **Time.**  One clock `t` in the trace's unit, `0 .. duration`.  At 1x the whole replay takes
  `time.playback_s` seconds.  The loop uses `requestAnimationFrame` and stops when paused, at the end, or
  when the page is hidden.
- **Transport**, above the lanes: play/pause/replay (`#cds-play`, tomato, icon only with a label), back to
  start (`#cds-restart`), skip to the end (`#cds-end`), speed 1x 2x 4x (stored), the view switch and its `i`.
  Stepping is on the keyboard only (Left and Right).  Under it the clock strip:
  "<time label> t of duration unit", and the scrubber (`#cds-scrubber`) drawn as a thin ink bar with the trace's markers and a verdict
  tick on it (each tick is a button with a tooltip; click jumps to it).  Step moves to the previous or next
  distinct event time across both lanes.
- **Keyboard.**  In the stage and transport: Space plays and pauses (except on a button, which it presses),
  Left and Right step.  On the scrubber also Up/Down step, PageUp/PageDown move a tenth, Home/End jump.
  The picker is a native select; arrow keys inside it are its own and do not step the replay.
- **Counters.**  Computed from the rows with the trace's `where` and `sum` rules, up to `t` (prefix sums,
  one binary search per frame).  At the end they equal `final`.  Both lanes show the same counters in the
  same rows.  From `verdict.at` on, a right-lane figure that differs from the left lane's is drawn in
  `--attack` with the left value beside it ("untouched: 48", or the left lane's label for compared lanes).
  Nothing is marked during play, when two runs drift apart by a packet or two.
- **Log.**  The newest line at or before `t` is the lane's status line at the foot of its paper (in `--bad`
  when it is an alarm, with the level's glyph).  The whole log of both lanes, side by side, is the question
  "What happened, step by step?" in "About this attack" (`#cds-qa-log`), drawn only while open: every line
  with time, glyph and level word (`info`, `attack`, `alarm`, `good`), the lines still to come dimmed.
- **Verdict.**  One card under the legend.  From `t >= verdict.at` (or the end) it holds, on top, a signal
  chip (held: mint, filled disc with a tick; contained: butter, boxed square; known gap: blush, half-filled
  disc) with the one-line meaning of the outcome, then the headline, the detail, and the checks (a tick or
  cross each) folded behind "N checks tested in the run"; the body is announced politely.  Before that it
  says when the verdict comes ("Verdict at t.").  A trace's `summary` pairs are not shown; the lanes'
  counters carry the figures.
- **About this attack.**  A one-line introduction, then five `<details>` questions, closed at load: what the
  attacker does, how the link responds, why that is enough (for a gap: why the attack works and what would
  stop it), what happened step by step (the log), and how this was recorded and its limits (`#cds-provenance`: where it is specified, the
  recording's facts and parameters, the limits, the commands that reproduce it).  Rows keep their state
  across scenarios.  A reference lane without a note reads "No attacker. Here for comparison."  Lane heads show the label
  only; the role word is for screen readers.
- **Theme.**  The theme button cycles auto, light, dark (stored), sets `data-theme` on `<html>` and
  re-renders the lanes.
- **Lanes.**  Tinted panels: mint for `reference`, blush for `attacked`, lilac for both `compare` lanes.  Side
  by side from 760 px, stacked below.  From 760 px wide and 640 px tall the transport (with the clock strip
  and scrubber) sticks under the sticky sub-nav.

Test hooks (for checks, not for pages): `CDSDemo.state()` returns `{ id, t, duration, playing, view,
speed, verdict, counters }` (counters as shown, per lane); `CDSDemo.seek(t)` pauses and moves to `t`;
`CDSDemo.registry` holds the index and the loaded traces.

## 10. Rules for lane views

- Every number you draw comes from the trace: row values, series values, legend labels, `time.duration`.
  Never put a run-specific figure in page source.  Protocol constants (16 data packets per block) are
  figures too; derive them from the rows, as the fixture derives blocks and packets per block.
- Captions are plain sentences in sentence case.  No colon-reveal, no exclamation marks, no hype.
- State by shape, not colour alone (section 7).  Give every canvas with details an `api.hover` route.
- No `fetch`, storage, timers that run while paused, or animation under `api.reduced`.
- Keep `render` pure in `t` and cheap (section 4).

## 11. The fixture

`demos/shared/fixture/` is a test page for the kit with **synthetic** data.  It is never bundled or
published.  Its `fixture.js` is the worked example of a lane view: a block grid with hover and keyboard
probing, both views, a step chart whose limit comes from a series, all from the rows.

```
python3 demos/shared/fixture/make_fixture.py demos/shared/fixture/data      # write 8 synthetic traces
python3 tools/demo_check.py demos/shared/fixture                             # all traces valid
node /home/claude/demo_tools/shoot.mjs demos/shared/fixture/index.html --shot /tmp/fixture.png
```

The generator also takes `--count N` (6 to 12 scenarios) and `--single-group`, for edge cases; write
those into a scratch folder, not into `data/`.

## 12. The bundler

```
python3 tools/demo_bundle.py [--out demos/dist] [--brand TEXT]
                             [--edge-url URL] [--guard-url URL] [--home-url URL]
                             [--demo NAME=DIR ...]
```

For each of `demos/edge` and `demos/guard` that has `index.html` and `data/index.js` (or only the
directories named with `--demo`), it writes:

- `OUT/<demo>/`: `index.html` at the root, `shared/` beside it with the `../shared/` references rewritten,
  the page's own scripts, and `data/`.  Ready for any static host.
- `OUT/cds_link-<demo>-demo.html`: the same page as one file, with the stylesheet, the scripts, the index
  and every trace inline.  Only the web-font stylesheet is loaded from another host.

and copies the landing page to `OUT/index.html` with its stylesheet and scripts inline (a demo that was not
built shows "Not in this build" in place of its link).

`site.js` is rewritten in every output from `--brand` (default `cds_link`) and the three URLs.  A URL that is
not given becomes `null` and shows as plain text.  URLs are relative to the demo page; to host all of `OUT`
as one site: `--home-url ../index.html --edge-url ../edge/index.html --guard-url ../guard/index.html`.

It refuses (and exits 1) when the page references a file outside its own folder and `demos/shared`, when a
referenced file is missing, and it refuses to write the single file if any inlined text contains
`</script`, `<!--` or `</style`.  Test it on the fixture:

```
python3 tools/demo_bundle.py --out /tmp/dist --demo fixture=demos/shared/fixture
node /home/claude/demo_tools/shoot.mjs /tmp/dist/cds_link-fixture-demo.html --shot /tmp/one.png
node /home/claude/demo_tools/shoot.mjs /tmp/dist/fixture/index.html --shot /tmp/folder.png
```

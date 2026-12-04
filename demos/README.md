# Replay demos

Two web pages that show the project's two secure links under attack.  Each page plays back a recorded run of the real C code: on the left the traffic crosses an untouched wire, on the right the same traffic crosses a wire with an attacker on it.  You pick the attack and watch what the receiving end does about it.

| Demo | Open this file | What you watch |
|---|---|---|
| **Edge link** (protocol version 9): the link between a weight enclave and the agents that use it, or between data centers | [`edge/index.html`](edge/index.html) | blocks of packets filling in as they arrive, under ten attacks |
| **Guard** (protocol version 10): the pair of devices on the PCIe link between a host and an accelerator | [`guard/index.html`](guard/index.html) | a tape of encrypted cells, one per time slot, under eleven attacks |

Both pages open on the wire: every packet or cell is one grey, as it is from outside, and only what the attacker did stands out.  Point at the traffic, or press **X-ray**, to see inside.

The pages need no server and no build step: open them straight from disk in any current browser.  [`index.html`](index.html) is a landing page that links to both.

**Contents:** [Reading a page](#reading-a-page) · [How the recordings are made](#how-the-recordings-are-made) · [The attacks](#the-attacks) · [Regenerating the data](#regenerating-the-data) · [For developers](#for-developers)

## Reading a page

- **Two lanes, side by side.**  The left lane is the *reference*: the wire untouched.  The right lane is the *attacked* wire.  A few scenarios compare two honest runs instead (an idle link beside a busy one, for example).
- **The page opens on the wire.**  The traffic is drawn as it looks from outside: one grey for every packet or cell, because they are all sealed and all the same size.  Three colours carry the story: **grey** is traffic, **magenta** is what the attacker did (dropped, altered, added, held back, read), and **green** or **red** is what became of the data.  (The guard page adds gold for a HELLO, the one kind of cell that travels in the clear.)
- **Point at the traffic to see inside.**  A round lens follows the pointer and shows, under it, what each packet or cell carried and what the receiver did with it; the other lane shows the same lens at the same spot, so the two wires can be compared place for place.  A tooltip beside the lens tells the story of the mark in its middle.  On a touch screen, tap; with a keyboard, Tab to the drawing and use the arrow keys.
- **X-ray**, at the end of the control bar, shows the whole drawing that way, and adds what the wire view leaves out: the edge link's return channel and the receiver's reasons for refusing, the guard's runs and key changes, and the tables behind the request and write strips.  Press it again to go back to the wire.
- **The control bar** stays in view as you scroll.  It holds everything you operate, and the outcome.
- **The attack picker** is first in the bar, with a button on each side of it for the attack before and the attack after.  Choosing an attack replays it from the start.
- **Play and speed** are beside the picker.  Under them, the clock is *link time*, the time inside the recording, slowed down so you can follow it, and the scrubber goes to any moment: its marks are the events of the attack, and the diamond is the verdict.  The Left and Right keys step one event at a time.
- **The page plays on its own** from the start, and again each time you pick an attack.  (With reduced motion set, it opens on the finished replay.)
- **The legend**, under the bar, names the marks in use.  It lists only the marks the attack on screen needs.
- **The verdict** appears when the replay reaches the end of the attack: in the bar, in place of the one-line description of the attack, and with its details in a card under the lanes.  It is one of three words:

  | Verdict | Meaning |
  |---|---|
  | **held** | The attack changed nothing that matters: everything arrived intact, or the attacker learned nothing. |
  | **contained** | The attack cost something, but the cost was limited and the link reported it (blocks lost, a restart, the link stopped for a while).  Nothing false was delivered and nothing secret leaked. |
  | **known gap** | A known, documented weakness: the attack works under the stated conditions, and the page says what would close it. |

  In the card, one click away, is the list of checks: each is a condition that was tested during the recording.
- **The counts**, in one table under the lanes, are the receiver's own figures, a row to a lane.  When the replay ends, any figure of the second lane that differs from the first is highlighted.
- **"About this attack", at the bottom**, says in three short parts what the attacker does, how the link responds and why that is enough.  Under them, one click away each, are the step-by-step log and exactly how the recording was made.

## How the recordings are made

Each scenario is two runs of the project's own C code, recorded by a test program (a *recorder*).  The two runs use the same build, the same random seed and the same traffic; the only difference is the attacker.

| Demo | Recorder | What runs |
|---|---|---|
| Edge link | [`edge/tests/demo_record.c`](../edge/tests/demo_record.c) | Both ends of the link, built from the program's real sender and receiver code, joined by a simulated wire with a virtual clock ([`link_sim.h`](../edge/tests/link_sim.h), the threat suite's simulator). |
| Guard | [`guard/tests/demo_record.c`](../guard/tests/demo_record.c) | Two guards, each the exact software model of its hardware plus its real firmware, joined by a simulated wire ([`guard_test.h`](../guard/tests/guard_test.h), the threat suite's harness).  The firmware's time to compute each key exchange is modelled too. |

Every attack is taken from the threat suites (`edge/tests/test_threats.c`, `guard/tests/test_threats.c`), which test the same attacks as pass/fail.

**What a replay is not.**  It is not a speed measurement: the clock is link time, slowed for reading (speed is measured by `make bench-link` and `make guard-bench`).  It is not hardware either: everything runs in one process on one machine.  Each page says this in its "Recorded run" section, with the recorder, source revision, date, seed and parameters.

### Rules the demos follow

These rules are what make the demos trustworthy.  The recorders and the validator, [`tools/demo_check.py`](../tools/demo_check.py), enforce them.

1. **Every number on a page comes from a recording.**  The page's code contains no figures from a run.  Even the scenario names and explanations are written by the recorder, so page and recording cannot disagree.
2. **Every recording comes from a real run.**  The recorder writes down what the code did.  It never writes an expected result or fills a gap with a plausible one.
3. **Both lanes are judged by the same code**, with the same build, parameters and seed.
4. **Verdicts are tested before they are written.**  Each check under a verdict was tested in the run (for example, "the delivered bytes match the reference's", compared by SHA-256).  If a check that should pass fails, the recorder writes nothing and exits with an error, like a failing test.
5. **Weaknesses are shown, not hidden.**  Where the code has a documented limit, the demo shows the attack succeeding.  Denial of service is called denial of service.
6. **Each page says how it was recorded**, including its limits: one process, a simulated wire, a virtual clock or a software model of hardware.
7. **Counters are the receiver's own figures.**  Each counter on a page is the receiver's own statistic, and the validator recounts it from the recorded events to make sure the two agree.

## The attacks

### Edge link

The edge link sends fixed-size packets at a fixed rate.  It groups them in *blocks*: 16 data packets plus 6 *repair* packets, so the receiver can rebuild a block that loses up to 6 packets.  (Blocks on the return channel are 8 data plus 4 repair.)  Keys change every *era*, about a second.  Scenarios run in quantum-safe mode unless stated otherwise, and each recording covers 48 blocks (528 ms of link time) once the first era's keys are in use.

| Attack | Scenario | What happens | Verdict |
|---|---|---|---|
| Tampering with the wire | `drop-within-budget` | Packets dropped, no more per block than the repair packets can cover.  Every block is rebuilt. | held |
| | `drop-burst` | Longer bursts of drops.  The affected blocks are reported lost; nothing false is delivered. | contained |
| | `corrupt` | Bits flipped in packets.  They fail their integrity check, count as lost, and the blocks are rebuilt. | held |
| | `inject` | Forged packets, both random and with a genuine-looking header.  All refused. | held |
| | `replay` | Recorded packets sent again.  Refused. | held |
| | `reorder` | Packets swapped and delayed.  Accepted, as long as they arrive within the reorder window. | held |
| | `earlier-run` | A recording of a whole earlier session played back.  Refused as an old session. | held |
| Watching the wire | `watch` | An idle link beside a busy one.  On the wire they look the same: same packet size, same rate. | held |
| Keys | `stolen-key` | The pre-shared key is stolen.  The attacker can neither read the traffic nor pose as one end. | held |
| | `quantum` | A future quantum computer against classical mode (a documented gap), beside quantum-safe mode.  Classical mode is now deprecated and switched off in the programs; the recorder still runs it, in process, to show why.  The simulated attacker is simply handed the classical (X25519) secrets, and the page says so. | known gap |

### Guard

The guard sends one encrypted 4,108-byte *cell* per time slot in each direction, busy or not.  Keys change every era.  Any interference ends the current *run* (session), and the two guards start a new one with fresh keys.  The attacker acts once per scenario (twice in `replay-cell`) so you can follow it, and uses only what it can see on the wire.  The recordings use the test suite's short eras of 64 cells so that several fit on screen; the page gives the real-world figures beside them.

| Attack | Scenario | What happens | Verdict |
|---|---|---|---|
| Tampering with the wire | `alter-cell` | One bit changed.  The cell fails its integrity check, the run ends, and a new run starts with new keys. | contained |
| | `drop-cell` | One cell removed.  Every later cell fails its check; same response. | contained |
| | `replay-cell` | A cell repeated, or two cells swapped.  Same response. | contained |
| | `key-change-drop` | The cells just before a key change are dropped, hoping the receiver loses count.  It doesn't: the cell numbering carries on across the key change. | contained |
| | `inject-hello` | A forged HELLO, the unencrypted message that opens a run.  It forces a restart and nothing more: a stated denial of service. | contained |
| | `earlier-run` | A whole recorded run played back.  One restart; no old cell is accepted. | contained |
| Watching the wire | `watch` | An idle link beside a busy one.  One cell per time slot, all alike, on both. | held |
| A hostile end | `flood-readable` | The accelerator floods the host with readable output.  The guard's rate limiter holds it to the cap; bytes up to the cap do get out. | contained |
| | `signal-sealed` | The accelerator tries to signal through its encrypted output.  What the host sees is identical either way. | held |
| | `host-reads` | The host tries to reach memory outside the allow-list.  Every request is refused. | held |
| | `firmware-hang` | The guards' firmware stops.  The hardware keeps going, and wipes its key on its own once the key's usage limit is reached. | contained |

**Not covered by either demo:** altering or forging the key-exchange messages themselves (beyond what the threat suites already test), and the separate analysis in `formal/scripts/k0_keyrow_malleability.py`.

## Regenerating the data

Run these from the **repository root** (the directory with the top-level `Makefile`), not from `demos/`:

```sh
make demo-data     # build both recorders and re-record everything into demos/edge/data and demos/guard/data (under a minute)
make demo-check    # validate every recording
make demos         # both of the above, then build demos/dist for hosting
```

Recording is deterministic: the same source code always gives the same files, except for the source label and date written into them (set with `DEMO_SOURCE=` and `DEMO_DATE=`).

`make demos` writes `demos/dist/`, containing:

- `index.html`, `edge/` and `guard/`: a static site to upload to any web host as it is;
- `cds_link-edge-demo.html` and `cds_link-guard-demo.html`: each demo as one self-contained file.

To publish the demos unlisted inside another site, as on demo.pacif.ai, use `python3 tools/demo_publish.py --into DIR`: it bundles them with the site's tabs (`--tabs`, default `demos/pacifai-tabs.json`), marks every page noindex, and writes the result into `DIR`.  `DIR` must be new, empty or a folder this tool wrote before: it replaces only what it wrote itself, and refuses any other folder, the repository, the home folder and anything above them.  Its docstring has the details.

The brand text and the links between pages come from [`shared/site.js`](shared/site.js).  To host the demos at separate addresses, pass `tools/demo_bundle.py` the options `--brand`, `--edge-url`, `--guard-url` and `--home-url`, for example `make demos DEMO_BUNDLE_ARGS="--brand 'My site'"`.

## For developers

### Files

```
demos/
├── README.md        this file
├── index.html       landing page
├── shared/          the replay kit used by both pages:
│                      demo.css   all styling; every colour and measure is a named token at the top
│                      demo.js    the replay engine
│                      site.js    brand text and links between pages
│                      KIT.md     reference for page authors
│                      fixture/   a test page with synthetic data (never bundled)
├── edge/            index.html, edge.js (draws the block grid, from outside and inside), data/ (the recordings)
├── guard/           index.html, guard.js and guard.css (draw the cell tape from outside and inside, the
│                    budget chart and the requests and writes), data/ (the recordings)
├── gallery/         the demos as Markdown pages with screenshots, for browsing on GitHub (generated:
│                    python3 demos/gallery/make_gallery.py after make demo-data)
└── pacifai-tabs.json   the site tabs demo_publish.py and the gallery put around the demos

edge/tests/demo_record.c    records the edge demo  (make -C edge/tests demo-data)
guard/tests/demo_record.c   records the guard demo (make -C guard demo-data)
tools/demo_check.py         validates the recordings
tools/demo_bundle.py        builds demos/dist
tools/demo_publish.py       bundles the demos into another site
```

- **To restyle both demos**, edit the token block at the top of `shared/demo.css`.
- **To add a scenario**, add it to the recorder, re-record, and validate.  The page finds it in `data/index.js` by itself.
- **To change a page**, see [`shared/KIT.md`](shared/KIT.md): a page is the shared kit plus a *lane view*, the code that draws one lane.

### Running a recorder by hand

Both recorders take the same options:

```
demo_record --out DIR [--only ID] [--list] [--source TEXT] [--date YYYY-MM-DD]
```

| Option | Effect |
|---|---|
| `--out DIR` | where to write `index.js` and one `<id>.js` per scenario |
| `--only ID` | record one scenario |
| `--list` | print the scenario ids |
| `--source`, `--date` | the source label and date written into the files |

A recorder prints one line per scenario (verdict, number of events, size) and exits non-zero if any check failed.  It needs no privileges, no network and no real-time clock.

### Recording format

[`tools/demo_check.py`](../tools/demo_check.py) checks every rule in this section: a recording that passes it will play.

**Why JavaScript, not JSON.**  A page opened from disk cannot fetch JSON files, but it can load scripts.  So each data file is a single function call wrapping one JSON object, `CDSDemo.addIndex({...});` or `CDSDemo.addTrace({...});`, and nothing else.  The recorder writes `<`, `>` and `&` as JSON `\u` escapes, so no text in a data file can break out of its `<script>` tag.

Each demo's `data/` folder holds one **index** listing the scenarios, and one **trace** per scenario.

#### Index: `data/index.js`

```
CDSDemo.addIndex({
  "format": "cds-demo-index/1",
  "demo": "edge",                                  // "edge" or "guard"
  "title": "Edge link",
  "protocol": "protocol version 9",
  "recorded": {
    "program": "edge/tests/demo_record.c",
    "harness": "one sentence: what is real and what is simulated",
    "source": "96fda15-dirty",                     // from --source
    "date": "2026-11-30",                          // from --date
    "limits": ["one sentence each", "..."]         // at least one
  },
  "default": "drop-within-budget",                 // the scenario the page opens on
  "groups": [ { "id": "tamper", "title": "Tampering with the wire", "note": "one sentence" } ],
  "scenarios": [ { "id": "drop-within-budget", "group": "tamper", "title": "Dropping packets",
                   "blurb": "one sentence", "outcome": "held" } ]
});
```

#### Trace: `data/<id>.js`

```
CDSDemo.addTrace({
  "format": "cds-demo-trace/1",
  "demo": "edge", "id": "drop-within-budget", "group": "tamper",
  "title": "Dropping packets", "blurb": "one sentence",
  "explain": {                                      // the page's question-and-answer section
    "attacker": "what the attacker does, in plain words",
    "defence":  "what the receiving end does about it",
    "why":      "why that is enough, and what it costs",
    "spec":     "SPEC/PROTOCOL-edge.md, section 7"
  },
  "recorded": { "seed": 7, "mode": "quantum-safe",
                "params": [ { "label": "Packet size", "value": "1,024 bytes" } ] },
  "time": { "unit": "ms", "label": "link time", "duration": 330.0, "playback_s": 20 },
  "legend": {                                       // the allowed values of each named event field
    "ch":   [ { "id": "fwd", "label": "External to Enclave" }, { "id": "bwd", "label": "Enclave to External" } ],
    "kind": [ { "id": "data", "label": "data" }, { "id": "repair", "label": "repair" } ],
    "wire": [ { "id": "ok", "label": "untouched" }, { "id": "dropped", "label": "dropped by the attacker" } ],
    "rx":   [ { "id": "accepted", "label": "accepted" }, { "id": "refused", "label": "refused" } ]
  },
  "lanes": [
    { "id": "reference", "role": "reference", "label": "Untouched wire", "note": "one sentence",
      "events": { "fields": ["t", "ch", "kind", "seq", "blk", "idx", "wire", "rx"],      // a table: one row per event
                  "rows": [ [0.5, "fwd", "data", 0, 0, 0, "ok", "accepted"] ] },
      "counters": [ { "id": "accepted", "label": "Packets accepted", "where": { "rx": "accepted" }, "final": 660 } ],
      "series":   [ { "id": "budget", "label": "Readable-output budget", "unit": "bytes", "points": [[0, 0]] } ],
      "log":      [ { "t": 12.5, "level": "info", "text": "Era 1 keys in use" } ],
      "summary":  [ { "label": "Bytes delivered", "value": "200,000 of 200,000" } ] },
    { "id": "attacked", "role": "attacked", "label": "Attacked wire", "...": "same shape" }
  ],
  "markers": [ { "t": 100.0, "label": "attack starts", "kind": "attack" } ],     // labels on the clock strip
  "verdict": { "outcome": "held", "headline": "one sentence", "detail": "the recorded figures, in a sentence or two",
               "at": 320.0, "checks": [ { "ok": true, "text": "a condition the recorder tested" } ] }
});
```

#### Rules

**Names**

- A scenario `id` is lowercase letters, digits and hyphens: it starts with a letter and is 2 to 40 characters (`[a-z][a-z0-9-]{1,39}`).  It equals the file name and appears in the index.
- The page uses the id as its `#anchor`, so it must not be one that hosting pages reserve for their own use: `settings`, `sidebar`, `customize`, `upgrade`, `downloads`, or anything starting `comment-`.

**Lanes**

- Exactly two lanes: `reference` then `attacked`, or two `compare` lanes (idle beside busy, one mode beside another).
- Both lanes have the same event fields and the same counters, in the same order.

**Events**

- The event fields are the columns of a table, and the first is `t`, the time.
- A field listed in `legend` holds one of the ids listed there, or `null`.  Every other field holds a number or `null`.
- Rows are sorted by `t`, and every `t` lies between 0 and `time.duration`.
- At most 6,000 rows per lane.

**Counters, series, log and markers**

- A counter counts the rows that match its `where` condition (each named field equals the given id, or one of a list of ids).  With `"sum": "<field>"` it adds up that field over the matching rows instead.  `final` is the receiver's own figure, and the validator requires the count from the rows to equal it.
- A `series` is for a value that is not a count of events, such as the rate limiter's budget or a key's age.  Points are sorted by `t`, and each value holds until the next point.  At most 2,000 points each.
- `log` is the lane's running commentary: sorted by `t`, at most 60 entries.  Its levels are `info`, `attack` (something the attacker did), `alarm` (something the code raised) and `good`.
- `markers` are of kind `attack`, `alarm`, `key` or `note`.

**Verdict**

- `outcome` is `held`, `contained` or `gap`, and matches the scenario's entry in the index.
- There is at least one check.  For `held` and `contained` every check has `ok: true`.  For `gap` at least one check has `ok: false`: the one that states the weakness.

**Text and size**

- Text is finished prose: no placeholders, no leading or trailing spaces, sentences end with a full stop, and numbers use thousands separators (1,024).
- A trace file is at most 700 kB, and one demo's data at most 6 MB.

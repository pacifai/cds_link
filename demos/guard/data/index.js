CDSDemo.addIndex({
"format": "cds-demo-index/1", "demo": "guard", "title": "Guard",
"protocol": "protocol version 10",
"recorded": {
  "program": "guard/tests/demo_record.c",
  "harness": "Two guards run in one process through the pair harness guard/tests/guard_test.h: each is the cycle model of the guard's datapath (guard/model) with its own firmware (guard/fw), joined by a simulated wire, with all randomness from seeded generators.",
  "source": "ff38762-dirty", "date": "2026-12-02",
  "limits": [
    "This is the software model of the guard, not hardware: the datapath model and the firmware run in one process, and the wire between them is simulated.",
    "Times are cell times on the model's clock, one cell each way per cell time, not measured speed.",
    "The recordings use the test suite's short eras so that a replay shows several: 64 cell times per era, bring-up eras of 16 and a grace of 2 eras. A deployed guard on a PCIe 5.0 x16 link has one-second eras of 15,310,000 cell times, bring-up eras a sixty-fourth of that and a grace of 5 eras (guard/include/guard_constants.h).",
    "The hostile-end scenarios use the test suite's small cap of 6,400 readable bytes per era in 8 release intervals. The default is 60,000 bytes per one-second era in 64 intervals.",
    "The firmware takes time, as the pair harness models it: each pass of its loop costs 1 cell time, and the key pair, the encapsulation and the decapsulation of an era's exchange cost 1, 1 and 1 cell times more. That is a firmware that just meets the protocol's requirement of one era's exchange in a quarter of a short era, rounded up to whole cell times at these short eras.",
    "The attacker is code in the same process that sees every cell between the two guards and acts only on what is on the wire."]},
"default": "alter-cell",
"groups": [
  {"id": "tamper", "title": "Tampering with the wire", "note": "An attacker on the PCIe link between the two guards alters, drops, repeats, reorders or injects cells."},
  {"id": "watch", "title": "Watching the wire", "note": "An observer on the link counts cells and reads the header bits sent in the clear."},
  {"id": "ends", "title": "A hostile end", "note": "The host or the accelerator misbehaves, or the guards' own firmware stops."}],
"scenarios": [
  {"id": "alter-cell", "group": "tamper", "title": "Altering a cell", "blurb": "The attacker flips one bit of one cell.", "outcome": "contained"},
  {"id": "drop-cell", "group": "tamper", "title": "Dropping a cell", "blurb": "The attacker removes one cell.", "outcome": "contained"},
  {"id": "replay-cell", "group": "tamper", "title": "Repeating and swapping cells", "blurb": "The attacker repeats a cell, and later swaps two.", "outcome": "contained"},
  {"id": "key-change-drop", "group": "tamper", "title": "Dropping cells before a key change", "blurb": "The attacker removes the two cells just before a key change.", "outcome": "contained"},
  {"id": "inject-hello", "group": "tamper", "title": "Forging a HELLO", "blurb": "The attacker slips in a forged HELLO, the message that starts a run.", "outcome": "contained"},
  {"id": "earlier-run", "group": "tamper", "title": "Playing back an earlier run", "blurb": "The attacker plays back a recording of an earlier run.", "outcome": "contained"},
  {"id": "watch", "group": "watch", "title": "Idle and busy, side by side", "blurb": "An idle link beside a busy one.", "outcome": "held"},
  {"id": "flood-readable", "group": "ends", "title": "Flooding readable output", "blurb": "The accelerator sends all the readable output it can.", "outcome": "contained"},
  {"id": "signal-sealed", "group": "ends", "title": "Signalling through sealed writes", "blurb": "The accelerator hides bits in the shape of its encrypted writes.", "outcome": "held"},
  {"id": "host-reads", "group": "ends", "title": "Reading outside the allow-list", "blurb": "The host reaches outside its permitted memory.", "outcome": "held"},
  {"id": "firmware-hang", "group": "ends", "title": "Firmware hangs", "blurb": "Both guards' firmware stops.", "outcome": "contained"}]
});

import CdsLink.Replay.Receiver
import CdsLink.Replay.Budget
import CdsLink.Replay.Stall
import CdsLink.Replay.Silence

/-!
# Replay protection at the receiver (PROTOCOL-edge.md 4.2, 5.1, 5.3, 5.6; `receiver.c`, `block.c`)

An attacker on the path can record genuine packets and send them again, hold packets back, and
add packets of its own.  These files model one receiving end of the link, through any number of
its restarts, and prove two things about it: it never delivers a block's application data twice,
and its alarms cannot be kept quiet by traffic that brings nothing new.

The four files share the namespace `CdsLink.Replay`.  Read `Receiver` first: `Stall` builds on
its model, and it states the assumptions.

* `Replay/Receiver.lean`: **what is delivered.**  The receiver follows one run of the sender at
  a time, keeps a window of that run's blocks, and remembers the highest counter it has
  delivered (the *mark*).  No block's data is delivered twice, whatever the mark's file holds
  after a restart (`data_nodup`).  A run whose counters are all at or below the mark is never
  adopted (`below_mark_not_adopted`); a rolled-back counter file at the sender causes exactly
  this lock-out.
* `Replay/Stall.lean`: **the stall alarm**, which counts datagrams since the last new packet
  that opened under an era key.  During a lock-out it fires once every `T + 1` datagrams, where
  `T` is three eras of packets (`lockout_alarms_in_receiver`).  Replaying packets that the window
  has already taken in does not delay it (`replays_cannot_silence`).  Under a rule that restarts
  the clock on every packet that opens, it does (finding 10: `old_rule_replay_silences_alarm`).
* `Replay/Silence.lean`: **the silence clock**, which counts time since the last new packet and
  wipes the era keys when it runs out.  Junk, replays and packets of other runs cannot put the
  wipe off (`junk_cannot_silence`, `stale_traffic_wipes_keys`).  Under the two weaker rules that
  the file also models, they can (finding 11: `old_rule_junk_keeps_keys`,
  `auth_rule_replays_silence`).
* `Replay/Budget.lean`: **the limit on trial decryptions.**  The receiver can tell a genuine
  packet of a run it does not follow from a forgery only by trying to decrypt it.  However many
  such packets arrive, it makes at most one trial decryption per `m` datagrams, plus one, for key
  rows, and the same for data rows (`trials_le`, `two_kinds_trials_le`).

The findings are described in `formal/README.md`.
-/

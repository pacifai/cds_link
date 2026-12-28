import Lean
import CdsLink
/-!
Audits the axioms that each main theorem depends on.  Run it from `formal/`:

    ~/.elan/bin/lake env lean scripts/axioms.lean

`#audit t` prints the axioms behind `t`, as `#print axioms t` does, and is an error if any of them is
not `propext`, `Classical.choice` or `Quot.sound`, Lean's three standard axioms.  So this file fails,
and `make proofs` with it, if a theorem below comes to rest on `sorryAx` (a `sorry`), on the axiom
that a `native_decide` adds, or on an axiom declared in this project.
-/

open Lean Elab Command in
/-- Prints the axioms a theorem depends on; an error if one is outside Lean's three standard axioms. -/
elab "#audit " id:ident : command => do
  let name ← liftCoreM <| realizeGlobalConstNoOverloadWithInfo id
  let axioms := (← collectAxioms name).qsort Name.lt
  if axioms.isEmpty then
    logInfo m!"'{name}' does not depend on any axioms"
  else
    logInfo m!"'{name}' depends on axioms: {axioms.toList}"
  let standard := [``propext, ``Classical.choice, ``Quot.sound]
  let others := axioms.toList.filter (!standard.contains ·)
  unless others.isEmpty do
    throwErrorAt id "'{name}' depends on {others}: not one of Lean's three standard axioms"

open CdsLink

#audit m_values
#audit payload_values
#audit fragPerSymbol_values
#audit era_lengths
#audit object_sizes
#audit fragments_per_object
#audit reassembly_bounds
#audit key_material_per_era
#audit cycle_table
#audit cycle_blocks_table
#audit repeats_table
#audit two_passes
#audit late_snapshot_two_passes
#audit late_snapshot_every_fragment_twice
#audit late_snapshot_slack
#audit keep_dk_margin
#audit carousel_lengths
#audit carousels_short
#audit eraBlocksAt_values
#audit two_passes_at
#audit keep_dk_forward_rates
#audit keep_dk_backward_rates
#audit stretchesOk_sound
#audit keep_dk_slow_fails
#audit goodput_table
#audit reserve_minutes
#audit era_within_reserve

#audit Position.counter_of_position
#audit Position.position_injective
#audit Position.rowKind_spec
#audit Position.first_packet_is_key_row
#audit Position.era_mono
#audit Position.index_lt
#audit Position.era_of_block

#audit Counter.counters_nodup
#audit Counter.runs_ordered
#audit Counter.pairs_nodup_with_rollback
#audit Counter.nonce_unique_with_rollback

#audit Replay.data_nodup
#audit Replay.window_nodup
#audit Replay.adopt_only_newer
#audit Replay.high_mono
#audit Replay.below_mark_not_adopted
#audit Replay.trials_le
#audit Replay.two_kinds_trials_le
#audit Replay.first_trial_allowed
#audit Replay.lockout_alarms
#audit Replay.stall_threshold
#audit Replay.dstep_life
#audit Replay.lockout_alarms_in_receiver
#audit Replay.rollback_lockout_alarms
#audit Replay.replays_cannot_silence
#audit Replay.old_rule_replay_silences_alarm
#audit Replay.rollback_redelivers
#audit Replay.junk_cannot_silence
#audit Replay.stale_traffic_wipes_keys
#audit Replay.fresh_k0_spares_one_alarm
#audit Replay.old_rule_junk_keeps_keys
#audit Replay.auth_rule_replays_silence
#audit Replay.timeout_rule_junk_stuck

#audit KeySchedule.dk_available
#audit KeySchedule.dk_sound
#audit KeySchedule.eraKey_sound
#audit KeySchedule.eraKey_retired
#audit KeySchedule.eraKey_evicts
#audit KeySchedule.key_choice_exact
#audit KeySchedule.no_app_under_K0

#audit Symbolic.derives_good
#audit Symbolic.era_secret_agrees
#audit Symbolic.forward_secrecy
#audit Symbolic.no_forged_era_from_receiver_keys
#audit Symbolic.receiver_keys_give_K0
#audit Symbolic.no_read_from_sender_keys
#audit Symbolic.one_share_no_psk
#audit Symbolic.psk_alone_no_K0
#audit Symbolic.quantum_passive_pq
#audit Symbolic.quantum_breaks_classical
#audit Symbolic.quantum_active_breaks_classical
#audit Symbolic.quantum_psk_no_K0_pq
#audit Symbolic.quantum_pair_secret_gives_K0_pq
#audit Symbolic.quantum_receiver_keyfile_no_forge_pq
#audit Symbolic.quantum_sender_keyfile_no_read_pq
#audit Symbolic.ephemeral_secrets_matter

#audit Delivery.current_rule_unsound
#audit Delivery.fixed_rule_sound
#audit Delivery.fixed_rule_K0_era

#audit Carousel.slot_lt
#audit Carousel.slotOfCounter_lt
#audit Carousel.fragment_in_pass
#audit Carousel.pass_slot_in_era
#audit Carousel.fragment_repeats
#audit Carousel.fragment_repeats_from
#audit Carousel.two_passes_from
#audit Carousel.complete_iff
#audit Carousel.complete_of_clean_pass
#audit Carousel.second_pass_fills
#audit Carousel.complete_mono

#audit Window.next_gives_up_only_incomplete
#audit Window.insert_never_evicts_complete
#audit Window.drain_first_head_delivered
#audit Window.old_insert_can_drop_complete

#audit Exfil.exfil_bound
#audit Exfil.symChoices_geom
#audit Exfil.bits_per_symbol
#audit Exfil.views_le_bits
#audit Exfil.bounds_add
#audit Exfil.dataCount_blocks
#audit Exfil.channel_bound
#audit Exfil.rate_table
#audit Exfil.gate_bound
#audit Exfil.gate_rate

#audit Links.in_order
#audit Links.accounted
#audit Links.lost_only_when_full
#audit Links.paced_loses_only_at_receiver
#audit Links.waits_at_most
#audit Links.takes_invisible
#audit Links.dated_within_two_slots
#audit Links.keep_dk_margin_with_links

#audit Store.power_loss_old_or_new
#audit Store.write_reads_new
#audit Store.never_below_done
#audit Store.read_never_falls
#audit Store.writes_spare_read_copy
#audit Store.torn_fails_from_check_word
#audit Store.half_written_can_go_back
#audit Store.counters_nodup_with_store
#audit Store.runs_ordered_with_store

-- The guard (protocol version 10)
open CdsLink.Guard
#audit Params.cell_layout
#audit Params.objects_fit
#audit Params.credit_covers_a_cell
#audit Params.r_table
#audit Params.r_at_least_099
#audit Params.r_2048_falls_short
#audit Params.cells_per_era_table
#audit Params.grace_fits_usage_limit
#audit Params.grace_is_largest
#audit Params.k0_within_one_era
#audit Params.bringup_ms
#audit Params.charges_name_the_counts
#audit Params.default_cap_figures
#audit Params.seal_epoch_within_limit
#audit Params.intervals_per_era_le
#audit Tunnel.delivered_prefix
#audit Tunnel.delivered_prefix_of_input
#audit Tunnel.deviation_ends_run
#audit Tunnel.dead_final
#audit Tunnel.faithful_wire_delivers_all
#audit Tunnel.restart_rule_deletes_silently
#audit Tunnel.position_rule_catches_it
#audit KeySwitch.switch_only_to_held_key
#audit KeySwitch.first_cell_finds_its_key
#audit KeySwitch.lanes_agree
#audit KeySwitch.armed_nodup
#audit KeySwitch.cells_since_arm_le
#audit KeySwitch.cells_per_key_le
#audit KeySwitch.rearm_exceeds
#audit KeySwitch.handover_cells_per_key_le
#audit Nonce.seals_nodup
#audit Nonce.seals_nodup_of_fresh
#audit Nonce.replayed_hello_new_keys
#audit Nonce.records_nodup
#audit Nonce.records_per_key_le
#audit Governor.released_in_order
#audit Governor.charged_le
#audit Governor.window_bound
#audit Governor.view_round_trip
#audit Governor.view_length
#audit Governor.interval_view
#audit Governor.views_le
#audit Inbound.takes_invisible
#audit Inbound.credit_returned
#audit Inbound.old_rule_takes_signal

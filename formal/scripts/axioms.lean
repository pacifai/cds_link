import CdsLink
/-!
Prints the axioms that each main theorem depends on.  Run it from `formal/`:

    ~/.elan/bin/lake env lean scripts/axioms.lean

Expected output: nothing beyond `propext`, `Classical.choice` and `Quot.sound`, Lean's three
standard axioms.  In particular there is no `sorryAx`, and no `Lean.ofReduceBool`, which
`native_decide` would add.
-/

open CdsLink

#print axioms m_values
#print axioms payload_values
#print axioms fragPerSymbol_values
#print axioms era_lengths
#print axioms object_sizes
#print axioms fragments_per_object
#print axioms reassembly_bounds
#print axioms key_material_per_era
#print axioms cycle_table
#print axioms cycle_blocks_table
#print axioms repeats_table
#print axioms two_passes
#print axioms late_snapshot_two_passes
#print axioms late_snapshot_every_fragment_twice
#print axioms late_snapshot_slack
#print axioms keep_dk_margin
#print axioms carousel_lengths
#print axioms carousels_short
#print axioms eraBlocksAt_values
#print axioms two_passes_at
#print axioms keep_dk_forward_rates
#print axioms keep_dk_backward_rates
#print axioms stretchesOk_sound
#print axioms keep_dk_slow_fails
#print axioms goodput_table
#print axioms reserve_minutes
#print axioms era_within_reserve

#print axioms Position.counter_of_position
#print axioms Position.position_injective
#print axioms Position.rowKind_spec
#print axioms Position.first_packet_is_key_row
#print axioms Position.era_mono

#print axioms Counter.counters_nodup
#print axioms Counter.runs_ordered
#print axioms Counter.pairs_nodup_with_rollback
#print axioms Counter.nonce_unique_with_rollback

#print axioms Replay.data_nodup
#print axioms Replay.window_nodup
#print axioms Replay.adopt_only_newer
#print axioms Replay.high_mono
#print axioms Replay.below_mark_not_adopted
#print axioms Replay.trials_le
#print axioms Replay.two_kinds_trials_le
#print axioms Replay.first_trial_allowed
#print axioms Replay.lockout_alarms
#print axioms Replay.stall_threshold
#print axioms Replay.dstep_life
#print axioms Replay.lockout_alarms_in_receiver
#print axioms Replay.rollback_lockout_alarms
#print axioms Replay.replays_cannot_silence
#print axioms Replay.old_rule_replay_silences_alarm
#print axioms Replay.rollback_redelivers
#print axioms Replay.junk_cannot_silence
#print axioms Replay.stale_traffic_wipes_keys
#print axioms Replay.old_rule_junk_keeps_keys
#print axioms Replay.auth_rule_replays_silence
#print axioms Replay.timeout_rule_junk_stuck

#print axioms KeySchedule.dk_available
#print axioms KeySchedule.dk_sound
#print axioms KeySchedule.eraKey_sound
#print axioms KeySchedule.eraKey_retired
#print axioms KeySchedule.eraKey_evicts
#print axioms KeySchedule.key_choice_exact
#print axioms KeySchedule.no_app_under_K0

#print axioms Symbolic.derives_good
#print axioms Symbolic.era_secret_agrees
#print axioms Symbolic.forward_secrecy
#print axioms Symbolic.no_forged_era_from_receiver_keys
#print axioms Symbolic.receiver_keys_give_K0
#print axioms Symbolic.no_read_from_sender_keys
#print axioms Symbolic.one_share_no_psk
#print axioms Symbolic.psk_alone_no_K0
#print axioms Symbolic.quantum_passive_pq
#print axioms Symbolic.quantum_breaks_classical
#print axioms Symbolic.quantum_active_breaks_classical
#print axioms Symbolic.quantum_psk_no_K0_pq
#print axioms Symbolic.quantum_pair_secret_gives_K0_pq
#print axioms Symbolic.quantum_receiver_keyfile_no_forge_pq
#print axioms Symbolic.quantum_sender_keyfile_no_read_pq
#print axioms Symbolic.ephemeral_secrets_matter

#print axioms Delivery.current_rule_unsound
#print axioms Delivery.fixed_rule_sound
#print axioms Delivery.fixed_rule_K0_era

#print axioms Carousel.slotOfCounter_lt
#print axioms Carousel.fragment_in_pass
#print axioms Carousel.pass_slot_in_era
#print axioms Carousel.fragment_repeats
#print axioms Carousel.fragment_repeats_from
#print axioms Carousel.two_passes_from
#print axioms Carousel.complete_iff
#print axioms Carousel.complete_of_clean_pass
#print axioms Carousel.second_pass_fills
#print axioms Carousel.complete_mono

#print axioms Window.next_gives_up_only_incomplete
#print axioms Window.insert_never_evicts_complete
#print axioms Window.drain_first_head_delivered
#print axioms Window.old_insert_can_drop_complete

#print axioms Exfil.exfil_bound
#print axioms Exfil.symChoices_geom
#print axioms Exfil.bits_per_symbol
#print axioms Exfil.views_le_bits
#print axioms Exfil.bounds_add
#print axioms Exfil.dataCount_blocks
#print axioms Exfil.channel_bound
#print axioms Exfil.rate_table
#print axioms Exfil.gate_bound
#print axioms Exfil.gate_rate

-- The guard (protocol version 10)
open CdsLink.Guard
#print axioms Params.cell_layout
#print axioms Params.objects_fit
#print axioms Params.credit_covers_a_cell
#print axioms Params.r_table
#print axioms Params.r_at_least_099
#print axioms Params.r_2048_falls_short
#print axioms Params.cells_per_era_table
#print axioms Params.grace_fits_usage_limit
#print axioms Params.grace_is_largest
#print axioms Params.k0_within_one_era
#print axioms Params.bringup_ms
#print axioms Params.charges_name_the_counts
#print axioms Params.default_cap_figures
#print axioms Params.seal_epoch_within_limit
#print axioms Params.intervals_per_era_le
#print axioms Tunnel.delivered_prefix
#print axioms Tunnel.delivered_prefix_of_input
#print axioms Tunnel.deviation_ends_run
#print axioms Tunnel.dead_final
#print axioms Tunnel.faithful_wire_delivers_all
#print axioms Tunnel.restart_rule_deletes_silently
#print axioms Tunnel.position_rule_catches_it
#print axioms KeySwitch.switch_only_to_held_key
#print axioms KeySwitch.first_cell_finds_its_key
#print axioms KeySwitch.lanes_agree
#print axioms KeySwitch.armed_nodup
#print axioms KeySwitch.cells_since_arm_le
#print axioms KeySwitch.cells_per_key_le
#print axioms KeySwitch.rearm_exceeds
#print axioms KeySwitch.handover_cells_per_key_le
#print axioms Nonce.seals_nodup
#print axioms Nonce.seals_nodup_of_fresh
#print axioms Nonce.replayed_hello_new_keys
#print axioms Nonce.records_nodup
#print axioms Nonce.records_per_key_le
#print axioms Governor.released_in_order
#print axioms Governor.charged_le
#print axioms Governor.window_bound
#print axioms Governor.view_round_trip
#print axioms Governor.view_length
#print axioms Governor.interval_view
#print axioms Governor.views_le
#print axioms Inbound.takes_invisible
#print axioms Inbound.credit_returned
#print axioms Inbound.old_rule_takes_signal

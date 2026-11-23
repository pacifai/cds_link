import CdsLink
/-!
Prints the axioms every main theorem depends on.  Run from `formal/`:

    ~/.elan/bin/lake env lean scripts/axioms.lean

Expected: nothing beyond `propext`, `Classical.choice` and `Quot.sound` (Lean's three
standard axioms); no `sorryAx`, no `Lean.ofReduceBool` (which `native_decide` would add).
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
#print axioms keep_dk_margin
#print axioms carousel_lengths
#print axioms carousels_short
#print axioms eraBlocksAt_values
#print axioms two_passes_at
#print axioms keep_dk_forward_rates
#print axioms keep_dk_backward_rates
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
#print axioms Carousel.complete_iff
#print axioms Carousel.complete_of_clean_pass
#print axioms Carousel.second_pass_fills
#print axioms Carousel.complete_mono

#print axioms Window.next_gives_up_only_incomplete
#print axioms Window.insert_never_evicts_complete
#print axioms Window.drain_first_head_delivered
#print axioms Window.old_insert_can_drop_complete

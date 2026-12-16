use super::*;

#[test]
fn anonymous_reservations_settle_without_post_quote_signatures_and_batch_safely() {
    let (authorizer, signers) = committee();
    let security_asset = [101; 32];
    let cash_asset = [102; 32];
    let maker_facility = [103; 32];
    let taker_facility = [104; 32];
    let maker_entity = [105; 32];
    let taker_entity = [106; 32];
    let maker_available = (G * Scalar::from(60_u64)).compress().to_bytes();
    let taker_available = [108; 32];
    let maker_hold_id = [109; 32];
    let taker_hold_id = [110; 32];
    let venue_id = [111; 32];
    let defmi_id = [112; 32];
    let market_statement_digest = [149; 32];
    let admission_batch_id = [129; 32];
    let admission_ticket_id = [130; 32];
    let taker_mandate = [131; 32];
    let admission_order_digest = [133; 32];
    let admission_keys = (0u8..7)
        .map(|node| zkpi_committee::application_crypto::SigningKey::from_bytes(&[151 + node; 64]))
        .collect::<Vec<_>>();
    let execution_attestations = admission_keys
        .iter()
        .enumerate()
        .map(|(node, key)| {
            let mut value = NodeExecutionAttestation {
                node: node as u16,
                slot: 7,
                lane: 0,
                batch_digest: [170 + node as u8; 32],
                source_digest: [180; 32],
                state_generation: 1,
                frame_count: 1,
                input_count: 32,
                stdout_digest: [190 + node as u8; 32],
                stderr_digest: [200 + node as u8; 32],
                persistence_digest: [210 + node as u8; 32],
                receipt_digest: ZERO,
                signature: zkpi_committee::application_crypto::Signature::from_bytes(&[0; 64]),
            };
            value.receipt_digest = value.recompute_receipt_digest().unwrap();
            value.sign(key).unwrap()
        })
        .collect::<Vec<_>>();
    let trusted_execution_keys = admission_keys
        .iter()
        .map(zkpi_committee::application_crypto::SigningKey::verifying_key)
        .collect::<Vec<_>>();
    let execution = verify_execution_lane(
        &execution_attestations,
        &trusted_execution_keys,
        admission_order_digest,
    )
    .expect("certified MPC execution lane");
    let admission_batch_digest = execution.cluster_digest;
    let quote_job = live_proof_job_id(7, 0, execution.digest).expect("quote proof job");
    let quote_context = complete_quote_context(quote_job, taker_mandate);
    let (
        quote_verification,
        quote_proof_digest,
        maker_policy_digest,
        quote_registry_digest,
        winning_price,
    ) = threshold_quote_evidence(market_statement_digest, 1, quote_context);
    let quantity_value = 6_u64;
    let limit_price_value = winning_price
        .checked_add(10)
        .expect("test price limit overflow");
    let cash_value = quantity_value
        .checked_mul(winning_price)
        .expect("test cash multiplication");
    let cash_reserve_value = cash_value
        .checked_add(10)
        .expect("test cash reserve overflow");
    let (frost_shares, frost_public) = zkpi::deal_quorum(7, 3, &mut OsRng).unwrap();
    let frost_keys = frost_key_packages(frost_shares);
    // The untyped zkPI and complete public DvP package are final before
    // either DeFMI reserve is created.  This avoids a hash cycle: the
    // reservation acknowledgement is needed only by the later typed
    // execution context, not by the payment or DvP proof.
    let proof_key = Pedersen::new(b"qomm:defmi:v1");
    let amount_blinding = Scalar::ZERO;
    let price_blinding = Scalar::ZERO;
    let amount_commitment = proof_key.commit_u64(quantity_value, &amount_blinding);
    let price_commitment = proof_key.commit_u64(winning_price, &price_blinding);
    let asset_commitment = proof_key.commit(&asset_scalar(&security_asset), &Scalar::ZERO);
    let maker_handle = G * Scalar::from(201_u64);
    let taker_handle = G * Scalar::from(202_u64);
    let reserve_handle = G * Scalar::from(203_u64);
    let partial = PartialInstruction::from_threshold_ranges(
        &proof_key,
        &Bounds {
            amount_bits: 16,
            price_bits: 32,
            max_horizon: 3_600,
        },
        amount_commitment,
        price_commitment,
        asset_commitment,
        threshold_range(
            &proof_key,
            quantity_value,
            amount_blinding,
            16,
            AMOUNT_RANGE_CONTEXT,
        ),
        threshold_range(
            &proof_key,
            winning_price,
            price_blinding,
            32,
            PRICE_RANGE_CONTEXT,
        ),
        taker_handle,
        maker_handle,
        400,
        [147; 32],
        quote_proof_digest,
    )
    .expect("construct threshold zkPI");
    let payment_digest = partial.digest_for(DEFAULT_DOMAIN);
    let pq_committee = zkfmi_crypto::test_support::committee(
        Sha256::digest(frost_public.serialize().unwrap()).into(),
    );
    let payment = partial.sealed_hybrid(
        frost_sign(&frost_keys, &frost_public, &payment_digest),
        zkfmi_crypto::test_support::approve(&pq_committee, &payment_digest, 100),
    );
    let quantity = payment.amount_commitment.compress().to_bytes();
    let securities_remainder_value = 20_u64
        .checked_sub(quantity_value)
        .expect("test securities reservation covers the trade");
    let cash_remainder_value = cash_reserve_value
        .checked_sub(cash_value)
        .expect("test cash reservation covers the trade");
    let securities_refund = proof_key
        .commit_u64(securities_remainder_value, &Scalar::ZERO)
        .compress()
        .to_bytes();
    let cash_commitment = proof_key.commit_u64(cash_value, &Scalar::ZERO);
    let cash = cash_commitment.compress().to_bytes();
    let cash_refund = proof_key
        .commit_u64(cash_remainder_value, &Scalar::ZERO)
        .compress()
        .to_bytes();
    let dvp_proofs = DvpProofs {
        product: prove_product(
            &proof_key,
            &mut Transcript::new(DVP_PRODUCT_CONTEXT),
            &payment.amount_commitment,
            &Scalar::from(quantity_value),
            &amount_blinding,
            &Scalar::from(winning_price),
            &price_blinding,
            &Scalar::ZERO,
            &mut OsRng,
        ),
        securities_remainder: threshold_range(
            &proof_key,
            securities_remainder_value,
            Scalar::ZERO,
            16,
            DVP_SECURITIES_REMAINDER_CONTEXT,
        ),
        cash_remainder: threshold_range(
            &proof_key,
            cash_remainder_value,
            Scalar::ZERO,
            16,
            DVP_CASH_REMAINDER_CONTEXT,
        ),
    };
    let dvp_package = build_threshold_package_from_proofs(
        &proof_key,
        payment.clone(),
        Sides::of(&payment),
        proof_key.commit_u64(20, &Scalar::ZERO),
        proof_key.commit_u64(cash_reserve_value, &Scalar::ZERO),
        cash_commitment,
        dvp_proofs.clone(),
        16,
    )
    .expect("verify test threshold DvP");
    let dvp_proof_digest = dvp_package.digest();
    let maker_pool_remainder_proof = threshold_range(
        &proof_key,
        20,
        Scalar::ZERO,
        16,
        STANDING_POOL_REMAINDER_CONTEXT,
    );
    let maker_pool_remainder_proof_digest =
        threshold_range_proof_digest(&maker_pool_remainder_proof);
    let verifier = SettlementVerifierConfig {
        venue_id,
        defmi_id,
        epoch: 1,
        quote_registry_digest,
        quote_eligibility_bits: 16,
        quote_span_bits: 24,
        amount_bits: 16,
        price_bits: 32,
        max_horizon: 3_600,
        frost_public_package: frost_public.serialize().unwrap(),
        pq_committee: zkfmi_crypto::test_support::committee(
            Sha256::digest(frost_public.serialize().unwrap()).into(),
        ),
        valid_from: 1,
        valid_until: 1_000,
    };
    let mut state = State::default();
    apply(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueSettlementVerifier",
        "config",
        settlement_verifier_json(&verifier),
        verifier.statement().unwrap(),
        100,
    )
    .expect("register settlement verifier");
    state.admission_committees.insert(
        admission_committee_key(&venue_id, 1),
        AdmissionCommitteeRecord {
            venue_id,
            epoch: 1,
            node_keys: admission_keys
                .iter()
                .map(|key| key.verifying_key().to_bytes())
                .collect(),
            valid_from: 1,
            valid_until: 1_000,
            statement: [150; 32],
        },
    );
    for (asset_id, code, kind, terms) in [
        (security_asset, "SEC", "security", [113; 32]),
        (cash_asset, "JPY", "cash", [114; 32]),
    ] {
        state.assets.insert(
            id_key(&asset_id),
            AssetRecord {
                code: code.into(),
                kind: kind.into(),
                decimals: 0,
                terms_digest: terms,
                active: true,
            },
        );
    }
    for (facility_id, beneficiary, rail_asset, available) in [
        (
            maker_facility,
            maker_entity,
            security_asset,
            maker_available,
        ),
        (taker_facility, taker_entity, cash_asset, taker_available),
    ] {
        state.credit_facilities.insert(
            id_key(&facility_id),
            CreditFacilityRecord {
                guarantor_id: [115; 32],
                beneficiary_commitment: beneficiary,
                rail_asset_id: rail_asset,
                cap_commitment: available,
                available_commitment: available,
                held_commitment: ZERO,
                outstanding_commitment: ZERO,
                overlimit_commitment: ZERO,
                collateral_commitment: [116; 32],
                risk_policy_digest: [117; 32],
                valid_from: 1,
                valid_until: 1_000,
                status: "active".into(),
                sequence: 0,
            },
        );
    }
    let maker_ring = [
        synthetic_note(
            security_asset,
            10,
            (G * Scalar::from(10_u64)).compress().to_bytes(),
            ZERO,
        ),
        synthetic_note(
            security_asset,
            11,
            (G * Scalar::from(11_u64)).compress().to_bytes(),
            ZERO,
        ),
    ];
    let taker_ring = [
        synthetic_note(
            cash_asset,
            12,
            (G * Scalar::from(12_u64)).compress().to_bytes(),
            ZERO,
        ),
        synthetic_note(
            cash_asset,
            13,
            (G * Scalar::from(13_u64)).compress().to_bytes(),
            ZERO,
        ),
    ];
    for output in maker_ring.iter().chain(taker_ring.iter()) {
        insert_note(&mut state, output).expect("seed spendable note");
    }

    let maker_mandate_digest = [125; 32];
    let maker_pool_id = standing_note_pool_id(
        maker_entity,
        maker_policy_digest,
        maker_mandate_digest,
        security_asset,
        1,
    )
    .expect("Maker standing pool identifier");
    let maker_pool_amount = (G * Scalar::from(40_u64)).compress().to_bytes();
    let maker_pool_note = synthetic_note(security_asset, 90, maker_pool_amount, maker_pool_id);
    let maker_pool_change = synthetic_note(
        security_asset,
        91,
        (G * Scalar::from(1_u64)).compress().to_bytes(),
        ZERO,
    );
    let maker_pool_delegation =
        standing_note_pool_delegation_digest(maker_pool_id, venue_id, defmi_id, 1, 900)
            .expect("Maker standing pool delegation");
    let maker_pool_registration = StandingNotePoolRegistration {
        operation_id: [217; 32],
        pool_id: maker_pool_id,
        venue_id,
        defmi_id,
        entity_commitment: maker_entity,
        policy_digest: maker_policy_digest,
        mandate_digest: maker_mandate_digest,
        asset_id: security_asset,
        direction: 1,
        maximum_amount_commitment: maker_pool_amount,
        pool_note_id: maker_pool_note.note_id,
        delegation_digest: maker_pool_delegation,
        committee_epoch: 1,
        valid_until: 900,
        spend: NoteSpend {
            asset_id: security_asset,
            ring: maker_ring.iter().map(|note| note.note_id).collect(),
            ring_root: note_ring_root(
                security_asset,
                &maker_ring
                    .iter()
                    .map(|note| note.note_id)
                    .collect::<Vec<_>>(),
            )
            .expect("Maker pool ring root"),
            serial_point: (G * Scalar::from(218_u64)).compress().to_bytes(),
            input_lock_id: ZERO,
            proof_digest: [219; 32],
            outputs: vec![maker_pool_note.clone(), maker_pool_change.clone()],
        },
    };
    apply(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueStandingNotePool",
        "registration",
        standing_note_pool_registration_json(&maker_pool_registration),
        maker_pool_registration.statement().unwrap(),
        100,
    )
    .expect("register Maker standing note pool");

    let maker_amount = (G * Scalar::from(20_u64)).compress().to_bytes();
    let maker_after_available = (G * Scalar::from(40_u64)).compress().to_bytes();
    let maker_transition = CreditFacilityTransition {
        operation_id: [119; 32],
        facility_id: maker_facility,
        hold_id: maker_hold_id,
        kind: CreditTransitionKind::Hold,
        query_commitment: maker_policy_digest,
        amount_commitment: maker_amount,
        consumed_commitment: ZERO,
        refund_commitment: ZERO,
        before_available_commitment: maker_available,
        after_available_commitment: maker_after_available,
        before_held_commitment: ZERO,
        after_held_commitment: maker_amount,
        before_outstanding_commitment: ZERO,
        after_outstanding_commitment: ZERO,
        before_sequence: 0,
        expires_at: 500,
        settlement_digest: ZERO,
        relation_proof_digest: [121; 32],
    };
    let maker_locked = synthetic_note(security_asset, 14, maker_amount, maker_hold_id);
    let maker_pool_remainder = synthetic_note(
        security_asset,
        92,
        (G * Scalar::from(20_u64)).compress().to_bytes(),
        maker_pool_id,
    );
    let mut maker_authorization = ReservationAuthorization {
        role: ReservationRole::Maker,
        entity_commitment: maker_entity,
        asset_id: security_asset,
        direction: 1,
        authorization_digest: maker_transition.query_commitment,
        mandate_digest: maker_mandate_digest,
        typed_reserve_digest: [126; 32],
        reserve_nullifier: [127; 32],
        asset_link_proof_digest: [128; 32],
        limit_price_commitment: ZERO,
        escrow_digest: ZERO,
        rfq_nullifier: ZERO,
        policy_version: 1,
        admission_ticket_id: ZERO,
        admission_slot: 0,
        admission_receipt_digest: ZERO,
        admission_epoch: 0,
        admission_sequence: 0,
        admission_batch_id: ZERO,
    };
    let mut maker_allocation = StandingNotePoolAllocation {
        pool_id: maker_pool_id,
        delegation_digest: maker_pool_delegation,
        committee_epoch: 1,
        expected_pool_sequence: 0,
        previous_pool_note_id: maker_pool_note.note_id,
        previous_amount_commitment: maker_pool_amount,
        escrow_note: maker_locked.clone(),
        remainder_note: maker_pool_remainder.clone(),
        proof_job_id: quote_job,
        quote_proof_digest,
        dvp_proof_digest,
        remainder_range_proof_digest: maker_pool_remainder_proof_digest,
        committee_signature: Vec::new(),
        pq_authorization: None,
    };
    let maker_metadata = standing_pool_reservation_metadata(
        maker_allocation.pool_id,
        maker_allocation.delegation_digest,
        maker_allocation.expected_pool_sequence,
        maker_allocation.previous_pool_note_id,
        maker_allocation.proof_job_id,
        maker_allocation.quote_proof_digest,
        maker_allocation.dvp_proof_digest,
        maker_transition
            .statement()
            .expect("Maker transition statement"),
        maker_authorization.entity_commitment,
        maker_authorization.asset_id,
        maker_authorization.direction,
        maker_authorization.authorization_digest,
        maker_authorization.mandate_digest,
        maker_authorization.policy_version,
    )
    .expect("Maker allocation metadata");
    maker_authorization.typed_reserve_digest = maker_metadata.typed_reserve_digest;
    maker_authorization.reserve_nullifier = maker_metadata.reserve_nullifier;
    maker_authorization.asset_link_proof_digest = maker_metadata.asset_link_proof_digest;

    // Even a fully valid proof-committee signature cannot authorize a
    // facility update that fails the two public conservation equations.
    // Rejection must leave the canonical state byte-for-byte unchanged.
    let before_bad_root = state.root();
    let mut bad_transition = maker_transition.clone();
    bad_transition.after_available_commitment = bad_transition.before_available_commitment;
    let mut bad_authorization = maker_authorization.clone();
    let mut bad_allocation = maker_allocation.clone();
    let bad_metadata = standing_pool_reservation_metadata(
        bad_allocation.pool_id,
        bad_allocation.delegation_digest,
        bad_allocation.expected_pool_sequence,
        bad_allocation.previous_pool_note_id,
        bad_allocation.proof_job_id,
        bad_allocation.quote_proof_digest,
        bad_allocation.dvp_proof_digest,
        bad_transition
            .statement()
            .expect("bad transition statement"),
        bad_authorization.entity_commitment,
        bad_authorization.asset_id,
        bad_authorization.direction,
        bad_authorization.authorization_digest,
        bad_authorization.mandate_digest,
        bad_authorization.policy_version,
    )
    .expect("bad allocation metadata");
    bad_authorization.typed_reserve_digest = bad_metadata.typed_reserve_digest;
    bad_authorization.reserve_nullifier = bad_metadata.reserve_nullifier;
    bad_authorization.asset_link_proof_digest = bad_metadata.asset_link_proof_digest;
    let bad_message = bad_allocation
        .signing_message(&bad_transition, &bad_authorization)
        .expect("bad allocation signing message");
    bad_allocation.committee_signature = frost_sign(&frost_keys, &frost_public, &bad_message)
        .serialize()
        .expect("serialize bad allocation signature");
    bad_allocation.pq_authorization = Some(zkfmi_crypto::test_support::approve(
        &pq_committee,
        &bad_message,
        100,
    ));
    bad_authorization.escrow_digest = bad_allocation
        .statement(&bad_transition, &bad_authorization)
        .expect("bad allocation statement");
    let bad_reservation = authorized_standing_pool_allocation_transaction(
        &state,
        &authorizer,
        &signers,
        &bad_transition,
        &bad_authorization,
        &bad_allocation,
    )
    .expect("bad standing allocation transaction");
    assert_eq!(
        state.apply(&bad_reservation, &authorizer, 100),
        Err("standing allocation does not conserve its credit facility".into())
    );
    assert_eq!(state.root(), before_bad_root);

    let allocation_message = maker_allocation
        .signing_message(&maker_transition, &maker_authorization)
        .expect("Maker standing allocation message");
    maker_allocation.committee_signature =
        frost_sign(&frost_keys, &frost_public, &allocation_message)
            .serialize()
            .expect("serialize Maker allocation signature");
    maker_allocation.pq_authorization = Some(zkfmi_crypto::test_support::approve(
        &pq_committee,
        &allocation_message,
        100,
    ));
    maker_authorization.escrow_digest = maker_allocation
        .statement(&maker_transition, &maker_authorization)
        .expect("Maker allocation statement");
    let maker_reservation = authorized_standing_pool_allocation_transaction(
        &state,
        &authorizer,
        &signers,
        &maker_transition,
        &maker_authorization,
        &maker_allocation,
    )
    .expect("Maker standing allocation transaction");
    let before_hybrid_rejections = state.root();
    let mut classical_only = TransactionEnvelope::decode(&maker_reservation).unwrap();
    classical_only.params["allocation"]
        .as_object_mut()
        .unwrap()
        .remove("pqAuthorization");
    assert!(state
        .apply(&classical_only.encode().unwrap(), &authorizer, 100)
        .unwrap_err()
        .contains("PQ authorization"));
    assert_eq!(state.root(), before_hybrid_rejections);
    for mutation in 0..3 {
        let mut changed = maker_allocation.clone();
        let pq = changed.pq_authorization.as_mut().unwrap();
        match mutation {
            0 => pq.signatures[0].signature[0] ^= 1,
            1 => pq.epoch += 1,
            2 => {
                pq.signatures.pop().unwrap();
            }
            _ => unreachable!(),
        }
        let mut changed_authorization = maker_authorization.clone();
        changed_authorization.escrow_digest = changed
            .statement(&maker_transition, &changed_authorization)
            .unwrap();
        let transaction = authorized_standing_pool_allocation_transaction(
            &state,
            &authorizer,
            &signers,
            &maker_transition,
            &changed_authorization,
            &changed,
        )
        .unwrap();
        assert!(
            state
                .apply(&transaction, &authorizer, 100)
                .unwrap_err()
                .contains("PQ authorization"),
            "standing pool accepted mutation {mutation}"
        );
        assert_eq!(state.root(), before_hybrid_rejections);
    }
    state
        .apply(&maker_reservation, &authorizer, 100)
        .expect("Maker standing allocation");
    assert_eq!(
        state
            .standing_note_pools
            .get(&id_key(&maker_pool_id))
            .expect("Maker standing pool")
            .current_pool_note_id,
        maker_pool_remainder.note_id
    );

    // A concurrent RFQ may have been proved from the same pre-state. Even
    // if it refreshes the facility sequence before submission, it cannot
    // reuse the old parent covenant after consensus accepted the winner.
    let stale_hold_id = [220; 32];
    let stale_amount = (G * Scalar::from(5_u64)).compress().to_bytes();
    let stale_transition = CreditFacilityTransition {
        operation_id: [221; 32],
        facility_id: maker_facility,
        hold_id: stale_hold_id,
        kind: CreditTransitionKind::Hold,
        query_commitment: maker_policy_digest,
        amount_commitment: stale_amount,
        consumed_commitment: ZERO,
        refund_commitment: ZERO,
        before_available_commitment: maker_after_available,
        after_available_commitment: (G * Scalar::from(35_u64)).compress().to_bytes(),
        before_held_commitment: maker_amount,
        after_held_commitment: (G * Scalar::from(25_u64)).compress().to_bytes(),
        before_outstanding_commitment: ZERO,
        after_outstanding_commitment: ZERO,
        before_sequence: 1,
        expires_at: 500,
        settlement_digest: ZERO,
        relation_proof_digest: [224; 32],
    };
    let stale_locked = synthetic_note(security_asset, 93, stale_amount, stale_hold_id);
    let stale_remainder = synthetic_note(
        security_asset,
        94,
        (G * Scalar::from(35_u64)).compress().to_bytes(),
        maker_pool_id,
    );
    let mut stale_authorization = ReservationAuthorization {
        role: ReservationRole::Maker,
        entity_commitment: maker_entity,
        asset_id: security_asset,
        direction: 1,
        authorization_digest: maker_policy_digest,
        mandate_digest: maker_mandate_digest,
        typed_reserve_digest: [233; 32],
        reserve_nullifier: [234; 32],
        asset_link_proof_digest: [235; 32],
        limit_price_commitment: ZERO,
        escrow_digest: ZERO,
        rfq_nullifier: ZERO,
        policy_version: 1,
        admission_ticket_id: ZERO,
        admission_slot: 0,
        admission_receipt_digest: ZERO,
        admission_epoch: 0,
        admission_sequence: 0,
        admission_batch_id: ZERO,
    };
    let mut stale_allocation = StandingNotePoolAllocation {
        pool_id: maker_pool_id,
        delegation_digest: maker_pool_delegation,
        committee_epoch: 1,
        expected_pool_sequence: 0,
        previous_pool_note_id: maker_pool_note.note_id,
        previous_amount_commitment: maker_pool_amount,
        escrow_note: stale_locked,
        remainder_note: stale_remainder,
        proof_job_id: [230; 32],
        quote_proof_digest,
        dvp_proof_digest: [231; 32],
        remainder_range_proof_digest: [232; 32],
        committee_signature: Vec::new(),
        pq_authorization: None,
    };
    let stale_metadata = standing_pool_reservation_metadata(
        stale_allocation.pool_id,
        stale_allocation.delegation_digest,
        stale_allocation.expected_pool_sequence,
        stale_allocation.previous_pool_note_id,
        stale_allocation.proof_job_id,
        stale_allocation.quote_proof_digest,
        stale_allocation.dvp_proof_digest,
        stale_transition
            .statement()
            .expect("stale transition statement"),
        stale_authorization.entity_commitment,
        stale_authorization.asset_id,
        stale_authorization.direction,
        stale_authorization.authorization_digest,
        stale_authorization.mandate_digest,
        stale_authorization.policy_version,
    )
    .expect("stale allocation metadata");
    stale_authorization.typed_reserve_digest = stale_metadata.typed_reserve_digest;
    stale_authorization.reserve_nullifier = stale_metadata.reserve_nullifier;
    stale_authorization.asset_link_proof_digest = stale_metadata.asset_link_proof_digest;
    let stale_message = stale_allocation
        .signing_message(&stale_transition, &stale_authorization)
        .expect("stale standing allocation message");
    stale_allocation.committee_signature = frost_sign(&frost_keys, &frost_public, &stale_message)
        .serialize()
        .expect("serialize stale allocation signature");
    stale_allocation.pq_authorization = Some(zkfmi_crypto::test_support::approve(
        &pq_committee,
        &stale_message,
        100,
    ));
    stale_authorization.escrow_digest = stale_allocation
        .statement(&stale_transition, &stale_authorization)
        .expect("stale Maker allocation statement");
    let stale_reservation = authorized_standing_pool_allocation_transaction(
        &state,
        &authorizer,
        &signers,
        &stale_transition,
        &stale_authorization,
        &stale_allocation,
    )
    .expect("stale Maker standing allocation transaction");
    assert_eq!(
        state.apply(&stale_reservation, &authorizer, 100),
        Err("standing allocation is stale or outside its Maker mandate".into())
    );
    assert_eq!(
        state
            .standing_note_pools
            .get(&id_key(&maker_pool_id))
            .expect("Maker standing pool after stale RFQ")
            .sequence,
        1
    );
    let maker_reserved_state = state.clone();

    let admission_receipt = CertifiedAdmissionLane {
        slot: 7,
        sequence: 1,
        principal_digest: ZERO,
        ticket_id: admission_ticket_id,
        claim_digest: taker_mandate,
        cluster_digest: admission_batch_digest,
        order_digest: admission_order_digest,
    }
    .digest(venue_id, 1)
    .expect("admission receipt");
    state.admission_batches.insert(
        id_key(&admission_batch_id),
        AdmissionBatchRecord {
            venue_id,
            epoch: 1,
            slot: 7,
            batch_digest: admission_batch_digest,
            order_digest: admission_order_digest,
            population: 1,
            consumed: 0,
            expires_at: 500,
            statement: [134; 32],
        },
    );
    state.admission_entries.insert(
        admission_entry_key(&admission_batch_id, 1),
        AdmissionEntryRecord {
            batch_id: admission_batch_id,
            sequence: 1,
            admission_digest: admission_receipt,
            consumed_by: ZERO,
        },
    );

    let taker_amount = (G * Scalar::from(cash_reserve_value)).compress().to_bytes();
    let taker_after_available = [135; 32];
    let taker_transition = CreditFacilityTransition {
        operation_id: [136; 32],
        facility_id: taker_facility,
        hold_id: taker_hold_id,
        kind: CreditTransitionKind::Hold,
        query_commitment: taker_mandate,
        amount_commitment: taker_amount,
        consumed_commitment: ZERO,
        refund_commitment: ZERO,
        before_available_commitment: taker_available,
        after_available_commitment: taker_after_available,
        before_held_commitment: ZERO,
        after_held_commitment: taker_amount,
        before_outstanding_commitment: ZERO,
        after_outstanding_commitment: ZERO,
        before_sequence: 0,
        expires_at: 500,
        settlement_digest: ZERO,
        relation_proof_digest: [137; 32],
    };
    let taker_locked = synthetic_note(cash_asset, 15, taker_amount, taker_hold_id);
    let taker_ring_ids = taker_ring
        .iter()
        .map(|note| note.note_id)
        .collect::<Vec<_>>();
    let taker_escrow = NoteReservationEscrow {
        spend: NoteSpend {
            asset_id: cash_asset,
            ring_root: note_ring_root(cash_asset, &taker_ring_ids).expect("taker ring root"),
            ring: taker_ring_ids,
            serial_point: (G * Scalar::from(138_u64)).compress().to_bytes(),
            input_lock_id: ZERO,
            proof_digest: [139; 32],
            outputs: vec![taker_locked.clone()],
        },
        escrow_note_id: taker_locked.note_id,
        delegation_digest: [140; 32],
    };
    let rfq_nullifier = [141; 32];
    let mut taker_authorization = ReservationAuthorization {
        role: ReservationRole::Taker,
        entity_commitment: taker_entity,
        asset_id: cash_asset,
        direction: 1,
        authorization_digest: taker_mandate,
        mandate_digest: taker_mandate,
        typed_reserve_digest: [142; 32],
        reserve_nullifier: [143; 32],
        asset_link_proof_digest: [144; 32],
        limit_price_commitment: (G * Scalar::from(limit_price_value)).compress().to_bytes(),
        escrow_digest: ZERO,
        rfq_nullifier,
        policy_version: 0,
        admission_ticket_id,
        admission_slot: 7,
        admission_receipt_digest: admission_receipt,
        admission_epoch: 1,
        admission_sequence: 1,
        admission_batch_id,
    };
    taker_authorization.escrow_digest = taker_escrow
        .statement(&taker_transition, &taker_authorization)
        .expect("taker escrow statement");
    let taker_reservation = authorized_note_reservation_transaction(
        &state,
        &authorizer,
        &signers,
        &taker_transition,
        &taker_authorization,
        &taker_escrow,
    )
    .expect("taker anonymous reservation transaction");
    let decoded_reservation =
        TransactionEnvelope::decode(&taker_reservation).expect("decode anonymous reservation");
    assert!(!object_has_signature_key(
        &decoded_reservation.params["authorization"]
    ));
    assert!(!object_has_signature_key(
        &decoded_reservation.params["escrow"]
    ));
    state
        .apply(&taker_reservation, &authorizer, 100)
        .expect("taker anonymous reservation");
    assert_eq!(state.accounts.len(), 0);
    assert_eq!(
        state.admission_batches[&id_key(&admission_batch_id)].consumed,
        1
    );
    assert_eq!(
        state.note_reservations[&id_key(&maker_hold_id)].status,
        "active"
    );
    assert_eq!(
        state.note_reservations[&id_key(&taker_hold_id)].status,
        "active"
    );

    let maker_reserve_receipt = maker_authorization
        .statement(&maker_transition)
        .expect("maker reserve receipt");
    let taker_reserve_receipt = taker_authorization
        .statement(&taker_transition)
        .expect("taker reserve receipt");
    let execution_context = ExecutionContext {
        operation: OperationKind::Settle,
        scope: AuthorizationScope::Joint,
        direction: TradeDirection::TakerBuys,
        venue_id,
        defmi_id,
        maker_handle,
        taker_handle,
        reserve_handle,
        maker_reservation_id: maker_hold_id,
        maker_reservation_sequence: 1,
        taker_reservation_id: taker_hold_id,
        taker_reservation_sequence: 1,
        rfq_nullifier,
        taker_mandate_digest: taker_mandate,
        maker_policy_digest,
        maker_mandate_digest: maker_authorization.mandate_digest,
        maker_reserve_receipt_digest: maker_reserve_receipt,
        taker_reserve_receipt_digest: taker_reserve_receipt,
        quote_proof_digest,
        market_statement_digest,
        before_state_root: state.root(),
    };
    let authorization_digest =
        typed::digest_for(&payment, &execution_context, DEFAULT_DOMAIN).unwrap();
    let typed_instruction = TypedInstruction {
        pq_authorization: Some(zkfmi_crypto::test_support::approve(
            &pq_committee,
            &authorization_digest,
            100,
        )),
        payment,
        context: execution_context,
        authorization: frost_sign(&frost_keys, &frost_public, &authorization_digest),
    };
    let typed_instruction_wire = typed_wire::encode(&typed_instruction);
    let typed_instruction_digest: [u8; 32] = Sha256::digest(&typed_instruction_wire).into();
    let limit_commitment = settlement_point(
        taker_authorization.limit_price_commitment,
        "test Taker price limit",
    )
    .unwrap();
    let limit_context = price_limit_context(
        PriceLimitDirection::MaximumBuyPrice,
        32,
        &typed_instruction.payment.price_commitment,
        &limit_commitment,
        &taker_mandate,
    );
    let price_limit_threshold = threshold_range(
        &proof_key,
        limit_price_value - winning_price,
        Scalar::ZERO,
        32,
        &limit_context,
    );
    let price_limit = threshold_price_limit(
        &proof_key,
        &typed_instruction.payment.price_commitment,
        &limit_commitment,
        PriceLimitDirection::MaximumBuyPrice,
        32,
        &taker_mandate,
        price_limit_threshold.clone(),
    )
    .expect("verify test hidden price limit");
    let asset_link = asset_link::prove(
        &proof_key,
        security_asset,
        &typed_instruction.payment.asset_commitment,
        &Scalar::ZERO,
        &mut OsRng,
    )
    .expect("prove test asset link");
    let evidence = ProductSettlementEvidence {
        typed_instruction: typed_instruction_wire.clone(),
        quote_verification: quote_verification.clone(),
        price_limit_proof: encode_threshold_range(&price_limit_threshold)
            .expect("encode test price-limit proof"),
        dvp_proofs: encode_dvp_proofs(&dvp_proofs).expect("encode test DvP proofs"),
        mpc_execution_attestations: encode_execution_attestations(&execution_attestations)
            .expect("encode test MPC execution attestations"),
        asset_link: asset_link.clone(),
    };
    evidence
        .validate_encoding()
        .expect("complete test settlement evidence");
    let settlement = DelegatedNoteSettlementOrder {
        operation_id: [146; 32],
        nullifier: typed_instruction.payment.nullifier(),
        deadline: 400,
        payment_instruction_digest: typed_instruction_digest,
        market_statement_digest,
        dvp_proof_digest,
        spends: vec![
            EscrowClaimSpend {
                asset_id: security_asset,
                hold_id: maker_hold_id,
                escrow_note_id: maker_locked.note_id,
                delegation_digest: maker_pool_delegation,
                proof_digest: dvp_proof_digest,
                claims: vec![
                    synthetic_claim(
                        security_asset,
                        maker_hold_id,
                        NoteClaimKind::Delivery,
                        quantity,
                        30,
                    ),
                    synthetic_claim(
                        security_asset,
                        maker_hold_id,
                        NoteClaimKind::Refund,
                        securities_refund,
                        31,
                    ),
                ],
            },
            EscrowClaimSpend {
                asset_id: cash_asset,
                hold_id: taker_hold_id,
                escrow_note_id: taker_locked.note_id,
                delegation_digest: taker_escrow.delegation_digest,
                proof_digest: dvp_proof_digest,
                claims: vec![
                    synthetic_claim(cash_asset, taker_hold_id, NoteClaimKind::Delivery, cash, 32),
                    synthetic_claim(
                        cash_asset,
                        taker_hold_id,
                        NoteClaimKind::Refund,
                        cash_refund,
                        33,
                    ),
                ],
            },
        ],
    };
    let base_statement = settlement
        .statement()
        .expect("delegated settlement statement");
    let maker_consume = CreditFacilityTransition {
        operation_id: [150; 32],
        facility_id: maker_facility,
        hold_id: maker_hold_id,
        kind: CreditTransitionKind::Consume,
        query_commitment: maker_transition.query_commitment,
        amount_commitment: maker_amount,
        consumed_commitment: quantity,
        refund_commitment: securities_refund,
        before_available_commitment: maker_after_available,
        after_available_commitment: [151; 32],
        before_held_commitment: maker_amount,
        after_held_commitment: ZERO,
        before_outstanding_commitment: ZERO,
        after_outstanding_commitment: quantity,
        before_sequence: 1,
        expires_at: 500,
        settlement_digest: base_statement,
        relation_proof_digest: [152; 32],
    };
    let taker_consume = CreditFacilityTransition {
        operation_id: [153; 32],
        facility_id: taker_facility,
        hold_id: taker_hold_id,
        kind: CreditTransitionKind::Consume,
        query_commitment: taker_transition.query_commitment,
        amount_commitment: taker_amount,
        consumed_commitment: cash,
        refund_commitment: cash_refund,
        before_available_commitment: taker_after_available,
        after_available_commitment: [154; 32],
        before_held_commitment: taker_amount,
        after_held_commitment: ZERO,
        before_outstanding_commitment: ZERO,
        after_outstanding_commitment: cash,
        before_sequence: 1,
        expires_at: 500,
        settlement_digest: base_statement,
        relation_proof_digest: [155; 32],
    };
    let order = ProductNoteSettlementOrder {
        settlement,
        venue_id,
        defmi_id,
        maker_entity_commitment: maker_entity,
        taker_entity_commitment: taker_entity,
        rfq_nullifier,
        taker_authorization_digest: taker_mandate,
        maker_policy_digest: maker_transition.query_commitment,
        maker_mandate_digest: maker_authorization.mandate_digest,
        taker_mandate_digest: taker_mandate,
        typed_instruction_digest,
        quote_proof_digest,
        price_limit_proof_digest: price_limit.digest(
            &typed_instruction.payment.price_commitment,
            &limit_commitment,
            &taker_mandate,
        ),
        dvp_proof_digest,
        quantity_commitment: quantity,
        cash_commitment: cash,
        traded_asset_id: security_asset,
        asset_link_proof_digest: asset_link
            .digest(&security_asset, &typed_instruction.payment.asset_commitment),
        admission_receipt_digest: admission_receipt,
        admission_epoch: 1,
        admission_sequence: 1,
        reservations: vec![
            ReservationConsumption {
                role: ReservationRole::Maker,
                reserve_receipt_digest: maker_authorization
                    .statement(&maker_transition)
                    .expect("maker reserve receipt"),
                transition: maker_consume,
            },
            ReservationConsumption {
                role: ReservationRole::Taker,
                reserve_receipt_digest: taker_authorization
                    .statement(&taker_transition)
                    .expect("taker reserve receipt"),
                transition: taker_consume,
            },
        ],
    };
    order.body().expect("anonymous product settlement order");
    assert!(!object_has_signature_key(&product_note_order_json(&order)));

    let before_pq_rejections = state.root();
    for mutation in 0..5 {
        let mut changed = typed_instruction.clone();
        match mutation {
            0 => {
                changed.payment.pq_approval = None;
                changed.pq_authorization = None;
            }
            1 => changed.payment.pq_approval.as_mut().unwrap().signatures[0].signature[0] ^= 1,
            2 => changed.pq_authorization.as_mut().unwrap().signatures[0].signature[0] ^= 1,
            3 => {
                changed.payment.signature = frost_sign(&frost_keys, &frost_public, b"other payment")
            }
            _ => {
                changed.authorization =
                    frost_sign(&frost_keys, &frost_public, b"other typed context")
            }
        }
        let raw = typed_wire::encode(&changed);
        let digest: [u8; 32] = Sha256::digest(&raw).into();
        let mut changed_order = order.clone();
        changed_order.typed_instruction_digest = digest;
        changed_order.settlement.payment_instruction_digest = digest;
        let error = verify_typed_evidence(&state, &raw, &changed_order, 120)
            .err()
            .expect("either missing or corrupt signature component must fail");
        assert!(error.contains("hybrid typed zkPI"), "{error}");
        assert_eq!(state.root(), before_pq_rejections);
    }
    let mut changed_registry = state.clone();
    changed_registry
        .settlement_verifiers
        .get_mut(&id_key(&verifier.key()))
        .unwrap()
        .pq_committee
        .epoch += 1;
    assert_ne!(changed_registry.root(), state.root());
    assert!(
        verify_typed_evidence(&changed_registry, &typed_instruction_wire, &order, 120).is_err()
    );

    let mut bad_limit = evidence.clone();
    let mut bad_limit_proof = decode_threshold_range(&bad_limit.price_limit_proof).unwrap();
    bad_limit_proof.linkage.z_value += Scalar::ONE;
    bad_limit.price_limit_proof = encode_threshold_range(&bad_limit_proof).unwrap();
    verify_product_settlement_evidence(&state, &bad_limit, &order, 120)
        .expect_err("tampered price-limit proof must be rejected");

    let mut bad_dvp = evidence.clone();
    let mut bad_dvp_proofs = decode_dvp_proofs(&bad_dvp.dvp_proofs).unwrap();
    bad_dvp_proofs.product.z_b += Scalar::ONE;
    bad_dvp.dvp_proofs = encode_dvp_proofs(&bad_dvp_proofs).unwrap();
    verify_product_settlement_evidence(&state, &bad_dvp, &order, 120)
        .expect_err("tampered DvP product proof must be rejected");

    let mut bad_asset = evidence.clone();
    bad_asset.asset_link.response += Scalar::ONE;
    assert_ne!(
        evidence.digest().expect("valid evidence digest"),
        bad_asset
            .digest()
            .expect("tampered canonical evidence digest"),
        "composite approval must bind the exact verifier evidence"
    );
    verify_product_settlement_evidence(&state, &bad_asset, &order, 120)
        .expect_err("tampered asset-link proof must be rejected");

    let mut bad_execution = evidence.clone();
    let mut bad_execution_attestations =
        decode_execution_attestations(&bad_execution.mpc_execution_attestations)
            .expect("decode test MPC execution attestations");
    bad_execution_attestations[0].persistence_digest[0] ^= 1;
    bad_execution_attestations[0].receipt_digest = bad_execution_attestations[0]
        .recompute_receipt_digest()
        .expect("recompute tampered execution receipt digest");
    bad_execution.mpc_execution_attestations =
        encode_execution_attestations(&bad_execution_attestations)
            .expect("encode tampered MPC execution attestations");
    verify_product_settlement_evidence(&state, &bad_execution, &order, 120)
        .expect_err("tampered MPC persistence digest must be rejected");

    let before_settlement = state.clone();

    // Reconstruct the canonical pre-allocation state while preserving the
    // independently accepted Taker reservation. Reapplying the Maker
    // allocation must reproduce the exact root to which the typed zkPI is
    // bound, but the read-only preview itself must commit nothing.
    let mut atomic_base = before_settlement.clone();
    atomic_base
        .notes
        .remove(&id_key(&maker_allocation.escrow_note.note_id));
    atomic_base
        .notes
        .remove(&id_key(&maker_allocation.remainder_note.note_id));
    atomic_base.credit_holds.remove(&id_key(&maker_hold_id));
    atomic_base
        .reservation_bindings
        .remove(&id_key(&maker_hold_id));
    atomic_base
        .note_reservations
        .remove(&id_key(&maker_hold_id));
    atomic_base
        .operations
        .remove(&id_key(&maker_transition.operation_id));
    {
        let facility = atomic_base
            .credit_facilities
            .get_mut(&id_key(&maker_facility))
            .expect("Maker facility before atomic settlement");
        facility.available_commitment = maker_transition.before_available_commitment;
        facility.held_commitment = maker_transition.before_held_commitment;
        facility.outstanding_commitment = maker_transition.before_outstanding_commitment;
        facility.sequence = maker_transition.before_sequence;
    }
    {
        let pool = atomic_base
            .standing_note_pools
            .get_mut(&id_key(&maker_pool_id))
            .expect("Maker pool before atomic settlement");
        pool.current_pool_note_id = maker_allocation.previous_pool_note_id;
        pool.sequence = maker_allocation.expected_pool_sequence;
    }
    let allocation_transaction = authorized_standing_pool_allocation_transaction(
        &atomic_base,
        &authorizer,
        &signers,
        &maker_transition,
        &maker_authorization,
        &maker_allocation,
    )
    .expect("atomic Maker allocation transaction");
    let allocation_envelope = TransactionEnvelope::decode(&allocation_transaction)
        .expect("decode atomic Maker allocation");
    let allocation_params = allocation_envelope
        .params
        .as_object()
        .expect("atomic Maker allocation params");
    let atomic_base_root = atomic_base.root();
    let preview =
        preview_standing_note_pool_allocation(&atomic_base, allocation_params, &authorizer, 120)
            .expect("preview atomic Maker allocation");
    assert_eq!(atomic_base.root(), atomic_base_root);
    let expected_base_root = hex::encode(atomic_base_root);
    assert_eq!(
        preview["beforeStateRoot"].as_str(),
        Some(expected_base_root.as_str())
    );
    let expected_intermediate_root = hex::encode(before_settlement.root());
    assert_eq!(
        preview["afterStateRoot"].as_str(),
        Some(expected_intermediate_root.as_str()),
        "preview must reproduce the typed-zkPI pre-state"
    );

    let composite_transaction =
        |base: &State, settlement_evidence: &ProductSettlementEvidence| -> Vec<u8> {
            let allocation_transaction = authorized_standing_pool_allocation_transaction(
                base,
                &authorizer,
                &signers,
                &maker_transition,
                &maker_authorization,
                &maker_allocation,
            )
            .expect("authorize Maker allocation for composite settlement");
            let allocation_envelope = TransactionEnvelope::decode(&allocation_transaction)
                .expect("decode composite Maker allocation");
            let allocation_params = allocation_envelope
                .params
                .as_object()
                .expect("composite Maker allocation params");
            let statement = standing_pool_product_settlement_statement(
                &maker_transition,
                &maker_authorization,
                &maker_allocation,
                &order,
                settlement_evidence
                    .digest()
                    .expect("composite settlement evidence digest"),
            )
            .expect("composite settlement statement");
            let approval = authorizer
                .approve(statement, base.root(), &signers)
                .expect("composite settlement approval");
            TransactionEnvelope::new(
                "defmivm.issueStandingPoolProductSettlement",
                json!({
                    "allocationTransition": allocation_params["transition"].clone(),
                    "allocationAuthorization": allocation_params["authorization"].clone(),
                    "allocation": allocation_params["allocation"].clone(),
                    "allocationApproval": allocation_params["approval"].clone(),
                    "order": product_note_order_json(&order),
                    "evidence": product_evidence_json(settlement_evidence),
                    "approval": approval_json(&approval),
                    "expectedBeforeRoot": hex::encode(base.root()),
                }),
            )
            .expect("composite settlement transaction")
            .encode()
            .expect("encode composite settlement")
        };

    let mut rejected_atomic = atomic_base.clone();
    let rejected_root = rejected_atomic.root();
    let bad_atomic_transaction = composite_transaction(&rejected_atomic, &bad_asset);
    rejected_atomic
        .apply(&bad_atomic_transaction, &authorizer, 120)
        .expect_err("post-allocation proof failure must reject the whole transaction");
    assert_eq!(rejected_atomic.root(), rejected_root);
    assert!(!rejected_atomic
        .credit_holds
        .contains_key(&id_key(&maker_hold_id)));
    assert_eq!(
        rejected_atomic.standing_note_pools[&id_key(&maker_pool_id)].current_pool_note_id,
        maker_allocation.previous_pool_note_id
    );

    let mut atomic_state = atomic_base.clone();
    let valid_atomic_transaction = composite_transaction(&atomic_state, &evidence);
    atomic_state
        .apply(&valid_atomic_transaction, &authorizer, 120)
        .expect("atomically allocate Maker covenant and settle DvP");
    let settlement_transaction =
        authorized_note_product_transaction(&state, &authorizer, &signers, &order, &evidence)
            .expect("anonymous settlement transaction");
    state
        .apply(&settlement_transaction, &authorizer, 120)
        .expect("settle anonymous product without another signature");
    assert_eq!(
        atomic_state.root(),
        state.root(),
        "atomic transaction must reach the same canonical final root"
    );
    assert_eq!(state.accounts.len(), 0);
    assert_eq!(state.note_claims.len(), 4);
    assert_eq!(
        state.note_reservations[&id_key(&maker_hold_id)].status,
        "consumed"
    );
    assert_eq!(
        state.note_reservations[&id_key(&taker_hold_id)].status,
        "consumed"
    );
    assert!(state.rfq_nullifiers.contains_key(&id_key(&rfq_nullifier)));
    for spend in &order.settlement.spends {
        assert!(state
            .note_serials
            .contains_key(&id_key(&escrow_claim_serial(
                spend.escrow_note_id,
                spend.hold_id
            ))));
    }

    let mut batch_state = before_settlement.clone();
    let batch = ProductNoteSettlementBatch::from_orders([159; 32], std::slice::from_ref(&order))
        .expect("single-member anonymous batch");
    let batch_root = batch_state.root();
    let batch_statement = batch.statement().expect("batch statement");
    let batch_approval = authorizer
        .approve(batch_statement, batch_root, &signers)
        .expect("batch approval");
    let batch_transaction = TransactionEnvelope::new(
        "defmivm.issueNoteProductSettlementBatch",
        json!({
            "batch": product_note_batch_json(&batch),
            "orders": [product_note_order_json(&order)],
            "evidence": [product_evidence_json(&evidence)],
            "approval": approval_json(&batch_approval),
            "expectedBeforeRoot": hex::encode(batch_root),
        }),
    )
    .expect("anonymous batch transaction")
    .encode()
    .expect("encode anonymous batch");
    batch_state
        .apply(&batch_transaction, &authorizer, 120)
        .expect("apply anonymous settlement batch");
    assert_eq!(batch_state.note_claims, state.note_claims);
    assert!(batch_state
        .operations
        .contains_key(&id_key(&batch.batch_id)));

    let mut rfq_replay = order.clone();
    rfq_replay.settlement.operation_id = [160; 32];
    let mut replay_payment = typed_instruction.payment.clone();
    replay_payment.nonce = [161; 32];
    let replay_payment_digest = replay_payment.digest_for(DEFAULT_DOMAIN);
    replay_payment.signature = frost_sign(&frost_keys, &frost_public, &replay_payment_digest);
    replay_payment.pq_approval = Some(zkfmi_crypto::test_support::approve(
        &pq_committee,
        &replay_payment_digest,
        120,
    ));
    let mut replay_context = typed_instruction.context.clone();
    replay_context.before_state_root = state.root();
    let replay_authorization_digest =
        typed::digest_for(&replay_payment, &replay_context, DEFAULT_DOMAIN)
            .expect("RFQ replay typed digest");
    let replay_typed_instruction = TypedInstruction {
        pq_authorization: Some(zkfmi_crypto::test_support::approve(
            &pq_committee,
            &replay_authorization_digest,
            120,
        )),
        payment: replay_payment,
        context: replay_context,
        authorization: frost_sign(&frost_keys, &frost_public, &replay_authorization_digest),
    };
    let replay_typed_wire = typed_wire::encode(&replay_typed_instruction);
    let replay_typed_digest: [u8; 32] = Sha256::digest(&replay_typed_wire).into();
    rfq_replay.settlement.nullifier = replay_typed_instruction.payment.nullifier();
    rfq_replay.settlement.payment_instruction_digest = replay_typed_digest;
    rfq_replay.typed_instruction_digest = replay_typed_digest;
    let replay_dvp = build_threshold_package_from_proofs(
        &proof_key,
        replay_typed_instruction.payment.clone(),
        Sides::of(&replay_typed_instruction.payment),
        settlement_point(maker_amount, "replay Maker reserve").unwrap(),
        settlement_point(taker_amount, "replay Taker reserve").unwrap(),
        cash_commitment,
        dvp_proofs.clone(),
        16,
    )
    .expect("verify replay threshold DvP");
    let replay_dvp_digest = replay_dvp.digest();
    rfq_replay.settlement.dvp_proof_digest = replay_dvp_digest;
    rfq_replay.dvp_proof_digest = replay_dvp_digest;
    for spend in &mut rfq_replay.settlement.spends {
        spend.proof_digest = replay_dvp_digest;
    }
    let replay_base = rfq_replay
        .settlement
        .statement()
        .expect("RFQ replay base statement");
    for (index, reservation) in rfq_replay.reservations.iter_mut().enumerate() {
        reservation.transition.operation_id = [162 + index as u8; 32];
        reservation.transition.settlement_digest = replay_base;
    }
    rfq_replay.body().expect("RFQ replay order shape");
    let mut replay_evidence = evidence.clone();
    replay_evidence.typed_instruction = replay_typed_wire;
    let replay_transaction = authorized_note_product_transaction(
        &state,
        &authorizer,
        &signers,
        &rfq_replay,
        &replay_evidence,
    )
    .expect("RFQ replay transaction");
    let after_settlement = state.clone();
    assert!(state
        .apply(&replay_transaction, &authorizer, 121)
        .unwrap_err()
        .contains("RFQ nullifier was already settled"));
    assert_eq!(state, after_settlement);

    assert!(ProductNoteSettlementBatch::from_orders(
        order.settlement.operation_id,
        std::slice::from_ref(&order)
    )
    .is_err());
    let mut colliding = order.clone();
    colliding.admission_sequence = 2;
    colliding.settlement.operation_id = [164; 32];
    colliding.settlement.nullifier = [165; 32];
    colliding.rfq_nullifier = [166; 32];
    let colliding_base = colliding
        .settlement
        .statement()
        .expect("colliding base statement");
    for (index, reservation) in colliding.reservations.iter_mut().enumerate() {
        reservation.transition.operation_id = [167 + index as u8; 32];
        reservation.transition.settlement_digest = colliding_base;
    }
    colliding.body().expect("colliding order shape");
    let conflicting_batch = ProductNoteSettlementBatch {
        batch_id: [169; 32],
        venue_id,
        defmi_id,
        admission_epoch: 1,
        members: vec![
            ProductSettlementBatchMember {
                admission_sequence: 1,
                settlement_statement: order.statement().expect("first member"),
            },
            ProductSettlementBatchMember {
                admission_sequence: 2,
                settlement_statement: colliding.statement().expect("second member"),
            },
        ],
    };
    assert!(conflicting_batch
        .validate_orders(&[order, colliding])
        .unwrap_err()
        .contains("operation, facility or hold"));

    let release_transition = CreditFacilityTransition {
        operation_id: [170; 32],
        facility_id: maker_facility,
        hold_id: maker_hold_id,
        kind: CreditTransitionKind::Release,
        query_commitment: maker_transition.query_commitment,
        amount_commitment: maker_amount,
        consumed_commitment: ZERO,
        refund_commitment: ZERO,
        before_available_commitment: maker_after_available,
        after_available_commitment: maker_available,
        before_held_commitment: maker_amount,
        after_held_commitment: ZERO,
        before_outstanding_commitment: ZERO,
        after_outstanding_commitment: ZERO,
        before_sequence: 1,
        expires_at: 500,
        settlement_digest: ZERO,
        relation_proof_digest: [171; 32],
    };
    let release_ring = vec![maker_locked.note_id, maker_ring[0].note_id];
    let refund_output = synthetic_note(security_asset, 34, maker_amount, ZERO);
    let release_order = ProductNoteReleaseOrder {
        transition: release_transition,
        role: ReservationRole::Maker,
        reserve_receipt_digest: maker_authorization
            .statement(&maker_transition)
            .expect("maker release receipt"),
        typed_instruction_digest: [172; 32],
        release_nullifier: [173; 32],
        release_deadline: 600,
        asset_id: security_asset,
        asset_link_proof_digest: [174; 32],
        escrow_note_id: maker_locked.note_id,
        spend: NoteSpend {
            asset_id: security_asset,
            ring_root: note_ring_root(security_asset, &release_ring).expect("release ring root"),
            ring: release_ring,
            serial_point: (G * Scalar::from(175_u64)).compress().to_bytes(),
            input_lock_id: maker_hold_id,
            proof_digest: [176; 32],
            outputs: vec![refund_output.clone()],
        },
    };
    release_order.body().expect("anonymous release order");
    assert!(!object_has_signature_key(&product_note_release_json(
        &release_order
    )));
    let release_transaction = authorized_transaction(
        &maker_reserved_state,
        &authorizer,
        &signers,
        "defmivm.issueNoteProductRelease",
        "order",
        product_note_release_json(&release_order),
        release_order.statement().expect("release statement"),
    )
    .expect("anonymous release transaction");
    let mut release_state = maker_reserved_state;
    let before_early_release = release_state.clone();
    assert!(release_state
        .apply(&release_transaction, &authorizer, 500)
        .unwrap_err()
        .contains("not yet releasable"));
    assert_eq!(release_state, before_early_release);
    release_state
        .apply(&release_transaction, &authorizer, 501)
        .expect("release expired anonymous reservation");
    assert_eq!(
        release_state.note_reservations[&id_key(&maker_hold_id)].status,
        "released"
    );
    assert_eq!(
        release_state.credit_holds[&id_key(&maker_hold_id)].status,
        "released"
    );
    assert!(release_state
        .notes
        .contains_key(&id_key(&refund_output.note_id)));
    assert_eq!(release_state.accounts.len(), 0);
}

use super::*;

#[test]
fn settlement_verifier_trust_anchor_has_the_same_native_and_vm_root() {
    let (authorizer, signers) = committee();
    let directory = tempfile::tempdir().expect("temporary directory");
    let facility = DefmiFacility::open(
        directory.path().join("settlement-verifier.sqlite"),
        authorizer.clone(),
        std::sync::Arc::new(zkfmi_crypto::hybrid::signature::HybridSigner::generate().unwrap()),
    )
    .expect("facility");
    let mut state = State::default();
    let (_, frost_public) = zkpi::deal_quorum(7, 3, &mut OsRng).unwrap();
    let config = SettlementVerifierConfig {
        venue_id: [41; 32],
        defmi_id: [42; 32],
        epoch: 9,
        quote_registry_digest: [43; 32],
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
    let statement = config.statement().expect("verifier statement");
    let approval = authorizer
        .approve(
            statement,
            facility.state_root().expect("native root"),
            &signers,
        )
        .expect("verifier approval");
    facility
        .register_settlement_verifier(&config, &approval, 100)
        .expect("native settlement verifier");
    apply(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueSettlementVerifier",
        "config",
        settlement_verifier_json(&config),
        statement,
        100,
    )
    .expect("VM settlement verifier");
    assert_eq!(
        state.root(),
        facility.state_root().expect("native verifier root")
    );
    assert_eq!(
        facility
            .settlement_verifier(&config.venue_id, config.epoch)
            .expect("native verifier lookup"),
        Some(config)
    );
}

#[test]
fn seven_node_admission_order_matches_native_defmi_and_cannot_skip_a_lane() {
    let (authorizer, signers) = committee();
    let directory = tempfile::tempdir().expect("temporary directory");
    let facility = DefmiFacility::open(
        directory.path().join("admission.sqlite"),
        authorizer.clone(),
        std::sync::Arc::new(zkfmi_crypto::hybrid::signature::HybridSigner::generate().unwrap()),
    )
    .expect("facility");
    let mut state = State::default();
    let admission_keys = (0u8..7)
        .map(|node| zkpi_committee::application_crypto::SigningKey::from_bytes(&[151 + node; 64]))
        .collect::<Vec<_>>();
    let committee_plan = AdmissionCommitteePlan {
        operation_id: [159; 32],
        venue_id: [160; 32],
        epoch: 7,
        node_keys: admission_keys
            .iter()
            .map(|key| key.verifying_key().to_bytes())
            .collect(),
        valid_from: 1,
        valid_until: 1_000,
    };
    let statement = committee_plan.statement().expect("committee statement");
    let approval = authorizer
        .approve(statement, facility.state_root().expect("root"), &signers)
        .expect("committee approval");
    facility
        .register_admission_committee(&committee_plan, &approval, 100)
        .expect("native committee");
    apply(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueAdmissionCommittee",
        "plan",
        admission_committee_json(&committee_plan),
        statement,
        100,
    )
    .expect("VM committee");
    assert_eq!(state.root(), facility.state_root().expect("committee root"));
    let committee_root = state.root();
    apply(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueAdmissionCommittee",
        "plan",
        admission_committee_json(&committee_plan),
        statement,
        100,
    )
    .expect("exact VM committee retry");
    assert_eq!(state.root(), committee_root);

    let order_digest = [161; 32];
    let node_batch_digests = (0u8..7).map(|node| [170 + node; 32]).collect::<Vec<_>>();
    let lanes = (1u64..=2)
        .map(|sequence| {
            admission_keys
                .iter()
                .enumerate()
                .map(|(node, key)| {
                    NodeAdmissionAttestation {
                        node: node as u16,
                        slot: 42,
                        sequence,
                        principal_digest: [180 + sequence as u8; 32],
                        ticket_id: [183 + sequence as u8; 32],
                        claim_digest: [186 + sequence as u8; 32],
                        batch_digest: node_batch_digests[node],
                        order_digest,
                        signature: zkpi_committee::application_crypto::Signature::from_bytes(
                            &[0; 64],
                        ),
                    }
                    .sign(key)
                    .expect("admission signature")
                })
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    let trusted_keys = admission_keys
        .iter()
        .map(|key| key.verifying_key())
        .collect::<Vec<_>>();
    let certified = lanes
        .iter()
        .map(|lane| verify_admission_lane(lane, &trusted_keys).expect("certified lane"))
        .collect::<Vec<_>>();
    assert_eq!(certified[0].cluster_digest, certified[1].cluster_digest);
    let batch_plan = AdmissionBatchPlan {
        operation_id: [190; 32],
        batch_id: [191; 32],
        venue_id: committee_plan.venue_id,
        epoch: committee_plan.epoch,
        slot: 42,
        batch_digest: certified[0].cluster_digest,
        order_digest,
        first_sequence: certified[0].sequence,
        admission_digests: certified
            .iter()
            .map(|lane| {
                lane.digest(committee_plan.venue_id, committee_plan.epoch)
                    .expect("lane digest")
            })
            .collect(),
        expires_at: 500,
    };
    let statement = batch_plan.statement().expect("batch statement");
    let approval = authorizer
        .approve(statement, facility.state_root().expect("root"), &signers)
        .expect("batch approval");
    facility
        .register_admission_batch(&batch_plan, &lanes, &approval, 100)
        .expect("native batch");
    let root = state.root();
    let approval = authorizer
        .approve(statement, root, &signers)
        .expect("VM batch approval");
    let batch_transaction = TransactionEnvelope::new(
        "defmivm.issueAdmissionBatch",
        json!({
            "plan": admission_batch_json(&batch_plan),
            "admissionLanes": admission_lanes_json(&lanes),
            "approval": approval_json(&approval),
            "expectedBeforeRoot": hex::encode(root),
        }),
    )
    .expect("batch transaction")
    .encode()
    .expect("batch bytes");
    state
        .apply(&batch_transaction, &authorizer, 100)
        .expect("VM batch");
    assert_eq!(state.root(), facility.state_root().expect("batch root"));
    let batch_root = state.root();
    let retry_approval = authorizer
        .approve(statement, batch_root, &signers)
        .expect("retry batch approval");
    let retry_batch_transaction = TransactionEnvelope::new(
        "defmivm.issueAdmissionBatch",
        json!({
            "plan": admission_batch_json(&batch_plan),
            "admissionLanes": admission_lanes_json(&lanes),
            "approval": approval_json(&retry_approval),
            "expectedBeforeRoot": hex::encode(batch_root),
        }),
    )
    .expect("retry batch transaction")
    .encode()
    .expect("retry batch bytes");
    state
        .apply(&retry_batch_transaction, &authorizer, 100)
        .expect("exact VM admission batch retry");
    assert_eq!(state.root(), batch_root);

    let skip = AdmissionSlotAdvance {
        operation_id: [192; 32],
        batch_id: batch_plan.batch_id,
        sequence: 2,
        admission_digest: batch_plan.admission_digests[1],
    };
    let skipped = authorized_transaction(
        &state,
        &authorizer,
        &signers,
        "defmivm.issueAdmissionAdvance",
        "advance",
        admission_advance_json(&skip),
        skip.statement().expect("skip statement"),
    )
    .expect("skip transaction");
    let before_skip = state.clone();
    assert!(state
        .apply(&skipped, &authorizer, 100)
        .unwrap_err()
        .contains("not the next"));
    assert_eq!(state, before_skip);

    for (index, digest) in batch_plan.admission_digests.iter().enumerate() {
        let advance = AdmissionSlotAdvance {
            operation_id: [193 + index as u8; 32],
            batch_id: batch_plan.batch_id,
            sequence: index as u64 + 1,
            admission_digest: *digest,
        };
        let statement = advance.statement().expect("advance statement");
        let approval = authorizer
            .approve(statement, facility.state_root().expect("root"), &signers)
            .expect("advance approval");
        facility
            .advance_admission_slot(&advance, &approval, 100)
            .expect("native advance");
        apply(
            &mut state,
            &authorizer,
            &signers,
            "defmivm.issueAdmissionAdvance",
            "advance",
            admission_advance_json(&advance),
            statement,
            100,
        )
        .expect("VM advance");
        assert_eq!(state.root(), facility.state_root().expect("advance root"));
    }
    assert_eq!(
        state.admission_batches[&id_key(&batch_plan.batch_id)].consumed,
        2
    );

    // A later immediate RFQ is a one-lane batch whose certified sequence
    // continues the venue-global order instead of restarting at one.
    let next_order_digest = [201; 32];
    let next_node_batches = (0u8..7).map(|node| [202 + node; 32]).collect::<Vec<_>>();
    let next_lanes = vec![admission_keys
        .iter()
        .enumerate()
        .map(|(node, key)| {
            NodeAdmissionAttestation {
                node: node as u16,
                slot: 43,
                sequence: 3,
                principal_digest: [210; 32],
                ticket_id: [211; 32],
                claim_digest: [212; 32],
                batch_digest: next_node_batches[node],
                order_digest: next_order_digest,
                signature: zkpi_committee::application_crypto::Signature::from_bytes(&[0; 64]),
            }
            .sign(key)
            .expect("next admission signature")
        })
        .collect::<Vec<_>>()];
    let next_certified =
        verify_admission_lane(&next_lanes[0], &trusted_keys).expect("next certified lane");
    let next_plan = AdmissionBatchPlan {
        operation_id: [213; 32],
        batch_id: [214; 32],
        venue_id: committee_plan.venue_id,
        epoch: committee_plan.epoch,
        slot: 43,
        batch_digest: next_certified.cluster_digest,
        order_digest: next_order_digest,
        first_sequence: 3,
        admission_digests: vec![next_certified
            .digest(committee_plan.venue_id, committee_plan.epoch)
            .expect("next lane digest")],
        expires_at: 500,
    };
    let next_statement = next_plan.statement().expect("next batch statement");
    let next_native_approval = authorizer
        .approve(
            next_statement,
            facility.state_root().expect("native next root"),
            &signers,
        )
        .expect("next native approval");
    let next_snapshot = facility
        .register_admission_batch(&next_plan, &next_lanes, &next_native_approval, 100)
        .expect("native later-sequence batch");
    assert_eq!(
        (
            next_snapshot.first_sequence,
            next_snapshot.population,
            next_snapshot.consumed,
        ),
        (3, 1, 0)
    );
    let next_vm_root = state.root();
    let next_vm_approval = authorizer
        .approve(next_statement, next_vm_root, &signers)
        .expect("next VM approval");
    let next_transaction = TransactionEnvelope::new(
        "defmivm.issueAdmissionBatch",
        json!({
            "plan": admission_batch_json(&next_plan),
            "admissionLanes": admission_lanes_json(&next_lanes),
            "approval": approval_json(&next_vm_approval),
            "expectedBeforeRoot": hex::encode(next_vm_root),
        }),
    )
    .expect("next batch transaction")
    .encode()
    .expect("next batch bytes");
    state
        .apply(&next_transaction, &authorizer, 100)
        .expect("VM later-sequence batch");
    assert_eq!(
        state.root(),
        facility.state_root().expect("later-sequence batch root")
    );
}

#[test]
fn boj_common_collateral_reservation_and_simultaneous_dvp_are_consensus_atomic() {
    let (authorizer, signers) = committee();
    let mut state = State::default();
    let deadline = 10_000;
    for (entity, funds, jgb, operation, cash) in [
        ([1; 32], [11; 32], [21; 32], [101; 32], 100_000),
        ([2; 32], [12; 32], [22; 32], [102; 32], 0),
    ] {
        let request = RegisterParticipant {
            operation_id: operation,
            participant: BojParticipant {
                legal_entity_id: entity,
                funds_account_id: funds,
                jgb_account_id: jgb,
                current_account_balance_yen: cash,
                other_secured_exposure_yen: 0,
                intraday_overdraft_yen: 0,
                business_day: 20260831,
                repayment_deadline: deadline,
                business_day_closed: false,
                sequence: 0,
                status: ParticipantStatus::Active,
            },
        };
        apply(
            &mut state,
            &authorizer,
            &signers,
            "defmivm.issueBojParticipant",
            "request",
            json!({
                "operationID": hex::encode(operation),
                "legalEntityID": hex::encode(entity),
                "fundsAccountID": hex::encode(funds),
                "jgbAccountID": hex::encode(jgb),
                "currentAccountBalanceYen": cash,
                "otherSecuredExposureYen": 0,
                "businessDay": 20260831,
                "repaymentDeadline": deadline,
            }),
            boj_operation_statement(b"register-participant", &request).unwrap(),
            100,
        )
        .unwrap();
    }

    for (operation, lot_id, owner) in [
        ([103; 32], [30; 32], [1; 32]),
        ([104; 32], [31; 32], [2; 32]),
    ] {
        let request = PledgeCollateral {
            operation_id: operation,
            expected_participant_sequence: 0,
            lot: JgbCollateralLot {
                lot_id,
                asset_id: [90; 32],
                owner_legal_entity_id: owner,
                face_value_yen: 1_000_000,
                market_price_per_100_micros: 100_000_000,
                index_ratio_ppm: 1_000_000,
                valuation_rate_bps: 9_700,
                valuation_epoch: 1,
                pledged: true,
                sequence: 0,
            },
        };
        apply(
            &mut state,
            &authorizer,
            &signers,
            "defmivm.issueBojCollateralPledge",
            "request",
            json!({
                "operationID": hex::encode(operation),
                "expectedParticipantSequence": 0,
                "lotID": hex::encode(lot_id),
                "assetID": hex::encode([90; 32]),
                "ownerLegalEntityID": hex::encode(owner),
                "faceValueYen": 1_000_000,
                "marketPricePer100Micros": 100_000_000,
                "indexRatioPpm": 1_000_000,
                "valuationRateBps": 9_700,
                "valuationEpoch": 1,
            }),
            boj_operation_statement(b"pledge-collateral", &request).unwrap(),
            100,
        )
        .unwrap();
    }

    let reserve = ReserveIntradayLiquidity {
        operation_id: [105; 32],
        reservation_id: [50; 32],
        legal_entity_id: [1; 32],
        instruction_commitment: [60; 32],
        expected_participant_sequence: 1,
        amount_yen: 700_000,
        expires_at: 1_000,
    };
    apply(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueBojIntradayReserve",
        "request",
        json!({
            "operationID": hex::encode(reserve.operation_id),
            "reservationID": hex::encode(reserve.reservation_id),
            "legalEntityID": hex::encode(reserve.legal_entity_id),
            "instructionCommitment": hex::encode(reserve.instruction_commitment),
            "expectedParticipantSequence": reserve.expected_participant_sequence,
            "amountYen": reserve.amount_yen,
            "expiresAt": reserve.expires_at,
        }),
        boj_operation_statement(b"reserve-intraday-liquidity", &reserve).unwrap(),
        100,
    )
    .unwrap();

    let stale = ReserveIntradayLiquidity {
        operation_id: [106; 32],
        reservation_id: [51; 32],
        legal_entity_id: [1; 32],
        instruction_commitment: [61; 32],
        expected_participant_sequence: 1,
        amount_yen: 1,
        expires_at: 1_000,
    };
    let stale_transaction = authorized_transaction(
        &state,
        &authorizer,
        &signers,
        "defmivm.issueBojIntradayReserve",
        "request",
        json!({
            "operationID": hex::encode(stale.operation_id),
            "reservationID": hex::encode(stale.reservation_id),
            "legalEntityID": hex::encode(stale.legal_entity_id),
            "instructionCommitment": hex::encode(stale.instruction_commitment),
            "expectedParticipantSequence": stale.expected_participant_sequence,
            "amountYen": stale.amount_yen,
            "expiresAt": stale.expires_at,
        }),
        boj_operation_statement(b"reserve-intraday-liquidity", &stale).unwrap(),
    )
    .unwrap();
    let before_stale = state.clone();
    assert!(state
        .apply(&stale_transaction, &authorizer, 100)
        .unwrap_err()
        .contains("expected sequence"));
    assert_eq!(state, before_stale);

    let dvp = SimultaneousCollateralDvp {
        operation_id: [107; 32],
        settlement_id: [70; 32],
        instruction_commitment: [60; 32],
        buyer_legal_entity_id: [1; 32],
        seller_legal_entity_id: [2; 32],
        lot_id: [31; 32],
        payment_yen: 800_000,
        buyer_pledges_on_receipt: true,
        overdraft_reservation_id: [50; 32],
        expected_buyer_sequence: 2,
        expected_seller_sequence: 1,
        expected_lot_sequence: 1,
    };
    apply(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueBojSimultaneousDvp",
        "request",
        json!({
            "operationID": hex::encode(dvp.operation_id),
            "settlementID": hex::encode(dvp.settlement_id),
            "instructionCommitment": hex::encode(dvp.instruction_commitment),
            "buyerLegalEntityID": hex::encode(dvp.buyer_legal_entity_id),
            "sellerLegalEntityID": hex::encode(dvp.seller_legal_entity_id),
            "lotID": hex::encode(dvp.lot_id),
            "paymentYen": dvp.payment_yen,
            "buyerPledgesOnReceipt": dvp.buyer_pledges_on_receipt,
            "overdraftReservationID": hex::encode(dvp.overdraft_reservation_id),
            "expectedBuyerSequence": dvp.expected_buyer_sequence,
            "expectedSellerSequence": dvp.expected_seller_sequence,
            "expectedLotSequence": dvp.expected_lot_sequence,
        }),
        boj_operation_statement(b"simultaneous-collateral-dvp", &dvp).unwrap(),
        100,
    )
    .unwrap();

    let buyer = &state.boj_liquidity.participants[&id_key(&[1; 32])];
    let seller = &state.boj_liquidity.participants[&id_key(&[2; 32])];
    assert_eq!(buyer.current_account_balance_yen, 0);
    assert_eq!(buyer.intraday_overdraft_yen, 700_000);
    assert_eq!(seller.current_account_balance_yen, 800_000);
    assert_eq!(
        state.boj_liquidity.collateral_lots[&id_key(&[31; 32])].owner_legal_entity_id,
        [1; 32]
    );
    assert_eq!(
        state.boj_liquidity.reservations[&id_key(&[50; 32])].status,
        defmi::central_bank_liquidity::ReservationStatus::Consumed
    );

    let receipt = ApplyFundsReceipt {
        operation_id: [108; 32],
        receipt_id: [80; 32],
        legal_entity_id: [1; 32],
        expected_participant_sequence: 3,
        amount_yen: 800_000,
    };
    apply(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueBojFundsReceipt",
        "request",
        json!({
            "operationID": hex::encode(receipt.operation_id),
            "receiptID": hex::encode(receipt.receipt_id),
            "legalEntityID": hex::encode(receipt.legal_entity_id),
            "expectedParticipantSequence": receipt.expected_participant_sequence,
            "amountYen": receipt.amount_yen,
        }),
        boj_operation_statement(b"apply-funds-receipt", &receipt).unwrap(),
        9_000,
    )
    .unwrap();
    assert_eq!(
        state.boj_liquidity.participants[&id_key(&[1; 32])].intraday_overdraft_yen,
        0
    );
    assert_eq!(
        state.boj_liquidity.participants[&id_key(&[1; 32])].current_account_balance_yen,
        100_000
    );

    let exposure = UpdateOtherSecuredExposure {
        operation_id: [109; 32],
        legal_entity_id: [1; 32],
        expected_participant_sequence: 4,
        new_exposure_yen: 100_000,
    };
    apply(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueBojOtherExposure",
        "request",
        json!({
            "operationID": hex::encode(exposure.operation_id),
            "legalEntityID": hex::encode(exposure.legal_entity_id),
            "expectedParticipantSequence": exposure.expected_participant_sequence,
            "newExposureYen": exposure.new_exposure_yen,
        }),
        boj_operation_statement(b"update-other-secured-exposure", &exposure).unwrap(),
        9_000,
    )
    .unwrap();

    let collateral_return = ReturnCollateral {
        operation_id: [110; 32],
        lot_id: [30; 32],
        expected_lot_sequence: 1,
        expected_participant_sequence: 5,
    };
    apply(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueBojCollateralReturn",
        "request",
        json!({
            "operationID": hex::encode(collateral_return.operation_id),
            "lotID": hex::encode(collateral_return.lot_id),
            "expectedLotSequence": collateral_return.expected_lot_sequence,
            "expectedParticipantSequence": collateral_return.expected_participant_sequence,
        }),
        boj_operation_statement(b"return-collateral", &collateral_return).unwrap(),
        9_000,
    )
    .unwrap();
    assert!(!state.boj_liquidity.collateral_lots[&id_key(&[30; 32])].pledged);

    let close = EndBusinessDay {
        operation_id: [111; 32],
        legal_entity_id: [1; 32],
        expected_participant_sequence: 6,
    };
    apply(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueBojEndOfDay",
        "request",
        json!({
            "operationID": hex::encode(close.operation_id),
            "legalEntityID": hex::encode(close.legal_entity_id),
            "expectedParticipantSequence": close.expected_participant_sequence,
        }),
        boj_operation_statement(b"end-business-day", &close).unwrap(),
        deadline,
    )
    .unwrap();
    let open = OpenBusinessDay {
        operation_id: [112; 32],
        legal_entity_id: [1; 32],
        expected_participant_sequence: 7,
        business_day: 20260901,
        repayment_deadline: 20_000,
    };
    apply(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueBojOpenBusinessDay",
        "request",
        json!({
            "operationID": hex::encode(open.operation_id),
            "legalEntityID": hex::encode(open.legal_entity_id),
            "expectedParticipantSequence": open.expected_participant_sequence,
            "businessDay": open.business_day,
            "repaymentDeadline": open.repayment_deadline,
        }),
        boj_operation_statement(b"open-business-day", &open).unwrap(),
        10_001,
    )
    .unwrap();
    assert_eq!(
        state.boj_liquidity.participants[&id_key(&[1; 32])].business_day,
        20260901
    );
    state.validate().unwrap();
}

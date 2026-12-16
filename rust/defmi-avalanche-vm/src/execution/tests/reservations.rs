use super::*;

#[test]
fn maker_and_taker_reservations_are_atomic_and_need_no_post_quote_signature() {
    let (authorizer, signers) = committee();
    let asset_id = [200; 32];
    let traded_asset_id = [195; 32];
    let maker_facility_id = [201; 32];
    let taker_facility_id = [219; 32];
    let batch_id = [224; 32];
    let venue_id = [225; 32];
    let mut state = State::default();
    state.assets.insert(
        id_key(&asset_id),
        AssetRecord {
            code: "JPY".into(),
            kind: "cash".into(),
            decimals: 0,
            terms_digest: [199; 32],
            active: true,
        },
    );
    state.assets.insert(
        id_key(&traded_asset_id),
        AssetRecord {
            code: "SEC".into(),
            kind: "security".into(),
            decimals: 0,
            terms_digest: [194; 32],
            active: true,
        },
    );
    state.accounts.insert(
        id_key(&[203; 32]),
        AccountRecord {
            asset_id: traded_asset_id,
            commitment: [204; 32],
            sequence: 0,
        },
    );
    state.accounts.insert(
        id_key(&[221; 32]),
        AccountRecord {
            asset_id,
            commitment: [222; 32],
            sequence: 0,
        },
    );
    state.accounts.insert(
        id_key(&[193; 32]),
        AccountRecord {
            asset_id: traded_asset_id,
            commitment: [192; 32],
            sequence: 0,
        },
    );
    state.accounts.insert(
        id_key(&[191; 32]),
        AccountRecord {
            asset_id,
            commitment: [190; 32],
            sequence: 0,
        },
    );
    for (facility_id, beneficiary, rail_asset_id, available) in [
        (maker_facility_id, [202; 32], traded_asset_id, [205; 32]),
        (taker_facility_id, [220; 32], asset_id, [223; 32]),
    ] {
        state.credit_facilities.insert(
            id_key(&facility_id),
            CreditFacilityRecord {
                guarantor_id: [198; 32],
                beneficiary_commitment: beneficiary,
                rail_asset_id,
                cap_commitment: available,
                available_commitment: available,
                held_commitment: ZERO,
                outstanding_commitment: ZERO,
                overlimit_commitment: ZERO,
                collateral_commitment: [197; 32],
                risk_policy_digest: [196; 32],
                valid_from: 1,
                valid_until: 1_000,
                status: "active".into(),
                sequence: 0,
            },
        );
    }
    let ticket_id = [228; 32];
    let taker_mandate = [229; 32];
    let batch_digest = [226; 32];
    let order_digest = [227; 32];
    let admission_receipt = CertifiedAdmissionLane {
        slot: 42,
        sequence: 1,
        principal_digest: ZERO,
        ticket_id,
        claim_digest: taker_mandate,
        cluster_digest: batch_digest,
        order_digest,
    }
    .digest(venue_id, 1)
    .expect("admission receipt");
    state.admission_batches.insert(
        id_key(&batch_id),
        AdmissionBatchRecord {
            venue_id,
            epoch: 1,
            slot: 42,
            batch_digest,
            order_digest,
            population: 1,
            consumed: 0,
            expires_at: 500,
            statement: [230; 32],
        },
    );
    state.admission_entries.insert(
        admission_entry_key(&batch_id, 1),
        AdmissionEntryRecord {
            batch_id,
            sequence: 1,
            admission_digest: admission_receipt,
            consumed_by: ZERO,
        },
    );

    let maker_transition = CreditFacilityTransition {
        operation_id: [206; 32],
        facility_id: maker_facility_id,
        hold_id: [207; 32],
        kind: CreditTransitionKind::Hold,
        query_commitment: [208; 32],
        amount_commitment: [209; 32],
        consumed_commitment: ZERO,
        refund_commitment: ZERO,
        before_available_commitment: [205; 32],
        after_available_commitment: [210; 32],
        before_held_commitment: ZERO,
        after_held_commitment: [209; 32],
        before_outstanding_commitment: ZERO,
        after_outstanding_commitment: ZERO,
        before_sequence: 0,
        expires_at: 500,
        settlement_digest: ZERO,
        relation_proof_digest: [211; 32],
    };
    let maker_escrow = ReservationEscrow {
        source_handle: [203; 32],
        escrow_handle: [212; 32],
        asset_id: traded_asset_id,
        amount_commitment: maker_transition.amount_commitment,
        source_before_commitment: [204; 32],
        source_after_commitment: [213; 32],
        source_before_sequence: 0,
        proof_digest: [214; 32],
    };
    let maker_authorization = ReservationAuthorization {
        role: ReservationRole::Maker,
        entity_commitment: [202; 32],
        asset_id: traded_asset_id,
        direction: 1,
        authorization_digest: maker_transition.query_commitment,
        mandate_digest: [215; 32],
        typed_reserve_digest: [216; 32],
        reserve_nullifier: [217; 32],
        asset_link_proof_digest: [218; 32],
        limit_price_commitment: ZERO,
        escrow_digest: maker_escrow.statement().expect("maker escrow digest"),
        rfq_nullifier: ZERO,
        policy_version: 1,
        admission_ticket_id: ZERO,
        admission_slot: 0,
        admission_receipt_digest: ZERO,
        admission_epoch: 0,
        admission_sequence: 0,
        admission_batch_id: ZERO,
    };
    let maker_bytes = authorized_reservation_transaction(
        &state,
        &authorizer,
        &signers,
        &maker_transition,
        &maker_authorization,
        &maker_escrow,
    )
    .expect("maker reserve transaction");
    state
        .apply(&maker_bytes, &authorizer, 100)
        .expect("maker reserve");
    assert_eq!(
        state.credit_facilities[&id_key(&maker_facility_id)].sequence,
        1
    );
    assert_eq!(
        state.accounts[&id_key(&maker_escrow.source_handle)].sequence,
        1
    );
    assert_eq!(
        state.reservation_bindings[&id_key(&maker_transition.hold_id)].role,
        "maker"
    );

    let taker_transition = CreditFacilityTransition {
        operation_id: [231; 32],
        facility_id: taker_facility_id,
        hold_id: [232; 32],
        kind: CreditTransitionKind::Hold,
        query_commitment: taker_mandate,
        amount_commitment: [233; 32],
        consumed_commitment: ZERO,
        refund_commitment: ZERO,
        before_available_commitment: [223; 32],
        after_available_commitment: [234; 32],
        before_held_commitment: ZERO,
        after_held_commitment: [233; 32],
        before_outstanding_commitment: ZERO,
        after_outstanding_commitment: ZERO,
        before_sequence: 0,
        expires_at: 500,
        settlement_digest: ZERO,
        relation_proof_digest: [235; 32],
    };
    let taker_escrow = ReservationEscrow {
        source_handle: [221; 32],
        escrow_handle: [236; 32],
        asset_id,
        amount_commitment: taker_transition.amount_commitment,
        source_before_commitment: [222; 32],
        source_after_commitment: [237; 32],
        source_before_sequence: 0,
        proof_digest: [238; 32],
    };
    let taker_authorization = ReservationAuthorization {
        role: ReservationRole::Taker,
        entity_commitment: [220; 32],
        asset_id,
        direction: 1,
        authorization_digest: taker_mandate,
        mandate_digest: taker_mandate,
        typed_reserve_digest: [239; 32],
        reserve_nullifier: [240; 32],
        asset_link_proof_digest: [241; 32],
        limit_price_commitment: (G * Scalar::from(250_u64)).compress().to_bytes(),
        escrow_digest: taker_escrow.statement().expect("taker escrow digest"),
        rfq_nullifier: [242; 32],
        policy_version: 0,
        admission_ticket_id: ticket_id,
        admission_slot: 42,
        admission_receipt_digest: admission_receipt,
        admission_epoch: 1,
        admission_sequence: 1,
        admission_batch_id: batch_id,
    };
    let taker_bytes = authorized_reservation_transaction(
        &state,
        &authorizer,
        &signers,
        &taker_transition,
        &taker_authorization,
        &taker_escrow,
    )
    .expect("taker reserve transaction");
    let decoded = TransactionEnvelope::decode(&taker_bytes).expect("decode reserve");
    let reserve_params = decoded.params.as_object().expect("reserve params");
    assert!(reserve_params["authorization"]
        .as_object()
        .expect("authorization")
        .keys()
        .all(|key| !key.to_ascii_lowercase().contains("signature")));
    assert!(reserve_params["escrow"]
        .as_object()
        .expect("escrow")
        .keys()
        .all(|key| !key.to_ascii_lowercase().contains("signature")));
    state
        .apply(&taker_bytes, &authorizer, 100)
        .expect("taker reserve");
    assert_eq!(state.admission_batches[&id_key(&batch_id)].consumed, 1);
    assert_eq!(
        state.admission_entries[&admission_entry_key(&batch_id, 1)].consumed_by,
        taker_transition.operation_id
    );
    assert_eq!(
        state.credit_facilities[&id_key(&taker_facility_id)].sequence,
        1
    );
    assert_eq!(
        state.accounts[&id_key(&taker_escrow.source_handle)].sequence,
        1
    );

    let duplicate_transition = CreditFacilityTransition {
        operation_id: [243; 32],
        hold_id: [244; 32],
        amount_commitment: [245; 32],
        before_available_commitment: [234; 32],
        after_available_commitment: [246; 32],
        before_held_commitment: [233; 32],
        after_held_commitment: [247; 32],
        before_sequence: 1,
        relation_proof_digest: [251; 32],
        ..taker_transition.clone()
    };
    let duplicate_escrow = ReservationEscrow {
        escrow_handle: [249; 32],
        amount_commitment: duplicate_transition.amount_commitment,
        source_before_commitment: [237; 32],
        source_after_commitment: [248; 32],
        source_before_sequence: 1,
        proof_digest: [250; 32],
        ..taker_escrow.clone()
    };
    let duplicate_authorization = ReservationAuthorization {
        reserve_nullifier: [252; 32],
        typed_reserve_digest: [253; 32],
        asset_link_proof_digest: [254; 32],
        escrow_digest: duplicate_escrow
            .statement()
            .expect("duplicate escrow digest"),
        ..taker_authorization.clone()
    };
    let duplicate = authorized_reservation_transaction(
        &state,
        &authorizer,
        &signers,
        &duplicate_transition,
        &duplicate_authorization,
        &duplicate_escrow,
    )
    .expect("duplicate reserve transaction");
    let accepted = state.clone();
    assert!(state
        .apply(&duplicate, &authorizer, 100)
        .unwrap_err()
        .contains("RFQ or admission lane was already reserved"));
    assert_eq!(state, accepted);

    let settlement = SettlementOrder {
        operation_id: [10; 32],
        nullifier: [11; 32],
        deadline: 400,
        payment_instruction_digest: [12; 32],
        proof_digest: [13; 32],
        market_statement_digest: [14; 32],
        legs: vec![
            StateLeg {
                handle: maker_escrow.source_handle,
                asset_id: traded_asset_id,
                before_commitment: maker_escrow.source_after_commitment,
                after_commitment: [15; 32],
                before_sequence: 1,
            },
            StateLeg {
                handle: [193; 32],
                asset_id: traded_asset_id,
                before_commitment: [192; 32],
                after_commitment: [16; 32],
                before_sequence: 0,
            },
            StateLeg {
                handle: taker_escrow.source_handle,
                asset_id,
                before_commitment: taker_escrow.source_after_commitment,
                after_commitment: [17; 32],
                before_sequence: 1,
            },
            StateLeg {
                handle: [191; 32],
                asset_id,
                before_commitment: [190; 32],
                after_commitment: [18; 32],
                before_sequence: 0,
            },
        ],
    };
    let base_statement = settlement.statement().expect("base settlement statement");
    let quantity_commitment = [22; 32];
    let cash_commitment = [27; 32];
    let maker_consumption = CreditFacilityTransition {
        operation_id: [21; 32],
        facility_id: maker_facility_id,
        hold_id: maker_transition.hold_id,
        kind: CreditTransitionKind::Consume,
        query_commitment: maker_transition.query_commitment,
        amount_commitment: maker_transition.amount_commitment,
        consumed_commitment: quantity_commitment,
        refund_commitment: [23; 32],
        before_available_commitment: maker_transition.after_available_commitment,
        after_available_commitment: [24; 32],
        before_held_commitment: maker_transition.after_held_commitment,
        after_held_commitment: ZERO,
        before_outstanding_commitment: ZERO,
        after_outstanding_commitment: quantity_commitment,
        before_sequence: 1,
        expires_at: maker_transition.expires_at,
        settlement_digest: base_statement,
        relation_proof_digest: [25; 32],
    };
    let taker_consumption = CreditFacilityTransition {
        operation_id: [26; 32],
        facility_id: taker_facility_id,
        hold_id: taker_transition.hold_id,
        kind: CreditTransitionKind::Consume,
        query_commitment: taker_transition.query_commitment,
        amount_commitment: taker_transition.amount_commitment,
        consumed_commitment: cash_commitment,
        refund_commitment: [28; 32],
        before_available_commitment: taker_transition.after_available_commitment,
        after_available_commitment: [29; 32],
        before_held_commitment: taker_transition.after_held_commitment,
        after_held_commitment: ZERO,
        before_outstanding_commitment: ZERO,
        after_outstanding_commitment: cash_commitment,
        before_sequence: 1,
        expires_at: taker_transition.expires_at,
        settlement_digest: base_statement,
        relation_proof_digest: [30; 32],
    };
    let product_order = ProductSettlementOrder {
        settlement,
        venue_id: [31; 32],
        defmi_id: [32; 32],
        maker_entity_commitment: maker_authorization.entity_commitment,
        taker_entity_commitment: taker_authorization.entity_commitment,
        rfq_nullifier: taker_authorization.rfq_nullifier,
        taker_authorization_digest: taker_authorization.authorization_digest,
        maker_policy_digest: maker_authorization.authorization_digest,
        maker_mandate_digest: maker_authorization.mandate_digest,
        taker_mandate_digest: taker_authorization.mandate_digest,
        typed_instruction_digest: [12; 32],
        quote_proof_digest: [13; 32],
        price_limit_proof_digest: [33; 32],
        dvp_proof_digest: [34; 32],
        quantity_commitment,
        cash_commitment,
        traded_asset_id,
        asset_link_proof_digest: [35; 32],
        admission_receipt_digest: taker_authorization.admission_receipt_digest,
        admission_epoch: taker_authorization.admission_epoch,
        admission_sequence: taker_authorization.admission_sequence,
        reservations: vec![
            ReservationConsumption {
                role: ReservationRole::Maker,
                reserve_receipt_digest: state.reservation_bindings
                    [&id_key(&maker_transition.hold_id)]
                    .receipt_digest,
                transition: maker_consumption,
            },
            ReservationConsumption {
                role: ReservationRole::Taker,
                reserve_receipt_digest: state.reservation_bindings
                    [&id_key(&taker_transition.hold_id)]
                    .receipt_digest,
                transition: taker_consumption,
            },
        ],
    };
    let mut batch_state = state.clone();
    let product_json = product_order_json(&product_order);
    assert!(!product_json
        .to_string()
        .to_ascii_lowercase()
        .contains("signature"));
    let product_statement = product_order.statement().expect("product statement");
    let root = state.root();
    let approval = authorizer
        .approve(product_statement, root, &signers)
        .expect("product approval");
    let product_transaction = TransactionEnvelope::new(
        "defmivm.issueProductSettlement",
        json!({
            "order": product_json,
            "approval": approval_json(&approval),
            "expectedBeforeRoot": hex::encode(root),
        }),
    )
    .expect("product transaction")
    .encode()
    .expect("product bytes");
    state
        .apply(&product_transaction, &authorizer, 100)
        .expect("signature-free product settlement");
    assert_eq!(
        state.credit_facilities[&id_key(&maker_facility_id)].sequence,
        2
    );
    assert_eq!(
        state.credit_facilities[&id_key(&taker_facility_id)].sequence,
        2
    );
    assert_eq!(
        state.credit_holds[&id_key(&maker_transition.hold_id)].status,
        "consumed"
    );
    assert_eq!(
        state.credit_holds[&id_key(&taker_transition.hold_id)].status,
        "consumed"
    );
    assert_eq!(
        state.reservation_escrows[&id_key(&maker_transition.hold_id)].status,
        "consumed"
    );
    assert_eq!(
        state.reservation_escrows[&id_key(&taker_transition.hold_id)].status,
        "consumed"
    );
    assert_eq!(
        state.nullifiers[&id_key(&product_order.settlement.nullifier)].statement,
        product_statement
    );
    assert_eq!(
        state.rfq_nullifiers[&id_key(&product_order.rfq_nullifier)],
        product_statement
    );
    for leg in &product_order.settlement.legs {
        let account = &state.accounts[&id_key(&leg.handle)];
        assert_eq!(account.commitment, leg.after_commitment);
        assert_eq!(account.sequence, leg.before_sequence + 1);
    }

    let batch = ProductSettlementBatch::from_orders([36; 32], std::slice::from_ref(&product_order))
        .expect("single-member atomic batch");
    let batch_statement = batch.statement().expect("batch statement");
    let batch_root = batch_state.root();
    let batch_approval = authorizer
        .approve(batch_statement, batch_root, &signers)
        .expect("batch approval");
    let batch_transaction = TransactionEnvelope::new(
        "defmivm.issueProductSettlementBatch",
        json!({
            "batch": product_batch_json(&batch),
            "orders": [product_order_json(&product_order)],
            "approval": approval_json(&batch_approval),
            "expectedBeforeRoot": hex::encode(batch_root),
        }),
    )
    .expect("batch transaction")
    .encode()
    .expect("batch bytes");
    batch_state
        .apply(&batch_transaction, &authorizer, 100)
        .expect("one quorum approval atomically settles the product batch");
    assert_eq!(
        batch_state.operations[&id_key(&batch.batch_id)],
        batch_statement
    );
    assert_eq!(
        batch_state.nullifiers[&id_key(&product_order.settlement.nullifier)].statement,
        product_statement
    );
    assert_eq!(
        batch_state.rfq_nullifiers[&id_key(&product_order.rfq_nullifier)],
        product_statement
    );
    for reservation in &product_order.reservations {
        assert_eq!(
            batch_state.credit_holds[&id_key(&reservation.transition.hold_id)].status,
            "consumed"
        );
    }
    for leg in &product_order.settlement.legs {
        let account = &batch_state.accounts[&id_key(&leg.handle)];
        assert_eq!(account.commitment, leg.after_commitment);
        assert_eq!(account.sequence, leg.before_sequence + 1);
    }
}

#[test]
fn expired_reservation_releases_without_maker_or_taker_signature() {
    let (authorizer, signers) = committee();
    let asset_id = [1; 32];
    let account_handle = [2; 32];
    let facility_id = [4; 32];
    let hold_id = [8; 32];
    let mut state = State::default();
    state.assets.insert(
        id_key(&asset_id),
        AssetRecord {
            code: "JPY".into(),
            kind: "cash".into(),
            decimals: 0,
            terms_digest: [26; 32],
            active: true,
        },
    );
    state.accounts.insert(
        id_key(&account_handle),
        AccountRecord {
            asset_id,
            commitment: [3; 32],
            sequence: 1,
        },
    );
    state.credit_facilities.insert(
        id_key(&facility_id),
        CreditFacilityRecord {
            guarantor_id: [27; 32],
            beneficiary_commitment: [5; 32],
            rail_asset_id: asset_id,
            cap_commitment: [28; 32],
            available_commitment: [6; 32],
            held_commitment: [7; 32],
            outstanding_commitment: ZERO,
            overlimit_commitment: ZERO,
            collateral_commitment: [29; 32],
            risk_policy_digest: [30; 32],
            valid_from: 1,
            valid_until: 1_000,
            status: "active".into(),
            sequence: 1,
        },
    );
    state.credit_holds.insert(
        id_key(&hold_id),
        CreditHoldRecord {
            facility_id,
            query_commitment: [9; 32],
            amount_commitment: [10; 32],
            expires_at: 100,
            status: "active".into(),
            settlement_digest: ZERO,
            created_sequence: 1,
            updated_sequence: 1,
        },
    );
    state.reservation_bindings.insert(
        id_key(&hold_id),
        ReservationBindingRecord {
            role: "maker".into(),
            entity_commitment: [5; 32],
            asset_id,
            direction: 1,
            authorization_digest: [9; 32],
            mandate_digest: [11; 32],
            typed_reserve_digest: [12; 32],
            reserve_nullifier: [13; 32],
            asset_link_proof_digest: [14; 32],
            limit_price_commitment: ZERO,
            rfq_nullifier: ZERO,
            policy_version: 1,
            admission_ticket_id: ZERO,
            admission_slot: 0,
            admission_receipt_digest: ZERO,
            admission_epoch: 0,
            admission_sequence: 0,
            admission_batch_id: ZERO,
            receipt_digest: [15; 32],
        },
    );
    state.reservation_escrows.insert(
        id_key(&hold_id),
        ReservationEscrowRecord {
            source_handle: account_handle,
            escrow_handle: [16; 32],
            asset_id,
            amount_commitment: [10; 32],
            source_before_commitment: [17; 32],
            source_after_commitment: [3; 32],
            source_before_sequence: 0,
            proof_digest: [18; 32],
            status: "active".into(),
            settlement_digest: ZERO,
        },
    );
    let order = ProductReleaseOrder {
        transition: CreditFacilityTransition {
            operation_id: [19; 32],
            facility_id,
            hold_id,
            kind: CreditTransitionKind::Release,
            query_commitment: [9; 32],
            amount_commitment: [10; 32],
            consumed_commitment: ZERO,
            refund_commitment: ZERO,
            before_available_commitment: [6; 32],
            after_available_commitment: [20; 32],
            before_held_commitment: [7; 32],
            after_held_commitment: ZERO,
            before_outstanding_commitment: ZERO,
            after_outstanding_commitment: ZERO,
            before_sequence: 1,
            expires_at: 100,
            settlement_digest: ZERO,
            relation_proof_digest: [21; 32],
        },
        role: ReservationRole::Maker,
        reserve_receipt_digest: [15; 32],
        typed_instruction_digest: [22; 32],
        release_nullifier: [23; 32],
        release_deadline: 200,
        asset_id,
        asset_link_proof_digest: [24; 32],
        refund_leg: StateLeg {
            handle: account_handle,
            asset_id,
            before_commitment: [3; 32],
            after_commitment: [25; 32],
            before_sequence: 1,
        },
    };
    let order_json = product_release_json(&order);
    assert!(!order_json
        .to_string()
        .to_ascii_lowercase()
        .contains("signature"));
    let statement = order.statement().expect("release statement");
    let root = state.root();
    let approval = authorizer
        .approve(statement, root, &signers)
        .expect("release approval");
    let bytes = TransactionEnvelope::new(
        "defmivm.issueProductRelease",
        json!({
            "order": order_json,
            "approval": approval_json(&approval),
            "expectedBeforeRoot": hex::encode(root),
        }),
    )
    .expect("release transaction")
    .encode()
    .expect("release bytes");
    state
        .apply(&bytes, &authorizer, 101)
        .expect("automatic release");
    assert_eq!(state.credit_holds[&id_key(&hold_id)].status, "released");
    assert_eq!(
        state.reservation_escrows[&id_key(&hold_id)].status,
        "released"
    );
    assert_eq!(
        state.accounts[&id_key(&account_handle)].commitment,
        [25; 32]
    );
    assert_eq!(state.accounts[&id_key(&account_handle)].sequence, 2);
    assert_eq!(state.credit_facilities[&id_key(&facility_id)].sequence, 2);
    assert_eq!(
        state.nullifiers[&id_key(&order.release_nullifier)].statement,
        statement
    );
}

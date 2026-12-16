use super::*;

#[test]
fn fixed_width_hex_parser_rejects_wrong_width() {
    assert_eq!(hex_array::<2>("0102", "x").expect("decode"), [1, 2]);
    assert!(hex_array::<2>("01", "x").is_err());
    assert!(hex_array::<2>("zzzz", "x").is_err());
}

#[test]
fn top_level_action_shape_is_closed() {
    let mut params = Map::new();
    params.insert("asset".into(), Value::Null);
    params.insert("approval".into(), Value::Null);
    params.insert("expectedBeforeRoot".into(), Value::Null);
    assert!(require_keys(&params, &["asset", "approval", "expectedBeforeRoot"]).is_ok());
    params.insert("ignored".into(), Value::Null);
    assert!(require_keys(&params, &["asset", "approval", "expectedBeforeRoot"]).is_err());
}

#[test]
fn rust_vm_state_matches_the_native_facility_through_settlement() {
    let (authorizer, signers) = committee();
    let directory = tempfile::tempdir().expect("temporary directory");
    let facility = DefmiFacility::open(
        directory.path().join("facility.sqlite"),
        authorizer.clone(),
        std::sync::Arc::new(zkfmi_crypto::hybrid::signature::HybridSigner::generate().unwrap()),
    )
    .expect("facility");
    let mut state = State::default();
    assert_eq!(state.root(), facility.state_root().expect("facility root"));

    let asset = AssetDefinition {
        asset_id: [11; 32],
        code: "JPY".into(),
        kind: AssetKind::Cash,
        decimals: 0,
        terms_digest: [12; 32],
    };
    let asset_statement = asset.statement().expect("asset statement");
    let approval = authorizer
        .approve(
            asset_statement,
            facility.state_root().expect("root"),
            &signers,
        )
        .expect("approval");
    facility
        .register_asset(&asset, &approval)
        .expect("facility asset");
    apply(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueAsset",
        "asset",
        json!({
            "assetID": hex::encode(asset.asset_id),
            "code": asset.code,
            "kind": asset.kind.as_str(),
            "decimals": asset.decimals,
            "termsDigest": hex::encode(asset.terms_digest),
        }),
        asset_statement,
        100,
    )
    .expect("VM asset");
    assert_eq!(state.root(), facility.state_root().expect("facility root"));

    let guarantor_key = SigningKey::from_bytes(&[71; 32]);
    let guarantor = GuarantorDefinition {
        guarantor_id: [72; 32],
        kind: GuarantorKind::CentralCounterparty,
        name: "test CCP".into(),
        public_key: guarantor_key.verifying_key().to_bytes(),
        pq_public_key: zkfmi_crypto::traits::Signer::public_key(
            &zkfmi_crypto::test_support::entity_pq_signer(&guarantor_key.to_bytes()),
        ),
        risk_policy_digest: [73; 32],
    };
    let guarantor_statement = guarantor.statement().expect("guarantor statement");
    let approval = authorizer
        .approve(
            guarantor_statement,
            facility.state_root().expect("root"),
            &signers,
        )
        .expect("approval");
    facility
        .register_guarantor(&guarantor, &approval)
        .expect("facility guarantor");
    apply(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueGuarantor",
        "guarantor",
        json!({
            "guarantorID": hex::encode(guarantor.guarantor_id),
            "kind": guarantor.kind.as_str(),
            "name": guarantor.name,
            "publicKey": hex::encode(guarantor.public_key),
            "pqPublicKey": hex::encode(&guarantor.pq_public_key),
            "riskPolicyDigest": hex::encode(guarantor.risk_policy_digest),
        }),
        guarantor_statement,
        100,
    )
    .expect("VM guarantor");
    assert_eq!(state.root(), facility.state_root().expect("facility root"));

    let mut grant = CreditFacilityGrant {
        operation_id: [74; 32],
        facility_id: [75; 32],
        guarantor_id: guarantor.guarantor_id,
        beneficiary_commitment: [76; 32],
        rail_asset_id: asset.asset_id,
        cap_commitment: [77; 32],
        available_commitment: [77; 32],
        held_commitment: ZERO,
        outstanding_commitment: ZERO,
        collateral_commitment: [78; 32],
        risk_policy_digest: guarantor.risk_policy_digest,
        relation_proof_digest: [79; 32],
        valid_from: 1,
        valid_until: 1_000,
        nonce: [80; 32],
        guarantor_signature: Vec::new(),
    };
    grant.guarantor_signature = defmi::facility::sign_guarantor_message(
        &guarantor_key,
        &zkfmi_crypto::test_support::entity_pq_signer(&guarantor_key.to_bytes()),
        &grant.guarantor_message().expect("guarantor grant message"),
    )
    .unwrap();
    let grant_statement = grant.statement().expect("grant statement");
    let approval = authorizer
        .approve(
            grant_statement,
            facility.state_root().expect("root"),
            &signers,
        )
        .expect("approval");
    let grant_rpc = json!({
        "operationID": hex::encode(grant.operation_id),
        "facilityID": hex::encode(grant.facility_id),
        "guarantorID": hex::encode(grant.guarantor_id),
        "beneficiaryCommitment": hex::encode(grant.beneficiary_commitment),
        "railAssetID": hex::encode(grant.rail_asset_id),
        "capCommitment": hex::encode(grant.cap_commitment),
        "availableCommitment": hex::encode(grant.available_commitment),
        "heldCommitment": hex::encode(grant.held_commitment),
        "outstandingCommitment": hex::encode(grant.outstanding_commitment),
        "collateralCommitment": hex::encode(grant.collateral_commitment),
        "riskPolicyDigest": hex::encode(grant.risk_policy_digest),
        "relationProofDigest": hex::encode(grant.relation_proof_digest),
        "validFrom": grant.valid_from,
        "validUntil": grant.valid_until,
        "nonce": hex::encode(grant.nonce),
        "guarantorSignature": hex::encode(&grant.guarantor_signature),
    });
    let before = state.root();
    for index in [0, 64, grant.guarantor_signature.len()] {
        let mut bad = grant.clone();
        if index == bad.guarantor_signature.len() {
            bad.guarantor_signature.truncate(64);
        } else {
            bad.guarantor_signature[index] ^= 1;
        }
        assert!(facility
            .grant_credit_facility(&bad, &approval, 100)
            .is_err());
        assert_eq!(facility.state_root().unwrap(), before);
        let mut bad_rpc = grant_rpc.clone();
        bad_rpc["guarantorSignature"] = Value::String(hex::encode(&bad.guarantor_signature));
        assert!(apply(
            &mut state,
            &authorizer,
            &signers,
            "defmivm.issueCreditGrant",
            "grant",
            bad_rpc,
            grant_statement,
            100
        )
        .is_err());
        assert_eq!(state.root(), before);
    }
    facility
        .grant_credit_facility(&grant, &approval, 100)
        .expect("facility grant");
    apply(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueCreditGrant",
        "grant",
        grant_rpc,
        grant_statement,
        100,
    )
    .expect("VM grant");
    assert_eq!(state.root(), facility.state_root().expect("facility root"));

    let openings = [
        AccountOpening {
            handle: [21; 32],
            asset_id: asset.asset_id,
            commitment: [22; 32],
            issuance_nonce: [23; 32],
        },
        AccountOpening {
            handle: [31; 32],
            asset_id: asset.asset_id,
            commitment: [32; 32],
            issuance_nonce: [33; 32],
        },
    ];
    for opening in &openings {
        let statement = opening.statement().expect("opening statement");
        let approval = authorizer
            .approve(statement, facility.state_root().expect("root"), &signers)
            .expect("approval");
        facility
            .open_account(opening, &approval)
            .expect("facility account");
        apply(
            &mut state,
            &authorizer,
            &signers,
            "defmivm.issueAccount",
            "opening",
            json!({
                "handle": hex::encode(opening.handle),
                "assetID": hex::encode(opening.asset_id),
                "commitment": hex::encode(opening.commitment),
                "issuanceNonce": hex::encode(opening.issuance_nonce),
            }),
            statement,
            100,
        )
        .expect("VM account");
        assert_eq!(state.root(), facility.state_root().expect("facility root"));
    }

    let order = SettlementOrder {
        operation_id: [41; 32],
        nullifier: [42; 32],
        deadline: 1_000,
        payment_instruction_digest: [43; 32],
        proof_digest: [44; 32],
        market_statement_digest: [45; 32],
        legs: vec![
            StateLeg {
                handle: openings[0].handle,
                asset_id: asset.asset_id,
                before_commitment: openings[0].commitment,
                after_commitment: [24; 32],
                before_sequence: 0,
            },
            StateLeg {
                handle: openings[1].handle,
                asset_id: asset.asset_id,
                before_commitment: openings[1].commitment,
                after_commitment: [34; 32],
                before_sequence: 0,
            },
        ],
    };
    let statement = order.statement().expect("settlement statement");
    let approval = authorizer
        .approve(statement, facility.state_root().expect("root"), &signers)
        .expect("approval");
    facility
        .settle(&order, &approval, 100)
        .expect("facility settlement");
    apply(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueSettlement",
        "order",
        json!({
            "operationID": hex::encode(order.operation_id),
            "nullifier": hex::encode(order.nullifier),
            "deadline": order.deadline,
            "paymentInstructionDigest": hex::encode(order.payment_instruction_digest),
            "proofDigest": hex::encode(order.proof_digest),
            "marketStatementDigest": hex::encode(order.market_statement_digest),
            "legs": order.legs.iter().map(|leg| json!({
                "handle": hex::encode(leg.handle),
                "assetID": hex::encode(leg.asset_id),
                "beforeCommitment": hex::encode(leg.before_commitment),
                "afterCommitment": hex::encode(leg.after_commitment),
                "beforeSequence": leg.before_sequence,
            })).collect::<Vec<_>>(),
        }),
        statement,
        100,
    )
    .expect("VM settlement");
    assert_eq!(state.root(), facility.state_root().expect("facility root"));
}

#[test]
fn concurrent_holds_cannot_both_consume_one_facility_sequence() {
    let (authorizer, signers) = committee();
    let facility_id = [90; 32];
    let mut state = State::default();
    state.credit_facilities.insert(
        id_key(&facility_id),
        CreditFacilityRecord {
            guarantor_id: [91; 32],
            beneficiary_commitment: [92; 32],
            rail_asset_id: [93; 32],
            cap_commitment: [94; 32],
            available_commitment: [94; 32],
            held_commitment: ZERO,
            outstanding_commitment: ZERO,
            overlimit_commitment: ZERO,
            collateral_commitment: [95; 32],
            risk_policy_digest: [96; 32],
            valid_from: 1,
            valid_until: 1_000,
            status: "active".into(),
            sequence: 0,
        },
    );
    let first = CreditFacilityTransition {
        operation_id: [101; 32],
        facility_id,
        hold_id: [102; 32],
        kind: CreditTransitionKind::Hold,
        query_commitment: [103; 32],
        amount_commitment: [104; 32],
        consumed_commitment: ZERO,
        refund_commitment: ZERO,
        before_available_commitment: [94; 32],
        after_available_commitment: [105; 32],
        before_held_commitment: ZERO,
        after_held_commitment: [104; 32],
        before_outstanding_commitment: ZERO,
        after_outstanding_commitment: ZERO,
        before_sequence: 0,
        expires_at: 500,
        settlement_digest: ZERO,
        relation_proof_digest: [106; 32],
    };
    let second = CreditFacilityTransition {
        operation_id: [111; 32],
        hold_id: [112; 32],
        query_commitment: [113; 32],
        amount_commitment: [114; 32],
        after_available_commitment: [115; 32],
        after_held_commitment: [114; 32],
        relation_proof_digest: [116; 32],
        ..first.clone()
    };
    let first_bytes = authorized_transaction(
        &state,
        &authorizer,
        &signers,
        "defmivm.issueCreditTransition",
        "transition",
        transition_json(&first),
        first.statement().expect("statement"),
    )
    .expect("first transaction");
    let simultaneous_second = authorized_transaction(
        &state,
        &authorizer,
        &signers,
        "defmivm.issueCreditTransition",
        "transition",
        transition_json(&second),
        second.statement().expect("statement"),
    )
    .expect("second transaction");
    state
        .apply(&first_bytes, &authorizer, 100)
        .expect("first hold");
    let after_first = state.clone();
    assert!(state
        .apply(&simultaneous_second, &authorizer, 100)
        .unwrap_err()
        .contains("stale state root"));
    assert_eq!(state, after_first);

    // Even if an attacker obtains a new quorum signature over the current
    // root, the stale compare-and-swap sequence remains consensus-invalid.
    let resigned_second = authorized_transaction(
        &state,
        &authorizer,
        &signers,
        "defmivm.issueCreditTransition",
        "transition",
        transition_json(&second),
        second.statement().expect("statement"),
    )
    .expect("re-signed transaction");
    assert!(state
        .apply(&resigned_second, &authorizer, 100)
        .unwrap_err()
        .contains("stale facility state"));
    assert_eq!(state, after_first);
    assert_eq!(state.credit_holds.len(), 1);
    assert_eq!(state.credit_facilities[&id_key(&facility_id)].sequence, 1);
}

#[test]
fn credit_amendment_and_control_require_current_state_and_guarantor_authority() {
    let (authorizer, signers) = committee();
    let guarantor_key = SigningKey::from_bytes(&[121; 32]);
    let guarantor_id = [122; 32];
    let facility_id = [123; 32];
    let policy = [124; 32];
    let mut state = State::default();
    state.guarantors.insert(
        id_key(&guarantor_id),
        GuarantorRecord {
            kind: "ccp".into(),
            name: "test guarantor".into(),
            public_key: guarantor_key.verifying_key().to_bytes(),
            pq_public_key: zkfmi_crypto::traits::Signer::public_key(
                &zkfmi_crypto::test_support::entity_pq_signer(&guarantor_key.to_bytes()),
            ),
            risk_policy_digest: policy,
            active: true,
        },
    );
    state.credit_facilities.insert(
        id_key(&facility_id),
        CreditFacilityRecord {
            guarantor_id,
            beneficiary_commitment: [125; 32],
            rail_asset_id: [126; 32],
            cap_commitment: [127; 32],
            available_commitment: [127; 32],
            held_commitment: [128; 32],
            outstanding_commitment: [129; 32],
            overlimit_commitment: ZERO,
            collateral_commitment: [130; 32],
            risk_policy_digest: policy,
            valid_from: 1,
            valid_until: 1_000,
            status: "active".into(),
            sequence: 0,
        },
    );

    let mut over_limit = CreditFacilityAmendment {
        operation_id: [131; 32],
        facility_id,
        mode: CreditAmendmentMode::OverLimit,
        before_cap_commitment: [127; 32],
        after_cap_commitment: [132; 32],
        before_available_commitment: [127; 32],
        after_available_commitment: ZERO,
        before_held_commitment: [128; 32],
        before_outstanding_commitment: [129; 32],
        before_overlimit_commitment: ZERO,
        after_overlimit_commitment: [133; 32],
        before_collateral_commitment: [130; 32],
        after_collateral_commitment: [134; 32],
        before_risk_policy_digest: policy,
        after_risk_policy_digest: policy,
        before_valid_until: 1_000,
        after_valid_until: 2_000,
        before_sequence: 0,
        effective_at: 100,
        reason_digest: [135; 32],
        relation_proof_digest: [136; 32],
        guarantor_signature: Vec::new(),
    };
    over_limit.guarantor_signature = defmi::facility::sign_guarantor_message(
        &guarantor_key,
        &zkfmi_crypto::test_support::entity_pq_signer(&guarantor_key.to_bytes()),
        &over_limit
            .guarantor_message()
            .expect("over-limit guarantor message"),
    )
    .unwrap();
    let stale_over_limit = authorized_transaction(
        &state,
        &authorizer,
        &signers,
        "defmivm.issueCreditAmendment",
        "amendment",
        amendment_json(&over_limit),
        over_limit.statement().expect("over-limit statement"),
    )
    .expect("over-limit transaction");
    state
        .apply(&stale_over_limit, &authorizer, 100)
        .expect("over-limit amendment");
    let after_over_limit = state.clone();
    let record = &state.credit_facilities[&id_key(&facility_id)];
    assert_eq!(record.status, "frozen");
    assert_eq!(record.sequence, 1);
    assert_eq!(record.overlimit_commitment, [133; 32]);

    // A proposal signed for the same old state cannot be admitted twice.
    assert!(state
        .apply(&stale_over_limit, &authorizer, 100)
        .unwrap_err()
        .contains("already applied"));
    assert_eq!(state, after_over_limit);

    let mut activate_while_over_limit = CreditFacilityControl {
        operation_id: [137; 32],
        facility_id,
        action: CreditControlAction::Activate,
        before_sequence: 1,
        effective_at: 100,
        reason_digest: [138; 32],
        guarantor_signature: Vec::new(),
    };
    activate_while_over_limit.guarantor_signature = defmi::facility::sign_guarantor_message(
        &guarantor_key,
        &zkfmi_crypto::test_support::entity_pq_signer(&guarantor_key.to_bytes()),
        &activate_while_over_limit
            .guarantor_message()
            .expect("activation message"),
    )
    .unwrap();
    let activation = authorized_transaction(
        &state,
        &authorizer,
        &signers,
        "defmivm.issueCreditControl",
        "control",
        control_json(&activate_while_over_limit),
        activate_while_over_limit
            .statement()
            .expect("activation statement"),
    )
    .expect("activation transaction");
    assert!(state
        .apply(&activation, &authorizer, 100)
        .unwrap_err()
        .contains("must be rehabilitated"));
    assert_eq!(state, after_over_limit);

    let mut rehabilitate = CreditFacilityAmendment {
        operation_id: [139; 32],
        mode: CreditAmendmentMode::WithinLimit,
        before_cap_commitment: [132; 32],
        after_cap_commitment: [140; 32],
        before_available_commitment: ZERO,
        after_available_commitment: [141; 32],
        before_overlimit_commitment: [133; 32],
        after_overlimit_commitment: ZERO,
        before_collateral_commitment: [134; 32],
        after_collateral_commitment: [142; 32],
        before_valid_until: 2_000,
        after_valid_until: 2_500,
        before_sequence: 1,
        reason_digest: [143; 32],
        relation_proof_digest: [144; 32],
        guarantor_signature: Vec::new(),
        ..over_limit.clone()
    };
    rehabilitate.guarantor_signature = defmi::facility::sign_guarantor_message(
        &guarantor_key,
        &zkfmi_crypto::test_support::entity_pq_signer(&guarantor_key.to_bytes()),
        &rehabilitate
            .guarantor_message()
            .expect("rehabilitation message"),
    )
    .unwrap();
    apply(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueCreditAmendment",
        "amendment",
        amendment_json(&rehabilitate),
        rehabilitate.statement().expect("rehabilitation statement"),
        100,
    )
    .expect("rehabilitation amendment");
    assert_eq!(
        state.credit_facilities[&id_key(&facility_id)].status,
        "frozen"
    );
    assert_eq!(state.credit_facilities[&id_key(&facility_id)].sequence, 2);

    let mut activate = CreditFacilityControl {
        operation_id: [145; 32],
        before_sequence: 2,
        reason_digest: [146; 32],
        ..activate_while_over_limit
    };
    activate.guarantor_signature = defmi::facility::sign_guarantor_message(
        &guarantor_key,
        &zkfmi_crypto::test_support::entity_pq_signer(&guarantor_key.to_bytes()),
        &activate
            .guarantor_message()
            .expect("rehabilitated activation message"),
    )
    .unwrap();
    apply(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueCreditControl",
        "control",
        control_json(&activate),
        activate.statement().expect("activation statement"),
        100,
    )
    .expect("reactivate facility");
    let record = &state.credit_facilities[&id_key(&facility_id)];
    assert_eq!(record.status, "active");
    assert_eq!(record.sequence, 3);
    assert_eq!(record.overlimit_commitment, ZERO);
}

use super::*;

#[test]
fn csd_note_lifecycle_is_signed_account_free_and_replay_safe() {
    let (authorizer, signers) = committee();
    let issuer_key = SigningKey::from_bytes(&[41; 32]);
    let asset_id = [42; 32];
    let issuer_id = [43; 32];
    let mut state = State::default();
    state.assets.insert(
        id_key(&asset_id),
        AssetRecord {
            code: "JPY".into(),
            kind: "cash".into(),
            decimals: 0,
            terms_digest: [44; 32],
            active: true,
        },
    );

    let issuer = CsdIssuerDefinition {
        issuer_id,
        code: "QOMM-CSD".into(),
        jurisdiction: "JP".into(),
        operator_entity_commitment: [45; 32],
        public_key: issuer_key.verifying_key().to_bytes(),
        pq_public_key: zkfmi_crypto::traits::Signer::public_key(
            &zkfmi_crypto::test_support::entity_pq_signer(&issuer_key.to_bytes()),
        ),
        permitted_asset_ids: vec![asset_id],
        policy_digest: [46; 32],
        valid_from: 1,
        valid_until: 1_000,
    };
    apply(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueCSDIssuer",
        "issuer",
        csd_issuer_json(&issuer),
        issuer.statement().expect("issuer statement"),
        100,
    )
    .expect("register CSD issuer");
    assert_eq!(state.csd_issuers[&id_key(&issuer_id)].status, "active");
    let mut other_key_state = state.clone();
    other_key_state
        .csd_issuers
        .get_mut(&id_key(&issuer_id))
        .unwrap()
        .pq_public_key[1] ^= 1;
    assert_ne!(state.root(), other_key_state.root());
    let encoded_csd = serde_json::to_value(&state.csd_issuers[&id_key(&issuer_id)]).unwrap();
    let restored: CsdIssuerRecord = serde_json::from_value(encoded_csd.clone()).unwrap();
    assert_eq!(restored.definition(issuer_id), issuer);
    let mut legacy_csd = encoded_csd;
    legacy_csd.as_object_mut().unwrap().remove("pqPublicKey");
    assert!(serde_json::from_value::<CsdIssuerRecord>(legacy_csd).is_err());

    let first_output = synthetic_note(
        asset_id,
        1,
        (G * Scalar::from(50_u64)).compress().to_bytes(),
        ZERO,
    );
    let unsigned = NoteIssuance {
        operation_id: [47; 32],
        issuance_nonce: [48; 32],
        issuer_id,
        issued_at: 100,
        output: first_output.clone(),
        proof_digest: [49; 32],
        issuer_signature: Signature::from_bytes(&[0; 64]),
        issuer_pq_signature: vec![0; 3309],
    };
    let invalid_transaction = authorized_transaction(
        &state,
        &authorizer,
        &signers,
        "defmivm.issueNote",
        "issuance",
        note_issuance_json(&unsigned),
        unsigned.statement().expect("unsigned issuance statement"),
    )
    .expect("invalid-signature transaction");
    let before_invalid_signature = state.clone();
    assert!(state
        .apply(&invalid_transaction, &authorizer, 100)
        .unwrap_err()
        .contains("signature is invalid"));
    assert_eq!(state, before_invalid_signature);

    let first = unsigned
        .sign_issuer(
            &issuer_key,
            &zkfmi_crypto::test_support::entity_pq_signer(&issuer_key.to_bytes()),
        )
        .expect("sign first note");
    let mut bad_pq = first.clone();
    bad_pq.issuer_pq_signature[0] ^= 1;
    let before_bad_pq = state.clone();
    assert!(apply(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueNote",
        "issuance",
        note_issuance_json(&bad_pq),
        bad_pq.statement().unwrap(),
        100
    )
    .unwrap_err()
    .contains("PQ signature is invalid"));
    assert_eq!(state, before_bad_pq);
    apply(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueNote",
        "issuance",
        note_issuance_json(&first),
        first.statement().expect("first issuance statement"),
        100,
    )
    .expect("issue first note");

    let second_output = synthetic_note(
        asset_id,
        2,
        (G * Scalar::from(51_u64)).compress().to_bytes(),
        ZERO,
    );
    let second = NoteIssuance {
        operation_id: [52; 32],
        issuance_nonce: [53; 32],
        issuer_id,
        issued_at: 101,
        output: second_output.clone(),
        proof_digest: [54; 32],
        issuer_signature: Signature::from_bytes(&[0; 64]),
        issuer_pq_signature: vec![0; 3309],
    }
    .sign_issuer(
        &issuer_key,
        &zkfmi_crypto::test_support::entity_pq_signer(&issuer_key.to_bytes()),
    )
    .expect("sign second note");
    apply(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueNote",
        "issuance",
        note_issuance_json(&second),
        second.statement().expect("second issuance statement"),
        101,
    )
    .expect("issue second note");
    assert_eq!(
        state.accounts.len(),
        0,
        "note rail must not create accounts"
    );
    assert_eq!(state.notes.len(), 2);

    let suspend = CsdIssuerControl {
        operation_id: [55; 32],
        issuer_id,
        kind: CsdIssuerControlKind::Suspend,
        before_sequence: 0,
        reason_digest: [56; 32],
    };
    apply(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueCSDIssuerControl",
        "control",
        csd_control_json(&suspend),
        suspend.statement().expect("suspend statement"),
        102,
    )
    .expect("suspend issuer");

    let blocked = NoteIssuance {
        operation_id: [57; 32],
        issuance_nonce: [58; 32],
        issuer_id,
        issued_at: 102,
        output: synthetic_note(
            asset_id,
            3,
            (G * Scalar::from(59_u64)).compress().to_bytes(),
            ZERO,
        ),
        proof_digest: [60; 32],
        issuer_signature: Signature::from_bytes(&[0; 64]),
        issuer_pq_signature: vec![0; 3309],
    }
    .sign_issuer(
        &issuer_key,
        &zkfmi_crypto::test_support::entity_pq_signer(&issuer_key.to_bytes()),
    )
    .expect("sign blocked note");
    let blocked_transaction = authorized_transaction(
        &state,
        &authorizer,
        &signers,
        "defmivm.issueNote",
        "issuance",
        note_issuance_json(&blocked),
        blocked.statement().expect("blocked issuance statement"),
    )
    .expect("blocked issuance transaction");
    let suspended_state = state.clone();
    assert!(state
        .apply(&blocked_transaction, &authorizer, 102)
        .unwrap_err()
        .contains("not active"));
    assert_eq!(state, suspended_state);

    for control in [
        CsdIssuerControl {
            operation_id: [61; 32],
            issuer_id,
            kind: CsdIssuerControlKind::Activate,
            before_sequence: 1,
            reason_digest: [62; 32],
        },
        CsdIssuerControl {
            operation_id: [63; 32],
            issuer_id,
            kind: CsdIssuerControlKind::Revoke,
            before_sequence: 2,
            reason_digest: [64; 32],
        },
    ] {
        apply(
            &mut state,
            &authorizer,
            &signers,
            "defmivm.issueCSDIssuerControl",
            "control",
            csd_control_json(&control),
            control.statement().expect("control statement"),
            103,
        )
        .expect("apply CSD control");
    }
    assert_eq!(state.csd_issuers[&id_key(&issuer_id)].status, "revoked");

    let ring = vec![first_output.note_id, second_output.note_id];
    let settlement_output = synthetic_note(
        asset_id,
        4,
        (G * Scalar::from(65_u64)).compress().to_bytes(),
        ZERO,
    );
    let spend = NoteSpend {
        asset_id,
        ring_root: note_ring_root(asset_id, &ring).expect("ring root"),
        ring,
        serial_point: (G * Scalar::from(66_u64)).compress().to_bytes(),
        input_lock_id: ZERO,
        proof_digest: [67; 32],
        outputs: vec![settlement_output.clone()],
    };
    let order = NoteSettlementOrder {
        operation_id: [68; 32],
        nullifier: [69; 32],
        deadline: 300,
        payment_instruction_digest: [70; 32],
        market_statement_digest: [71; 32],
        dvp_proof_digest: [72; 32],
        spends: vec![spend.clone()],
        consolidated_output: None,
    };
    apply(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueNoteSettlement",
        "order",
        note_order_json(&order),
        order.statement().expect("note settlement statement"),
        120,
    )
    .expect("settle notes after issuer revocation");
    assert!(state
        .notes
        .contains_key(&id_key(&settlement_output.note_id)));
    assert!(state
        .note_serials
        .contains_key(&id_key(&spend.serial_point)));

    let intermediate_first = synthetic_note(
        asset_id,
        6,
        (G * Scalar::from(11_u64)).compress().to_bytes(),
        ZERO,
    );
    let intermediate_second = synthetic_note(
        asset_id,
        7,
        (G * Scalar::from(29_u64)).compress().to_bytes(),
        ZERO,
    );
    let consolidated_output = synthetic_note(
        asset_id,
        8,
        (G * Scalar::from(40_u64)).compress().to_bytes(),
        ZERO,
    );
    let consolidation_spends = vec![
        NoteSpend {
            asset_id,
            ring: vec![first_output.note_id, second_output.note_id],
            ring_root: note_ring_root(asset_id, &[first_output.note_id, second_output.note_id])
                .expect("first consolidation ring root"),
            serial_point: (G * Scalar::from(80_u64)).compress().to_bytes(),
            input_lock_id: ZERO,
            proof_digest: [81; 32],
            outputs: vec![intermediate_first.clone()],
        },
        NoteSpend {
            asset_id,
            ring: vec![first_output.note_id, second_output.note_id],
            ring_root: note_ring_root(asset_id, &[first_output.note_id, second_output.note_id])
                .expect("second consolidation ring root"),
            serial_point: (G * Scalar::from(82_u64)).compress().to_bytes(),
            input_lock_id: ZERO,
            proof_digest: [83; 32],
            outputs: vec![intermediate_second.clone()],
        },
    ];
    let consolidation = NoteSettlementOrder {
        operation_id: [84; 32],
        nullifier: [85; 32],
        deadline: 300,
        payment_instruction_digest: [86; 32],
        market_statement_digest: [87; 32],
        dvp_proof_digest: [88; 32],
        spends: consolidation_spends.clone(),
        consolidated_output: Some(consolidated_output.clone()),
    };
    apply(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueNoteSettlement",
        "order",
        note_order_json(&consolidation),
        consolidation
            .statement()
            .expect("note-consolidation statement"),
        121,
    )
    .expect("atomically consolidate anonymous notes");
    assert!(!state
        .notes
        .contains_key(&id_key(&intermediate_first.note_id)));
    assert!(!state
        .notes
        .contains_key(&id_key(&intermediate_second.note_id)));
    assert!(state
        .notes
        .contains_key(&id_key(&consolidated_output.note_id)));
    for consolidation_spend in &consolidation_spends {
        assert!(state
            .note_serials
            .contains_key(&id_key(&consolidation_spend.serial_point)));
    }

    let replay_output = synthetic_note(
        asset_id,
        5,
        (G * Scalar::from(73_u64)).compress().to_bytes(),
        ZERO,
    );
    let replay_order = NoteSettlementOrder {
        operation_id: [74; 32],
        nullifier: [75; 32],
        spends: vec![NoteSpend {
            outputs: vec![replay_output],
            ..spend
        }],
        ..order
    };
    let replay_transaction = authorized_transaction(
        &state,
        &authorizer,
        &signers,
        "defmivm.issueNoteSettlement",
        "order",
        note_order_json(&replay_order),
        replay_order.statement().expect("serial replay statement"),
    )
    .expect("serial replay transaction");
    let before_replay = state.clone();
    assert!(state
        .apply(&replay_transaction, &authorizer, 122)
        .unwrap_err()
        .contains("serial was already settled"));
    assert_eq!(state, before_replay);

    let hold_id = [76; 32];
    state.credit_holds.insert(
        id_key(&hold_id),
        CreditHoldRecord {
            facility_id: [77; 32],
            query_commitment: [78; 32],
            amount_commitment: [79; 32],
            expires_at: 400,
            status: "consumed".into(),
            settlement_digest: [80; 32],
            created_sequence: 1,
            updated_sequence: 2,
        },
    );
    let envelope = OpeningEnvelope::new(
        [81; 32],
        1,
        G * Scalar::from(82_u64),
        vec![EncryptedOpeningShare {
            party: 1,
            recipient_public: zkfmi_crypto::test_support::opening_recipient_public(),
            sealed: zkfmi_crypto::test_support::threshold_opening_envelope(),
            blinding_adjustment: Scalar::from(85_u64),
        }],
    )
    .expect("opening envelope");
    let claim_value = (G * Scalar::from(86_u64)).compress().to_bytes();
    let mut claim = NoteClaim {
        claim_id: ZERO,
        asset_id,
        value_commitment: claim_value,
        recipient_commitment: [87; 32],
        authorization: defmi::note_chain::ClaimAuthorizationCommitment {
            key_record_commitment: [89; 32],
            key_fingerprint: [90; 32],
        },
        source_hold_id: hold_id,
        kind: NoteClaimKind::Delivery,
        opening_envelope: envelope.clone(),
    };
    claim.claim_id = claim.derived_id().expect("claim identifier");
    claim.validate().expect("valid claim");
    state.note_claims.insert(
        id_key(&claim.claim_id),
        crate::state::NoteClaimRecord {
            asset_id,
            value_commitment: claim_value,
            recipient_commitment: claim.recipient_commitment,
            authorization: claim.authorization,
            source_hold_id: hold_id,
            kind: "delivery".into(),
            opening_envelope: crate::state::OpeningEnvelopeRecord::from_domain(&envelope)
                .expect("opening record"),
            status: "active".into(),
            settlement_digest: [88; 32],
            materialization: ZERO,
        },
    );
    let materialized_output = synthetic_note(asset_id, 6, claim_value, ZERO);
    let materialization = NoteClaimMaterialization {
        operation_id: [89; 32],
        claim_id: claim.claim_id,
        output: materialized_output.clone(),
        ownership_proof_digest: [90; 32],
    };
    apply(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueNoteClaimMaterialization",
        "materialization",
        note_materialization_json(&materialization),
        materialization
            .statement()
            .expect("materialization statement"),
        130,
    )
    .expect("materialize final entitlement");
    assert_eq!(
        state.note_claims[&id_key(&claim.claim_id)].status,
        "materialized"
    );
    assert!(state
        .notes
        .contains_key(&id_key(&materialized_output.note_id)));
    assert_eq!(
        state.accounts.len(),
        0,
        "materialization stays account-free"
    );
}

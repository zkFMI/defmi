
use super::*;

#[test]
fn storage_keys_are_binary_and_prefix_stable() {
    let id = Id([7; 32]);
    assert_eq!(&block_key(id)[..PREFIX_BLOCK.len()], PREFIX_BLOCK);
    assert_eq!(&height_key(42)[PREFIX_HEIGHT.len()..], &42u64.to_be_bytes());
    assert_ne!(block_key(id), state_key(id));
}

#[test]
fn a_transaction_in_the_canonical_state_is_accepted_without_a_local_receipt() {
    let id = Id([3; 32]);
    let other = Id([4; 32]);
    let mut state = State::default();
    let pending = BTreeSet::from([other]);
    let processing = BTreeMap::new();
    let mut rejected = RejectionLog::new(4);
    // A node that state-synced or was restored past the block holds the
    // state that applied the transaction and no receipt for it. A resend
    // it then refuses as already applied must not turn the answer around.
    rejected.record(id, "already applied".into());
    let status = |state: &State, id: &Id| {
        status_without_receipt(state, &pending, &processing, &rejected, id)
    };
    assert_eq!(status(&state, &id), ("rejected", Some("already applied")));
    state.applied_transactions.insert(id.0);
    assert_eq!(status(&state, &id), ("accepted", None));
    assert_eq!(status(&state, &other), ("pending", None));
    assert_eq!(status(&state, &Id([5; 32])), ("unknown", None));
}

#[test]
fn json_rpc_parse_errors_have_the_standard_code() {
    let (_, body) = rpc_error(Value::Null, -32700, "bad".into());
    let value: Value = serde_json::from_slice(&body).expect("JSON");
    assert_eq!(value["error"]["code"], -32700);
}

#[test]
fn textual_ids_accept_cb58_and_hex() {
    let id = Id([9; 32]);
    assert_eq!(parse_text_id(&id.to_string(), "id").expect("CB58"), id);
    assert_eq!(parse_text_id(&hex::encode(id.0), "id").expect("hex"), id);
}

#[test]
fn optimistic_execution_snapshot_preserves_the_registered_parent_and_expiry() {
    use zkpi_committee::optimistic::{ExecutionContext, OptimisticPolicy, RegisteredExecution};
    let mut state = State::default();
    let policy = OptimisticPolicy {
        network: [1; 32],
        application: [2; 32],
        verifier: [3; 32],
        proposer: [4; 32],
        bond_asset: [5; 32],
        proposer_bond: 10,
        challenger_bond: 3,
        challenge_window_seconds: 100,
        response_window_seconds: 10,
    };
    let policy_id = state.optimistic.enroll_policy(policy.clone()).unwrap();
    let registered = RegisteredExecution {
        policy: policy_id,
        context: ExecutionContext {
            network: policy.network,
            application: policy.application,
            verifier: policy.verifier,
            job: [6; 32],
            input_root: [7; 32],
            before_state: state.root(),
        },
        valid_until: 12345,
    };
    let query = |state: &State, app| {
        canonical_state_snapshot(
            state,
            "defmivm.optimisticExecution",
            &json!({"network":hex::encode(policy.network), "application":hex::encode(app),
                    "job":hex::encode(registered.context.job)}),
            20,
            111,
            Id([8; 32]),
        )
        .ok()
        .expect("canonical execution snapshot")
    };
    assert!(query(&state, policy.application)["execution"].is_null());
    state
        .optimistic
        .register_execution(registered.clone())
        .unwrap();
    let restored = State::decode(&state.encode().unwrap()).unwrap();
    let answer = query(&restored, policy.application);
    assert_eq!(
        answer["execution"],
        serde_json::to_value(&registered).unwrap()
    );
    assert_eq!(answer["acceptedHeight"], 20);
    assert_eq!(answer["stateRoot"], hex::encode(restored.root()));
    assert!(query(&restored, [9; 32])["execution"].is_null());
}

#[test]
fn settlement_verifier_snapshot_returns_the_canonical_restart_anchor() {
    use defmi::settlement_verifier::SettlementVerifierConfig;
    use rand_core::OsRng;
    use sha2::Digest;
    use zkpi::deal_quorum;

    let (_, public) = deal_quorum(7, 3, &mut OsRng).expect("FROST group");
    let config = SettlementVerifierConfig {
        venue_id: [41; 32],
        defmi_id: [42; 32],
        epoch: 43,
        quote_registry_digest: [44; 32],
        quote_eligibility_bits: 46,
        quote_span_bits: 48,
        amount_bits: 16,
        price_bits: 32,
        max_horizon: 3_600,
        frost_public_package: public.serialize().expect("public package"),
        pq_committee: zkfmi_crypto::test_support::committee(
            sha2::Sha256::digest(public.serialize().unwrap()).into(),
        ),
        valid_from: 1,
        valid_until: 4_102_444_800,
    };
    let statement = config.statement().expect("verifier statement");
    let mut state = State::default();
    state.settlement_verifiers.insert(
        id_key(&config.key()),
        crate::state::SettlementVerifierRecord {
            venue_id: config.venue_id,
            defmi_id: config.defmi_id,
            epoch: config.epoch,
            quote_registry_digest: config.quote_registry_digest,
            quote_eligibility_bits: config.quote_eligibility_bits,
            quote_span_bits: config.quote_span_bits,
            amount_bits: config.amount_bits,
            price_bits: config.price_bits,
            max_horizon: config.max_horizon,
            frost_public_package: config.frost_public_package.clone(),
            pq_committee: config.pq_committee.clone(),
            valid_from: config.valid_from,
            valid_until: config.valid_until,
            statement,
        },
    );

    let snapshot = canonical_state_snapshot(
        &state,
        "defmivm.settlementVerifier",
        &json!({"venueID": hex::encode(config.venue_id), "epoch": config.epoch}),
        9,
        10,
        Id([45; 32]),
    )
    .unwrap_or_else(|_| panic!("settlement verifier snapshot failed"));
    assert_eq!(snapshot["stateRoot"], hex::encode(state.root()));
    assert_eq!(snapshot["statement"], hex::encode(statement));
    assert_eq!(snapshot["quoteRegistryDigest"], hex::encode([44; 32]));
    assert_eq!(snapshot["epoch"], 43);
}

#[test]
fn admission_cursor_returns_the_next_canonical_venue_epoch_sequence() {
    use crate::state::{admission_entry_key, AdmissionBatchRecord, AdmissionEntryRecord};

    let venue_id = [46; 32];
    let epoch = 47;
    let batch_id = [48; 32];
    let mut state = State::default();
    state.admission_batches.insert(
        id_key(&batch_id),
        AdmissionBatchRecord {
            venue_id,
            epoch,
            slot: 99,
            batch_digest: [49; 32],
            order_digest: [50; 32],
            population: 1,
            consumed: 0,
            expires_at: 4_102_444_800,
            statement: [51; 32],
        },
    );
    state.admission_entries.insert(
        admission_entry_key(&batch_id, 7),
        AdmissionEntryRecord {
            batch_id,
            sequence: 7,
            admission_digest: [52; 32],
            consumed_by: [0; 32],
        },
    );

    let snapshot = canonical_state_snapshot(
        &state,
        "defmivm.admissionCursor",
        &json!({"venueID": hex::encode(venue_id), "epoch": epoch}),
        9,
        10,
        Id([53; 32]),
    )
    .unwrap_or_else(|_| panic!("admission cursor snapshot failed"));
    assert_eq!(snapshot["stateRoot"], hex::encode(state.root()));
    assert_eq!(snapshot["venueID"], hex::encode(venue_id));
    assert_eq!(snapshot["epoch"], epoch);
    assert_eq!(snapshot["lastSequence"], 7);
    assert_eq!(snapshot["nextSequence"], 8);
}

#[test]
fn note_claim_pages_filter_by_source_or_recipient_and_advance_the_cursor() {
    use crate::state::{EncryptedOpeningShareRecord, NoteClaimRecord, OpeningEnvelopeRecord};
    use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT as G;
    use curve25519_dalek::scalar::Scalar;

    let source_a = [61; 32];
    let source_b = [62; 32];
    let recipient_a = (G * Scalar::from(71_u64)).compress().to_bytes();
    let recipient_b = (G * Scalar::from(72_u64)).compress().to_bytes();
    let opening = |recipient_view| OpeningEnvelopeRecord {
        context: [63; 32],
        threshold: 1,
        recipient_view,
        shares: vec![EncryptedOpeningShareRecord {
            party: 1,
            recipient_public: zkfmi_crypto::test_support::opening_recipient_public(),
            sealed: zkfmi_crypto::test_support::threshold_opening_envelope(),
            blinding_adjustment: Scalar::from(75_u64).to_bytes(),
        }],
    };
    let record = |source_hold_id, recipient_view, authorization_tag| NoteClaimRecord {
        asset_id: [64; 32],
        value_commitment: (G * Scalar::from(76_u64)).compress().to_bytes(),
        recipient_commitment: [65; 32],
        authorization: defmi::note_chain::ClaimAuthorizationCommitment {
            key_record_commitment: [authorization_tag; 32],
            key_fingerprint: [authorization_tag + 10; 32],
        },
        source_hold_id,
        kind: "refund".into(),
        opening_envelope: opening(recipient_view),
        status: "active".into(),
        settlement_digest: [66; 32],
        materialization: [0; 32],
    };
    let mut state = State::default();
    state
        .note_claims
        .insert(id_key(&[1; 32]), record(source_a, recipient_a, 67));
    state
        .note_claims
        .insert(id_key(&[2; 32]), record(source_a, recipient_b, 68));
    state
        .note_claims
        .insert(id_key(&[3; 32]), record(source_b, recipient_a, 69));

    let first = canonical_state_snapshot(
        &state,
        "defmivm.listNoteClaims",
        &json!({
            "sourceHoldID": hex::encode(source_a),
            "after": "",
            "limit": 1,
        }),
        4,
        5,
        Id([67; 32]),
    )
    .unwrap_or_else(|_| panic!("first source page failed"));
    assert_eq!(first["claims"].as_array().unwrap().len(), 1);
    assert_eq!(first["next"], hex::encode([1; 32]));
    let second = canonical_state_snapshot(
        &state,
        "defmivm.listNoteClaims",
        &json!({
            "sourceHoldID": hex::encode(source_a),
            "after": first["next"],
            "limit": 2,
        }),
        4,
        5,
        Id([67; 32]),
    )
    .unwrap_or_else(|_| panic!("second source page failed"));
    assert_eq!(second["claims"].as_array().unwrap().len(), 1);
    assert_eq!(second["claims"][0]["claimID"], hex::encode([2; 32]));

    let recipient = canonical_state_snapshot(
        &state,
        "defmivm.listNoteClaims",
        &json!({
            "recipientView": hex::encode(recipient_a),
            "after": "",
            "limit": 8,
        }),
        4,
        5,
        Id([67; 32]),
    )
    .unwrap_or_else(|_| panic!("recipient page failed"));
    assert_eq!(recipient["claims"].as_array().unwrap().len(), 2);
    assert!(canonical_state_snapshot(
        &state,
        "defmivm.listNoteClaims",
        &json!({
            "sourceHoldID": hex::encode(source_a),
            "recipientView": hex::encode(recipient_a),
        }),
        4,
        5,
        Id([67; 32]),
    )
    .is_err());
}

#[test]
fn participant_snapshots_expose_capabilities_but_not_canonical_balances() {
    use std::collections::BTreeSet;

    use defmi::participant::{
        ParticipantKeys, ParticipantRecord, ParticipantRole, ParticipantStatus, PurposeKey,
        RegisterParticipant, RegistryConfiguration,
    };
    use ed25519_dalek::SigningKey;

    let key = |value: u8| PurposeKey {
        pq_public_key: zkfmi_crypto::traits::Signer::public_key(
            &zkfmi_crypto::test_support::entity_pq_signer(&[value; 32]),
        ),
        public_key: SigningKey::from_bytes(&[value; 32])
            .verifying_key()
            .to_bytes(),
        epoch: 1,
    };
    let participant_id = [20; 32];
    let mut state = State::default();
    state
        .participant_registry
        .configure(RegistryConfiguration {
            operation_id: [1; 32],
            domain_id: [2; 32],
            template_digest: [3; 32],
            schema_digest: [4; 32],
            template_version: 1,
        })
        .expect("configuration");
    state
        .participant_registry
        .register_participant(
            RegisterParticipant {
                operation_id: [5; 32],
                participant: ParticipantRecord {
                    participant_id,
                    legal_entity_credential_commitment: [6; 32],
                    credential_issuer_id: [7; 32],
                    credential_scheme_digest: [8; 32],
                    jurisdiction: "JP".into(),
                    roles: [ParticipantRole::BrokerDealer, ParticipantRole::Maker]
                        .into_iter()
                        .collect::<BTreeSet<_>>(),
                    keys: ParticipantKeys {
                        admin: key(10),
                        settlement: key(11),
                        quote: key(12),
                        mpc_input: key(13),
                        emergency: key(14),
                    },
                    policy_digest: [9; 32],
                    valid_from: 10,
                    valid_until: 100,
                    sequence: 0,
                    status: ParticipantStatus::Active,
                },
            },
            20,
        )
        .expect("participant");

    let summary = canonical_state_snapshot(
        &state,
        "defmivm.participantRegistry",
        &json!({}),
        3,
        20,
        Id([15; 32]),
    )
    .unwrap_or_else(|_| panic!("participant registry summary failed"));
    assert_eq!(summary["participantCount"], 1);
    assert_eq!(summary["status"]["active"], 1);

    let detail = canonical_state_snapshot(
        &state,
        "defmivm.participant",
        &json!({"participantID": hex::encode(participant_id)}),
        3,
        20,
        Id([15; 32]),
    )
    .unwrap_or_else(|_| panic!("participant detail failed"));
    assert_eq!(detail["status"], "active");
    assert_eq!(detail["keys"]["settlement"]["epoch"], 1);
    assert!(detail.get("balance").is_none());
    assert!(detail.get("accountNumber").is_none());
}

#[test]
fn cross_domain_ops_status_reports_committees_peer_finality_and_pending_escrows() {
    let mut state = State::default();
    let local = defmi::cross_domain::Domain {
        network_id: 43113,
        chain_id: [1; 32],
        defmi_id: [2; 32],
    };
    let remote = defmi::cross_domain::Domain {
        network_id: 43114,
        chain_id: [3; 32],
        defmi_id: [4; 32],
    };
    state.cross_domain_local_domain = Some(local.clone());
    state.cross_domain.peer_finality_required = true;
    let member_signer =
        zkfmi_crypto::hybrid::signature::HybridSigner::generate().expect("member key");
    let member_record = zkfmi_crypto::key::KeyRecord {
        participant_id: zkfmi_crypto::key::ParticipantId::new("validator-1").unwrap(),
        key_id: zkfmi_crypto::key::KeyId::new("validator-1-k1").unwrap(),
        suite: zkfmi_crypto::suite::Suite::new(zkfmi_crypto::suite::SuiteId::Ed25519MlDsa65),
        key_version: 1,
        purpose: zkfmi_crypto::key::KeyPurpose::Attestation,
        public_key: zkfmi_crypto::traits::Signer::public_key(&member_signer),
        not_before: 1,
        not_after: 10_000,
        revoked_at: None,
        rotation_proof: None,
        dekyx_binding: None,
    };
    let committee = defmi::cross_domain::Committee {
        domain: remote.clone(),
        epoch: 2,
        quorum_weight: 1,
        members: vec![defmi::cross_domain::CommitteeMember {
            member_id: [8; 32],
            key: member_record,
            weight: 1,
        }],
    };
    committee.validate().expect("valid committee");
    state.cross_domain_committees.insert(
        crate::state::cross_domain_committee_key(&remote.id(), committee.epoch),
        committee,
    );
    let leg = defmi::cross_domain::PrepareLeg {
        local_leg_id: [9; 32],
        local_domain: local,
        remote_domain: remote.clone(),
        expected_remote_prepare_binding: [10; 32],
        expected_remote_claim_binding: [11; 32],
        owner_commitment: [12; 32],
        escrow_commitment: [13; 32],
        destination_commitment: [14; 32],
        asset_commitment: [15; 32],
        amount_commitment: [16; 32],
        local_instruction_digest: [17; 32],
        local_relation_proof_digest: [18; 32],
        reserve_transfer_digest: [19; 32],
        claim_transfer_digest: [20; 32],
        refund_transfer_digest: [21; 32],
        arm_deadline: 100,
        claim_deadline: 150,
        refund_after: 200,
        release_condition: [22; 32],
    };
    leg.validate().expect("valid prepare leg");
    state.cross_domain.legs.insert(
        leg.local_leg_id,
        defmi::cross_domain::LegRecord {
            prepare: leg,
            status: defmi::cross_domain::LegStatus::Armed,
            prepared_at: 50,
            armed_at: Some(80),
            claimed_at: None,
            refunded_at: None,
            peer_finality: Some(defmi::cross_domain::PeerFinality::Armed([34; 32])),
            remote_prepare_receipt: Some([33; 32]),
            remote_claim_receipt: None,
        },
    );
    state.cross_domain.consumed_receipts.insert([33; 32]);
    state.cross_domain.consumed_receipts.insert([34; 32]);

    let ops = canonical_state_snapshot(
        &state,
        "defmivm.crossDomainOpsStatus",
        &json!({}),
        42,
        210,
        Id([77; 32]),
    )
    .unwrap_or_else(|_| panic!("crossDomainOpsStatus failed"));

    assert_eq!(ops["acceptedHeight"], 42);
    assert_eq!(ops["acceptedAt"], 210);
    assert_eq!(ops["peerFinalityRequired"], true);
    assert_eq!(ops["committees"].as_array().unwrap().len(), 1);
    assert_eq!(ops["committees"][0]["epoch"], 2);
    assert_eq!(ops["committees"][0]["memberCount"], 1);
    assert_eq!(ops["status"]["armed"], 1);
    let pending = ops["pendingEscrows"].as_array().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0]["status"], "armed");
    assert_eq!(pending[0]["armDeadlinePassed"], true);
    assert_eq!(pending[0]["claimDeadlinePassed"], true);
    assert!(pending[0]["peerFinality"].get("armed").is_some());
    // Armed legs with PeerFinality::Armed must NOT be marked refundableByTime even past refund_after!
    assert_eq!(pending[0]["refundableByTime"], false);
    assert_eq!(pending[0]["remotePrepareReceipt"], hex::encode([33; 32]));
}

use super::*;

#[test]
fn fresh_state_rejects_a_governance_authority_from_another_crypto_policy() {
    use defmi::{facility::QuorumAuthorizer, governance::public_development_keys_for_policy};
    use zkfmi_crypto::{mode::PqcMode, suite::Version};

    let policy = DeploymentCryptoPolicy {
        version: Version::V1,
        deployment_id: "fresh-policy-state-test".into(),
        mode: PqcMode::On,
    };
    let keys = public_development_keys_for_policy(&policy).expect("policy fixtures");
    let authority = QuorumAuthorizer::new_for_deployment(
        keys.iter()
            .map(|(node, signer)| (node.clone(), signer.verifying_key()))
            .collect(),
        3,
        1,
        "state-policy-test",
        policy.clone(),
    )
    .expect("policy authority");
    let mut state = State {
        deployment_crypto_policy: Some(policy),
        ..State::default()
    };
    let before = state.clone();

    let legacy_authority = QuorumAuthorizer::read_only();
    assert_eq!(
        state.apply(&[], &legacy_authority, 1).unwrap_err(),
        "state deployment crypto policy differs from governance authority"
    );
    assert_eq!(state, before);

    // The matching policy passes the policy gate and reaches transaction decoding.
    assert_ne!(
        state.apply(&[], &authority, 1).unwrap_err(),
        "state deployment crypto policy differs from governance authority"
    );
    assert_eq!(state, before);
}

#[cfg(not(feature = "research-cocode"))]
#[test]
fn default_build_rejects_research_transactions_without_changing_state() {
    let state = State::default();
    let before_root = state.root();
    assert!(TransactionEnvelope::new(
        "defmivm.issueResearchCoCodeProofBegin",
        serde_json::json!({}),
    )
    .expect_err("research method must be absent from the default envelope allowlist")
    .contains("not an allowed DeFMI issue method"));
    assert_eq!(state, State::default());
    assert_eq!(state.root(), before_root);
}

#[cfg(not(feature = "pqc-notes"))]
#[test]
fn opt_out_build_rejects_pqc_note_transactions() {
    for method in [
        "defmivm.issuePqcNoteBegin",
        "defmivm.issuePqcNoteProofChunk",
        "defmivm.issuePqcNoteCommit",
        "defmivm.issuePqcNoteAbort",
        "defmivm.rolloverPqcNoteEpoch",
        "defmivm.issueResearchPqcNoteBegin",
        "defmivm.issueResearchPqcNoteProofChunk",
        "defmivm.issueResearchPqcNoteCommit",
        "defmivm.issueResearchPqcNoteAbort",
    ] {
        assert!(TransactionEnvelope::new(method, serde_json::json!({}))
            .expect_err("PQC note methods must be absent when pqc-notes feature is disabled")
            .contains("not an allowed DeFMI issue method"));
    }
}

#[cfg(feature = "pqc-notes")]
#[test]
fn default_build_enables_pqc_note_methods_but_rejects_non_empty_state_under_pqc_off() {
    use zkfmi_crypto::{
        mode::{DeploymentCryptoPolicy, PqcMode},
        suite::Version,
    };

    for method in [
        "defmivm.issuePqcNoteBegin",
        "defmivm.issuePqcNoteProofChunk",
        "defmivm.issuePqcNoteCommit",
        "defmivm.issuePqcNoteAbort",
        "defmivm.rolloverPqcNoteEpoch",
    ] {
        TransactionEnvelope::new(method, serde_json::json!({}))
            .expect("PQC note production method must be enabled in default build");
    }

    let empty = State::default();
    empty
        .research_pqc_notes
        .validate(None)
        .expect("empty PQC note state is allowed on legacy deployments");
    let off = DeploymentCryptoPolicy {
        version: Version::V1,
        deployment_id: "pqc-off-policy-check".into(),
        mode: PqcMode::Off,
    };
    empty
        .research_pqc_notes
        .validate(Some(&off))
        .expect("empty PQC note state is allowed on PQC-off deployments");

    let non_empty: crate::research_pqc_notes::ResearchPqcNotesState =
        serde_json::from_str(r#"{"sequence":1}"#).expect("decode non-empty PQC notes state");
    assert!(non_empty
        .validate(None)
        .expect_err("non-empty PQC note state must be rejected on legacy deployments")
        .contains("PQC-on"));
    assert!(non_empty
        .validate(Some(&off))
        .expect_err("non-empty PQC note state must be rejected on PQC-off deployments")
        .contains("PQC-on"));
}

#[test]
fn empty_root_matches_the_cross_runtime_contract() {
    assert_eq!(
        hex::encode(State::default().root()),
        "521319db58f6bfced1198c186828bda021dcf35141f804d19a0b792ed4028f60"
    );
}

#[test]
fn state_encoding_is_canonical_and_rejects_bad_keys() {
    let mut state = State::default();
    state.accounts.insert(
        "00".repeat(32),
        AccountRecord {
            asset_id: [1; 32],
            commitment: [2; 32],
            sequence: 3,
        },
    );
    let encoded = state.encode().expect("encode");
    assert_eq!(State::decode(&encoded).expect("decode"), state);
    state.accounts.insert(
        "NOT-AN-ID".into(),
        AccountRecord {
            asset_id: [1; 32],
            commitment: [2; 32],
            sequence: 3,
        },
    );
    assert!(state.encode().is_err());
}

#[test]
fn legacy_note_state_cannot_silently_restart_under_new_nullifier_rules() {
    let state = State::default();
    let encoded = state.encode().unwrap();
    let mut value: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(value["noteProofVersion"], "triptych_v2");
    value.as_object_mut().unwrap().remove("noteProofVersion");
    assert!(State::decode(&serde_json::to_vec(&value).unwrap()).is_err());
    value["noteProofVersion"] = serde_json::json!("legacy_v1");
    assert!(State::decode(&serde_json::to_vec(&value).unwrap()).is_err());
    assert_eq!(State::decode(&encoded).unwrap(), state);
}

#[test]
fn state_root_commits_boj_and_participant_registry_books() {
    use defmi::central_bank_liquidity::{BojParticipant, ParticipantStatus, RegisterParticipant};
    use defmi::participant::RegistryConfiguration;

    let empty = State::default().root();

    let mut boj = State::default();
    boj.boj_liquidity
        .register_participant(
            RegisterParticipant {
                operation_id: [1; 32],
                participant: BojParticipant {
                    legal_entity_id: [2; 32],
                    funds_account_id: [3; 32],
                    jgb_account_id: [4; 32],
                    current_account_balance_yen: 100,
                    other_secured_exposure_yen: 0,
                    intraday_overdraft_yen: 0,
                    business_day: 1,
                    repayment_deadline: 100,
                    business_day_closed: false,
                    sequence: 0,
                    status: ParticipantStatus::Active,
                },
            },
            10,
        )
        .expect("BOJ participant");
    assert_ne!(boj.root(), empty);

    let mut participant = State::default();
    participant
        .participant_registry
        .configure(RegistryConfiguration {
            operation_id: [5; 32],
            domain_id: [6; 32],
            template_digest: [7; 32],
            schema_digest: [8; 32],
            template_version: 1,
        })
        .expect("participant registry");
    assert_ne!(participant.root(), empty);
    assert_ne!(participant.root(), boj.root());
    assert_eq!(
        State::decode(&participant.encode().expect("encode"))
            .expect("decode")
            .root(),
        participant.root()
    );
}

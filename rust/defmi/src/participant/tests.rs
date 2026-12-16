
use ed25519_dalek::SigningKey;

use super::*;

fn id(value: u8) -> [u8; 32] {
    [value; 32]
}

fn signing_key(value: u8) -> SigningKey {
    SigningKey::from_bytes(&id(value))
}

fn key(value: u8) -> PurposeKey {
    PurposeKey {
        public_key: signing_key(value).verifying_key().to_bytes(),
        pq_public_key: zkfmi_crypto::traits::Signer::public_key(
            &zkfmi_crypto::test_support::entity_pq_signer(&signing_key(value).to_bytes()),
        ),
        epoch: 1,
    }
}

fn participant(participant_id: u8, key_base: u8, roles: &[ParticipantRole]) -> ParticipantRecord {
    ParticipantRecord {
        participant_id: id(participant_id),
        legal_entity_credential_commitment: id(participant_id + 1),
        credential_issuer_id: id(240),
        credential_scheme_digest: id(241),
        jurisdiction: "JP".into(),
        roles: roles.iter().copied().collect(),
        keys: ParticipantKeys {
            admin: key(key_base),
            settlement: key(key_base + 1),
            quote: key(key_base + 2),
            mpc_input: key(key_base + 3),
            emergency: key(key_base + 4),
        },
        policy_digest: id(participant_id + 2),
        valid_from: 10,
        valid_until: 1_000,
        sequence: 0,
        status: ParticipantStatus::Active,
    }
}

fn approval(
    registry: &ParticipantRegistry,
    participant_id: u8,
    purpose: KeyPurpose,
    statement: [u8; 32],
    signer: &SigningKey,
) -> EntityApproval {
    let participant = registry.participant(&id(participant_id)).unwrap();
    let epoch = participant.keys.key(purpose).epoch;
    let domain = registry.configuration.as_ref().unwrap().domain_id;
    EntityApproval::sign(
        id(participant_id),
        &domain,
        purpose,
        epoch,
        statement,
        signer,
        &zkfmi_crypto::test_support::entity_pq_signer(&signer.to_bytes()),
    )
    .unwrap()
}

fn configured() -> ParticipantRegistry {
    let mut registry = ParticipantRegistry::default();
    registry
        .configure(RegistryConfiguration {
            operation_id: id(1),
            domain_id: id(2),
            template_digest: id(3),
            schema_digest: id(4),
            template_version: 1,
        })
        .unwrap();
    registry
}

fn register(
    registry: &mut ParticipantRegistry,
    operation: u8,
    participant_id: u8,
    key_base: u8,
    roles: &[ParticipantRole],
) {
    registry
        .register_participant(
            RegisterParticipant {
                operation_id: id(operation),
                participant: participant(participant_id, key_base, roles),
            },
            20,
        )
        .unwrap();
}

#[test]
fn seven_independent_operators_can_serve_a_bound_automatic_mandate() {
    let mut registry = configured();
    register(
        &mut registry,
        10,
        20,
        30,
        &[ParticipantRole::Maker, ParticipantRole::BrokerDealer],
    );
    for offset in 0..7u8 {
        register(
            &mut registry,
            50 + offset,
            80 + offset,
            100 + offset * 5,
            &[ParticipantRole::MpcOperator],
        );
    }
    let service = MpcService {
        operation_id: id(60),
        service_id: id(61),
        kind: MpcServiceKind::QommMatching,
        program_digest: id(62),
        schema_digest: id(63),
        committee_epoch: 1,
        threshold: 4,
        members: (0..7u8)
            .map(|offset| MpcServiceMember {
                node_id: id(10 + offset),
                operator_participant_id: id(80 + offset),
                public_key: signing_key(170 + offset).verifying_key().to_bytes(),
            })
            .collect(),
        valid_from: 10,
        valid_until: 900,
        sequence: 0,
        status: ServiceStatus::Active,
    };
    registry.register_service(service, 20).unwrap();

    let service_binding = ParticipantServiceBinding {
        operation_id: id(64),
        binding_id: id(65),
        participant_id: id(20),
        service_id: id(61),
        service_epoch: 1,
        input_public_key: signing_key(33).verifying_key().to_bytes(),
        capability_digest: id(66),
        valid_from: 20,
        valid_until: 800,
        expected_participant_sequence: 0,
        sequence: 0,
        active: true,
    };
    let statement = service_binding.statement().unwrap();
    let signed = approval(
        &registry,
        20,
        KeyPurpose::MpcInput,
        statement,
        &signing_key(33),
    );
    registry.bind_service(service_binding, &signed, 20).unwrap();

    let account_binding = AccountBinding {
        operation_id: id(67),
        binding_id: id(68),
        participant_id: id(20),
        account_commitment: id(69),
        asset_id: id(70),
        kind: AccountBindingKind::Securities,
        control_proof_digest: id(71),
        valid_from: 20,
        valid_until: 800,
        expected_participant_sequence: 1,
        sequence: 0,
        active: true,
    };
    let statement = account_binding.statement().unwrap();
    let signed = approval(
        &registry,
        20,
        KeyPurpose::Settlement,
        statement,
        &signing_key(31),
    );
    registry.bind_account(account_binding, &signed, 20).unwrap();

    let mandate = StandingMandate {
        operation_id: id(72),
        mandate_id: id(73),
        participant_id: id(20),
        service_id: id(61),
        service_binding_id: id(65),
        role: MandateRole::Maker,
        account_binding_ids: vec![id(68)],
        permitted_asset_ids: vec![id(70)],
        permitted_destination_domains: vec![id(74)],
        limit_commitment: id(75),
        limit_policy_digest: id(76),
        settlement_policy_digest: id(77),
        max_active_reservations: 2,
        active_reservations: 0,
        valid_from: 20,
        valid_until: 700,
        expected_participant_sequence: 2,
        sequence: 0,
        automatic_settlement: true,
        status: MandateStatus::Active,
    };
    let statement = mandate.statement().unwrap();
    let signed = approval(
        &registry,
        20,
        KeyPurpose::Settlement,
        statement,
        &signing_key(31),
    );
    registry.create_mandate(mandate, &signed, 20).unwrap();

    let reservation = |operation, reservation, expected| MandateReservation {
        operation_id: id(operation),
        reservation_id: id(reservation),
        mandate_id: id(73),
        service_id: id(61),
        service_epoch: 1,
        account_binding_id: id(68),
        asset_id: id(70),
        amount_commitment: id(operation + 1),
        underlying_reservation_digest: id(operation + 2),
        admission_receipt_digest: ZERO,
        limit_proof_digest: id(operation + 4),
        zkpi_digest: id(operation + 5),
        expires_at: 100,
        expected_mandate_sequence: expected,
        status: ReservationStatus::Active,
        settlement_digest: ZERO,
    };
    registry
        .reserve_under_mandate(reservation(120, 121, 0), 30)
        .unwrap();
    registry
        .reserve_under_mandate(reservation(130, 131, 1), 30)
        .unwrap();
    assert_eq!(
        registry
            .reserve_under_mandate(reservation(140, 141, 2), 30)
            .unwrap_err(),
        ParticipantError::InvalidReservation
    );

    // No participant signature is requested here: the previously signed
    // mandate and the proof-carrying reservation are sufficient.
    assert!(registry
        .consume_linked_reservation(
            AutomaticReservationEvidence {
                underlying_reservation_digest: id(122),
                amount_commitment: id(121),
                asset_id: id(70),
                role: MandateRole::Maker,
                settlement_digest: id(151),
                transition_proof_digest: id(152),
            },
            40,
        )
        .unwrap()
        .is_some());
    registry
        .reserve_under_mandate(reservation(160, 161, 3), 40)
        .unwrap();
    assert_eq!(registry.mandates[&id_key(&id(73))].active_reservations, 2);

    // An entity must not be able to escape an already accepted trade by
    // suspending its mandate or by being revoked after the reserve was
    // admitted.  Those controls prevent new work, while the existing
    // reservations still follow the canonical settlement/release path.
    let suspend = MandateControl {
        operation_id: id(170),
        mandate_id: id(73),
        expected_mandate_sequence: 4,
        kind: MandateControlKind::Suspend,
        reason_digest: id(171),
    };
    let statement = suspend.statement().unwrap();
    let signed = approval(
        &registry,
        20,
        KeyPurpose::Settlement,
        statement,
        &signing_key(31),
    );
    registry.control_mandate(suspend, &signed).unwrap();
    registry
        .control_participant(ParticipantControl {
            operation_id: id(172),
            participant_id: id(20),
            expected_sequence: 3,
            kind: ParticipantControlKind::Revoke,
            reason_digest: id(173),
        })
        .unwrap();

    assert!(registry
        .consume_linked_reservation(
            AutomaticReservationEvidence {
                underlying_reservation_digest: id(132),
                amount_commitment: id(131),
                asset_id: id(70),
                role: MandateRole::Maker,
                settlement_digest: id(174),
                transition_proof_digest: id(175),
            },
            50,
        )
        .unwrap()
        .is_some());
    assert!(registry
        .release_linked_reservation(
            AutomaticReservationEvidence {
                underlying_reservation_digest: id(162),
                amount_commitment: id(161),
                asset_id: id(70),
                role: MandateRole::Maker,
                settlement_digest: ZERO,
                transition_proof_digest: id(176),
            },
            100,
        )
        .unwrap()
        .is_some());
    assert_eq!(registry.mandates[&id_key(&id(73))].active_reservations, 0);
    assert_eq!(
        registry.participants[&id_key(&id(20))].status,
        ParticipantStatus::Revoked
    );
    registry.validate().unwrap();
}

#[test]
fn one_legal_entity_cannot_count_as_two_mpc_trust_domains() {
    let mut registry = configured();
    register(&mut registry, 10, 20, 30, &[ParticipantRole::MpcOperator]);
    let service = MpcService {
        operation_id: id(40),
        service_id: id(41),
        kind: MpcServiceKind::PrivateAnalytics,
        program_digest: id(42),
        schema_digest: id(43),
        committee_epoch: 1,
        threshold: 2,
        members: vec![
            MpcServiceMember {
                node_id: id(50),
                operator_participant_id: id(20),
                public_key: signing_key(60).verifying_key().to_bytes(),
            },
            MpcServiceMember {
                node_id: id(51),
                operator_participant_id: id(20),
                public_key: signing_key(61).verifying_key().to_bytes(),
            },
        ],
        valid_from: 10,
        valid_until: 900,
        sequence: 0,
        status: ServiceStatus::Active,
    };
    assert_eq!(
        registry.register_service(service, 20).unwrap_err(),
        ParticipantError::InvalidService
    );
}

#[test]
fn wrong_entity_signature_and_stale_key_epoch_are_rejected() {
    let mut registry = configured();
    register(&mut registry, 10, 20, 30, &[ParticipantRole::Maker]);
    let request = RotateParticipantKey {
        operation_id: id(40),
        participant_id: id(20),
        expected_sequence: 0,
        purpose: KeyPurpose::Quote,
        new_key: PurposeKey {
            public_key: signing_key(90).verifying_key().to_bytes(),
            pq_public_key: zkfmi_crypto::traits::Signer::public_key(
                &zkfmi_crypto::test_support::entity_pq_signer(&signing_key(90).to_bytes()),
            ),
            epoch: 2,
        },
    };
    let statement = request.statement().unwrap();
    let wrong = approval(
        &registry,
        20,
        KeyPurpose::Admin,
        statement,
        &signing_key(31),
    );
    assert_eq!(
        registry.rotate_key(request.clone(), &wrong).unwrap_err(),
        ParticipantError::InvalidEntityApproval
    );
    let valid = approval(
        &registry,
        20,
        KeyPurpose::Admin,
        statement,
        &signing_key(30),
    );
    registry.rotate_key(request, &valid).unwrap();
    assert_eq!(registry.participant(&id(20)).unwrap().keys.quote.epoch, 2);
    assert_eq!(
        registry
            .rotate_key(
                RotateParticipantKey {
                    operation_id: id(41),
                    participant_id: id(20),
                    expected_sequence: 0,
                    purpose: KeyPurpose::Quote,
                    new_key: PurposeKey {
                        public_key: signing_key(91).verifying_key().to_bytes(),
                        pq_public_key: zkfmi_crypto::traits::Signer::public_key(
                            &zkfmi_crypto::test_support::entity_pq_signer(
                                &signing_key(91).to_bytes()
                            )
                        ),
                        epoch: 3,
                    },
                },
                &valid,
            )
            .unwrap_err(),
        ParticipantError::InvalidEntityApproval
    );
}

#[test]
fn entity_approval_requires_both_components_and_the_enrolled_purpose() {
    let signer = signing_key(31);
    let enrolled = key(31);
    let approval = EntityApproval::sign(
        id(20),
        &id(1),
        KeyPurpose::Admin,
        1,
        id(2),
        &signer,
        &zkfmi_crypto::test_support::entity_pq_signer(&signer.to_bytes()),
    )
    .unwrap();
    approval.verify_signature(&id(1), &enrolled).unwrap();
    for index in [0, 64] {
        let mut changed = approval.clone();
        changed.signature[index] ^= 1;
        assert!(changed.verify_signature(&id(1), &enrolled).is_err());
    }
    let mut stripped = approval.clone();
    stripped.signature.truncate(64);
    assert!(stripped.verify_signature(&id(1), &enrolled).is_err());
    let mut changed = approval.clone();
    changed.key_purpose = KeyPurpose::Emergency;
    assert!(changed.verify_signature(&id(1), &enrolled).is_err());
    assert!(approval.verify_signature(&id(2), &enrolled).is_err());
    let mut replacement = enrolled;
    replacement.pq_public_key = key(32).pq_public_key;
    assert!(approval.verify_signature(&id(1), &replacement).is_err());
}

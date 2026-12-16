
use super::*;
use crate::application::oclob_manifest_v1;
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::scalar::Scalar;
use defmi::facility::{CreditFacilityTransition, ReservationAuthorization};
use std::sync::atomic::{AtomicUsize, Ordering};

fn id(value: u8) -> [u8; 32] {
    [value; 32]
}

fn signed() -> (ReservationPermit, std::sync::Arc<HybridSigner>) {
    let signer = zkfmi_crypto::test_support::hybrid_signer(&id(19));
    let permit = ReservationPermit {
        version: PERMIT_VERSION,
        role: ReservationRole::Taker,
        application_binding: oclob_manifest_v1().digest().unwrap(),
        venue_id: id(1),
        defmi_id: id(2),
        canonical_state_root: id(3),
        accepted_height: 9,
        order_commitment: id(4),
        participant_handle: (RISTRETTO_BASEPOINT_POINT * Scalar::from(5_u64))
            .compress()
            .to_bytes(),
        entity_commitment: id(20),
        reservation_id: id(6),
        facility_id: id(7),
        asset_id: id(8),
        amount_commitment: (RISTRETTO_BASEPOINT_POINT * Scalar::from(9_u64))
            .compress()
            .to_bytes(),
        escrow_note_id: id(21),
        delegation_digest: id(22),
        side_commitment: (RISTRETTO_BASEPOINT_POINT * Scalar::from(10_u64))
            .compress()
            .to_bytes(),
        authority_digest: id(11),
        reserve_receipt_digest: id(12),
        reservation_sequence: 3,
        valid_until: 2_000,
        signer_public: signer.public_key(),
        signature: Vec::new(),
    }
    .sign(&signer)
    .unwrap();
    (permit, signer)
}

#[test]
fn signed_private_permit_round_trips() {
    let (permit, signer) = signed();
    let application = oclob_manifest_v1().digest().unwrap();
    permit
        .verify(application, id(2), &signer.public_key(), 1_000)
        .unwrap();
    let wire = permit.encode().unwrap();
    let decoded = ReservationPermit::decode(&wire).unwrap();
    assert_eq!(decoded, permit);
    assert_eq!(decoded.digest().unwrap(), permit.digest().unwrap());
}

#[test]
fn admission_omits_ledger_references_and_tags_reissued_holds() {
    use crate::admission::ReservationAdmission;
    let (permit, signer) = signed();
    let reblinding = Scalar::from(91_u64);
    let admission =
        ReservationAdmission::from_permit(&permit, &reblinding, &signer, &[91; 32]).unwrap();
    admission
        .verify(
            permit.application_binding,
            permit.defmi_id,
            &signer.public_key(),
            1_000,
        )
        .unwrap();
    admission.verify_authority(&permit, &reblinding).unwrap();
    assert_ne!(admission.amount_commitment, permit.amount_commitment);
    assert!(admission
        .verify_authority(&permit, &Scalar::from(92_u64))
        .is_err());
    assert!(ReservationAdmission::from_permit(&permit, &Scalar::ZERO, &signer, &[91; 32]).is_err());
    let wire = admission.encode().unwrap();
    assert_eq!(ReservationAdmission::decode(&wire).unwrap(), admission);
    let object: serde_json::Value = serde_json::from_slice(&wire).unwrap();
    for forbidden in [
        "role",
        "asset_id",
        "entity_commitment",
        "reservation_id",
        "facility_id",
        "escrow_note_id",
        "canonical_state_root",
        "accepted_height",
        "delegation_digest",
        "reserve_receipt_digest",
    ] {
        assert!(
            object.get(forbidden).is_none(),
            "admission disclosed {forbidden}"
        );
    }
    let mut reissued = permit.clone();
    reissued.canonical_state_root = id(75);
    reissued.accepted_height += 1;
    reissued.signature.clear();
    reissued = reissued.sign(&signer).unwrap();
    let reissued_admission =
        ReservationAdmission::from_permit(&reissued, &reblinding, &signer, &[91; 32]).unwrap();
    assert_ne!(
        admission.authority_commitment,
        reissued_admission.authority_commitment
    );
    assert_eq!(
        admission.reservation_nullifier,
        reissued_admission.reservation_nullifier
    );
    assert!(admission.verify_authority(&reissued, &reblinding).is_err());
    let mut other_hold = permit.clone();
    other_hold.reservation_id = id(76);
    other_hold.signature.clear();
    other_hold = other_hold.sign(&signer).unwrap();
    assert_ne!(
        admission.reservation_nullifier,
        ReservationAdmission::from_permit(&other_hold, &reblinding, &signer, &[91; 32])
            .unwrap()
            .reservation_nullifier
    );
    let mut tampered = admission.clone();
    tampered.authority_commitment = id(77);
    assert!(tampered
        .verify(
            permit.application_binding,
            permit.defmi_id,
            &signer.public_key(),
            1_000
        )
        .is_err());
    assert!(admission
        .verify(
            permit.application_binding,
            permit.defmi_id,
            &signer.public_key(),
            2_001
        )
        .is_err());
    assert!(ReservationAdmission::from_permit(
        &permit,
        &reblinding,
        &zkfmi_crypto::test_support::hybrid_signer(&id(78)),
        &[91; 32]
    )
    .is_err());
}

#[test]
fn rejects_tampering_expiry_and_cross_application_replay() {
    let (permit, signer) = signed();
    let application = oclob_manifest_v1().digest().unwrap();
    assert!(permit
        .verify(application, id(2), &signer.public_key(), 2_001)
        .is_err());
    let mut tampered = permit.clone();
    tampered.reservation_id = id(99);
    assert!(tampered
        .verify(application, id(2), &signer.public_key(), 1_000)
        .is_err());
    assert!(permit
        .verify(id(88), id(2), &signer.public_key(), 1_000)
        .is_err());
}

#[test]
fn reservation_evidence_rejects_either_signature_component_and_wrong_purpose() {
    let (permit, signer) = signed();
    let admission = crate::admission::ReservationAdmission::from_permit(
        &permit,
        &Scalar::from(91_u64),
        &signer,
        &[92; 32],
    )
    .unwrap();
    for index in [0, 64, 3372] {
        let mut altered = permit.clone();
        altered.signature[index] ^= 1;
        assert!(altered
            .verify(
                permit.application_binding,
                permit.defmi_id,
                &signer.public_key(),
                1000
            )
            .is_err());
        let mut altered = admission.clone();
        altered.signature[index] ^= 1;
        assert!(altered
            .verify(
                permit.application_binding,
                permit.defmi_id,
                &signer.public_key(),
                1000
            )
            .is_err());
    }
    let mut stripped = permit.clone();
    stripped.signature.truncate(64);
    assert!(stripped
        .verify(
            permit.application_binding,
            permit.defmi_id,
            &signer.public_key(),
            1000
        )
        .is_err());
    let mut wrong_purpose = permit.clone();
    wrong_purpose.signature = signer
        .sign(KeyPurpose::Order, &permit.unsigned_body().unwrap())
        .unwrap();
    assert!(wrong_purpose
        .verify(
            permit.application_binding,
            permit.defmi_id,
            &signer.public_key(),
            1000
        )
        .is_err());
    assert!(crate::admission::ReservationAdmission::from_permit(
        &permit,
        &Scalar::from(91_u64),
        &signer,
        &[0; 32]
    )
    .is_err());
}

fn canonical_issue_inputs() -> (
    CanonicalNoteReservation,
    CreditFacilityTransition,
    ReservationAuthorization,
) {
    let amount = (RISTRETTO_BASEPOINT_POINT * Scalar::from(23_u64))
        .compress()
        .to_bytes();
    let transition = CreditFacilityTransition {
        operation_id: id(31),
        facility_id: id(32),
        hold_id: id(33),
        kind: CreditTransitionKind::Hold,
        query_commitment: order_authorization_commitment(id(34), id(79)).unwrap(),
        amount_commitment: amount,
        consumed_commitment: ZERO,
        refund_commitment: ZERO,
        before_available_commitment: amount,
        after_available_commitment: amount,
        before_held_commitment: amount,
        after_held_commitment: amount,
        before_outstanding_commitment: amount,
        after_outstanding_commitment: amount,
        before_sequence: 7,
        expires_at: 4_000,
        settlement_digest: ZERO,
        relation_proof_digest: id(35),
    };
    let authorization = ReservationAuthorization {
        role: DefmiReservationRole::Taker,
        entity_commitment: id(36),
        asset_id: id(37),
        direction: 1,
        authorization_digest: transition.query_commitment,
        mandate_digest: id(38),
        typed_reserve_digest: id(39),
        reserve_nullifier: id(40),
        asset_link_proof_digest: id(41),
        limit_price_commitment: (RISTRETTO_BASEPOINT_POINT * Scalar::from(42_u64))
            .compress()
            .to_bytes(),
        escrow_digest: id(43),
        rfq_nullifier: id(44),
        policy_version: 0,
        admission_ticket_id: id(45),
        admission_slot: 1,
        admission_receipt_digest: id(46),
        admission_epoch: 1,
        admission_sequence: 1,
        admission_batch_id: id(47),
    };
    let canonical = CanonicalNoteReservation {
        state_root: id(48),
        accepted_height: 99,
        hold_id: transition.hold_id,
        escrow_note_id: id(49),
        asset_id: authorization.asset_id,
        amount_commitment: transition.amount_commitment,
        proof_digest: id(50),
        delegation_digest: id(51),
        reserve_receipt_digest: authorization.statement(&transition).unwrap(),
        status: "active".into(),
        settlement_digest: ZERO,
    };
    (canonical, transition, authorization)
}

// Unit-level readback fixture. Live validator acceptance is a separate gate.
struct ReadbackClient {
    note: CanonicalNoteReservation,
    application: Option<defmi::avalanche::CanonicalApplicationReservation>,
    hold: CanonicalCreditHold,
    after_root: [u8; 32],
    reads: AtomicUsize,
    fail_note: bool,
}

impl ReadbackClient {
    fn new(note: &CanonicalNoteReservation, transition: &CreditFacilityTransition) -> Self {
        Self {
            note: note.clone(),
            application: None,
            hold: CanonicalCreditHold {
                state_root: note.state_root,
                hold_id: transition.hold_id,
                facility_id: transition.facility_id,
                query_commitment: transition.query_commitment,
                amount_commitment: transition.amount_commitment,
                expires_at: transition.expires_at,
                status: "active".into(),
                settlement_digest: ZERO,
                created_sequence: transition.before_sequence + 1,
                updated_sequence: transition.before_sequence + 1,
            },
            after_root: note.state_root,
            reads: AtomicUsize::new(0),
            fail_note: false,
        }
    }
}

impl AvalancheClient for ReadbackClient {
    fn application_reservation_snapshot(
        &self,
        hold_id: [u8; 32],
    ) -> Result<defmi::avalanche::CanonicalApplicationReservation, String> {
        self.application
            .as_ref()
            .filter(|reservation| !self.fail_note && reservation.binding.hold_id == hold_id)
            .cloned()
            .ok_or_else(|| "canonical application reservation is unavailable".into())
    }
    fn state_root(&self) -> Result<[u8; 32], String> {
        Ok(if self.reads.fetch_add(1, Ordering::SeqCst) == 0 {
            id(48)
        } else {
            self.after_root
        })
    }

    fn note_reservation_snapshot(
        &self,
        hold_id: [u8; 32],
    ) -> Result<CanonicalNoteReservation, String> {
        if self.fail_note || hold_id != id(33) {
            return Err("canonical reservation is unavailable".into());
        }
        Ok(self.note.clone())
    }

    fn credit_hold_snapshot(&self, hold_id: [u8; 32]) -> Result<CanonicalCreditHold, String> {
        if hold_id != id(33) {
            return Err("canonical hold is unavailable".into());
        }
        Ok(self.hold.clone())
    }

    fn issue_asset(
        &self,
        _: &defmi::facility::AssetDefinition,
        _: &defmi::facility::QuorumApproval,
        _: [u8; 32],
    ) -> Result<String, String> {
        panic!("permit issuance must not mutate the ledger")
    }

    fn issue_account(
        &self,
        _: &defmi::facility::AccountOpening,
        _: &defmi::facility::QuorumApproval,
        _: [u8; 32],
    ) -> Result<String, String> {
        panic!("permit issuance must not create an account")
    }

    fn issue_settlement(
        &self,
        _: &defmi::facility::SettlementOrder,
        _: &defmi::facility::QuorumApproval,
        _: [u8; 32],
    ) -> Result<String, String> {
        panic!("permit issuance must not settle a trade")
    }

    fn wait_accepted(
        &self,
        _: &str,
        _: std::time::Duration,
        _: std::time::Duration,
    ) -> Result<defmi::avalanche::AcceptedTransition, String> {
        panic!("permit issuance reads already accepted state")
    }
}

#[test]
fn issues_application_permits_only_for_the_signed_finalized_note_hold() {
    use defmi::avalanche::CanonicalApplicationReservation;
    let (legacy, transition, _) = canonical_issue_inputs();
    let application = oclob_manifest_v1();
    let scope = ApplicationReserveScope {
        application_binding: application.digest().unwrap(),
        venue_id: id(55),
        defmi_id: id(56),
        committee_key_digest: id(57),
        pq_committee_digest: [231; 32],
        committee_epoch: 1,
        amount_bits: 32,
    };
    let participant = zkfmi_crypto::test_support::hybrid_signer(&id(58));
    let mandate = ApplicationReserveMandate {
        version: 2,
        scope: scope.clone(),
        request_commitment: transition.query_commitment,
        facility_id: transition.facility_id,
        hold_id: transition.hold_id,
        asset_id: legacy.asset_id,
        amount_commitment: legacy.amount_commitment,
        participant_handle: (RISTRETTO_BASEPOINT_POINT * Scalar::from(59_u64))
            .compress()
            .to_bytes(),
        entity_commitment: id(60),
        credential_digest: id(61),
        settlement_terms_commitment: (RISTRETTO_BASEPOINT_POINT * Scalar::from(62_u64))
            .compress()
            .to_bytes(),
        valid_from: 100,
        valid_until: transition.expires_at,
        participant_public: participant.public_key(),
        signature: vec![],
    }
    .sign(participant.as_ref())
    .unwrap();
    let canonical = CanonicalApplicationReservation {
        state_root: legacy.state_root,
        accepted_height: legacy.accepted_height,
        binding: mandate.binding().unwrap(),
        escrow_note_id: legacy.escrow_note_id,
        proof_digest: legacy.proof_digest,
        reserve_receipt_digest: legacy.reserve_receipt_digest,
        status: "active".into(),
        settlement_digest: ZERO,
        sequence: 0,
        remaining_commitment: mandate.amount_commitment,
        head_receipt: legacy.reserve_receipt_digest,
        remaining_opening: None,
    };
    let reader = || {
        let mut reader = ReadbackClient::new(&legacy, &transition);
        reader.application = Some(canonical.clone());
        reader
    };
    let signer = zkfmi_crypto::test_support::hybrid_signer(&id(63));
    let input = ApplicationReservationPermitIssue {
        application: &application,
        scope: &scope,
        mandate: &mandate,
        order_commitment: id(34),
        order_authorization_salt: id(79),
        observed_at: 200,
    };
    let issue = |reader: &ReadbackClient, input| {
        ReservationPermit::issue_from_application_reservation(reader, input, &signer)
    };
    let client = reader();
    let permit = issue(&client, input).unwrap();
    assert_eq!(client.reads.load(Ordering::SeqCst), 2);
    assert_eq!(permit.role, ReservationRole::Application);
    assert_eq!(permit.participant_handle, mandate.participant_handle);
    assert_eq!(permit.side_commitment, mandate.settlement_terms_commitment);
    assert_eq!(permit.authority_digest, mandate.digest().unwrap());
    assert_eq!(permit.escrow_note_id, canonical.escrow_note_id);
    assert_eq!(permit.reservation_sequence, transition.before_sequence + 1);
    permit
        .verify(
            application.digest().unwrap(),
            scope.defmi_id,
            &signer.public_key(),
            200,
        )
        .unwrap();
    assert_eq!(
        ReservationPermit::decode(&permit.encode().unwrap()).unwrap(),
        permit
    );
    let mutations: &[fn(&mut ReadbackClient)] = &[
        |r| r.application = None,
        |r| r.fail_note = true,
        |r| r.after_root = id(80),
        |r| r.hold.state_root = id(81),
        |r| r.application.as_mut().unwrap().state_root = id(82),
        |r| r.application.as_mut().unwrap().accepted_height = 0,
        |r| r.application.as_mut().unwrap().binding.entity_commitment = id(83),
        |r| r.application.as_mut().unwrap().binding.mandate_digest = id(84),
        |r| {
            r.application
                .as_mut()
                .unwrap()
                .binding
                .scope
                .committee_epoch += 1
        },
        |r| r.application.as_mut().unwrap().binding.asset_id = id(85),
        |r| r.application.as_mut().unwrap().binding.delegation_digest = id(86),
        |r| r.application.as_mut().unwrap().binding.amount_commitment = id(87),
        |r| r.application.as_mut().unwrap().escrow_note_id = ZERO,
        |r| r.application.as_mut().unwrap().proof_digest = ZERO,
        |r| r.application.as_mut().unwrap().reserve_receipt_digest = ZERO,
        |r| r.application.as_mut().unwrap().status = "released".into(),
        |r| r.application.as_mut().unwrap().settlement_digest = id(88),
        |r| r.application.as_mut().unwrap().sequence = 1,
        |r| r.application.as_mut().unwrap().remaining_commitment = id(96),
        |r| r.application.as_mut().unwrap().head_receipt = id(97),
        |r| r.hold.status = "consumed".into(),
        |r| r.hold.settlement_digest = id(89),
        |r| r.hold.hold_id = id(90),
        |r| r.hold.facility_id = id(91),
        |r| r.hold.query_commitment = id(92),
        |r| r.hold.amount_commitment = id(93),
        |r| r.hold.expires_at += 1,
        |r| r.hold.created_sequence = 0,
        |r| r.hold.updated_sequence += 1,
    ];
    for (case, mutation) in mutations.iter().enumerate() {
        let mut client = reader();
        mutation(&mut client);
        assert!(
            issue(&client, input).is_err(),
            "accepted application readback mutation {case}"
        );
    }
    for input in [
        ApplicationReservationPermitIssue {
            order_commitment: id(94),
            ..input
        },
        ApplicationReservationPermitIssue {
            order_authorization_salt: id(95),
            ..input
        },
        ApplicationReservationPermitIssue {
            observed_at: 99,
            ..input
        },
        ApplicationReservationPermitIssue {
            observed_at: mandate.valid_until + 1,
            ..input
        },
    ] {
        assert!(issue(&reader(), input).is_err());
    }
    let mut forged = mandate.clone();
    forged.signature[0] ^= 1;
    assert!(issue(
        &reader(),
        ApplicationReservationPermitIssue {
            mandate: &forged,
            ..input
        }
    )
    .is_err());
}

#[test]
fn issues_only_from_matching_active_canonical_note_reservation() {
    let signer = zkfmi_crypto::test_support::hybrid_signer(&id(52));
    let (canonical, transition, authorization) = canonical_issue_inputs();
    let application = oclob_manifest_v1();
    let participant_handle = (RISTRETTO_BASEPOINT_POINT * Scalar::from(53_u64))
        .compress()
        .to_bytes();
    let side_commitment = (RISTRETTO_BASEPOINT_POINT * Scalar::from(54_u64))
        .compress()
        .to_bytes();
    let input = ReservationPermitIssue {
        application: &application,
        role: ReservationRole::Taker,
        venue_id: id(55),
        defmi_id: id(56),
        order_commitment: id(34),
        order_authorization_salt: id(79),
        participant_handle,
        side_commitment,
        transition: &transition,
        authorization: &authorization,
        valid_until: 3_500,
        observed_at: 3_000,
    };
    let issue = |reader: &ReadbackClient, input| {
        ReservationPermit::issue_from_avalanche(reader, input, &signer)
    };
    let reader = ReadbackClient::new(&canonical, &transition);
    let permit = issue(&reader, input).expect("accepted readback should issue a permit");
    assert_ne!(permit.order_commitment, transition.query_commitment);
    assert_ne!(permit.order_commitment, permit.authority_digest);
    assert_eq!(reader.reads.load(Ordering::SeqCst), 2);
    permit
        .verify(
            oclob_manifest_v1().digest().unwrap(),
            id(56),
            &signer.public_key(),
            3_100,
        )
        .unwrap();
    assert_eq!(permit.escrow_note_id, canonical.escrow_note_id);
    assert_eq!(permit.delegation_digest, canonical.delegation_digest);
    assert_eq!(permit.reservation_sequence, 8);

    let mutations: &[fn(&mut ReadbackClient)] = &[
        |r| r.after_root = id(60),
        |r| r.note.state_root = id(61),
        |r| r.hold.state_root = id(62),
        |r| r.note.status = "consumed".into(),
        |r| r.note.settlement_digest = id(63),
        |r| r.note.reserve_receipt_digest = id(64),
        |r| r.note.amount_commitment = id(65),
        |r| r.note.asset_id = id(66),
        |r| r.note.hold_id = id(67),
        |r| r.note.escrow_note_id = ZERO,
        |r| r.note.delegation_digest = ZERO,
        |r| r.note.proof_digest = ZERO,
        |r| r.note.accepted_height = 0,
        |r| r.hold.facility_id = id(68),
        |r| r.hold.query_commitment = id(69),
        |r| r.hold.amount_commitment = id(70),
        |r| r.hold.created_sequence += 1,
        |r| r.hold.updated_sequence += 1,
        |r| r.hold.expires_at += 1,
        |r| r.hold.status = "released".into(),
        |r| r.hold.settlement_digest = id(71),
        |r| r.fail_note = true,
    ];
    for (case, mutation) in mutations.iter().enumerate() {
        let mut reader = ReadbackClient::new(&canonical, &transition);
        mutation(&mut reader);
        assert!(
            issue(&reader, input).is_err(),
            "accepted readback mutation {case}"
        );
    }
    for changed in [
        ReservationPermitIssue {
            order_commitment: id(72),
            ..input
        },
        ReservationPermitIssue {
            order_authorization_salt: id(73),
            ..input
        },
        ReservationPermitIssue {
            valid_until: transition.expires_at + 1,
            ..input
        },
        ReservationPermitIssue {
            valid_until: input.observed_at - 1,
            ..input
        },
        ReservationPermitIssue {
            observed_at: 0,
            ..input
        },
        ReservationPermitIssue {
            role: ReservationRole::Maker,
            ..input
        },
    ] {
        assert!(issue(&ReadbackClient::new(&canonical, &transition), changed).is_err());
    }
}

mod admission_and_boj;
mod credit_and_native;
mod csd_notes;
mod pqc_and_governance;
mod product_batches;
mod reservations;

use super::*;
mod application_lifecycle;
use std::collections::BTreeMap;

use curve25519_dalek::{constants::RISTRETTO_BASEPOINT_POINT as G, scalar::Scalar};
use defmi::facility::DefmiFacility;
use defmi::note_chain::{
    note_ring_root, standing_note_pool_delegation_digest, standing_note_pool_id, NoteClaim,
    NoteClaimKind,
};
use ed25519_dalek::SigningKey;
use merlin::Transcript;
use rand_core::OsRng;
use serde_json::json;
use zkfmi_zk::sigma::prove_product;
use zkpi::typed::{
    AuthorizationScope, ExecutionContext, OperationKind, TradeDirection, TypedInstruction,
};
use zkpi::{
    asset_scalar, frost, PartialInstruction, AMOUNT_RANGE_CONTEXT, DEFAULT_DOMAIN,
    PRICE_RANGE_CONTEXT,
};
use zkpi_committee::dvp_issuer::{
    DvpProofs, DVP_CASH_REMAINDER_CONTEXT, DVP_PRODUCT_CONTEXT, DVP_SECURITIES_REMAINDER_CONTEXT,
};
use zkpi_committee::order::{
    decode_execution_attestations, encode_execution_attestations, NodeExecutionAttestation,
};
use zkpi_committee::proof_codec::{
    encode_dvp_proofs, encode_quote_verification, encode_threshold_range, QuoteVerificationBundle,
};
use zkpi_committee::standing_pool::{
    standing_pool_reservation_metadata, threshold_range_proof_digest,
    STANDING_POOL_REMAINDER_CONTEXT,
};
use zkpi_proofs::opening_envelope::{EncryptedOpeningShare, OpeningEnvelope};
use zkpi_proofs::price_limit::{
    from_threshold as threshold_price_limit, threshold_context as price_limit_context,
};
use zkpi_proofs::quote_proof::{MakerWitness, QuoteCircuit, Registered};
use zkpi_proofs::threshold_quote::{deal_quote_shares_with_qty_blinding, joint_prove_quote};
use zkpi_proofs::threshold_range::{deal_bits, joint_prove_range_from_contributions};

pub(super) fn committee() -> (
    QuorumAuthorizer,
    BTreeMap<String, defmi::governance::GovernanceSigner>,
) {
    let signers = (0u8..3)
        .map(|index| {
            (
                format!("node-{index}"),
                defmi::governance::GovernanceSigner::generate(
                    &format!("node-{index}"),
                    0,
                    i64::MAX as u64,
                )
                .unwrap(),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let nodes = signers
        .iter()
        .map(|(node, key)| (node.clone(), key.verifying_key()))
        .collect();
    (
        QuorumAuthorizer::new(nodes, 2, 1, "test-chain").expect("committee"),
        signers,
    )
}

pub(super) fn approval_json(approval: &QuorumApproval) -> Value {
    json!({
        "statement": hex::encode(approval.statement),
        "signerEpoch": approval.signer_epoch,
    "suite": approval.suite,
    "committeeDigest": hex::encode(approval.committee_digest),
        "domain": approval.domain,
        "beforeRoot": hex::encode(approval.before_root),
        "approvals": approval.approvals.iter().map(|signed| json!({
            "nodeID": signed.node_id,
            "signature": hex::encode(&signed.signature),
        })).collect::<Vec<_>>(),
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn apply(
    state: &mut State,
    authorizer: &QuorumAuthorizer,
    signers: &BTreeMap<String, defmi::governance::GovernanceSigner>,
    method: &str,
    field_name: &str,
    field_value: Value,
    statement: [u8; 32],
    timestamp: u64,
) -> Result<(), String> {
    let transaction = authorized_transaction(
        state,
        authorizer,
        signers,
        method,
        field_name,
        field_value,
        statement,
    )?;
    state.apply(&transaction, authorizer, timestamp)?;
    Ok(())
}

pub(super) fn authorized_transaction(
    state: &State,
    authorizer: &QuorumAuthorizer,
    signers: &BTreeMap<String, defmi::governance::GovernanceSigner>,
    method: &str,
    field_name: &str,
    field_value: Value,
    statement: [u8; 32],
) -> Result<Vec<u8>, String> {
    let root = state.root();
    let approval = authorizer.approve(statement, root, signers)?;
    let transaction = TransactionEnvelope::new(
        method,
        json!({
            (field_name): field_value,
            "approval": approval_json(&approval),
            "expectedBeforeRoot": hex::encode(root),
        }),
    )?;
    transaction.encode()
}

pub(super) fn product_evidence_json(evidence: &ProductSettlementEvidence) -> Value {
    json!({
        "typedInstruction": BASE64.encode(&evidence.typed_instruction),
        "quoteVerification": BASE64.encode(&evidence.quote_verification),
        "priceLimitProof": BASE64.encode(&evidence.price_limit_proof),
        "dvpProofs": BASE64.encode(&evidence.dvp_proofs),
        "mpcExecutionAttestations": BASE64.encode(&evidence.mpc_execution_attestations),
        "assetLink": {
            "announcement": hex::encode(evidence.asset_link.announcement.compress().to_bytes()),
            "response": hex::encode(evidence.asset_link.response.to_bytes()),
        },
    })
}

pub(super) fn authorized_note_product_transaction(
    state: &State,
    authorizer: &QuorumAuthorizer,
    signers: &BTreeMap<String, defmi::governance::GovernanceSigner>,
    order: &ProductNoteSettlementOrder,
    evidence: &ProductSettlementEvidence,
) -> Result<Vec<u8>, String> {
    let root = state.root();
    let approval = authorizer.approve(order.statement()?, root, signers)?;
    TransactionEnvelope::new(
        "defmivm.issueNoteProductSettlement",
        json!({
            "order": product_note_order_json(order),
            "evidence": product_evidence_json(evidence),
            "approval": approval_json(&approval),
            "expectedBeforeRoot": hex::encode(root),
        }),
    )?
    .encode()
}

pub(super) fn frost_key_packages(
    shares: BTreeMap<frost::Identifier, frost::keys::SecretShare>,
) -> BTreeMap<frost::Identifier, frost::keys::KeyPackage> {
    shares
        .into_iter()
        .map(|(id, share)| {
            (
                id,
                frost::keys::KeyPackage::try_from(share).expect("test FROST key package"),
            )
        })
        .collect()
}

pub(super) fn frost_sign(
    keys: &BTreeMap<frost::Identifier, frost::keys::KeyPackage>,
    public: &frost::keys::PublicKeyPackage,
    message: &[u8],
) -> frost::Signature {
    let selected = keys.keys().take(3).copied().collect::<Vec<_>>();
    let mut nonces = BTreeMap::new();
    let commitments = selected
        .iter()
        .map(|id| {
            let (nonce, commitment) = frost::round1::commit(keys[id].signing_share(), &mut OsRng);
            nonces.insert(*id, nonce);
            (*id, commitment)
        })
        .collect();
    let package = frost::SigningPackage::new(commitments, message);
    let shares = selected
        .iter()
        .map(|id| {
            (
                *id,
                frost::round2::sign(&package, &nonces[id], &keys[id]).unwrap(),
            )
        })
        .collect();
    frost::aggregate(&package, &shares, public).unwrap()
}

pub(super) fn threshold_range(
    key: &Pedersen,
    value: u64,
    blinding: Scalar,
    bits: usize,
    context: &[u8],
) -> zkpi_proofs::threshold_range::ThresholdRangeProof {
    let parties = [1_usize, 2, 3, 4, 5, 6, 7];
    let dealt = deal_bits(key, value, &blinding, bits, &parties, 2, &mut OsRng).unwrap();
    let quorum = [1_usize, 4, 7];
    let contributions = quorum
        .iter()
        .map(|party| dealt.node_contribution(*party).unwrap())
        .collect::<Vec<_>>();
    joint_prove_range_from_contributions(key, &contributions, &quorum, context, &mut OsRng)
        .unwrap()
        .0
}

pub(super) fn threshold_quote_evidence(
    market_digest: [u8; 32],
    slot: u64,
    context: [u8; 32],
) -> (Vec<u8>, [u8; 32], [u8; 32], [u8; 32], u64) {
    let circuit = QuoteCircuit::new(16, 24);
    let makers = vec![MakerWitness {
        ask_level: 2,
        spread: 1,
        slope: 0,
        invcoef: 0,
        inv: 3,
        maxqty: 500,
        expiry: 2_000,
        active: true,
        blindings: Registered::fresh(&mut OsRng),
    }];
    let parties = [1_usize, 2, 3, 4, 5, 6, 7];
    let (shares, public) = deal_quote_shares_with_qty_blinding(
        &circuit,
        &makers,
        6,
        Scalar::ZERO,
        0,
        100,
        1 << 20,
        8,
        &parties,
        2,
        market_digest,
        slot,
        &mut OsRng,
    )
    .expect("deal threshold quote shares");
    let (proof, _) =
        joint_prove_quote(&circuit, &shares, &public, &[1, 4, 7], &context, &mut OsRng)
            .expect("assemble threshold quote");
    let policy_digest = registered_policy_digest(proof.winner_index, &public.registry[0]);
    let bundle = QuoteVerificationBundle {
        context,
        eligibility_bits: 16,
        span_bits: 24,
        public,
        proof,
    };
    let digest = bundle.verify().expect("verify threshold quote");
    let registry_digest = bundle.public.registry_digest;
    let winner_value = bundle.proof.winner_value;
    (
        encode_quote_verification(&bundle).expect("encode threshold quote"),
        digest,
        policy_digest,
        registry_digest,
        winner_value,
    )
}

pub(super) fn settlement_verifier_json(config: &SettlementVerifierConfig) -> Value {
    json!({
        "venueID": hex::encode(config.venue_id),
        "defmiID": hex::encode(config.defmi_id),
        "epoch": config.epoch,
        "quoteRegistryDigest": hex::encode(config.quote_registry_digest),
        "quoteEligibilityBits": config.quote_eligibility_bits,
        "quoteSpanBits": config.quote_span_bits,
        "amountBits": config.amount_bits,
        "priceBits": config.price_bits,
        "maxHorizon": config.max_horizon,
        "frostPublicPackage": BASE64.encode(&config.frost_public_package),
        "pqCommittee": config.pq_committee,
        "validFrom": config.valid_from,
        "validUntil": config.valid_until,
    })
}

pub(super) fn authorized_reservation_transaction(
    state: &State,
    authorizer: &QuorumAuthorizer,
    signers: &BTreeMap<String, defmi::governance::GovernanceSigner>,
    transition: &CreditFacilityTransition,
    authorization: &ReservationAuthorization,
    escrow: &ReservationEscrow,
) -> Result<Vec<u8>, String> {
    let root = state.root();
    let statement = authorization.statement(transition)?;
    let approval = authorizer.approve(statement, root, signers)?;
    TransactionEnvelope::new(
        "defmivm.issueProductReservation",
        json!({
            "transition": transition_json(transition),
            "authorization": reservation_authorization_json(authorization),
            "escrow": reservation_escrow_json(escrow),
            "approval": approval_json(&approval),
            "expectedBeforeRoot": hex::encode(root),
        }),
    )?
    .encode()
}

pub(super) fn transition_json(transition: &CreditFacilityTransition) -> Value {
    json!({
        "operationID": hex::encode(transition.operation_id),
        "facilityID": hex::encode(transition.facility_id),
        "holdID": hex::encode(transition.hold_id),
        "kind": transition.kind.as_str(),
        "queryCommitment": hex::encode(transition.query_commitment),
        "amountCommitment": hex::encode(transition.amount_commitment),
        "consumedCommitment": hex::encode(transition.consumed_commitment),
        "refundCommitment": hex::encode(transition.refund_commitment),
        "beforeAvailableCommitment": hex::encode(transition.before_available_commitment),
        "afterAvailableCommitment": hex::encode(transition.after_available_commitment),
        "beforeHeldCommitment": hex::encode(transition.before_held_commitment),
        "afterHeldCommitment": hex::encode(transition.after_held_commitment),
        "beforeOutstandingCommitment": hex::encode(transition.before_outstanding_commitment),
        "afterOutstandingCommitment": hex::encode(transition.after_outstanding_commitment),
        "beforeSequence": transition.before_sequence,
        "expiresAt": transition.expires_at,
        "settlementDigest": hex::encode(transition.settlement_digest),
        "relationProofDigest": hex::encode(transition.relation_proof_digest),
    })
}

pub(super) fn control_json(control: &CreditFacilityControl) -> Value {
    json!({
        "operationID": hex::encode(control.operation_id),
        "facilityID": hex::encode(control.facility_id),
        "action": control.action.as_str(),
        "beforeSequence": control.before_sequence,
        "effectiveAt": control.effective_at,
        "reasonDigest": hex::encode(control.reason_digest),
        "guarantorSignature": hex::encode(&control.guarantor_signature),
    })
}

pub(super) fn amendment_json(amendment: &CreditFacilityAmendment) -> Value {
    json!({
        "operationID": hex::encode(amendment.operation_id),
        "facilityID": hex::encode(amendment.facility_id),
        "mode": amendment.mode.as_str(),
        "beforeCapCommitment": hex::encode(amendment.before_cap_commitment),
        "afterCapCommitment": hex::encode(amendment.after_cap_commitment),
        "beforeAvailableCommitment": hex::encode(amendment.before_available_commitment),
        "afterAvailableCommitment": hex::encode(amendment.after_available_commitment),
        "beforeHeldCommitment": hex::encode(amendment.before_held_commitment),
        "beforeOutstandingCommitment": hex::encode(amendment.before_outstanding_commitment),
        "beforeOverlimitCommitment": hex::encode(amendment.before_overlimit_commitment),
        "afterOverlimitCommitment": hex::encode(amendment.after_overlimit_commitment),
        "beforeCollateralCommitment": hex::encode(amendment.before_collateral_commitment),
        "afterCollateralCommitment": hex::encode(amendment.after_collateral_commitment),
        "beforeRiskPolicyDigest": hex::encode(amendment.before_risk_policy_digest),
        "afterRiskPolicyDigest": hex::encode(amendment.after_risk_policy_digest),
        "beforeValidUntil": amendment.before_valid_until,
        "afterValidUntil": amendment.after_valid_until,
        "beforeSequence": amendment.before_sequence,
        "effectiveAt": amendment.effective_at,
        "reasonDigest": hex::encode(amendment.reason_digest),
        "relationProofDigest": hex::encode(amendment.relation_proof_digest),
        "guarantorSignature": hex::encode(&amendment.guarantor_signature),
    })
}

pub(super) fn admission_committee_json(plan: &AdmissionCommitteePlan) -> Value {
    json!({
        "operationID": hex::encode(plan.operation_id),
        "venueID": hex::encode(plan.venue_id),
        "epoch": plan.epoch,
        "nodeKeys": plan.node_keys.iter().map(hex::encode).collect::<Vec<_>>(),
        "validFrom": plan.valid_from,
        "validUntil": plan.valid_until,
    })
}

pub(super) fn admission_batch_json(plan: &AdmissionBatchPlan) -> Value {
    let mut value = json!({
        "operationID": hex::encode(plan.operation_id),
        "batchID": hex::encode(plan.batch_id),
        "venueID": hex::encode(plan.venue_id),
        "epoch": plan.epoch,
        "slot": plan.slot,
        "batchDigest": hex::encode(plan.batch_digest),
        "orderDigest": hex::encode(plan.order_digest),
        "admissionDigests": plan.admission_digests.iter().map(hex::encode).collect::<Vec<_>>(),
        "expiresAt": plan.expires_at,
    });
    if plan.first_sequence != 1 {
        value
            .as_object_mut()
            .expect("admission batch test value is an object")
            .insert("firstSequence".into(), json!(plan.first_sequence));
    }
    value
}

pub(super) fn admission_lanes_json(lanes: &[Vec<NodeAdmissionAttestation>]) -> Value {
    Value::Array(
        lanes
            .iter()
            .map(|lane| {
                Value::Array(
                    lane.iter()
                        .map(|value| {
                            json!({
                                "node": value.node,
                                "slot": value.slot,
                                "sequence": value.sequence,
                                "principalDigest": hex::encode(value.principal_digest),
                                "ticketID": hex::encode(value.ticket_id),
                                "claimDigest": hex::encode(value.claim_digest),
                                "batchDigest": hex::encode(value.batch_digest),
                                "orderDigest": hex::encode(value.order_digest),
                                "signature": hex::encode(value.signature.to_bytes()),
                            })
                        })
                        .collect(),
                )
            })
            .collect(),
    )
}

pub(super) fn admission_advance_json(advance: &AdmissionSlotAdvance) -> Value {
    json!({
        "operationID": hex::encode(advance.operation_id),
        "batchID": hex::encode(advance.batch_id),
        "sequence": advance.sequence,
        "admissionDigest": hex::encode(advance.admission_digest),
    })
}

pub(super) fn reservation_authorization_json(authorization: &ReservationAuthorization) -> Value {
    json!({
        "role": authorization.role.as_str(),
        "entityCommitment": hex::encode(authorization.entity_commitment),
        "assetID": hex::encode(authorization.asset_id),
        "direction": authorization.direction,
        "authorizationDigest": hex::encode(authorization.authorization_digest),
        "mandateDigest": hex::encode(authorization.mandate_digest),
        "typedReserveDigest": hex::encode(authorization.typed_reserve_digest),
        "reserveNullifier": hex::encode(authorization.reserve_nullifier),
        "assetLinkProofDigest": hex::encode(authorization.asset_link_proof_digest),
        "limitPriceCommitment": hex::encode(authorization.limit_price_commitment),
        "escrowDigest": hex::encode(authorization.escrow_digest),
        "rfqNullifier": hex::encode(authorization.rfq_nullifier),
        "policyVersion": authorization.policy_version,
        "admissionTicketID": hex::encode(authorization.admission_ticket_id),
        "admissionSlot": authorization.admission_slot,
        "admissionReceiptDigest": hex::encode(authorization.admission_receipt_digest),
        "admissionEpoch": authorization.admission_epoch,
        "admissionSequence": authorization.admission_sequence,
        "admissionBatchID": hex::encode(authorization.admission_batch_id),
    })
}

pub(super) fn reservation_escrow_json(escrow: &ReservationEscrow) -> Value {
    json!({
        "sourceHandle": hex::encode(escrow.source_handle),
        "escrowHandle": hex::encode(escrow.escrow_handle),
        "assetID": hex::encode(escrow.asset_id),
        "amountCommitment": hex::encode(escrow.amount_commitment),
        "sourceBeforeCommitment": hex::encode(escrow.source_before_commitment),
        "sourceAfterCommitment": hex::encode(escrow.source_after_commitment),
        "sourceBeforeSequence": escrow.source_before_sequence,
        "proofDigest": hex::encode(escrow.proof_digest),
    })
}

pub(super) fn settlement_json(order: &SettlementOrder) -> Value {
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
    })
}

pub(super) fn product_order_json(order: &ProductSettlementOrder) -> Value {
    json!({
        "settlement": settlement_json(&order.settlement),
        "venueID": hex::encode(order.venue_id),
        "defmiID": hex::encode(order.defmi_id),
        "makerEntityCommitment": hex::encode(order.maker_entity_commitment),
        "takerEntityCommitment": hex::encode(order.taker_entity_commitment),
        "rfqNullifier": hex::encode(order.rfq_nullifier),
        "takerAuthorizationDigest": hex::encode(order.taker_authorization_digest),
        "makerPolicyDigest": hex::encode(order.maker_policy_digest),
        "makerMandateDigest": hex::encode(order.maker_mandate_digest),
        "takerMandateDigest": hex::encode(order.taker_mandate_digest),
        "typedInstructionDigest": hex::encode(order.typed_instruction_digest),
        "quoteProofDigest": hex::encode(order.quote_proof_digest),
        "priceLimitProofDigest": hex::encode(order.price_limit_proof_digest),
        "dvpProofDigest": hex::encode(order.dvp_proof_digest),
        "quantityCommitment": hex::encode(order.quantity_commitment),
        "cashCommitment": hex::encode(order.cash_commitment),
        "tradedAssetID": hex::encode(order.traded_asset_id),
        "assetLinkProofDigest": hex::encode(order.asset_link_proof_digest),
        "admissionReceiptDigest": hex::encode(order.admission_receipt_digest),
        "admissionEpoch": order.admission_epoch,
        "admissionSequence": order.admission_sequence,
        "reservations": order.reservations.iter().map(|reservation| json!({
            "role": reservation.role.as_str(),
            "reserveReceiptDigest": hex::encode(reservation.reserve_receipt_digest),
            "transition": transition_json(&reservation.transition),
        })).collect::<Vec<_>>(),
    })
}

pub(super) fn product_batch_json(batch: &ProductSettlementBatch) -> Value {
    json!({
        "batchID": hex::encode(batch.batch_id),
        "venueID": hex::encode(batch.venue_id),
        "defmiID": hex::encode(batch.defmi_id),
        "admissionEpoch": batch.admission_epoch,
        "members": batch.members.iter().map(|member| json!({
            "admissionSequence": member.admission_sequence,
            "settlementStatement": hex::encode(member.settlement_statement),
        })).collect::<Vec<_>>(),
    })
}

pub(super) fn product_release_json(order: &ProductReleaseOrder) -> Value {
    json!({
        "transition": transition_json(&order.transition),
        "role": order.role.as_str(),
        "reserveReceiptDigest": hex::encode(order.reserve_receipt_digest),
        "typedInstructionDigest": hex::encode(order.typed_instruction_digest),
        "releaseNullifier": hex::encode(order.release_nullifier),
        "releaseDeadline": order.release_deadline,
        "assetID": hex::encode(order.asset_id),
        "assetLinkProofDigest": hex::encode(order.asset_link_proof_digest),
        "refundLeg": {
            "handle": hex::encode(order.refund_leg.handle),
            "assetID": hex::encode(order.refund_leg.asset_id),
            "beforeCommitment": hex::encode(order.refund_leg.before_commitment),
            "afterCommitment": hex::encode(order.refund_leg.after_commitment),
            "beforeSequence": order.refund_leg.before_sequence,
        },
    })
}

pub(super) fn csd_issuer_json(issuer: &CsdIssuerDefinition) -> Value {
    json!({
        "issuerID": hex::encode(issuer.issuer_id),
        "code": issuer.code,
        "jurisdiction": issuer.jurisdiction,
        "operatorEntityCommitment": hex::encode(issuer.operator_entity_commitment),
        "publicKey": hex::encode(issuer.public_key),
        "pqPublicKey": hex::encode(&issuer.pq_public_key),
        "permittedAssetIDs": issuer.permitted_asset_ids.iter().map(hex::encode).collect::<Vec<_>>(),
        "policyDigest": hex::encode(issuer.policy_digest),
        "validFrom": issuer.valid_from,
        "validUntil": issuer.valid_until,
    })
}

pub(super) fn csd_control_json(control: &CsdIssuerControl) -> Value {
    json!({
        "operationID": hex::encode(control.operation_id),
        "issuerID": hex::encode(control.issuer_id),
        "kind": control.kind.as_str(),
        "beforeSequence": control.before_sequence,
        "reasonDigest": hex::encode(control.reason_digest),
    })
}

pub(super) fn synthetic_note(
    asset_id: [u8; 32],
    seed: u64,
    value_commitment: [u8; 32],
    lock_id: [u8; 32],
) -> NoteOutput {
    let mut output = NoteOutput {
        note_id: ZERO,
        asset_id,
        one_time: (G * Scalar::from(seed * 3 + 1)).compress().to_bytes(),
        value_commitment,
        ephemeral: (G * Scalar::from(seed * 3 + 2)).compress().to_bytes(),
        encrypted_opening: zkpi_committee::standing_pool::NoteOpening::Recipient(
            zkfmi_crypto::test_support::note_envelope(),
        ),
        lock_id,
    };
    output.note_id = output.derived_id().expect("synthetic note identifier");
    output.validate().expect("valid synthetic note");
    output
}

pub(super) fn note_output_json(output: &NoteOutput) -> Value {
    json!({
        "noteID": hex::encode(output.note_id),
        "assetID": hex::encode(output.asset_id),
        "oneTime": hex::encode(output.one_time),
        "valueCommitment": hex::encode(output.value_commitment),
        "ephemeral": hex::encode(output.ephemeral),
        "encryptedOpening": output.encrypted_opening,
        "lockID": hex::encode(output.lock_id),
    })
}

pub(super) fn note_issuance_json(issuance: &NoteIssuance) -> Value {
    json!({
        "operationID": hex::encode(issuance.operation_id),
        "issuanceNonce": hex::encode(issuance.issuance_nonce),
        "issuerID": hex::encode(issuance.issuer_id),
        "issuedAt": issuance.issued_at,
        "output": note_output_json(&issuance.output),
        "proofDigest": hex::encode(issuance.proof_digest),
        "issuerSignature": hex::encode(issuance.issuer_signature.to_bytes()),
        "issuerPqSignature": hex::encode(&issuance.issuer_pq_signature),
    })
}

pub(super) fn note_spend_json(spend: &NoteSpend) -> Value {
    json!({
        "assetID": hex::encode(spend.asset_id),
        "ring": spend.ring.iter().map(hex::encode).collect::<Vec<_>>(),
        "ringRoot": hex::encode(spend.ring_root),
        "serialPoint": hex::encode(spend.serial_point),
        "inputLockID": hex::encode(spend.input_lock_id),
        "proofDigest": hex::encode(spend.proof_digest),
        "outputs": spend.outputs.iter().map(note_output_json).collect::<Vec<_>>(),
    })
}

pub(super) fn note_order_json(order: &NoteSettlementOrder) -> Value {
    let mut value = json!({
        "operationID": hex::encode(order.operation_id),
        "nullifier": hex::encode(order.nullifier),
        "deadline": order.deadline,
        "paymentInstructionDigest": hex::encode(order.payment_instruction_digest),
        "marketStatementDigest": hex::encode(order.market_statement_digest),
        "dvpProofDigest": hex::encode(order.dvp_proof_digest),
        "spends": order.spends.iter().map(note_spend_json).collect::<Vec<_>>(),
    });
    if let Some(output) = &order.consolidated_output {
        value
            .as_object_mut()
            .expect("note settlement test value is an object")
            .insert("consolidatedOutput".into(), note_output_json(output));
    }
    value
}

pub(super) fn note_materialization_json(value: &NoteClaimMaterialization) -> Value {
    json!({
        "operationID": hex::encode(value.operation_id),
        "claimID": hex::encode(value.claim_id),
        "output": note_output_json(&value.output),
        "ownershipProofDigest": hex::encode(value.ownership_proof_digest),
    })
}

pub(super) fn note_reservation_escrow_json(escrow: &NoteReservationEscrow) -> Value {
    json!({
        "spend": note_spend_json(&escrow.spend),
        "escrowNoteID": hex::encode(escrow.escrow_note_id),
        "delegationDigest": hex::encode(escrow.delegation_digest),
    })
}

pub(super) fn standing_note_pool_registration_json(
    registration: &StandingNotePoolRegistration,
) -> Value {
    json!({
        "operationID": hex::encode(registration.operation_id),
        "poolID": hex::encode(registration.pool_id),
        "venueID": hex::encode(registration.venue_id),
        "defmiID": hex::encode(registration.defmi_id),
        "entityCommitment": hex::encode(registration.entity_commitment),
        "policyDigest": hex::encode(registration.policy_digest),
        "mandateDigest": hex::encode(registration.mandate_digest),
        "assetID": hex::encode(registration.asset_id),
        "direction": registration.direction,
        "maximumAmountCommitment": hex::encode(registration.maximum_amount_commitment),
        "poolNoteID": hex::encode(registration.pool_note_id),
        "delegationDigest": hex::encode(registration.delegation_digest),
        "committeeEpoch": registration.committee_epoch,
        "validUntil": registration.valid_until,
        "spend": note_spend_json(&registration.spend),
    })
}

pub(super) fn standing_note_pool_allocation_json(allocation: &StandingNotePoolAllocation) -> Value {
    json!({
        "poolID": hex::encode(allocation.pool_id),
        "delegationDigest": hex::encode(allocation.delegation_digest),
        "committeeEpoch": allocation.committee_epoch,
        "expectedPoolSequence": allocation.expected_pool_sequence,
        "previousPoolNoteID": hex::encode(allocation.previous_pool_note_id),
        "previousAmountCommitment": hex::encode(allocation.previous_amount_commitment),
        "escrowNote": note_output_json(&allocation.escrow_note),
        "remainderNote": note_output_json(&allocation.remainder_note),
        "proofJobID": hex::encode(allocation.proof_job_id),
        "quoteProofDigest": hex::encode(allocation.quote_proof_digest),
        "dvpProofDigest": hex::encode(allocation.dvp_proof_digest),
        "remainderRangeProofDigest": hex::encode(allocation.remainder_range_proof_digest),
        "committeeSignature": hex::encode(&allocation.committee_signature),
        "pqAuthorization": allocation.pq_authorization,
    })
}

pub(super) fn authorized_standing_pool_allocation_transaction(
    state: &State,
    authorizer: &QuorumAuthorizer,
    signers: &BTreeMap<String, defmi::governance::GovernanceSigner>,
    transition: &CreditFacilityTransition,
    authorization: &ReservationAuthorization,
    allocation: &StandingNotePoolAllocation,
) -> Result<Vec<u8>, String> {
    let root = state.root();
    let statement = authorization.statement(transition)?;
    let approval = authorizer.approve(statement, root, signers)?;
    TransactionEnvelope::new(
        "defmivm.issueStandingNotePoolAllocation",
        json!({
            "transition": transition_json(transition),
            "authorization": reservation_authorization_json(authorization),
            "allocation": standing_note_pool_allocation_json(allocation),
            "approval": approval_json(&approval),
            "expectedBeforeRoot": hex::encode(root),
        }),
    )?
    .encode()
}

pub(super) fn authorized_note_reservation_transaction(
    state: &State,
    authorizer: &QuorumAuthorizer,
    signers: &BTreeMap<String, defmi::governance::GovernanceSigner>,
    transition: &CreditFacilityTransition,
    authorization: &ReservationAuthorization,
    escrow: &NoteReservationEscrow,
) -> Result<Vec<u8>, String> {
    let root = state.root();
    let statement = authorization.statement(transition)?;
    let approval = authorizer.approve(statement, root, signers)?;
    TransactionEnvelope::new(
        "defmivm.issueNoteProductReservation",
        json!({
            "transition": transition_json(transition),
            "authorization": reservation_authorization_json(authorization),
            "escrow": note_reservation_escrow_json(escrow),
            "approval": approval_json(&approval),
            "expectedBeforeRoot": hex::encode(root),
        }),
    )?
    .encode()
}

pub(super) fn opening_envelope_json(envelope: &OpeningEnvelope) -> Value {
    json!({
        "context": hex::encode(envelope.context),
        "threshold": envelope.threshold,
        "recipientView": hex::encode(envelope.recipient_view.compress().to_bytes()),
        "shares": envelope.shares.iter().map(|share| json!({
            "party": share.party,
            "recipientPublic": share.recipient_public,
                "sealed": share.sealed,
                "blindingAdjustment": hex::encode(share.blinding_adjustment.to_bytes()),
        })).collect::<Vec<_>>(),
    })
}

pub(super) fn note_claim_json(claim: &NoteClaim) -> Value {
    json!({
        "claimID": hex::encode(claim.claim_id),
        "assetID": hex::encode(claim.asset_id),
        "valueCommitment": hex::encode(claim.value_commitment),
        "recipientCommitment": hex::encode(claim.recipient_commitment),
        "authorization": claim.authorization,
        "sourceHoldID": hex::encode(claim.source_hold_id),
        "kind": claim.kind.as_str(),
        "openingEnvelope": opening_envelope_json(&claim.opening_envelope),
    })
}

pub(super) fn escrow_claim_spend_json(spend: &EscrowClaimSpend) -> Value {
    json!({
        "assetID": hex::encode(spend.asset_id),
        "holdID": hex::encode(spend.hold_id),
        "escrowNoteID": hex::encode(spend.escrow_note_id),
        "delegationDigest": hex::encode(spend.delegation_digest),
        "proofDigest": hex::encode(spend.proof_digest),
        "claims": spend.claims.iter().map(note_claim_json).collect::<Vec<_>>(),
    })
}

pub(super) fn delegated_note_order_json(order: &DelegatedNoteSettlementOrder) -> Value {
    json!({
        "operationID": hex::encode(order.operation_id),
        "nullifier": hex::encode(order.nullifier),
        "deadline": order.deadline,
        "paymentInstructionDigest": hex::encode(order.payment_instruction_digest),
        "marketStatementDigest": hex::encode(order.market_statement_digest),
        "dvpProofDigest": hex::encode(order.dvp_proof_digest),
        "spends": order.spends.iter().map(escrow_claim_spend_json).collect::<Vec<_>>(),
    })
}

pub(super) fn product_note_order_json(order: &ProductNoteSettlementOrder) -> Value {
    json!({
        "settlement": delegated_note_order_json(&order.settlement),
        "venueID": hex::encode(order.venue_id),
        "defmiID": hex::encode(order.defmi_id),
        "makerEntityCommitment": hex::encode(order.maker_entity_commitment),
        "takerEntityCommitment": hex::encode(order.taker_entity_commitment),
        "rfqNullifier": hex::encode(order.rfq_nullifier),
        "takerAuthorizationDigest": hex::encode(order.taker_authorization_digest),
        "makerPolicyDigest": hex::encode(order.maker_policy_digest),
        "makerMandateDigest": hex::encode(order.maker_mandate_digest),
        "takerMandateDigest": hex::encode(order.taker_mandate_digest),
        "typedInstructionDigest": hex::encode(order.typed_instruction_digest),
        "quoteProofDigest": hex::encode(order.quote_proof_digest),
        "priceLimitProofDigest": hex::encode(order.price_limit_proof_digest),
        "dvpProofDigest": hex::encode(order.dvp_proof_digest),
        "quantityCommitment": hex::encode(order.quantity_commitment),
        "cashCommitment": hex::encode(order.cash_commitment),
        "tradedAssetID": hex::encode(order.traded_asset_id),
        "assetLinkProofDigest": hex::encode(order.asset_link_proof_digest),
        "admissionReceiptDigest": hex::encode(order.admission_receipt_digest),
        "admissionEpoch": order.admission_epoch,
        "admissionSequence": order.admission_sequence,
        "reservations": order.reservations.iter().map(|reservation| json!({
            "role": reservation.role.as_str(),
            "reserveReceiptDigest": hex::encode(reservation.reserve_receipt_digest),
            "transition": transition_json(&reservation.transition),
        })).collect::<Vec<_>>(),
    })
}

pub(super) fn product_note_batch_json(batch: &ProductNoteSettlementBatch) -> Value {
    json!({
        "batchID": hex::encode(batch.batch_id),
        "venueID": hex::encode(batch.venue_id),
        "defmiID": hex::encode(batch.defmi_id),
        "admissionEpoch": batch.admission_epoch,
        "members": batch.members.iter().map(|member| json!({
            "admissionSequence": member.admission_sequence,
            "settlementStatement": hex::encode(member.settlement_statement),
        })).collect::<Vec<_>>(),
    })
}

pub(super) fn product_note_release_json(order: &ProductNoteReleaseOrder) -> Value {
    json!({
        "transition": transition_json(&order.transition),
        "role": order.role.as_str(),
        "reserveReceiptDigest": hex::encode(order.reserve_receipt_digest),
        "typedInstructionDigest": hex::encode(order.typed_instruction_digest),
        "releaseNullifier": hex::encode(order.release_nullifier),
        "releaseDeadline": order.release_deadline,
        "assetID": hex::encode(order.asset_id),
        "assetLinkProofDigest": hex::encode(order.asset_link_proof_digest),
        "escrowNoteID": hex::encode(order.escrow_note_id),
        "spend": note_spend_json(&order.spend),
    })
}

pub(super) fn synthetic_claim(
    asset_id: [u8; 32],
    hold_id: [u8; 32],
    kind: NoteClaimKind,
    value_commitment: [u8; 32],
    seed: u64,
) -> NoteClaim {
    let envelope = OpeningEnvelope::new(
        [seed as u8; 32],
        1,
        G * Scalar::from(seed * 4 + 1),
        vec![EncryptedOpeningShare {
            party: 1,
            recipient_public: zkfmi_crypto::test_support::opening_recipient_public(),
            sealed: zkfmi_crypto::test_support::threshold_opening_envelope(),
            blinding_adjustment: Scalar::from(seed * 4 + 4),
        }],
    )
    .expect("synthetic opening envelope");
    let mut claim = NoteClaim {
        claim_id: ZERO,
        asset_id,
        value_commitment,
        recipient_commitment: [seed as u8 + 1; 32],
        authorization: defmi::note_chain::ClaimAuthorizationCommitment {
            key_record_commitment: [seed as u8 + 2; 32],
            key_fingerprint: [seed as u8 + 3; 32],
        },
        source_hold_id: hold_id,
        kind,
        opening_envelope: envelope,
    };
    claim.claim_id = claim.derived_id().expect("synthetic claim identifier");
    claim.validate().expect("synthetic claim");
    claim
}

pub(super) fn object_has_signature_key(value: &Value) -> bool {
    match value {
        Value::Object(object) => object.iter().any(|(key, value)| {
            key.to_ascii_lowercase().contains("signature") || object_has_signature_key(value)
        }),
        Value::Array(values) => values.iter().any(object_has_signature_key),
        _ => false,
    }
}

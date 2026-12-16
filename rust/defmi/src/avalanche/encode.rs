use super::*;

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

pub(super) fn entity_approval_json(approval: &EntityApproval) -> Value {
    json!({
        "participantID": hex::encode(approval.participant_id),
        "keyPurpose": approval.key_purpose,
        "keyEpoch": approval.key_epoch,
        "statement": hex::encode(approval.statement),
        "signature": hex::encode(&approval.signature),
    })
}

pub(super) fn registry_configuration_json(configuration: &RegistryConfiguration) -> Value {
    json!({
        "operationID": hex::encode(configuration.operation_id),
        "domainID": hex::encode(configuration.domain_id),
        "templateDigest": hex::encode(configuration.template_digest),
        "schemaDigest": hex::encode(configuration.schema_digest),
        "templateVersion": configuration.template_version,
    })
}

pub(super) fn register_participant_json(registration: &RegisterParticipant) -> Value {
    let purpose_key = |key: &crate::participant::PurposeKey| {
        json!({
            "publicKey": hex::encode(key.public_key),
            "pqPublicKey": hex::encode(&key.pq_public_key),
            "epoch": key.epoch,
        })
    };
    let participant = &registration.participant;
    json!({
        "operationID": hex::encode(registration.operation_id),
        "participant": {
            "participantID": hex::encode(participant.participant_id),
            "legalEntityCredentialCommitment": hex::encode(participant.legal_entity_credential_commitment),
            "credentialIssuerID": hex::encode(participant.credential_issuer_id),
            "credentialSchemeDigest": hex::encode(participant.credential_scheme_digest),
            "jurisdiction": participant.jurisdiction,
            "roles": participant.roles,
            "keys": {
                "admin": purpose_key(&participant.keys.admin),
                "settlement": purpose_key(&participant.keys.settlement),
                "quote": purpose_key(&participant.keys.quote),
                "mpcInput": purpose_key(&participant.keys.mpc_input),
                "emergency": purpose_key(&participant.keys.emergency),
            },
            "policyDigest": hex::encode(participant.policy_digest),
            "validFrom": participant.valid_from,
            "validUntil": participant.valid_until,
        },
    })
}

pub(super) fn participant_control_json(control: &ParticipantControl) -> Value {
    json!({
        "operationID": hex::encode(control.operation_id),
        "participantID": hex::encode(control.participant_id),
        "expectedSequence": control.expected_sequence,
        "kind": control.kind,
        "reasonDigest": hex::encode(control.reason_digest),
    })
}

pub(super) fn participant_key_rotation_json(rotation: &RotateParticipantKey) -> Value {
    json!({
        "operationID": hex::encode(rotation.operation_id),
        "participantID": hex::encode(rotation.participant_id),
        "expectedSequence": rotation.expected_sequence,
        "purpose": rotation.purpose,
        "newKey": {
            "publicKey": hex::encode(rotation.new_key.public_key),
            "pqPublicKey": hex::encode(&rotation.new_key.pq_public_key),
            "epoch": rotation.new_key.epoch,
        },
    })
}

pub(super) fn mpc_service_json(service: &MpcService) -> Value {
    json!({
        "operationID": hex::encode(service.operation_id),
        "serviceID": hex::encode(service.service_id),
        "kind": service.kind,
        "programDigest": hex::encode(service.program_digest),
        "schemaDigest": hex::encode(service.schema_digest),
        "committeeEpoch": service.committee_epoch,
        "threshold": service.threshold,
        "members": service.members.iter().map(|member| json!({
            "nodeID": hex::encode(member.node_id),
            "operatorParticipantID": hex::encode(member.operator_participant_id),
            "publicKey": hex::encode(member.public_key),
        })).collect::<Vec<_>>(),
        "validFrom": service.valid_from,
        "validUntil": service.valid_until,
    })
}

pub(super) fn account_binding_json(binding: &AccountBinding) -> Value {
    json!({
        "operationID": hex::encode(binding.operation_id),
        "bindingID": hex::encode(binding.binding_id),
        "participantID": hex::encode(binding.participant_id),
        "accountCommitment": hex::encode(binding.account_commitment),
        "assetID": hex::encode(binding.asset_id),
        "kind": binding.kind,
        "controlProofDigest": hex::encode(binding.control_proof_digest),
        "validFrom": binding.valid_from,
        "validUntil": binding.valid_until,
        "expectedParticipantSequence": binding.expected_participant_sequence,
    })
}

pub(super) fn participant_service_binding_json(binding: &ParticipantServiceBinding) -> Value {
    json!({
        "operationID": hex::encode(binding.operation_id),
        "bindingID": hex::encode(binding.binding_id),
        "participantID": hex::encode(binding.participant_id),
        "serviceID": hex::encode(binding.service_id),
        "serviceEpoch": binding.service_epoch,
        "inputPublicKey": hex::encode(binding.input_public_key),
        "capabilityDigest": hex::encode(binding.capability_digest),
        "validFrom": binding.valid_from,
        "validUntil": binding.valid_until,
        "expectedParticipantSequence": binding.expected_participant_sequence,
    })
}

pub(super) fn standing_mandate_json(mandate: &StandingMandate) -> Value {
    json!({
        "operationID": hex::encode(mandate.operation_id),
        "mandateID": hex::encode(mandate.mandate_id),
        "participantID": hex::encode(mandate.participant_id),
        "serviceID": hex::encode(mandate.service_id),
        "serviceBindingID": hex::encode(mandate.service_binding_id),
        "role": mandate.role,
        "accountBindingIDs": mandate.account_binding_ids.iter().map(hex::encode).collect::<Vec<_>>(),
        "permittedAssetIDs": mandate.permitted_asset_ids.iter().map(hex::encode).collect::<Vec<_>>(),
        "permittedDestinationDomains": mandate.permitted_destination_domains.iter().map(hex::encode).collect::<Vec<_>>(),
        "limitCommitment": hex::encode(mandate.limit_commitment),
        "limitPolicyDigest": hex::encode(mandate.limit_policy_digest),
        "settlementPolicyDigest": hex::encode(mandate.settlement_policy_digest),
        "maxActiveReservations": mandate.max_active_reservations,
        "validFrom": mandate.valid_from,
        "validUntil": mandate.valid_until,
        "expectedParticipantSequence": mandate.expected_participant_sequence,
        "automaticSettlement": mandate.automatic_settlement,
    })
}

pub(super) fn mandate_control_json(control: &MandateControl) -> Value {
    json!({
        "operationID": hex::encode(control.operation_id),
        "mandateID": hex::encode(control.mandate_id),
        "expectedMandateSequence": control.expected_mandate_sequence,
        "kind": control.kind,
        "reasonDigest": hex::encode(control.reason_digest),
    })
}

pub(super) fn mandate_reservation_json(reservation: &MandateReservation) -> Value {
    json!({
        "operationID": hex::encode(reservation.operation_id),
        "reservationID": hex::encode(reservation.reservation_id),
        "mandateID": hex::encode(reservation.mandate_id),
        "serviceID": hex::encode(reservation.service_id),
        "serviceEpoch": reservation.service_epoch,
        "accountBindingID": hex::encode(reservation.account_binding_id),
        "assetID": hex::encode(reservation.asset_id),
        "amountCommitment": hex::encode(reservation.amount_commitment),
        "underlyingReservationDigest": hex::encode(reservation.underlying_reservation_digest),
        "admissionReceiptDigest": hex::encode(reservation.admission_receipt_digest),
        "limitProofDigest": hex::encode(reservation.limit_proof_digest),
        "zkpiDigest": hex::encode(reservation.zkpi_digest),
        "expiresAt": reservation.expires_at,
        "expectedMandateSequence": reservation.expected_mandate_sequence,
    })
}

pub(super) fn mandate_reservation_transition_json(
    transition: &MandateReservationTransition,
) -> Value {
    json!({
        "operationID": hex::encode(transition.operation_id),
        "reservationID": hex::encode(transition.reservation_id),
        "expectedMandateSequence": transition.expected_mandate_sequence,
        "kind": transition.kind,
        "settlementDigest": hex::encode(transition.settlement_digest),
        "transitionProofDigest": hex::encode(transition.transition_proof_digest),
    })
}

pub(super) fn asset_json(asset: &AssetDefinition) -> Value {
    json!({
        "assetID": hex::encode(asset.asset_id),
        "code": asset.code,
        "kind": asset.kind.as_str(),
        "decimals": asset.decimals,
        "termsDigest": hex::encode(asset.terms_digest),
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

pub(super) fn csd_issuer_control_json(control: &CsdIssuerControl) -> Value {
    json!({
        "operationID": hex::encode(control.operation_id),
        "issuerID": hex::encode(control.issuer_id),
        "kind": control.kind.as_str(),
        "beforeSequence": control.before_sequence,
        "reasonDigest": hex::encode(control.reason_digest),
    })
}

pub(super) fn opening_json(opening: &AccountOpening) -> Value {
    json!({
        "handle": hex::encode(opening.handle),
        "assetID": hex::encode(opening.asset_id),
        "commitment": hex::encode(opening.commitment),
        "issuanceNonce": hex::encode(opening.issuance_nonce),
    })
}

pub(super) fn guarantor_json(guarantor: &GuarantorDefinition) -> Value {
    json!({
        "guarantorID": hex::encode(guarantor.guarantor_id),
        "kind": guarantor.kind.as_str(),
        "name": guarantor.name,
        "publicKey": hex::encode(guarantor.public_key),
        "pqPublicKey": hex::encode(&guarantor.pq_public_key),
        "riskPolicyDigest": hex::encode(guarantor.risk_policy_digest),
    })
}

pub(super) fn credit_grant_json(grant: &CreditFacilityGrant) -> Value {
    json!({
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
    })
}

pub(super) fn credit_transition_json(transition: &CreditFacilityTransition) -> Value {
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

pub(super) fn credit_control_json(control: &CreditFacilityControl) -> Value {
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

pub(super) fn credit_amendment_json(amendment: &CreditFacilityAmendment) -> Value {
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

pub(super) fn order_json(order: &SettlementOrder) -> Value {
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
            .expect("admission batch wire value is an object")
            .insert("firstSequence".into(), json!(plan.first_sequence));
    }
    value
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

pub(super) fn admission_attestation_json(value: &NodeAdmissionAttestation) -> Value {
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
}

pub(super) fn admission_lanes_json(values: &[Vec<NodeAdmissionAttestation>]) -> Value {
    Value::Array(
        values
            .iter()
            .map(|lane| Value::Array(lane.iter().map(admission_attestation_json).collect()))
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

pub(super) fn product_release_json(order: &ProductReleaseOrder) -> Value {
    json!({
        "transition": credit_transition_json(&order.transition),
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

pub(super) fn product_order_json(order: &ProductSettlementOrder) -> Value {
    json!({
        "settlement": order_json(&order.settlement),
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
            "transition": credit_transition_json(&reservation.transition),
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
            .expect("note settlement wire value is an object")
            .insert("consolidatedOutput".into(), note_output_json(output));
    }
    value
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
        "openingEnvelope": {
            "context": hex::encode(claim.opening_envelope.context),
            "threshold": claim.opening_envelope.threshold,
            "recipientView": hex::encode(claim.opening_envelope.recipient_view.compress().to_bytes()),
            "shares": claim.opening_envelope.shares.iter().map(|share| json!({
                "party": share.party,
                "recipientPublic": share.recipient_public,
                    "sealed": share.sealed,
                    "blindingAdjustment": hex::encode(share.blinding_adjustment.to_bytes()),
            })).collect::<Vec<_>>(),
        },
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

pub(super) fn note_claim_materialization_json(value: &NoteClaimMaterialization) -> Value {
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

pub(super) fn note_product_release_json(order: &ProductNoteReleaseOrder) -> Value {
    json!({
        "transition": credit_transition_json(&order.transition),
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

pub(super) fn note_product_no_fill_release_json(order: &ProductNoteNoFillReleaseOrder) -> Value {
    json!({
        "release": note_product_release_json(&order.release),
        "venueID": hex::encode(order.venue_id),
        "defmiID": hex::encode(order.defmi_id),
        "admissionEpoch": order.admission_epoch,
        "admissionSequence": order.admission_sequence,
        "noFillEvidenceDigest": hex::encode(order.no_fill_evidence_digest),
    })
}

pub(super) fn no_fill_evidence_json(evidence: &MpcNoFillEvidence) -> Value {
    json!({
        "signedTakerMandate": BASE64.encode(&evidence.signed_taker_mandate),
        "publicResultAttestations": BASE64.encode(&evidence.public_result_attestations),
        "fillMask": evidence.fill_mask,
    })
}

pub(super) fn note_product_order_json(order: &ProductNoteSettlementOrder) -> Value {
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
            "transition": credit_transition_json(&reservation.transition),
        })).collect::<Vec<_>>(),
    })
}

pub(super) fn note_product_batch_json(batch: &ProductNoteSettlementBatch) -> Value {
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

pub(super) fn product_settlement_evidence_json(
    evidence: &ProductSettlementEvidence,
) -> Result<Value, String> {
    evidence.validate_encoding()?;
    Ok(json!({
        "typedInstruction": BASE64.encode(&evidence.typed_instruction),
        "quoteVerification": BASE64.encode(&evidence.quote_verification),
        "priceLimitProof": BASE64.encode(&evidence.price_limit_proof),
        "dvpProofs": BASE64.encode(&evidence.dvp_proofs),
        "mpcExecutionAttestations": BASE64.encode(&evidence.mpc_execution_attestations),
        "assetLink": {
            "announcement": hex::encode(evidence.asset_link.announcement.compress().to_bytes()),
            "response": hex::encode(evidence.asset_link.response.to_bytes()),
        },
    }))
}

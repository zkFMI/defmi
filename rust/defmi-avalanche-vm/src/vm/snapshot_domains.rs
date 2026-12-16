use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn canonical_domain_snapshot(
    method: &str,
    params: &Value,
    state: &State,
    state_root: &str,
    accepted_height: u64,
    accepted_at: u64,
    accepted_block_id: Id,
) -> Result<Value, RpcFailure> {
    match method {
        "defmivm.crossDomain" => {
            if params.as_object().is_none_or(|object| !object.is_empty()) {
                return Err(RpcFailure::InvalidParams(
                    "crossDomain takes an empty object".into(),
                ));
            }
            let domain = state.cross_domain_local_domain.as_ref().map(|domain| {
                json!({
                    "networkID": domain.network_id,
                    "chainID": hex::encode(domain.chain_id),
                    "defmiID": hex::encode(domain.defmi_id),
                    "domainID": hex::encode(domain.id()),
                })
            });
            let mut prepared = 0u64;
            let mut armed = 0u64;
            let mut claimed = 0u64;
            let mut refunded = 0u64;
            for record in state.cross_domain.legs.values() {
                match record.status {
                    defmi::cross_domain::LegStatus::Prepared => prepared += 1,
                    defmi::cross_domain::LegStatus::Armed => armed += 1,
                    defmi::cross_domain::LegStatus::Claimed => claimed += 1,
                    defmi::cross_domain::LegStatus::Refunded => refunded += 1,
                }
            }
            Ok(json!({
                "stateRoot": state_root,
                "localDomain": domain,
                "legCount": state.cross_domain.legs.len(),
                "consumedReceiptCount": state.cross_domain.consumed_receipts.len(),
                "committeeCount": state.cross_domain_committees.len(),
                "status": {
                    "prepared": prepared,
                    "armed": armed,
                    "claimed": claimed,
                    "refunded": refunded,
                }
            }))
        }
        "defmivm.crossDomainOpsStatus" => {
            if params.as_object().is_none_or(|object| !object.is_empty()) {
                return Err(RpcFailure::InvalidParams(
                    "crossDomainOpsStatus takes an empty object".into(),
                ));
            }
            let domain = state.cross_domain_local_domain.as_ref().map(|domain| {
                json!({
                    "networkID": domain.network_id,
                    "chainID": hex::encode(domain.chain_id),
                    "defmiID": hex::encode(domain.defmi_id),
                    "domainID": hex::encode(domain.id()),
                })
            });
            let mut prepared = 0u64;
            let mut armed = 0u64;
            let mut claimed = 0u64;
            let mut refunded = 0u64;
            let mut pending_escrows = Vec::new();
            for (leg_id, record) in &state.cross_domain.legs {
                match record.status {
                    defmi::cross_domain::LegStatus::Prepared => prepared += 1,
                    defmi::cross_domain::LegStatus::Armed => armed += 1,
                    defmi::cross_domain::LegStatus::Claimed => claimed += 1,
                    defmi::cross_domain::LegStatus::Refunded => refunded += 1,
                }
                if matches!(
                    record.status,
                    defmi::cross_domain::LegStatus::Prepared
                        | defmi::cross_domain::LegStatus::Armed
                ) {
                    let status_label = match record.status {
                        defmi::cross_domain::LegStatus::Prepared => "prepared",
                        defmi::cross_domain::LegStatus::Armed => "armed",
                        _ => unreachable!(),
                    };
                    let arm_deadline_passed = accepted_at > record.prepare.arm_deadline;
                    let claim_deadline_passed = accepted_at > record.prepare.claim_deadline;
                    let peer_refunded = matches!(
                        record.peer_finality,
                        Some(defmi::cross_domain::PeerFinality::Refunded(_))
                    );
                    let refundable_by_time = (record.status
                        == defmi::cross_domain::LegStatus::Prepared
                        || (record.status == defmi::cross_domain::LegStatus::Armed
                            && peer_refunded))
                        && accepted_at >= record.prepare.refund_after;
                    pending_escrows.push(json!({
                        "localLegID": hex::encode(leg_id),
                        "remoteDomainID": hex::encode(record.prepare.remote_domain.id()),
                        "status": status_label,
                        "preparedAt": record.prepared_at,
                        "armedAt": record.armed_at,
                        "armDeadline": record.prepare.arm_deadline,
                        "claimDeadline": record.prepare.claim_deadline,
                        "refundAfter": record.prepare.refund_after,
                        "armDeadlinePassed": arm_deadline_passed,
                        "claimDeadlinePassed": claim_deadline_passed,
                        "refundableByTime": refundable_by_time,
                        "peerFinality": record.peer_finality,
                        "remotePrepareReceipt": record.remote_prepare_receipt.map(hex::encode),
                        "remoteClaimReceipt": record.remote_claim_receipt.map(hex::encode),
                    }));
                }
            }
            let committees: Vec<Value> = state
                .cross_domain_committees
                .values()
                .map(|committee| {
                    json!({
                        "domainID": hex::encode(committee.domain.id()),
                        "networkID": committee.domain.network_id,
                        "chainID": hex::encode(committee.domain.chain_id),
                        "defmiID": hex::encode(committee.domain.defmi_id),
                        "epoch": committee.epoch,
                        "quorumWeight": committee.quorum_weight,
                        "memberCount": committee.members.len(),
                    })
                })
                .collect();
            Ok(json!({
                "stateRoot": state_root,
                "acceptedHeight": accepted_height,
                "acceptedAt": accepted_at,
                "blockID": accepted_block_id.to_string(),
                "blockIDHex": hex::encode(accepted_block_id.0),
                "localDomain": domain,
                "peerFinalityRequired": state.cross_domain.peer_finality_required,
                "committees": committees,
                "legCount": state.cross_domain.legs.len(),
                "consumedReceiptCount": state.cross_domain.consumed_receipts.len(),
                "status": {
                    "prepared": prepared,
                    "armed": armed,
                    "claimed": claimed,
                    "refunded": refunded,
                },
                "pendingEscrows": pending_escrows,
            }))
        }
        "defmivm.crossDomainLeg" => {
            let (leg_id, _) = snapshot_id(params, "localLegID")?;
            let record =
                state.cross_domain.legs.get(&leg_id).ok_or_else(|| {
                    RpcFailure::Application("cross-domain leg was not found".into())
                })?;
            Ok(json!({
                "stateRoot": state_root,
                "acceptedHeight": accepted_height,
                "acceptedAt": accepted_at,
                "blockID": accepted_block_id.to_string(),
                "blockIDHex": hex::encode(accepted_block_id.0),
                "localLegID": hex::encode(leg_id),
                "localDomain": {
                    "networkID": record.prepare.local_domain.network_id,
                    "chainID": hex::encode(record.prepare.local_domain.chain_id),
                    "defmiID": hex::encode(record.prepare.local_domain.defmi_id),
                },
                "remoteDomain": {
                    "networkID": record.prepare.remote_domain.network_id,
                    "chainID": hex::encode(record.prepare.remote_domain.chain_id),
                    "defmiID": hex::encode(record.prepare.remote_domain.defmi_id),
                },
                "expectedRemotePrepareBinding": hex::encode(record.prepare.expected_remote_prepare_binding),
                "expectedRemoteClaimBinding": hex::encode(record.prepare.expected_remote_claim_binding),
                "ownerCommitment": hex::encode(record.prepare.owner_commitment),
                "escrowCommitment": hex::encode(record.prepare.escrow_commitment),
                "destinationCommitment": hex::encode(record.prepare.destination_commitment),
                "assetCommitment": hex::encode(record.prepare.asset_commitment),
                "amountCommitment": hex::encode(record.prepare.amount_commitment),
                "localInstructionDigest": hex::encode(record.prepare.local_instruction_digest),
                "localRelationProofDigest": hex::encode(record.prepare.local_relation_proof_digest),
                "reserveTransferDigest": hex::encode(record.prepare.reserve_transfer_digest),
                "claimTransferDigest": hex::encode(record.prepare.claim_transfer_digest),
                "refundTransferDigest": hex::encode(record.prepare.refund_transfer_digest),
                "armDeadline": record.prepare.arm_deadline,
                "claimDeadline": record.prepare.claim_deadline,
                "refundAfter": record.prepare.refund_after,
                "releaseCondition": hex::encode(record.prepare.release_condition),
                "status": match record.status {
                    defmi::cross_domain::LegStatus::Prepared => "prepared",
                    defmi::cross_domain::LegStatus::Armed => "armed",
                    defmi::cross_domain::LegStatus::Claimed => "claimed",
                    defmi::cross_domain::LegStatus::Refunded => "refunded",
                },
                "preparedAt": record.prepared_at,
                "armedAt": record.armed_at,
                "claimedAt": record.claimed_at,
                "refundedAt": record.refunded_at,
                "peerFinalityRequired": state.cross_domain.peer_finality_required,
                "peerFinality": record.peer_finality,
                "remotePrepareReceipt": record.remote_prepare_receipt.map(hex::encode),
                "remoteClaimReceipt": record.remote_claim_receipt.map(hex::encode),
            }))
        }
        "defmivm.crossDomainCommittee" => {
            let object = params.as_object().ok_or_else(|| {
                RpcFailure::InvalidParams("crossDomainCommittee params must be an object".into())
            })?;
            if object.len() != 2 {
                return Err(RpcFailure::InvalidParams(
                    "crossDomainCommittee needs domainID and epoch".into(),
                ));
            }
            let domain_id = object
                .get("domainID")
                .and_then(Value::as_str)
                .ok_or_else(|| RpcFailure::InvalidParams("domainID must be hex".into()))?;
            let domain_id: [u8; 32] = hex::decode(domain_id)
                .map_err(|_| RpcFailure::InvalidParams("domainID must be hex".into()))?
                .try_into()
                .map_err(|_| RpcFailure::InvalidParams("domainID must be 32 bytes".into()))?;
            let epoch = object
                .get("epoch")
                .and_then(Value::as_u64)
                .ok_or_else(|| RpcFailure::InvalidParams("epoch must be an integer".into()))?;
            let key = crate::state::cross_domain_committee_key(&domain_id, epoch);
            let committee = state.cross_domain_committees.get(&key).ok_or_else(|| {
                RpcFailure::Application("cross-domain committee was not found".into())
            })?;
            Ok(json!({
                "stateRoot": state_root,
                "domain": {
                    "networkID": committee.domain.network_id,
                    "chainID": hex::encode(committee.domain.chain_id),
                    "defmiID": hex::encode(committee.domain.defmi_id),
                    "domainID": hex::encode(committee.domain.id()),
                },
                "epoch": committee.epoch,
                "quorumWeight": committee.quorum_weight,
                "members": committee.members.iter().map(|member| json!({
                    "memberID": hex::encode(member.member_id),
                    "key": member.key,
                    "weight": member.weight,
                })).collect::<Vec<_>>(),
            }))
        }
        "defmivm.bojLiquidity" => {
            if params.as_object().is_none_or(|object| !object.is_empty()) {
                return Err(RpcFailure::InvalidParams(
                    "bojLiquidity takes an empty object".into(),
                ));
            }
            let mut active = 0u64;
            let mut shortfall = 0u64;
            let mut overdue = 0u64;
            let mut suspended = 0u64;
            for participant in state.boj_liquidity.participants.values() {
                match participant.status {
                    defmi::central_bank_liquidity::ParticipantStatus::Active => active += 1,
                    defmi::central_bank_liquidity::ParticipantStatus::CollateralShortfall => {
                        shortfall += 1
                    }
                    defmi::central_bank_liquidity::ParticipantStatus::Overdue => overdue += 1,
                    defmi::central_bank_liquidity::ParticipantStatus::Suspended => suspended += 1,
                }
            }
            Ok(json!({
                "stateRoot": state_root,
                "acceptedHeight": accepted_height,
                "acceptedAt": accepted_at,
                "blockID": accepted_block_id.to_string(),
                "participantCount": state.boj_liquidity.participants.len(),
                "collateralLotCount": state.boj_liquidity.collateral_lots.len(),
                "reservationCount": state.boj_liquidity.reservations.len(),
                "settlementCount": state.boj_liquidity.completed_settlements.len(),
                "fundsReceiptCount": state.boj_liquidity.applied_funds_receipts.len(),
                "status": {
                    "active": active,
                    "collateralShortfall": shortfall,
                    "overdue": overdue,
                    "suspended": suspended,
                },
            }))
        }
        "defmivm.bojParticipant" => {
            let (entity_id, key) = snapshot_id(params, "legalEntityID")?;
            let participant =
                state.boj_liquidity.participants.get(&key).ok_or_else(|| {
                    RpcFailure::Application("BOJ participant was not found".into())
                })?;
            let collateral_value = state
                .boj_liquidity
                .collateral_value(&entity_id)
                .map_err(|error| RpcFailure::Application(error.to_string()))?;
            let live_reserved = state
                .boj_liquidity
                .live_reserved(&entity_id, accepted_at)
                .map_err(|error| RpcFailure::Application(error.to_string()))?;
            let available_headroom = state
                .boj_liquidity
                .available_headroom(&entity_id, accepted_at)
                .map_err(|error| RpcFailure::Application(error.to_string()))?;
            Ok(json!({
                "stateRoot": state_root,
                "acceptedHeight": accepted_height,
                "acceptedAt": accepted_at,
                "blockID": accepted_block_id.to_string(),
                "legalEntityID": hex::encode(entity_id),
                "fundsAccountID": hex::encode(participant.funds_account_id),
                "jgbAccountID": hex::encode(participant.jgb_account_id),
                "currentAccountBalanceYen": participant.current_account_balance_yen,
                "otherSecuredExposureYen": participant.other_secured_exposure_yen,
                "intradayOverdraftYen": participant.intraday_overdraft_yen,
                "liveReservedYen": live_reserved,
                "collateralValueYen": collateral_value,
                "availableHeadroomYen": available_headroom,
                "businessDay": participant.business_day,
                "repaymentDeadline": participant.repayment_deadline,
                "businessDayClosed": participant.business_day_closed,
                "sequence": participant.sequence,
                "status": match participant.status {
                    defmi::central_bank_liquidity::ParticipantStatus::Active => "active",
                    defmi::central_bank_liquidity::ParticipantStatus::CollateralShortfall => "collateral_shortfall",
                    defmi::central_bank_liquidity::ParticipantStatus::Overdue => "overdue",
                    defmi::central_bank_liquidity::ParticipantStatus::Suspended => "suspended",
                },
            }))
        }
        "defmivm.bojCollateral" => {
            let (lot_id, key) = snapshot_id(params, "lotID")?;
            let lot = state
                .boj_liquidity
                .collateral_lots
                .get(&key)
                .ok_or_else(|| {
                    RpcFailure::Application("JGB collateral lot was not found".into())
                })?;
            let collateral_value = lot
                .collateral_value_yen()
                .map_err(|error| RpcFailure::Application(error.to_string()))?;
            Ok(json!({
                "stateRoot": state_root,
                "acceptedHeight": accepted_height,
                "acceptedAt": accepted_at,
                "blockID": accepted_block_id.to_string(),
                "lotID": hex::encode(lot_id),
                "assetID": hex::encode(lot.asset_id),
                "ownerLegalEntityID": hex::encode(lot.owner_legal_entity_id),
                "faceValueYen": lot.face_value_yen,
                "marketPricePer100Micros": lot.market_price_per_100_micros,
                "indexRatioPpm": lot.index_ratio_ppm,
                "valuationRateBps": lot.valuation_rate_bps,
                "valuationEpoch": lot.valuation_epoch,
                "collateralValueYen": collateral_value,
                "pledged": lot.pledged,
                "sequence": lot.sequence,
            }))
        }
        "defmivm.participantRegistry" => {
            if params.as_object().is_none_or(|object| !object.is_empty()) {
                return Err(RpcFailure::InvalidParams(
                    "participantRegistry takes an empty object".into(),
                ));
            }
            let registry = &state.participant_registry;
            let mut active = 0u64;
            let mut suspended = 0u64;
            let mut revoked = 0u64;
            for participant in registry.participants.values() {
                match participant.status {
                    defmi::participant::ParticipantStatus::Active => active += 1,
                    defmi::participant::ParticipantStatus::Suspended => suspended += 1,
                    defmi::participant::ParticipantStatus::Revoked => revoked += 1,
                }
            }
            Ok(json!({
                "stateRoot": state_root,
                "acceptedHeight": accepted_height,
                "acceptedAt": accepted_at,
                "blockID": accepted_block_id.to_string(),
                "configuration": registry.configuration.as_ref().map(|configuration| json!({
                    "domainID": hex::encode(configuration.domain_id),
                    "templateDigest": hex::encode(configuration.template_digest),
                    "schemaDigest": hex::encode(configuration.schema_digest),
                    "templateVersion": configuration.template_version,
                })),
                "participantCount": registry.participants.len(),
                "accountBindingCount": registry.account_bindings.len(),
                "serviceCount": registry.services.len(),
                "serviceBindingCount": registry.service_bindings.len(),
                "mandateCount": registry.mandates.len(),
                "reservationCount": registry.reservations.len(),
                "status": {
                    "active": active,
                    "suspended": suspended,
                    "revoked": revoked,
                },
            }))
        }
        "defmivm.participant" => {
            let (participant_id, key) = snapshot_id(params, "participantID")?;
            let record = state
                .participant_registry
                .participants
                .get(&key)
                .ok_or_else(|| RpcFailure::Application("participant was not found".into()))?;
            let purpose_key = |key: &defmi::participant::PurposeKey| {
                json!({
                    "publicKey": hex::encode(key.public_key),
                    "pqPublicKey": hex::encode(&key.pq_public_key),
                    "epoch": key.epoch,
                })
            };
            Ok(json!({
                "stateRoot": state_root,
                "participantID": hex::encode(participant_id),
                "legalEntityCredentialCommitment": hex::encode(record.legal_entity_credential_commitment),
                "credentialIssuerID": hex::encode(record.credential_issuer_id),
                "credentialSchemeDigest": hex::encode(record.credential_scheme_digest),
                "jurisdiction": record.jurisdiction,
                "roles": record.roles,
                "keys": {
                    "admin": purpose_key(&record.keys.admin),
                    "settlement": purpose_key(&record.keys.settlement),
                    "quote": purpose_key(&record.keys.quote),
                    "mpcInput": purpose_key(&record.keys.mpc_input),
                    "emergency": purpose_key(&record.keys.emergency),
                },
                "policyDigest": hex::encode(record.policy_digest),
                "validFrom": record.valid_from,
                "validUntil": record.valid_until,
                "sequence": record.sequence,
                "status": record.status,
            }))
        }
        "defmivm.mpcService" => {
            let (service_id, key) = snapshot_id(params, "serviceID")?;
            let service = state
                .participant_registry
                .services
                .get(&key)
                .ok_or_else(|| RpcFailure::Application("MPC service was not found".into()))?;
            Ok(json!({
                "stateRoot": state_root,
                "serviceID": hex::encode(service_id),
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
                "sequence": service.sequence,
                "status": service.status,
            }))
        }
        "defmivm.participantAccountBinding" => {
            let (binding_id, key) = snapshot_id(params, "bindingID")?;
            let binding = state
                .participant_registry
                .account_bindings
                .get(&key)
                .ok_or_else(|| RpcFailure::Application("account binding was not found".into()))?;
            Ok(json!({
                "stateRoot": state_root,
                "bindingID": hex::encode(binding_id),
                "participantID": hex::encode(binding.participant_id),
                "accountCommitment": hex::encode(binding.account_commitment),
                "assetID": hex::encode(binding.asset_id),
                "kind": binding.kind,
                "controlProofDigest": hex::encode(binding.control_proof_digest),
                "validFrom": binding.valid_from,
                "validUntil": binding.valid_until,
                "sequence": binding.sequence,
                "active": binding.active,
            }))
        }
        "defmivm.participantServiceBinding" => {
            let (binding_id, key) = snapshot_id(params, "bindingID")?;
            let binding = state
                .participant_registry
                .service_bindings
                .get(&key)
                .ok_or_else(|| RpcFailure::Application("service binding was not found".into()))?;
            Ok(json!({
                "stateRoot": state_root,
                "bindingID": hex::encode(binding_id),
                "participantID": hex::encode(binding.participant_id),
                "serviceID": hex::encode(binding.service_id),
                "serviceEpoch": binding.service_epoch,
                "inputPublicKey": hex::encode(binding.input_public_key),
                "capabilityDigest": hex::encode(binding.capability_digest),
                "validFrom": binding.valid_from,
                "validUntil": binding.valid_until,
                "sequence": binding.sequence,
                "active": binding.active,
            }))
        }
        "defmivm.standingMandate" => {
            let (mandate_id, key) = snapshot_id(params, "mandateID")?;
            let mandate = state
                .participant_registry
                .mandates
                .get(&key)
                .ok_or_else(|| RpcFailure::Application("standing mandate was not found".into()))?;
            Ok(json!({
                "stateRoot": state_root,
                "mandateID": hex::encode(mandate_id),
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
                "activeReservations": mandate.active_reservations,
                "validFrom": mandate.valid_from,
                "validUntil": mandate.valid_until,
                "sequence": mandate.sequence,
                "automaticSettlement": mandate.automatic_settlement,
                "status": mandate.status,
            }))
        }
        "defmivm.mandateReservation" => {
            let (reservation_id, key) = snapshot_id(params, "reservationID")?;
            let reservation = state
                .participant_registry
                .reservations
                .get(&key)
                .ok_or_else(|| {
                    RpcFailure::Application("mandate reservation was not found".into())
                })?;
            Ok(json!({
                "stateRoot": state_root,
                "reservationID": hex::encode(reservation_id),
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
                "status": reservation.status,
                "settlementDigest": hex::encode(reservation.settlement_digest),
            }))
        }
        "defmivm.bojReservation" => {
            let (reservation_id, key) = snapshot_id(params, "reservationID")?;
            let reservation = state.boj_liquidity.reservations.get(&key).ok_or_else(|| {
                RpcFailure::Application("intraday reservation was not found".into())
            })?;
            Ok(json!({
                "stateRoot": state_root,
                "acceptedHeight": accepted_height,
                "acceptedAt": accepted_at,
                "blockID": accepted_block_id.to_string(),
                "reservationID": hex::encode(reservation_id),
                "legalEntityID": hex::encode(reservation.legal_entity_id),
                "instructionCommitment": hex::encode(reservation.instruction_commitment),
                "amountYen": reservation.amount_yen,
                "expiresAt": reservation.expires_at,
                "live": reservation.status == defmi::central_bank_liquidity::ReservationStatus::Active
                    && accepted_at < reservation.expires_at,
                "status": match reservation.status {
                    defmi::central_bank_liquidity::ReservationStatus::Active => "active",
                    defmi::central_bank_liquidity::ReservationStatus::Consumed => "consumed",
                    defmi::central_bank_liquidity::ReservationStatus::Released => "released",
                },
                "consumedYen": reservation.consumed_yen,
            }))
        }
        _ => Err(RpcFailure::MethodNotFound),
    }
}

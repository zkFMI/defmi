use super::*;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AcceptedTransition {
    pub tx_id: String,
    pub block_id: String,
    pub height: u64,
    pub statement: [u8; 32],
    pub before_root: [u8; 32],
    pub after_root: [u8; 32],
}

/// Complete input to one atomic standing-pool split and product settlement.
/// Grouping these references prevents callers from accidentally reordering or
/// omitting one of the two linked authorizations when crossing an RPC boundary.
#[derive(Clone, Copy)]
pub struct StandingPoolProductSettlementRequest<'a> {
    pub allocation_transition: &'a CreditFacilityTransition,
    pub allocation_authorization: &'a ReservationAuthorization,
    pub allocation: &'a StandingNotePoolAllocation,
    pub allocation_approval: &'a QuorumApproval,
    pub order: &'a ProductNoteSettlementOrder,
    pub evidence: &'a ProductSettlementEvidence,
}

pub(super) fn result_object(value: &Value) -> Result<&serde_json::Map<String, Value>, String> {
    value
        .as_object()
        .ok_or_else(|| "L1 returned a malformed canonical-state snapshot".to_string())
}

pub(super) fn result_hex32(
    object: &serde_json::Map<String, Value>,
    name: &str,
) -> Result<[u8; 32], String> {
    let raw = object
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("L1 snapshot is missing {name}"))?;
    hex::decode(raw)
        .map_err(|_| format!("L1 snapshot {name} is not hexadecimal"))?
        .try_into()
        .map_err(|_| format!("L1 snapshot {name} is not 32 bytes"))
}

pub(super) fn result_u64(
    object: &serde_json::Map<String, Value>,
    name: &str,
) -> Result<u64, String> {
    object
        .get(name)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("L1 snapshot is missing numeric {name}"))
}

pub(super) fn result_string<'a>(
    object: &'a serde_json::Map<String, Value>,
    name: &str,
) -> Result<&'a str, String> {
    object
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("L1 snapshot is missing {name}"))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalCreditFacility {
    pub state_root: [u8; 32],
    pub facility: CreditFacilitySnapshot,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalAsset {
    pub state_root: [u8; 32],
    pub definition: AssetDefinition,
    pub active: bool,
}

impl CanonicalAsset {
    pub(super) fn parse(value: &Value) -> Result<Self, String> {
        let object = result_object(value)?;
        let decimals = result_u64(object, "decimals")?;
        let definition = AssetDefinition {
            asset_id: result_hex32(object, "assetID")?,
            code: result_string(object, "code")?.to_string(),
            kind: AssetKind::parse(result_string(object, "kind")?)?,
            decimals: decimals
                .try_into()
                .map_err(|_| "L1 asset decimals exceed u8".to_string())?,
            terms_digest: result_hex32(object, "termsDigest")?,
        };
        definition.body()?;
        Ok(Self {
            state_root: result_hex32(object, "stateRoot")?,
            definition,
            active: object
                .get("active")
                .and_then(Value::as_bool)
                .ok_or_else(|| "L1 asset is missing active status".to_string())?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalGuarantor {
    pub state_root: [u8; 32],
    pub definition: GuarantorDefinition,
    pub active: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalSettlementVerifier {
    pub state_root: [u8; 32],
    pub config: SettlementVerifierConfig,
    pub statement: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalAdmissionCursor {
    pub state_root: [u8; 32],
    pub venue_id: [u8; 32],
    pub epoch: u64,
    pub last_sequence: u64,
    pub next_sequence: u64,
}

impl CanonicalAdmissionCursor {
    pub(super) fn parse(value: &Value) -> Result<Self, String> {
        let object = result_object(value)?;
        let last_sequence = result_u64(object, "lastSequence")?;
        let next_sequence = result_u64(object, "nextSequence")?;
        if result_u64(object, "epoch")? == 0
            || next_sequence
                != last_sequence
                    .checked_add(1)
                    .ok_or_else(|| "L1 admission sequence is exhausted".to_string())?
        {
            return Err("L1 admission cursor is not canonical".into());
        }
        Ok(Self {
            state_root: result_hex32(object, "stateRoot")?,
            venue_id: result_hex32(object, "venueID")?,
            epoch: result_u64(object, "epoch")?,
            last_sequence,
            next_sequence,
        })
    }
}

impl CanonicalSettlementVerifier {
    pub(super) fn parse(value: &Value) -> Result<Self, String> {
        let object = result_object(value)?;
        let config = SettlementVerifierConfig {
            venue_id: result_hex32(object, "venueID")?,
            defmi_id: result_hex32(object, "defmiID")?,
            epoch: result_u64(object, "epoch")?,
            quote_registry_digest: result_hex32(object, "quoteRegistryDigest")?,
            quote_eligibility_bits: result_u64(object, "quoteEligibilityBits")?
                .try_into()
                .map_err(|_| "L1 quote eligibility width exceeds u16".to_string())?,
            quote_span_bits: result_u64(object, "quoteSpanBits")?
                .try_into()
                .map_err(|_| "L1 quote span width exceeds u16".to_string())?,
            amount_bits: result_u64(object, "amountBits")?
                .try_into()
                .map_err(|_| "L1 amount width exceeds u16".to_string())?,
            price_bits: result_u64(object, "priceBits")?
                .try_into()
                .map_err(|_| "L1 price width exceeds u16".to_string())?,
            max_horizon: result_u64(object, "maxHorizon")?,
            frost_public_package: BASE64
                .decode(result_string(object, "frostPublicPackage")?)
                .map_err(|_| "L1 FROST public package is not base64".to_string())?,
            pq_committee: serde_json::from_value(
                object
                    .get("pqCommittee")
                    .ok_or("L1 PQ committee is absent")?
                    .clone(),
            )
            .map_err(|error| format!("L1 PQ committee is invalid: {error}"))?,
            valid_from: result_u64(object, "validFrom")?,
            valid_until: result_u64(object, "validUntil")?,
        };
        config.validate()?;
        let statement = result_hex32(object, "statement")?;
        if config.statement()? != statement {
            return Err("L1 settlement verifier statement differs from its fields".into());
        }
        Ok(Self {
            state_root: result_hex32(object, "stateRoot")?,
            config,
            statement,
        })
    }
}

impl CanonicalGuarantor {
    pub(super) fn parse(value: &Value) -> Result<Self, String> {
        let object = result_object(value)?;
        let definition = GuarantorDefinition {
            guarantor_id: result_hex32(object, "guarantorID")?,
            kind: GuarantorKind::parse(result_string(object, "kind")?)?,
            name: result_string(object, "name")?.to_string(),
            public_key: result_hex32(object, "publicKey")?,
            pq_public_key: hex::decode(result_string(object, "pqPublicKey")?)
                .map_err(|error| error.to_string())?,
            risk_policy_digest: result_hex32(object, "riskPolicyDigest")?,
        };
        definition.body()?;
        Ok(Self {
            state_root: result_hex32(object, "stateRoot")?,
            definition,
            active: object
                .get("active")
                .and_then(Value::as_bool)
                .ok_or_else(|| "L1 guarantor is missing active status".to_string())?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalCsdIssuer {
    pub state_root: [u8; 32],
    pub definition: CsdIssuerDefinition,
    pub status: String,
    pub sequence: u64,
}

impl CanonicalCsdIssuer {
    pub(super) fn parse(value: &Value) -> Result<Self, String> {
        let object = result_object(value)?;
        let public_key = result_hex32(object, "publicKey")?;
        let assets = object
            .get("permittedAssetIDs")
            .and_then(Value::as_array)
            .ok_or_else(|| "L1 CSD issuer is missing permittedAssetIDs".to_string())?
            .iter()
            .map(|value| {
                let encoded = value
                    .as_str()
                    .ok_or_else(|| "L1 CSD asset identifier is not text".to_string())?;
                hex::decode(encoded)
                    .map_err(|_| "L1 CSD asset identifier is not hexadecimal".to_string())?
                    .try_into()
                    .map_err(|_| "L1 CSD asset identifier is not 32 bytes".to_string())
            })
            .collect::<Result<Vec<[u8; 32]>, String>>()?;
        let definition = CsdIssuerDefinition {
            issuer_id: result_hex32(object, "issuerID")?,
            code: result_string(object, "code")?.to_string(),
            jurisdiction: result_string(object, "jurisdiction")?.to_string(),
            operator_entity_commitment: result_hex32(object, "operatorEntityCommitment")?,
            public_key,
            pq_public_key: hex::decode(result_string(object, "pqPublicKey")?)
                .map_err(|_| "L1 CSD PQ public key is not hexadecimal".to_string())?,
            permitted_asset_ids: assets,
            policy_digest: result_hex32(object, "policyDigest")?,
            valid_from: result_u64(object, "validFrom")?,
            valid_until: result_u64(object, "validUntil")?,
        };
        definition.body()?;
        let status = result_string(object, "status")?.to_string();
        if !matches!(status.as_str(), "active" | "suspended" | "revoked") {
            return Err("L1 CSD issuer has an unknown status".into());
        }
        Ok(Self {
            state_root: result_hex32(object, "stateRoot")?,
            definition,
            status,
            sequence: result_u64(object, "sequence")?,
        })
    }
}

impl CanonicalCreditFacility {
    pub(super) fn parse(value: &Value) -> Result<Self, String> {
        let object = result_object(value)?;
        Ok(Self {
            state_root: result_hex32(object, "stateRoot")?,
            facility: CreditFacilitySnapshot {
                facility_id: result_hex32(object, "facilityID")?,
                guarantor_id: result_hex32(object, "guarantorID")?,
                beneficiary_commitment: result_hex32(object, "beneficiaryCommitment")?,
                rail_asset_id: result_hex32(object, "railAssetID")?,
                cap_commitment: result_hex32(object, "capCommitment")?,
                available_commitment: result_hex32(object, "availableCommitment")?,
                held_commitment: result_hex32(object, "heldCommitment")?,
                outstanding_commitment: result_hex32(object, "outstandingCommitment")?,
                overlimit_commitment: result_hex32(object, "overlimitCommitment")?,
                collateral_commitment: result_hex32(object, "collateralCommitment")?,
                risk_policy_digest: result_hex32(object, "riskPolicyDigest")?,
                valid_from: result_u64(object, "validFrom")?,
                valid_until: result_u64(object, "validUntil")?,
                status: CreditFacilityStatus::parse(result_string(object, "status")?)?,
                sequence: result_u64(object, "sequence")?,
            },
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalCreditHold {
    pub state_root: [u8; 32],
    pub hold_id: [u8; 32],
    pub facility_id: [u8; 32],
    pub query_commitment: [u8; 32],
    pub amount_commitment: [u8; 32],
    pub expires_at: u64,
    pub status: String,
    pub settlement_digest: [u8; 32],
    pub created_sequence: u64,
    pub updated_sequence: u64,
}

impl CanonicalCreditHold {
    pub(super) fn parse(value: &Value) -> Result<Self, String> {
        let object = result_object(value)?;
        let status = result_string(object, "status")?.to_string();
        if !matches!(status.as_str(), "active" | "released" | "consumed") {
            return Err("L1 snapshot contains an invalid credit-hold status".into());
        }
        Ok(Self {
            state_root: result_hex32(object, "stateRoot")?,
            hold_id: result_hex32(object, "holdID")?,
            facility_id: result_hex32(object, "facilityID")?,
            query_commitment: result_hex32(object, "queryCommitment")?,
            amount_commitment: result_hex32(object, "amountCommitment")?,
            expires_at: result_u64(object, "expiresAt")?,
            status,
            settlement_digest: result_hex32(object, "settlementDigest")?,
            created_sequence: result_u64(object, "createdSequence")?,
            updated_sequence: result_u64(object, "updatedSequence")?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalNote {
    pub state_root: [u8; 32],
    pub output: NoteOutput,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalNoteSerial {
    pub state_root: [u8; 32],
    pub serial_point: [u8; 32],
    pub spent: bool,
}

impl CanonicalNoteSerial {
    pub(super) fn parse(value: &Value) -> Result<Self, String> {
        let object = result_object(value)?;
        Ok(Self {
            state_root: result_hex32(object, "stateRoot")?,
            serial_point: result_hex32(object, "serialPoint")?,
            spent: object
                .get("spent")
                .and_then(Value::as_bool)
                .ok_or_else(|| "L1 note-serial snapshot has no spent flag".to_string())?,
        })
    }
}

impl CanonicalNote {
    pub(super) fn parse(value: &Value) -> Result<Self, String> {
        let object = result_object(value)?;
        let output = NoteOutput {
            note_id: result_hex32(object, "noteID")?,
            asset_id: result_hex32(object, "assetID")?,
            one_time: result_hex32(object, "oneTime")?,
            value_commitment: result_hex32(object, "valueCommitment")?,
            ephemeral: result_hex32(object, "ephemeral")?,
            encrypted_opening: serde_json::from_value(
                object
                    .get("encryptedOpening")
                    .cloned()
                    .ok_or("missing encrypted opening")?,
            )
            .map_err(|e| e.to_string())?,
            lock_id: result_hex32(object, "lockID")?,
        };
        output.validate()?;
        Ok(Self {
            state_root: result_hex32(object, "stateRoot")?,
            output,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalNotePage {
    pub state_root: [u8; 32],
    pub notes: Vec<NoteOutput>,
    pub next: Option<[u8; 32]>,
}

impl CanonicalNotePage {
    pub(super) fn parse(value: &Value) -> Result<Self, String> {
        let object = result_object(value)?;
        let root = result_hex32(object, "stateRoot")?;
        let values = object
            .get("notes")
            .and_then(Value::as_array)
            .ok_or_else(|| "L1 note page has no note array".to_string())?;
        let mut notes = Vec::with_capacity(values.len());
        for value in values {
            let note = CanonicalNote::parse(value)?;
            if note.state_root != root {
                return Err("L1 note page mixes different state roots".into());
            }
            notes.push(note.output);
        }
        let next = match object.get("next").and_then(Value::as_str) {
            None | Some("") => None,
            Some(value) => Some(
                hex::decode(value)
                    .map_err(|_| "L1 note cursor is not hexadecimal".to_string())?
                    .try_into()
                    .map_err(|_| "L1 note cursor is not 32 bytes".to_string())?,
            ),
        };
        Ok(Self {
            state_root: root,
            notes,
            next,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalNoteReservation {
    pub state_root: [u8; 32],
    pub accepted_height: u64,
    pub hold_id: [u8; 32],
    pub escrow_note_id: [u8; 32],
    pub asset_id: [u8; 32],
    pub amount_commitment: [u8; 32],
    pub proof_digest: [u8; 32],
    pub delegation_digest: [u8; 32],
    /// Canonical statement that created the reservation.  This remains stable
    /// while `settlement_digest` is zero for an active hold, so clients can
    /// safely recover the original reserve receipt after a retry or restart.
    pub reserve_receipt_digest: [u8; 32],
    pub status: String,
    pub settlement_digest: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalApplicationReservation {
    pub state_root: [u8; 32],
    pub accepted_height: u64,
    pub binding: ApplicationReservationBinding,
    pub escrow_note_id: [u8; 32],
    pub proof_digest: [u8; 32],
    pub reserve_receipt_digest: [u8; 32],
    pub status: String,
    pub settlement_digest: [u8; 32],
    pub sequence: u64,
    pub remaining_commitment: [u8; 32],
    pub head_receipt: [u8; 32],
    pub remaining_opening: Option<crate::application_settlement::ApplicationOpening>,
}

impl CanonicalApplicationReservation {
    pub(super) fn parse(value: &Value) -> Result<Self, String> {
        let object = result_object(value)?;
        let binding: ApplicationReservationBinding = serde_json::from_value(
            object
                .get("binding")
                .cloned()
                .ok_or_else(|| "application reserve readback lacks its binding".to_string())?,
        )
        .map_err(|_| "application reserve readback binding is malformed")?;
        binding.validate()?;
        let status = result_string(object, "status")?.to_string();
        if !matches!(status.as_str(), "active" | "released" | "consumed") {
            return Err("application reserve readback status is invalid".into());
        }
        Ok(Self {
            state_root: result_hex32(object, "stateRoot")?,
            accepted_height: result_u64(object, "acceptedHeight")?,
            sequence: result_u64(object, "sequence")?,
            remaining_commitment: result_hex32(object, "remainingCommitment")?,
            head_receipt: result_hex32(object, "headReceipt")?,
            remaining_opening: serde_json::from_value(
                object
                    .get("remainingOpening")
                    .cloned()
                    .unwrap_or(Value::Null),
            )
            .map_err(|_| "application remaining opening is malformed")?,
            binding,
            escrow_note_id: result_hex32(object, "escrowNoteID")?,
            proof_digest: result_hex32(object, "proofDigest")?,
            reserve_receipt_digest: result_hex32(object, "reserveReceiptDigest")?,
            status,
            settlement_digest: result_hex32(object, "settlementDigest")?,
        })
    }
}

impl CanonicalNoteReservation {
    pub(super) fn parse(value: &Value) -> Result<Self, String> {
        let object = result_object(value)?;
        let status = result_string(object, "status")?.to_string();
        if !matches!(status.as_str(), "active" | "released" | "consumed") {
            return Err("L1 snapshot contains an invalid note-reservation status".into());
        }
        Ok(Self {
            state_root: result_hex32(object, "stateRoot")?,
            accepted_height: result_u64(object, "acceptedHeight")?,
            hold_id: result_hex32(object, "holdID")?,
            escrow_note_id: result_hex32(object, "escrowNoteID")?,
            asset_id: result_hex32(object, "assetID")?,
            amount_commitment: result_hex32(object, "amountCommitment")?,
            proof_digest: result_hex32(object, "proofDigest")?,
            delegation_digest: result_hex32(object, "delegationDigest")?,
            reserve_receipt_digest: result_hex32(object, "reserveReceiptDigest")?,
            status,
            settlement_digest: result_hex32(object, "settlementDigest")?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalStandingNotePool {
    pub state_root: [u8; 32],
    pub pool_id: [u8; 32],
    pub venue_id: [u8; 32],
    pub defmi_id: [u8; 32],
    pub entity_commitment: [u8; 32],
    pub policy_digest: [u8; 32],
    pub mandate_digest: [u8; 32],
    pub asset_id: [u8; 32],
    pub direction: u8,
    pub maximum_amount_commitment: [u8; 32],
    pub current_pool_note_id: [u8; 32],
    pub delegation_digest: [u8; 32],
    pub committee_epoch: u64,
    pub valid_until: u64,
    pub sequence: u64,
    pub status: String,
    pub statement: [u8; 32],
}

impl CanonicalStandingNotePool {
    pub(super) fn parse(value: &Value) -> Result<Self, String> {
        let object = result_object(value)?;
        let status = result_string(object, "status")?.to_string();
        if status != "active" {
            return Err("L1 snapshot contains an invalid standing-note-pool status".into());
        }
        let direction = result_u64(object, "direction")?;
        Ok(Self {
            state_root: result_hex32(object, "stateRoot")?,
            pool_id: result_hex32(object, "poolID")?,
            venue_id: result_hex32(object, "venueID")?,
            defmi_id: result_hex32(object, "defmiID")?,
            entity_commitment: result_hex32(object, "entityCommitment")?,
            policy_digest: result_hex32(object, "policyDigest")?,
            mandate_digest: result_hex32(object, "mandateDigest")?,
            asset_id: result_hex32(object, "assetID")?,
            direction: direction
                .try_into()
                .map_err(|_| "standing-note-pool direction exceeds u8".to_string())?,
            maximum_amount_commitment: result_hex32(object, "maximumAmountCommitment")?,
            current_pool_note_id: result_hex32(object, "currentPoolNoteID")?,
            delegation_digest: result_hex32(object, "delegationDigest")?,
            committee_epoch: result_u64(object, "committeeEpoch")?,
            valid_until: result_u64(object, "validUntil")?,
            sequence: result_u64(object, "sequence")?,
            status,
            statement: result_hex32(object, "statement")?,
        })
    }
}

/// Read-only result of replaying one standing-pool allocation against the
/// current canonical root. The VM has not committed any of these fields; the
/// result exists solely to bind the final typed zkPI to the exact intermediate
/// root that the atomic settlement transaction will reproduce.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StandingNotePoolAllocationPreview {
    pub before_state_root: [u8; 32],
    pub after_state_root: [u8; 32],
    pub statement: [u8; 32],
    pub pool_id: [u8; 32],
    pub current_pool_note_id: [u8; 32],
    pub pool_sequence: u64,
    pub reservation_hold_id: [u8; 32],
    pub escrow_note_id: [u8; 32],
    pub reservation_asset_id: [u8; 32],
    pub reservation_amount_commitment: [u8; 32],
    pub reservation_proof_digest: [u8; 32],
    pub reservation_delegation_digest: [u8; 32],
    pub reserve_receipt_digest: [u8; 32],
    pub reservation_status: String,
    pub hold_facility_id: [u8; 32],
    pub hold_query_commitment: [u8; 32],
    pub hold_amount_commitment: [u8; 32],
    pub hold_expires_at: u64,
    pub hold_status: String,
    pub facility: CreditFacilitySnapshot,
}

impl StandingNotePoolAllocationPreview {
    pub(super) fn parse(value: &Value) -> Result<Self, String> {
        let object = result_object(value)?;
        let pool = object
            .get("pool")
            .ok_or_else(|| "L1 allocation preview is missing pool".to_string())
            .and_then(result_object)?;
        let reservation = object
            .get("reservation")
            .ok_or_else(|| "L1 allocation preview is missing reservation".to_string())
            .and_then(result_object)?;
        let hold = object
            .get("hold")
            .ok_or_else(|| "L1 allocation preview is missing hold".to_string())
            .and_then(result_object)?;
        let facility = object
            .get("facility")
            .ok_or_else(|| "L1 allocation preview is missing facility".to_string())
            .and_then(result_object)?;
        let reservation_status = result_string(reservation, "status")?.to_string();
        let hold_status = result_string(hold, "status")?.to_string();
        if reservation_status != "active" || hold_status != "active" {
            return Err("L1 allocation preview did not produce active Maker covenants".into());
        }
        let snapshot = CreditFacilitySnapshot {
            facility_id: result_hex32(facility, "facilityID")?,
            guarantor_id: result_hex32(facility, "guarantorID")?,
            beneficiary_commitment: result_hex32(facility, "beneficiaryCommitment")?,
            rail_asset_id: result_hex32(facility, "railAssetID")?,
            cap_commitment: result_hex32(facility, "capCommitment")?,
            available_commitment: result_hex32(facility, "availableCommitment")?,
            held_commitment: result_hex32(facility, "heldCommitment")?,
            outstanding_commitment: result_hex32(facility, "outstandingCommitment")?,
            overlimit_commitment: result_hex32(facility, "overlimitCommitment")?,
            collateral_commitment: result_hex32(facility, "collateralCommitment")?,
            risk_policy_digest: result_hex32(facility, "riskPolicyDigest")?,
            valid_from: result_u64(facility, "validFrom")?,
            valid_until: result_u64(facility, "validUntil")?,
            status: CreditFacilityStatus::parse(result_string(facility, "status")?)?,
            sequence: result_u64(facility, "sequence")?,
        };
        Ok(Self {
            before_state_root: result_hex32(object, "beforeStateRoot")?,
            after_state_root: result_hex32(object, "afterStateRoot")?,
            statement: result_hex32(object, "statement")?,
            pool_id: result_hex32(pool, "poolID")?,
            current_pool_note_id: result_hex32(pool, "currentPoolNoteID")?,
            pool_sequence: result_u64(pool, "sequence")?,
            reservation_hold_id: result_hex32(reservation, "holdID")?,
            escrow_note_id: result_hex32(reservation, "escrowNoteID")?,
            reservation_asset_id: result_hex32(reservation, "assetID")?,
            reservation_amount_commitment: result_hex32(reservation, "amountCommitment")?,
            reservation_proof_digest: result_hex32(reservation, "proofDigest")?,
            reservation_delegation_digest: result_hex32(reservation, "delegationDigest")?,
            reserve_receipt_digest: result_hex32(reservation, "reserveReceiptDigest")?,
            reservation_status,
            hold_facility_id: result_hex32(hold, "facilityID")?,
            hold_query_commitment: result_hex32(hold, "queryCommitment")?,
            hold_amount_commitment: result_hex32(hold, "amountCommitment")?,
            hold_expires_at: result_u64(hold, "expiresAt")?,
            hold_status,
            facility: snapshot,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalNoteClaim {
    pub state_root: [u8; 32],
    pub claim_id: [u8; 32],
    pub asset_id: [u8; 32],
    pub value_commitment: [u8; 32],
    pub recipient_commitment: [u8; 32],
    pub authorization: crate::note_chain::ClaimAuthorizationCommitment,
    pub source_hold_id: [u8; 32],
    pub kind: NoteClaimKind,
    pub status: String,
    pub settlement_digest: [u8; 32],
    pub materialization: [u8; 32],
    pub opening_envelope: OpeningEnvelope,
}

impl CanonicalNoteClaim {
    pub(super) fn parse(value: &Value) -> Result<Self, String> {
        let object = result_object(value)?;
        let kind = match result_string(object, "kind")? {
            "delivery" => NoteClaimKind::Delivery,
            "refund" => NoteClaimKind::Refund,
            _ => return Err("L1 snapshot contains an invalid note-claim kind".into()),
        };
        let status = result_string(object, "status")?.to_string();
        if !matches!(status.as_str(), "active" | "materialized") {
            return Err("L1 snapshot contains an invalid note-claim status".into());
        }
        let opening = object
            .get("openingEnvelope")
            .and_then(Value::as_object)
            .ok_or_else(|| "L1 snapshot is missing openingEnvelope".to_string())?;
        let recipient_view = CompressedRistretto(result_hex32(opening, "recipientView")?)
            .decompress()
            .ok_or_else(|| "L1 opening recipient is not canonical".to_string())?;
        let shares = opening
            .get("shares")
            .and_then(Value::as_array)
            .ok_or_else(|| "L1 snapshot is missing opening shares".to_string())?
            .iter()
            .map(|value| {
                let share = result_object(value)?;
                let scalar = |name: &str| {
                    Option::<Scalar>::from(Scalar::from_canonical_bytes(result_hex32(share, name)?))
                        .ok_or_else(|| format!("L1 opening {name} is not canonical"))
                };
                Ok(EncryptedOpeningShare {
                    party: usize::try_from(result_u64(share, "party")?)
                        .map_err(|_| "L1 opening party is too large".to_string())?,
                    recipient_public: serde_json::from_value(
                        share
                            .get("recipientPublic")
                            .cloned()
                            .ok_or("L1 opening recipient key missing")?,
                    )
                    .map_err(|e| e.to_string())?,
                    sealed: serde_json::from_value(
                        share
                            .get("sealed")
                            .cloned()
                            .ok_or("L1 opening ciphertext missing")?,
                    )
                    .map_err(|e| e.to_string())?,
                    blinding_adjustment: scalar("blindingAdjustment")?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let opening_envelope = OpeningEnvelope::new(
            result_hex32(opening, "context")?,
            usize::try_from(result_u64(opening, "threshold")?)
                .map_err(|_| "L1 opening threshold is too large".to_string())?,
            recipient_view,
            shares,
        )?;
        Ok(Self {
            state_root: result_hex32(object, "stateRoot")?,
            claim_id: result_hex32(object, "claimID")?,
            asset_id: result_hex32(object, "assetID")?,
            value_commitment: result_hex32(object, "valueCommitment")?,
            recipient_commitment: result_hex32(object, "recipientCommitment")?,
            authorization: serde_json::from_value(
                object
                    .get("authorization")
                    .cloned()
                    .ok_or_else(|| "L1 snapshot is missing claim authorization".to_string())?,
            )
            .map_err(|_| "L1 claim authorization is malformed".to_string())?,
            source_hold_id: result_hex32(object, "sourceHoldID")?,
            kind,
            status,
            settlement_digest: result_hex32(object, "settlementDigest")?,
            materialization: result_hex32(object, "materialization")?,
            opening_envelope,
        })
    }

    /// Reconstruct the public claim statement stored by DeFMI.  The canonical
    /// snapshot carries lifecycle metadata in addition to these immutable
    /// fields; callers use this projection when verifying recipient-side
    /// materialization without trusting a coordinator-supplied claim.
    pub fn claim(&self) -> Result<NoteClaim, String> {
        let claim = NoteClaim {
            claim_id: self.claim_id,
            asset_id: self.asset_id,
            value_commitment: self.value_commitment,
            recipient_commitment: self.recipient_commitment,
            authorization: self.authorization,
            source_hold_id: self.source_hold_id,
            kind: self.kind,
            opening_envelope: self.opening_envelope.clone(),
        };
        claim.validate()?;
        Ok(claim)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalNoteClaimPage {
    pub state_root: [u8; 32],
    pub claims: Vec<CanonicalNoteClaim>,
    pub next: Option<[u8; 32]>,
}

impl CanonicalNoteClaimPage {
    pub(super) fn parse(value: &Value) -> Result<Self, String> {
        let object = result_object(value)?;
        let state_root = result_hex32(object, "stateRoot")?;
        let values = object
            .get("claims")
            .and_then(Value::as_array)
            .ok_or_else(|| "L1 note-claim page has no claim array".to_string())?;
        let mut claims = Vec::with_capacity(values.len());
        for value in values {
            let claim = CanonicalNoteClaim::parse(value)?;
            if claim.state_root != state_root {
                return Err("L1 note-claim page mixes different state roots".into());
            }
            claims.push(claim);
        }
        let next = match object.get("next").and_then(Value::as_str) {
            None | Some("") => None,
            Some(value) => Some(
                hex::decode(value)
                    .map_err(|_| "L1 note-claim cursor is not hexadecimal".to_string())?
                    .try_into()
                    .map_err(|_| "L1 note-claim cursor is not 32 bytes".to_string())?,
            ),
        };
        Ok(Self {
            state_root,
            claims,
            next,
        })
    }
}

/// Explicit five-state consensus finality contract shared across the VM, SDK,
/// and participant outboxes.
///
/// State-synced or restored nodes may know a transaction was applied without
/// retaining its historical block receipt (`AcceptedWithoutReceipt`). Callers
/// must treat `AcceptedWithoutReceipt` as final (never reissue) and fetch full
/// receipt details from an archival/history-retaining node before closing
/// downstream accounting reconciliation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TransactionFinality {
    Unknown,
    Pending,
    AcceptedWithoutReceipt { tx_id: String },
    AcceptedWithReceipt(AcceptedTransition),
    Rejected { tx_id: String, reason: String },
}

impl TransactionFinality {
    pub fn parse(expected_tx_id: &str, value: &Value) -> Result<Self, String> {
        let object = value
            .as_object()
            .ok_or_else(|| "L1 returned a malformed txStatus payload".to_string())?;
        if let Some(returned_id) = object.get("txID").and_then(Value::as_str) {
            if returned_id != expected_tx_id {
                return Err(format!(
                    "L1 txStatus txID mismatch: expected {expected_tx_id}, got {returned_id}"
                ));
            }
        }
        match object.get("status").and_then(Value::as_str) {
            Some("accepted") => {
                let receipt_available = object
                    .get("receiptAvailable")
                    .and_then(Value::as_bool)
                    .unwrap_or_else(|| object.contains_key("blockID"));
                if receipt_available {
                    Ok(Self::AcceptedWithReceipt(AcceptedTransition::parse(value)?))
                } else {
                    Ok(Self::AcceptedWithoutReceipt {
                        tx_id: expected_tx_id.to_string(),
                    })
                }
            }
            Some("pending" | "processing") => Ok(Self::Pending),
            Some("unknown") => Ok(Self::Unknown),
            Some("rejected") => Ok(Self::Rejected {
                tx_id: expected_tx_id.to_string(),
                reason: object
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("unspecified")
                    .to_string(),
            }),
            other => Err(format!("L1 returned unknown transaction status {other:?}")),
        }
    }

    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::AcceptedWithoutReceipt { .. }
                | Self::AcceptedWithReceipt(_)
                | Self::Rejected { .. }
        )
    }

    pub fn is_accepted(&self) -> bool {
        matches!(
            self,
            Self::AcceptedWithoutReceipt { .. } | Self::AcceptedWithReceipt(_)
        )
    }
}

impl AcceptedTransition {
    pub fn parse(value: &Value) -> Result<Self, String> {
        let object = value
            .as_object()
            .ok_or_else(|| "L1 returned a malformed acceptance receipt".to_string())?;
        let parse = |name: &str| -> Result<[u8; 32], String> {
            hex::decode(
                object
                    .get(name)
                    .and_then(Value::as_str)
                    .ok_or_else(|| "L1 returned a malformed acceptance receipt".to_string())?,
            )
            .map_err(|_| "L1 acceptance receipt has invalid field widths".to_string())?
            .try_into()
            .map_err(|_| "L1 acceptance receipt has invalid field widths".to_string())
        };
        Ok(Self {
            tx_id: object
                .get("txID")
                .and_then(Value::as_str)
                .ok_or_else(|| "L1 returned a malformed acceptance receipt".to_string())?
                .to_string(),
            block_id: object
                .get("blockID")
                .and_then(Value::as_str)
                .ok_or_else(|| "L1 returned a malformed acceptance receipt".to_string())?
                .to_string(),
            height: object
                .get("height")
                .and_then(Value::as_u64)
                .ok_or_else(|| "L1 returned a malformed acceptance receipt".to_string())?,
            statement: parse("statement")?,
            before_root: parse("beforeRoot")?,
            after_root: parse("afterRoot")?,
        })
    }
}

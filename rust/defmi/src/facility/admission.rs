use super::*;

/// Governance-pinned resident-node receipt keys for one venue epoch. The
/// handoff may carry a copy of these bytes, but only this k-of-n-approved
/// DeFMI state is a trust root.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmissionCommitteePlan {
    pub operation_id: [u8; 32],
    pub venue_id: [u8; 32],
    pub epoch: u64,
    /// Node order is fixed: index 0 verifies node 0, through index 6.
    pub node_keys: Vec<[u8; 32]>,
    pub valid_from: u64,
    pub valid_until: u64,
}

impl AdmissionCommitteePlan {
    pub fn body(&self) -> Result<Value, String> {
        if self.epoch == 0
            || self.valid_from == 0
            || self.valid_until < self.valid_from
            || self.valid_until > MAX_UNIX_TIME
            || self.node_keys.len() != zkpi_committee::order::COMMITTEE_NODES
            || [self.operation_id, self.venue_id].contains(&ZERO)
            || self.node_keys.contains(&ZERO)
            || self.node_keys.iter().collect::<BTreeSet<_>>().len() != self.node_keys.len()
            || self.node_keys.iter().any(|key| {
                zkpi_committee::application_crypto::VerifyingKey::from_bytes(key).is_err()
            })
        {
            return Err("admission committee is incomplete, duplicated, or invalid".into());
        }
        Ok(json!({
            "operation_id": hex::encode(self.operation_id),
            "venue_id": hex::encode(self.venue_id),
            "epoch": self.epoch,
            "node_keys": self.node_keys.iter().map(hex::encode).collect::<Vec<_>>(),
            "valid_from": self.valid_from,
            "valid_until": self.valid_until,
        }))
    }

    pub fn statement(&self) -> Result<[u8; 32], String> {
        digest(ADMISSION_COMMITTEE_DOMAIN, &self.body()?)
    }

    pub(super) fn verifying_keys(
        &self,
    ) -> Result<Vec<zkpi_committee::application_crypto::VerifyingKey>, String> {
        self.node_keys
            .iter()
            .map(|key| {
                zkpi_committee::application_crypto::VerifyingKey::from_bytes(key)
                    .map_err(|_| "admission committee key is not canonical".to_string())
            })
            .collect()
    }
}

/// Fixed-population admission plan committed by the seven-node ordering
/// committee before any RFQ in the slot can reserve capacity.  Every entry is
/// an opaque digest: real RFQs and cover lanes have the same ledger shape.
/// The durable cursor is what prevents a coordinator from presenting sequence
/// 3 before sequence 2 merely because sequence 3 is more profitable.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmissionBatchPlan {
    pub operation_id: [u8; 32],
    pub batch_id: [u8; 32],
    pub venue_id: [u8; 32],
    pub epoch: u64,
    pub slot: u64,
    pub batch_digest: [u8; 32],
    pub order_digest: [u8; 32],
    /// Global sequence assigned to position 0.  Older batches omit this from
    /// their signed body and therefore retain the legacy value `1`.
    pub first_sequence: u64,
    /// Position 0 is `first_sequence`, position 1 is
    /// `first_sequence + 1`, and so on.
    pub admission_digests: Vec<[u8; 32]>,
    pub expires_at: u64,
}

impl AdmissionBatchPlan {
    pub fn body(&self) -> Result<Value, String> {
        let unique_admissions = self
            .admission_digests
            .iter()
            .copied()
            .collect::<BTreeSet<_>>();
        if self.epoch == 0
            || self.first_sequence == 0
            || self.admission_digests.is_empty()
            || self
                .first_sequence
                .checked_add(self.admission_digests.len() as u64 - 1)
                .is_none()
            || self.expires_at == 0
            || self.expires_at > MAX_UNIX_TIME
            || self.admission_digests.len() > 4096
            || self.admission_digests.contains(&ZERO)
            || unique_admissions.len() != self.admission_digests.len()
            || [
                self.operation_id,
                self.batch_id,
                self.venue_id,
                self.batch_digest,
                self.order_digest,
            ]
            .contains(&ZERO)
        {
            return Err(
                "admission batch is incomplete, duplicated, or outside its fixed-population bound"
                    .into(),
            );
        }
        let mut body = json!({
            "operation_id": hex::encode(self.operation_id),
            "batch_id": hex::encode(self.batch_id),
            "venue_id": hex::encode(self.venue_id),
            "epoch": self.epoch,
            "slot": self.slot,
            "batch_digest": hex::encode(self.batch_digest),
            "order_digest": hex::encode(self.order_digest),
            "admission_digests": self.admission_digests.iter().map(hex::encode).collect::<Vec<_>>(),
            "expires_at": self.expires_at,
        });
        // Preserve the exact statement bytes of already-accepted legacy
        // sequence-1 batches while allowing later one-lane batches to carry a
        // venue-global sequence.
        if self.first_sequence != 1 {
            body.as_object_mut()
                .expect("admission batch body is an object")
                .insert("first_sequence".into(), json!(self.first_sequence));
        }
        Ok(body)
    }

    pub fn statement(&self) -> Result<[u8; 32], String> {
        digest(ADMISSION_BATCH_DOMAIN, &self.body()?)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmissionBatchSnapshot {
    pub batch_id: [u8; 32],
    pub venue_id: [u8; 32],
    pub epoch: u64,
    pub slot: u64,
    pub batch_digest: [u8; 32],
    pub first_sequence: u64,
    pub population: u64,
    pub consumed: u64,
    pub expires_at: u64,
}

/// Consume one opaque cover lane.  The public statement deliberately has no
/// `is_cover` bit. Honest quorum nodes sign this only for a lane whose sealed
/// frame was cover traffic; a real lane is consumed atomically by
/// `reserve_for_authorization` instead.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmissionSlotAdvance {
    pub operation_id: [u8; 32],
    pub batch_id: [u8; 32],
    pub sequence: u64,
    pub admission_digest: [u8; 32],
}

impl AdmissionSlotAdvance {
    pub fn body(&self) -> Result<Value, String> {
        if self.sequence == 0
            || [self.operation_id, self.batch_id, self.admission_digest].contains(&ZERO)
        {
            return Err("admission advance is incomplete".into());
        }
        Ok(json!({
            "operation_id": hex::encode(self.operation_id),
            "batch_id": hex::encode(self.batch_id),
            "sequence": self.sequence,
            "admission_digest": hex::encode(self.admission_digest),
        }))
    }

    pub fn statement(&self) -> Result<[u8; 32], String> {
        digest(ADMISSION_ADVANCE_DOMAIN, &self.body()?)
    }
}

pub(super) enum ProductDvpEvidence<'a> {
    Legacy(&'a crate::settlement::DvpPackage),
    Threshold(&'a crate::settlement::ThresholdDvpPackage),
}

impl ProductDvpEvidence<'_> {
    pub(super) fn instruction(&self) -> &zkpi::Instruction {
        match self {
            Self::Legacy(package) => &package.instruction,
            Self::Threshold(package) => &package.instruction,
        }
    }

    pub(super) fn digest(&self) -> [u8; 32] {
        match self {
            Self::Legacy(package) => package.digest(),
            Self::Threshold(package) => package.digest(),
        }
    }

    pub(super) fn securities_from(&self) -> &[u8] {
        match self {
            Self::Legacy(package) => &package.securities_from,
            Self::Threshold(package) => &package.securities_from,
        }
    }

    pub(super) fn securities_to(&self) -> &[u8] {
        match self {
            Self::Legacy(package) => &package.securities_to,
            Self::Threshold(package) => &package.securities_to,
        }
    }

    pub(super) fn cash_from(&self) -> &[u8] {
        match self {
            Self::Legacy(package) => &package.cash_from,
            Self::Threshold(package) => &package.cash_from,
        }
    }

    pub(super) fn cash_to(&self) -> &[u8] {
        match self {
            Self::Legacy(package) => &package.cash_to,
            Self::Threshold(package) => &package.cash_to,
        }
    }

    pub(super) fn securities_amount(&self) -> RistrettoPoint {
        match self {
            Self::Legacy(package) => package.securities_leg.amount_commitment,
            Self::Threshold(package) => package.instruction.amount_commitment,
        }
    }

    pub(super) fn cash_amount(&self) -> RistrettoPoint {
        match self {
            Self::Legacy(package) => package.cash_leg.amount_commitment,
            Self::Threshold(package) => package.cash_commitment,
        }
    }

    pub(super) fn securities_remainder(&self) -> RistrettoPoint {
        match self {
            Self::Legacy(package) => package.securities_leg.remainder_commitment,
            Self::Threshold(package) => package.securities_remainder,
        }
    }

    pub(super) fn cash_remainder(&self) -> RistrettoPoint {
        match self {
            Self::Legacy(package) => package.cash_leg.remainder_commitment,
            Self::Threshold(package) => package.cash_remainder,
        }
    }

    pub(super) fn has_hidden_asset_tag(&self) -> bool {
        match self {
            Self::Legacy(package) => {
                package.securities_leg.tag.is_some() || package.cash_leg.tag.is_some()
            }
            Self::Threshold(_) => false,
        }
    }
}

/// Canonical escrow handle for all hidden reservations on one facility.  It is
/// a group point (so it can be signed inside zkPI) but reveals neither the
/// beneficiary account nor any amount.
pub fn reserve_handle_for(facility_id: &[u8; 32]) -> RistrettoPoint {
    let mut input = b"QOMM:DEFMI:FACILITY-RESERVE-HANDLE:v1".to_vec();
    input.extend_from_slice(facility_id);
    RistrettoPoint::hash_from_bytes::<Sha512>(&input)
}

pub(super) fn canonical(value: &Value) -> Result<Vec<u8>, String> {
    serde_json::to_vec(value).map_err(|error| error.to_string())
}

pub(super) fn digest(domain: &[u8], value: &Value) -> Result<[u8; 32], String> {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(canonical(value)?);
    Ok(hash.finalize().into())
}

pub(super) fn nonzero(value: &[u8; 32], name: &str) -> Result<String, String> {
    if value == &ZERO {
        return Err(format!("{name} cannot be the all-zero identifier"));
    }
    Ok(hex::encode(value))
}

pub(super) fn parse_hex32(value: &str, name: &str) -> Result<[u8; 32], String> {
    let raw = hex::decode(value).map_err(|_| format!("{name} must be 32 bytes"))?;
    raw.try_into()
        .map_err(|_| format!("{name} must be 32 bytes"))
}

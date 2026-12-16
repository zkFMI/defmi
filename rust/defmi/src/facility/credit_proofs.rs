use super::*;

/// Range proofs for the hidden facility transition.  The first proof covers
/// post-transition available, held, outstanding and the original hold amount.
/// The second covers the consumed and refunded split.  Exact commitment
/// equations below bind those six non-negative values to the stored state.
#[derive(Debug)]
pub struct CreditFacilityRelationProof {
    pub state_range: RangeProof,
    pub split_range: RangeProof,
}

pub(super) fn verify_credit_relation_equations(
    transition: &CreditFacilityTransition,
) -> Result<(), String> {
    let point = |encoded: &[u8; 32], name: &str| {
        CompressedRistretto(*encoded)
            .decompress()
            .ok_or_else(|| format!("{name} is not a canonical Ristretto commitment"))
    };
    let before_available = point(
        &transition.before_available_commitment,
        "before available commitment",
    )?;
    let after_available = point(
        &transition.after_available_commitment,
        "after available commitment",
    )?;
    let before_held = point(&transition.before_held_commitment, "before held commitment")?;
    let after_held = point(&transition.after_held_commitment, "after held commitment")?;
    let before_outstanding = point(
        &transition.before_outstanding_commitment,
        "before outstanding commitment",
    )?;
    let after_outstanding = point(
        &transition.after_outstanding_commitment,
        "after outstanding commitment",
    )?;
    let amount = point(&transition.amount_commitment, "hold amount commitment")?;
    let consumed = point(&transition.consumed_commitment, "consumed commitment")?;
    let refund = point(&transition.refund_commitment, "refund commitment")?;
    let relation_holds = match transition.kind {
        CreditTransitionKind::Hold => {
            before_available == after_available + amount
                && after_held == before_held + amount
                && before_outstanding == after_outstanding
                && consumed == RistrettoPoint::default()
                && refund == RistrettoPoint::default()
        }
        CreditTransitionKind::Release => {
            after_available == before_available + amount
                && before_held == after_held + amount
                && before_outstanding == after_outstanding
                && consumed == RistrettoPoint::default()
                && refund == RistrettoPoint::default()
        }
        CreditTransitionKind::Consume => {
            before_held == after_held + amount
                && after_outstanding == before_outstanding + consumed
                && after_available == before_available + refund
                && amount == consumed + refund
        }
    };
    if relation_holds {
        Ok(())
    } else {
        Err("credit commitments do not conserve the facility balance".into())
    }
}

impl CreditFacilityRelationProof {
    const WIRE_MAGIC: &'static [u8; 8] = b"QCRPROO1";
    const MAX_WIRE_PROOF_BYTES: usize = 1 << 20;

    /// Bounded, versioned wire form used between an entity-owned participant
    /// module and the DeFMI coordinator.  Only Bulletproof bytes cross the
    /// boundary; the private facility openings stay with the participant.
    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        let state = self.state_range.to_bytes();
        let split = self.split_range.to_bytes();
        if state.is_empty()
            || split.is_empty()
            || state.len() > Self::MAX_WIRE_PROOF_BYTES
            || split.len() > Self::MAX_WIRE_PROOF_BYTES
        {
            return Err("credit relation proof exceeds its wire bound".into());
        }
        let state_len = u32::try_from(state.len())
            .map_err(|_| "credit state proof length exceeds u32".to_string())?;
        let split_len = u32::try_from(split.len())
            .map_err(|_| "credit split proof length exceeds u32".to_string())?;
        let mut wire = Vec::with_capacity(16 + state.len() + split.len());
        wire.extend_from_slice(Self::WIRE_MAGIC);
        wire.extend_from_slice(&state_len.to_be_bytes());
        wire.extend_from_slice(&state);
        wire.extend_from_slice(&split_len.to_be_bytes());
        wire.extend_from_slice(&split);
        Ok(wire)
    }

    pub fn from_bytes(wire: &[u8]) -> Result<Self, String> {
        if wire.len() < 16 || &wire[..8] != Self::WIRE_MAGIC {
            return Err("credit relation proof wire header is invalid".into());
        }
        let state_len = u32::from_be_bytes(
            wire[8..12]
                .try_into()
                .map_err(|_| "credit state proof length is truncated".to_string())?,
        ) as usize;
        if state_len == 0 || state_len > Self::MAX_WIRE_PROOF_BYTES {
            return Err("credit state proof length is outside its wire bound".into());
        }
        let split_len_offset = 12_usize
            .checked_add(state_len)
            .ok_or_else(|| "credit relation proof length overflowed".to_string())?;
        if split_len_offset
            .checked_add(4)
            .is_none_or(|end| end > wire.len())
        {
            return Err("credit relation proof wire is truncated".into());
        }
        let split_len = u32::from_be_bytes(
            wire[split_len_offset..split_len_offset + 4]
                .try_into()
                .map_err(|_| "credit split proof length is truncated".to_string())?,
        ) as usize;
        if split_len == 0 || split_len > Self::MAX_WIRE_PROOF_BYTES {
            return Err("credit split proof length is outside its wire bound".into());
        }
        let split_offset = split_len_offset + 4;
        if split_offset
            .checked_add(split_len)
            .is_none_or(|end| end != wire.len())
        {
            return Err("credit relation proof wire has trailing or missing bytes".into());
        }
        let state_range = RangeProof::from_bytes(&wire[12..split_len_offset])
            .map_err(|_| "credit state range proof is invalid".to_string())?;
        let split_range = RangeProof::from_bytes(&wire[split_offset..])
            .map_err(|_| "credit split range proof is invalid".to_string())?;
        Ok(Self {
            state_range,
            split_range,
        })
    }

    pub(super) fn digest(&self) -> [u8; 32] {
        let state = self.state_range.to_bytes();
        let split = self.split_range.to_bytes();
        let mut hash = Sha256::new();
        hash.update(CREDIT_RELATION_PROOF_DOMAIN);
        hash.update((state.len() as u64).to_be_bytes());
        hash.update(state);
        hash.update((split.len() as u64).to_be_bytes());
        hash.update(split);
        hash.finalize().into()
    }

    pub(super) fn transcript(label: &'static [u8], context: &[u8; 32]) -> Transcript {
        let mut transcript = Transcript::new(label);
        transcript.append_message(b"context", context);
        transcript
    }

    #[allow(clippy::too_many_arguments)]
    pub fn prove<R: RngCore + CryptoRng>(
        transition: &mut CreditFacilityTransition,
        post_state_values: [u64; 4],
        post_state_blindings: [Scalar; 4],
        split_values: [u64; 2],
        split_blindings: [Scalar; 2],
        rng: &mut R,
    ) -> Result<Self, String> {
        let _ = rng;
        let context = transition.relation_context()?;
        let key = Pedersen::new(b"qomm:defmi:credit-facility:v1");
        let pc = PedersenGens {
            B: key.g,
            B_blinding: key.h,
        };
        let mut state_transcript = Self::transcript(b"qomm:credit:state-range", &context);
        let (state_range, state_commitments) = RangeProof::prove_multiple(
            &BulletproofGens::new(64, 4),
            &pc,
            &mut state_transcript,
            &post_state_values,
            &post_state_blindings,
            64,
        )
        .map_err(|_| "credit facility state range proof failed".to_string())?;
        let expected_state = [
            transition.after_available_commitment,
            transition.after_held_commitment,
            transition.after_outstanding_commitment,
            transition.amount_commitment,
        ];
        if state_commitments
            .iter()
            .zip(expected_state)
            .any(|(commitment, expected)| commitment.to_bytes() != expected)
        {
            return Err("credit state openings do not match the transition commitments".into());
        }
        let mut split_transcript = Self::transcript(b"qomm:credit:split-range", &context);
        let (split_range, split_commitments) = RangeProof::prove_multiple(
            &BulletproofGens::new(64, 2),
            &pc,
            &mut split_transcript,
            &split_values,
            &split_blindings,
            64,
        )
        .map_err(|_| "credit facility split range proof failed".to_string())?;
        let expected_split = [transition.consumed_commitment, transition.refund_commitment];
        if split_commitments
            .iter()
            .zip(expected_split)
            .any(|(commitment, expected)| commitment.to_bytes() != expected)
        {
            return Err("credit split openings do not match the transition commitments".into());
        }
        let proof = Self {
            state_range,
            split_range,
        };
        transition.relation_proof_digest = proof.digest();
        proof.verify(transition)?;
        Ok(proof)
    }

    pub fn verify(&self, transition: &CreditFacilityTransition) -> Result<(), String> {
        if self.digest() != transition.relation_proof_digest {
            return Err("credit relation proof digest does not match the transition".into());
        }
        verify_credit_relation_equations(transition)?;
        let context = transition.relation_context()?;
        let state_commitments = [
            CompressedRistretto(transition.after_available_commitment),
            CompressedRistretto(transition.after_held_commitment),
            CompressedRistretto(transition.after_outstanding_commitment),
            CompressedRistretto(transition.amount_commitment),
        ];
        let split_commitments = [
            CompressedRistretto(transition.consumed_commitment),
            CompressedRistretto(transition.refund_commitment),
        ];
        let key = Pedersen::new(b"qomm:defmi:credit-facility:v1");
        let pc = PedersenGens {
            B: key.g,
            B_blinding: key.h,
        };
        self.state_range
            .verify_multiple(
                &BulletproofGens::new(64, 4),
                &pc,
                &mut Self::transcript(b"qomm:credit:state-range", &context),
                &state_commitments,
                64,
            )
            .map_err(|_| "credit facility post-state is outside the allowed range".to_string())?;
        self.split_range
            .verify_multiple(
                &BulletproofGens::new(64, 2),
                &pc,
                &mut Self::transcript(b"qomm:credit:split-range", &context),
                &split_commitments,
                64,
            )
            .map_err(|_| "credit consumed/refunded split is outside the allowed range".to_string())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CreditControlAction {
    Activate,
    Freeze,
    Close,
    Default,
}

impl CreditControlAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Activate => "activate",
            Self::Freeze => "freeze",
            Self::Close => "close",
            Self::Default => "default",
        }
    }

    pub const fn status(self) -> CreditFacilityStatus {
        match self {
            Self::Activate => CreditFacilityStatus::Active,
            Self::Freeze => CreditFacilityStatus::Frozen,
            Self::Close => CreditFacilityStatus::Closed,
            Self::Default => CreditFacilityStatus::Defaulted,
        }
    }
}

#[derive(Clone, Debug)]
pub struct CreditFacilityControl {
    pub operation_id: [u8; 32],
    pub facility_id: [u8; 32],
    pub action: CreditControlAction,
    pub before_sequence: u64,
    pub effective_at: u64,
    pub reason_digest: [u8; 32],
    pub guarantor_signature: Vec<u8>,
}

/// Whether an amended contractual cap still covers the already committed
/// holds and settled debt.  `OverLimit` never cancels those obligations: it
/// records the hidden excess and forces the facility into `Frozen` state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CreditAmendmentMode {
    WithinLimit,
    OverLimit,
}

impl CreditAmendmentMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WithinLimit => "within_limit",
            Self::OverLimit => "over_limit",
        }
    }
}

/// Guarantor-authorized replacement of a facility's cap, collateral, policy,
/// or expiry.  Exposure commitments are immutable in this operation; only the
/// ordinary Hold/Release/Consume state machine may change them.
#[derive(Clone, Debug)]
pub struct CreditFacilityAmendment {
    pub operation_id: [u8; 32],
    pub facility_id: [u8; 32],
    pub mode: CreditAmendmentMode,
    pub before_cap_commitment: [u8; 32],
    pub after_cap_commitment: [u8; 32],
    pub before_available_commitment: [u8; 32],
    pub after_available_commitment: [u8; 32],
    pub before_held_commitment: [u8; 32],
    pub before_outstanding_commitment: [u8; 32],
    pub before_overlimit_commitment: [u8; 32],
    pub after_overlimit_commitment: [u8; 32],
    pub before_collateral_commitment: [u8; 32],
    pub after_collateral_commitment: [u8; 32],
    pub before_risk_policy_digest: [u8; 32],
    pub after_risk_policy_digest: [u8; 32],
    pub before_valid_until: u64,
    pub after_valid_until: u64,
    pub before_sequence: u64,
    pub effective_at: u64,
    pub reason_digest: [u8; 32],
    pub relation_proof_digest: [u8; 32],
    pub guarantor_signature: Vec<u8>,
}

impl CreditFacilityAmendment {
    pub(super) fn relation_context(&self) -> Result<[u8; 32], String> {
        digest(
            CREDIT_AMENDMENT_CONTEXT_DOMAIN,
            &json!({
                "operation_id": nonzero(&self.operation_id, "operation_id")?,
                "facility_id": nonzero(&self.facility_id, "facility_id")?,
                "mode": self.mode.as_str(),
                "before_cap_commitment": nonzero(&self.before_cap_commitment, "before_cap_commitment")?,
                "after_cap_commitment": nonzero(&self.after_cap_commitment, "after_cap_commitment")?,
                "before_available_commitment": hex::encode(self.before_available_commitment),
                "after_available_commitment": hex::encode(self.after_available_commitment),
                "before_held_commitment": hex::encode(self.before_held_commitment),
                "before_outstanding_commitment": hex::encode(self.before_outstanding_commitment),
                "before_overlimit_commitment": hex::encode(self.before_overlimit_commitment),
                "after_overlimit_commitment": hex::encode(self.after_overlimit_commitment),
                "before_collateral_commitment": nonzero(&self.before_collateral_commitment, "before_collateral_commitment")?,
                "after_collateral_commitment": nonzero(&self.after_collateral_commitment, "after_collateral_commitment")?,
                "before_risk_policy_digest": nonzero(&self.before_risk_policy_digest, "before_risk_policy_digest")?,
                "after_risk_policy_digest": nonzero(&self.after_risk_policy_digest, "after_risk_policy_digest")?,
                "before_valid_until": self.before_valid_until,
                "after_valid_until": self.after_valid_until,
                "before_sequence": self.before_sequence,
                "effective_at": self.effective_at,
                "reason_digest": nonzero(&self.reason_digest, "reason_digest")?,
            }),
        )
    }

    pub fn unsigned_body(&self) -> Result<Value, String> {
        if self.before_sequence == u64::MAX
            || self.effective_at == 0
            || self.effective_at > MAX_UNIX_TIME
            || self.before_valid_until > MAX_UNIX_TIME
            || self.after_valid_until < self.effective_at
            || self.after_valid_until > MAX_UNIX_TIME
        {
            return Err("credit amendment time or sequence is invalid".into());
        }
        match self.mode {
            CreditAmendmentMode::WithinLimit if self.after_overlimit_commitment != ZERO => {
                return Err("within-limit amendment must clear the over-limit balance".into());
            }
            CreditAmendmentMode::OverLimit
                if self.after_available_commitment != ZERO
                    || self.after_overlimit_commitment == ZERO =>
            {
                return Err(
                    "over-limit amendment must expose no usable availability and record the excess"
                        .into(),
                );
            }
            _ => {}
        }
        let mut body = serde_json::Map::new();
        body.insert(
            "context".into(),
            Value::String(hex::encode(self.relation_context()?)),
        );
        body.insert(
            "relation_proof_digest".into(),
            Value::String(nonzero(
                &self.relation_proof_digest,
                "relation_proof_digest",
            )?),
        );
        Ok(Value::Object(body))
    }

    pub fn statement(&self) -> Result<[u8; 32], String> {
        digest(CREDIT_AMENDMENT_DOMAIN, &self.unsigned_body()?)
    }

    pub fn guarantor_message(&self) -> Result<Vec<u8>, String> {
        let mut message = GUARANTOR_SIGNATURE_DOMAIN.to_vec();
        message.extend(self.statement()?);
        Ok(message)
    }
}

/// Zero-knowledge proof that an amended facility remains arithmetically
/// conserved.  It proves non-negative hidden cap/availability/exposure and
/// collateral/excess values, then checks either
/// `cap = available + held + outstanding` or
/// `cap + excess = held + outstanding` with `available = 0`.
#[derive(Debug)]
pub struct CreditFacilityAmendmentProof {
    pub balance_range: RangeProof,
    pub support_range: RangeProof,
}

impl CreditFacilityAmendmentProof {
    pub(super) fn transcript(label: &'static [u8], context: &[u8; 32]) -> Transcript {
        let mut transcript = Transcript::new(label);
        transcript.append_message(b"context", context);
        transcript
    }

    pub(super) fn digest(&self) -> [u8; 32] {
        let balance = self.balance_range.to_bytes();
        let support = self.support_range.to_bytes();
        let mut hash = Sha256::new();
        hash.update(CREDIT_AMENDMENT_PROOF_DOMAIN);
        hash.update((balance.len() as u64).to_be_bytes());
        hash.update(balance);
        hash.update((support.len() as u64).to_be_bytes());
        hash.update(support);
        hash.finalize().into()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn prove<R: RngCore + CryptoRng>(
        amendment: &mut CreditFacilityAmendment,
        balance_values: [u64; 4],
        balance_blindings: [Scalar; 4],
        support_values: [u64; 2],
        support_blindings: [Scalar; 2],
        rng: &mut R,
    ) -> Result<Self, String> {
        let _ = rng;
        let context = amendment.relation_context()?;
        let key = Pedersen::new(b"qomm:defmi:credit-facility:v1");
        let pc = PedersenGens {
            B: key.g,
            B_blinding: key.h,
        };
        let (balance_range, balance_commitments) = RangeProof::prove_multiple(
            &BulletproofGens::new(64, 4),
            &pc,
            &mut Self::transcript(b"qomm:credit:amendment:balance", &context),
            &balance_values,
            &balance_blindings,
            64,
        )
        .map_err(|_| "credit amendment balance range proof failed".to_string())?;
        let expected_balance = [
            amendment.after_cap_commitment,
            amendment.after_available_commitment,
            amendment.before_held_commitment,
            amendment.before_outstanding_commitment,
        ];
        if balance_commitments
            .iter()
            .zip(expected_balance)
            .any(|(commitment, expected)| commitment.to_bytes() != expected)
        {
            return Err("credit amendment balance openings do not match commitments".into());
        }
        let (support_range, support_commitments) = RangeProof::prove_multiple(
            &BulletproofGens::new(64, 2),
            &pc,
            &mut Self::transcript(b"qomm:credit:amendment:support", &context),
            &support_values,
            &support_blindings,
            64,
        )
        .map_err(|_| "credit amendment support range proof failed".to_string())?;
        let expected_support = [
            amendment.after_collateral_commitment,
            amendment.after_overlimit_commitment,
        ];
        if support_commitments
            .iter()
            .zip(expected_support)
            .any(|(commitment, expected)| commitment.to_bytes() != expected)
        {
            return Err("credit amendment support openings do not match commitments".into());
        }
        let proof = Self {
            balance_range,
            support_range,
        };
        amendment.relation_proof_digest = proof.digest();
        proof.verify(amendment)?;
        Ok(proof)
    }

    pub fn verify(&self, amendment: &CreditFacilityAmendment) -> Result<(), String> {
        if self.digest() != amendment.relation_proof_digest {
            return Err("credit amendment proof digest does not match the statement".into());
        }
        amendment.unsigned_body()?;
        let point = |encoded: &[u8; 32], name: &str| {
            CompressedRistretto(*encoded)
                .decompress()
                .ok_or_else(|| format!("{name} is not a canonical Ristretto commitment"))
        };
        let cap = point(&amendment.after_cap_commitment, "amended cap commitment")?;
        let available = point(
            &amendment.after_available_commitment,
            "amended available commitment",
        )?;
        let held = point(&amendment.before_held_commitment, "held commitment")?;
        let outstanding = point(
            &amendment.before_outstanding_commitment,
            "outstanding commitment",
        )?;
        let excess = point(
            &amendment.after_overlimit_commitment,
            "over-limit commitment",
        )?;
        let identity = curve25519_dalek::RistrettoPoint::default();
        let relation_holds = match amendment.mode {
            CreditAmendmentMode::WithinLimit => {
                excess == identity && cap == available + held + outstanding
            }
            CreditAmendmentMode::OverLimit => {
                available == identity && cap + excess == held + outstanding
            }
        };
        if !relation_holds {
            return Err("amended cap does not conserve the existing facility exposure".into());
        }
        let context = amendment.relation_context()?;
        let key = Pedersen::new(b"qomm:defmi:credit-facility:v1");
        let pc = PedersenGens {
            B: key.g,
            B_blinding: key.h,
        };
        self.balance_range
            .verify_multiple(
                &BulletproofGens::new(64, 4),
                &pc,
                &mut Self::transcript(b"qomm:credit:amendment:balance", &context),
                &[
                    CompressedRistretto(amendment.after_cap_commitment),
                    CompressedRistretto(amendment.after_available_commitment),
                    CompressedRistretto(amendment.before_held_commitment),
                    CompressedRistretto(amendment.before_outstanding_commitment),
                ],
                64,
            )
            .map_err(|_| "amended facility balance is outside the allowed range".to_string())?;
        self.support_range
            .verify_multiple(
                &BulletproofGens::new(64, 2),
                &pc,
                &mut Self::transcript(b"qomm:credit:amendment:support", &context),
                &[
                    CompressedRistretto(amendment.after_collateral_commitment),
                    CompressedRistretto(amendment.after_overlimit_commitment),
                ],
                64,
            )
            .map_err(|_| "amended collateral or excess is outside the allowed range".to_string())
    }
}

impl CreditFacilityControl {
    pub fn unsigned_body(&self) -> Result<Value, String> {
        if self.before_sequence == u64::MAX
            || self.effective_at == 0
            || self.effective_at > MAX_UNIX_TIME
        {
            return Err("credit control time or sequence is invalid".into());
        }
        Ok(json!({
            "operation_id": nonzero(&self.operation_id, "operation_id")?,
            "facility_id": nonzero(&self.facility_id, "facility_id")?,
            "action": self.action.as_str(),
            "before_sequence": self.before_sequence,
            "effective_at": self.effective_at,
            "reason_digest": nonzero(&self.reason_digest, "reason_digest")?,
        }))
    }

    pub fn statement(&self) -> Result<[u8; 32], String> {
        digest(CREDIT_CONTROL_DOMAIN, &self.unsigned_body()?)
    }

    pub fn guarantor_message(&self) -> Result<Vec<u8>, String> {
        let mut message = GUARANTOR_SIGNATURE_DOMAIN.to_vec();
        message.extend(self.statement()?);
        Ok(message)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreditFacilitySnapshot {
    pub facility_id: [u8; 32],
    pub guarantor_id: [u8; 32],
    pub beneficiary_commitment: [u8; 32],
    pub rail_asset_id: [u8; 32],
    pub cap_commitment: [u8; 32],
    pub available_commitment: [u8; 32],
    pub held_commitment: [u8; 32],
    pub outstanding_commitment: [u8; 32],
    /// Hidden amount by which exposure exceeded a guarantor-approved cap at
    /// the last amendment.  Non-zero always implies `Frozen`.
    pub overlimit_commitment: [u8; 32],
    pub collateral_commitment: [u8; 32],
    pub risk_policy_digest: [u8; 32],
    pub valid_from: u64,
    pub valid_until: u64,
    pub status: CreditFacilityStatus,
    pub sequence: u64,
}

/// Public, canonical portion of one active facility hold.  This is sufficient
/// to consume a reservation after a coordinator restart: the original hidden
/// amount and blinding are neither retained nor reconstructed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreditHoldSnapshot {
    pub hold_id: [u8; 32],
    pub facility_id: [u8; 32],
    pub query_commitment: [u8; 32],
    pub amount_commitment: [u8; 32],
    pub expires_at: u64,
}

impl From<&CreditFacilityTransition> for CreditHoldSnapshot {
    fn from(value: &CreditFacilityTransition) -> Self {
        Self {
            hold_id: value.hold_id,
            facility_id: value.facility_id,
            query_commitment: value.query_commitment,
            amount_commitment: value.amount_commitment,
            expires_at: value.expires_at,
        }
    }
}

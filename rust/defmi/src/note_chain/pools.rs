use super::*;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NoteReservationEscrow {
    pub spend: NoteSpend,
    pub escrow_note_id: [u8; 32],
    pub delegation_digest: [u8; 32],
}

/// Stable identifier of a Maker-owned parent reserve.  It contains no account
/// address: the public ledger links an anonymous entity commitment, one signed
/// policy mandate, and a one-time locked note only.
pub fn standing_note_pool_id(
    entity_commitment: [u8; 32],
    policy_digest: [u8; 32],
    mandate_digest: [u8; 32],
    asset_id: [u8; 32],
    direction: u8,
) -> Result<[u8; 32], String> {
    shared_standing_note_pool_id(
        entity_commitment,
        policy_digest,
        mandate_digest,
        asset_id,
        direction,
    )
}

pub fn standing_note_pool_delegation_digest(
    pool_id: [u8; 32],
    venue_id: [u8; 32],
    defmi_id: [u8; 32],
    committee_epoch: u64,
    valid_until: u64,
) -> Result<[u8; 32], String> {
    if valid_until > MAX_UNIX_TIME {
        return Err("standing note pool delegation is incomplete".into());
    }
    shared_standing_note_pool_delegation_digest(
        pool_id,
        venue_id,
        defmi_id,
        committee_epoch,
        valid_until,
    )
}

/// Owner-signed creation of one anonymous parent reserve.  Later RFQs may
/// split this covenant under the exact policy mandate without another Maker
/// signature; every split still needs the resident k-of-n proof committee.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StandingNotePoolRegistration {
    pub operation_id: [u8; 32],
    pub pool_id: [u8; 32],
    pub venue_id: [u8; 32],
    pub defmi_id: [u8; 32],
    pub entity_commitment: [u8; 32],
    pub policy_digest: [u8; 32],
    pub mandate_digest: [u8; 32],
    pub asset_id: [u8; 32],
    pub direction: u8,
    pub maximum_amount_commitment: [u8; 32],
    pub pool_note_id: [u8; 32],
    pub delegation_digest: [u8; 32],
    pub committee_epoch: u64,
    pub valid_until: u64,
    pub spend: NoteSpend,
}

impl StandingNotePoolRegistration {
    pub fn body(&self) -> Result<Value, String> {
        for (name, value) in [
            ("operation_id", self.operation_id),
            ("pool_id", self.pool_id),
            ("venue_id", self.venue_id),
            ("defmi_id", self.defmi_id),
            ("entity_commitment", self.entity_commitment),
            ("policy_digest", self.policy_digest),
            ("mandate_digest", self.mandate_digest),
            ("asset_id", self.asset_id),
            ("maximum_amount_commitment", self.maximum_amount_commitment),
            ("pool_note_id", self.pool_note_id),
            ("delegation_digest", self.delegation_digest),
        ] {
            nonzero(&value, name)?;
        }
        if self.pool_id
            != standing_note_pool_id(
                self.entity_commitment,
                self.policy_digest,
                self.mandate_digest,
                self.asset_id,
                self.direction,
            )?
            || self.delegation_digest
                != standing_note_pool_delegation_digest(
                    self.pool_id,
                    self.venue_id,
                    self.defmi_id,
                    self.committee_epoch,
                    self.valid_until,
                )?
            || self.spend.asset_id != self.asset_id
            || self.spend.input_lock_id != ZERO
        {
            return Err("standing note pool differs from its signed policy scope".into());
        }
        let locked = self
            .spend
            .outputs
            .iter()
            .filter(|output| output.lock_id == self.pool_id)
            .collect::<Vec<_>>();
        if locked.len() != 1
            || locked[0].note_id != self.pool_note_id
            || locked[0].value_commitment != self.maximum_amount_commitment
            || self
                .spend
                .outputs
                .iter()
                .any(|output| output.lock_id != ZERO && output.lock_id != self.pool_id)
        {
            return Err("standing note pool must create one exact parent covenant".into());
        }
        Ok(json!({
            "operation_id": hex::encode(self.operation_id),
            "pool_id": hex::encode(self.pool_id),
            "venue_id": hex::encode(self.venue_id),
            "defmi_id": hex::encode(self.defmi_id),
            "entity_commitment": hex::encode(self.entity_commitment),
            "policy_digest": hex::encode(self.policy_digest),
            "mandate_digest": hex::encode(self.mandate_digest),
            "asset_id": hex::encode(self.asset_id),
            "direction": self.direction,
            "maximum_amount_commitment": hex::encode(self.maximum_amount_commitment),
            "pool_note_id": hex::encode(self.pool_note_id),
            "delegation_digest": hex::encode(self.delegation_digest),
            "committee_epoch": self.committee_epoch,
            "valid_until": self.valid_until,
            "spend": self.spend.body()?,
        }))
    }

    pub fn statement(&self) -> Result<[u8; 32], String> {
        digest(STANDING_NOTE_POOL_DOMAIN, &self.body()?)
    }
}

/// Exact per-RFQ allocation from a standing Maker pool. The Maker does not
/// sign or come online here. The already-registered proof committee signs the
/// allocation only after it has verified the winning quote and DvP relations.
#[derive(Clone)]
pub struct StandingNotePoolAllocation {
    pub pool_id: [u8; 32],
    pub delegation_digest: [u8; 32],
    pub committee_epoch: u64,
    pub expected_pool_sequence: u64,
    pub previous_pool_note_id: [u8; 32],
    pub previous_amount_commitment: [u8; 32],
    pub escrow_note: NoteOutput,
    pub remainder_note: NoteOutput,
    pub proof_job_id: [u8; 32],
    pub quote_proof_digest: [u8; 32],
    pub dvp_proof_digest: [u8; 32],
    pub remainder_range_proof_digest: [u8; 32],
    pub committee_signature: Vec<u8>,
    pub pq_authorization: Option<zkpi::QuorumApproval>,
}

impl StandingNotePoolAllocation {
    pub fn signing_binding(
        &self,
        transition: &CreditFacilityTransition,
        authorization: &ReservationAuthorization,
    ) -> Result<StandingPoolAllocationBinding, String> {
        Ok(StandingPoolAllocationBinding {
            pool_id: self.pool_id,
            delegation_digest: self.delegation_digest,
            committee_epoch: self.committee_epoch,
            expected_pool_sequence: self.expected_pool_sequence,
            previous_pool_note_id: self.previous_pool_note_id,
            previous_amount_commitment: self.previous_amount_commitment,
            escrow_note: StandingPoolNote {
                note_id: self.escrow_note.note_id,
                asset_id: self.escrow_note.asset_id,
                one_time: self.escrow_note.one_time,
                value_commitment: self.escrow_note.value_commitment,
                ephemeral: self.escrow_note.ephemeral,
                encrypted_opening: self.escrow_note.encrypted_opening.clone(),
                lock_id: self.escrow_note.lock_id,
            },
            remainder_note: StandingPoolNote {
                note_id: self.remainder_note.note_id,
                asset_id: self.remainder_note.asset_id,
                one_time: self.remainder_note.one_time,
                value_commitment: self.remainder_note.value_commitment,
                ephemeral: self.remainder_note.ephemeral,
                encrypted_opening: self.remainder_note.encrypted_opening.clone(),
                lock_id: self.remainder_note.lock_id,
            },
            proof_job_id: self.proof_job_id,
            quote_proof_digest: self.quote_proof_digest,
            dvp_proof_digest: self.dvp_proof_digest,
            remainder_range_proof_digest: self.remainder_range_proof_digest,
            transition_statement: transition.statement()?,
            authorization: StandingPoolMakerAuthorization {
                entity_commitment: authorization.entity_commitment,
                asset_id: authorization.asset_id,
                direction: authorization.direction,
                policy_digest: authorization.authorization_digest,
                mandate_digest: authorization.mandate_digest,
                typed_reserve_digest: authorization.typed_reserve_digest,
                reserve_nullifier: authorization.reserve_nullifier,
                asset_link_proof_digest: authorization.asset_link_proof_digest,
                policy_version: authorization.policy_version,
            },
        })
    }

    pub(super) fn unsigned_body(
        &self,
        transition: &CreditFacilityTransition,
        authorization: &ReservationAuthorization,
    ) -> Result<Value, String> {
        transition.body()?;
        if transition.kind != CreditTransitionKind::Hold
            || authorization.role != ReservationRole::Maker
            || authorization.direction != 1 && authorization.direction != 2
            || authorization.policy_version == 0
            || transition.query_commitment != authorization.authorization_digest
            || authorization.limit_price_commitment != ZERO
            || authorization.rfq_nullifier != ZERO
            || authorization.admission_ticket_id != ZERO
            || authorization.admission_slot != 0
            || authorization.admission_receipt_digest != ZERO
            || authorization.admission_epoch != 0
            || authorization.admission_sequence != 0
            || authorization.admission_batch_id != ZERO
            || self.committee_epoch == 0
        {
            return Err("standing pool allocation is not a Maker policy hold".into());
        }
        for (name, value) in [
            ("pool_id", self.pool_id),
            ("delegation_digest", self.delegation_digest),
            ("previous_pool_note_id", self.previous_pool_note_id),
            (
                "previous_amount_commitment",
                self.previous_amount_commitment,
            ),
            ("proof_job_id", self.proof_job_id),
            ("quote_proof_digest", self.quote_proof_digest),
            ("dvp_proof_digest", self.dvp_proof_digest),
            (
                "remainder_range_proof_digest",
                self.remainder_range_proof_digest,
            ),
            ("entity_commitment", authorization.entity_commitment),
            ("authorization_digest", authorization.authorization_digest),
            ("mandate_digest", authorization.mandate_digest),
            ("typed_reserve_digest", authorization.typed_reserve_digest),
            ("reserve_nullifier", authorization.reserve_nullifier),
            (
                "asset_link_proof_digest",
                authorization.asset_link_proof_digest,
            ),
        ] {
            nonzero(&value, name)?;
        }
        if self.pool_id
            != standing_note_pool_id(
                authorization.entity_commitment,
                authorization.authorization_digest,
                authorization.mandate_digest,
                authorization.asset_id,
                authorization.direction,
            )?
        {
            return Err("standing allocation names another Maker policy pool".into());
        }
        self.escrow_note.validate()?;
        self.remainder_note.validate()?;
        if self.escrow_note.asset_id != authorization.asset_id
            || self.remainder_note.asset_id != authorization.asset_id
            || self.escrow_note.lock_id != transition.hold_id
            || self.remainder_note.lock_id != self.pool_id
            || self.escrow_note.value_commitment != transition.amount_commitment
            || self.escrow_note.note_id == self.remainder_note.note_id
            || self.previous_pool_note_id == self.escrow_note.note_id
            || self.previous_pool_note_id == self.remainder_note.note_id
        {
            return Err("standing allocation changes its asset, hold, or covenant".into());
        }
        let previous = CompressedRistretto(self.previous_amount_commitment)
            .decompress()
            .ok_or_else(|| "standing pool previous commitment is not canonical".to_string())?;
        let child = CompressedRistretto(self.escrow_note.value_commitment)
            .decompress()
            .ok_or_else(|| "standing pool child commitment is not canonical".to_string())?;
        let remainder = CompressedRistretto(self.remainder_note.value_commitment)
            .decompress()
            .ok_or_else(|| "standing pool remainder commitment is not canonical".to_string())?;
        if previous != child + remainder {
            return Err("standing allocation does not conserve its parent commitment".into());
        }
        self.signing_binding(transition, authorization)?.body()
    }

    pub fn signing_message(
        &self,
        transition: &CreditFacilityTransition,
        authorization: &ReservationAuthorization,
    ) -> Result<[u8; 64], String> {
        self.unsigned_body(transition, authorization)?;
        self.signing_binding(transition, authorization)?
            .signing_message()
    }

    pub fn verify_committee_signature(
        &self,
        transition: &CreditFacilityTransition,
        authorization: &ReservationAuthorization,
        public: &frost::keys::PublicKeyPackage,
        pq_committee: &zkpi::QuorumPolicy,
        now: u64,
    ) -> Result<(), String> {
        zkpi::validate_settlement_committee(pq_committee, public).map_err(str::to_string)?;
        let signature = frost::Signature::deserialize(&self.committee_signature)
            .map_err(|_| "standing pool committee signature is malformed".to_string())?;
        public
            .verifying_key()
            .verify(
                &self.signing_message(transition, authorization)?,
                &signature,
            )
            .map_err(|_| "standing pool committee signature is invalid".to_string())?;
        pq_committee
            .verify(
                self.pq_authorization
                    .as_ref()
                    .ok_or("standing pool lacks PQ authorization")?,
                &self.signing_message(transition, authorization)?,
                now,
            )
            .map_err(|error| format!("standing pool PQ authorization is invalid: {error}"))
    }

    pub fn body(
        &self,
        transition: &CreditFacilityTransition,
        authorization: &ReservationAuthorization,
    ) -> Result<Value, String> {
        frost::Signature::deserialize(&self.committee_signature)
            .map_err(|_| "standing pool committee signature is malformed".to_string())?;
        let mut body = self
            .unsigned_body(transition, authorization)?
            .as_object()
            .cloned()
            .ok_or_else(|| "standing pool allocation body is not an object".to_string())?;
        body.insert(
            "committee_signature".into(),
            Value::String(hex::encode(&self.committee_signature)),
        );
        let pq = self
            .pq_authorization
            .as_ref()
            .ok_or("standing pool lacks PQ authorization")?;
        body.insert(
            "pq_authorization".into(),
            Value::String(hex::encode(pq.encode().map_err(|error| error.to_string())?)),
        );
        Ok(Value::Object(body))
    }

    pub fn statement(
        &self,
        transition: &CreditFacilityTransition,
        authorization: &ReservationAuthorization,
    ) -> Result<[u8; 32], String> {
        digest(
            STANDING_NOTE_POOL_ALLOCATION_DOMAIN,
            &self.body(transition, authorization)?,
        )
    }
}

impl NoteReservationEscrow {
    /// Verify the wallet's one-out-of-many spend and project exactly one
    /// covenant-locked reserve note. The owner signs here, before seeing any
    /// quote; later DvP consumes this covenant through its delegation digest
    /// without another Maker/Taker signature.
    #[allow(clippy::too_many_arguments)]
    pub fn from_verified<R: RngCore + CryptoRng>(
        ledger: &NoteLedger,
        ring: &[usize],
        proof: &SpendProof,
        notes: &[Note],
        asset_id: [u8; 32],
        ring_locks: &[[u8; 32]],
        output_locks: &[[u8; 32]],
        transition: &CreditFacilityTransition,
        delegation_digest: [u8; 32],
        context: &[u8],
        rng: &mut R,
    ) -> Result<Self, String> {
        if transition.kind != CreditTransitionKind::Hold || delegation_digest == ZERO {
            return Err("anonymous reservation needs a hold and delegation".into());
        }
        let spend = NoteSpend::from_verified(
            ledger,
            ring,
            proof,
            notes,
            asset_id,
            ring_locks,
            ZERO,
            output_locks,
            context,
            rng,
        )?;
        let locked = spend
            .outputs
            .iter()
            .filter(|output| output.lock_id == transition.hold_id)
            .collect::<Vec<_>>();
        if locked.len() != 1
            || locked[0].value_commitment != transition.amount_commitment
            || spend
                .outputs
                .iter()
                .any(|output| output.lock_id != ZERO && output.lock_id != transition.hold_id)
        {
            return Err("verified spend does not create the exact reservation covenant".into());
        }
        Ok(Self {
            escrow_note_id: locked[0].note_id,
            spend,
            delegation_digest,
        })
    }

    pub fn body(
        &self,
        transition: &CreditFacilityTransition,
        authorization: &ReservationAuthorization,
    ) -> Result<Value, String> {
        if transition.kind != CreditTransitionKind::Hold
            || self.spend.asset_id != authorization.asset_id
            || self.spend.input_lock_id != ZERO
            || self.delegation_digest == ZERO
        {
            return Err("anonymous reservation escrow does not match its hold".into());
        }
        let locked = self
            .spend
            .outputs
            .iter()
            .filter(|output| output.lock_id == transition.hold_id)
            .collect::<Vec<_>>();
        if locked.len() != 1
            || locked[0].note_id != self.escrow_note_id
            || locked[0].value_commitment != transition.amount_commitment
            || self
                .spend
                .outputs
                .iter()
                .any(|output| output.lock_id != ZERO && output.lock_id != transition.hold_id)
        {
            return Err("reservation must create exactly one amount-bound escrow note".into());
        }
        Ok(json!({
            "hold_id": hex::encode(transition.hold_id),
            "amount_commitment": hex::encode(transition.amount_commitment),
            "asset_id": hex::encode(authorization.asset_id),
            "escrow_note_id": hex::encode(self.escrow_note_id),
            "delegation_digest": hex::encode(self.delegation_digest),
            "spend": self.spend.body()?,
        }))
    }

    pub fn statement(
        &self,
        transition: &CreditFacilityTransition,
        authorization: &ReservationAuthorization,
    ) -> Result<[u8; 32], String> {
        digest(
            NOTE_RESERVATION_ESCROW_DOMAIN,
            &self.body(transition, authorization)?,
        )
    }
}

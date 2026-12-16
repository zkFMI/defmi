use super::*;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum NoteClaimKind {
    Delivery,
    Refund,
}

impl NoteClaimKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Delivery => "delivery",
            Self::Refund => "refund",
        }
    }
}

/// Public commitment to a one-time recipient authorization key. The full
/// hybrid key is disclosed only when the claim is redeemed.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClaimAuthorizationCommitment {
    pub key_record_commitment: [u8; 32],
    pub key_fingerprint: [u8; 32],
}

impl ClaimAuthorizationCommitment {
    pub fn validate(&self) -> Result<(), String> {
        nonzero(&self.key_record_commitment, "claim key-record commitment")?;
        nonzero(&self.key_fingerprint, "claim key fingerprint")?;
        Ok(())
    }
}

/// An entitlement created by final DvP. The beneficiary may turn it into a
/// wallet note later, but that later withdrawal-like action is not a second
/// trade consent and cannot reverse settlement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NoteClaim {
    pub claim_id: [u8; 32],
    pub asset_id: [u8; 32],
    pub value_commitment: [u8; 32],
    pub recipient_commitment: [u8; 32],
    pub authorization: ClaimAuthorizationCommitment,
    pub source_hold_id: [u8; 32],
    pub kind: NoteClaimKind,
    pub opening_envelope: OpeningEnvelope,
}

impl NoteClaim {
    pub(super) fn content_body(&self) -> Result<Value, String> {
        self.opening_envelope.validate()?;
        self.authorization.validate()?;
        Ok(json!({
            "asset_id": hex::encode(self.asset_id),
            "value_commitment": hex::encode(self.value_commitment),
            "recipient_commitment": hex::encode(self.recipient_commitment),
            "authorization": self.authorization,
            "source_hold_id": hex::encode(self.source_hold_id),
            "kind": self.kind.as_str(),
            "opening_envelope": {
                "context": hex::encode(self.opening_envelope.context),
                "threshold": self.opening_envelope.threshold,
                "recipient_view": hex::encode(self.opening_envelope.recipient_view.compress().to_bytes()),
                "shares": self.opening_envelope.shares.iter().map(|share| json!({
                    "party": share.party,
                    "recipient_public": share.recipient_public,
                    "sealed": share.sealed,
                    "blinding_adjustment": hex::encode(share.blinding_adjustment.to_bytes()),
                })).collect::<Vec<_>>(),
            },
        }))
    }

    pub fn derived_id(&self) -> Result<[u8; 32], String> {
        digest(NOTE_CLAIM_DOMAIN, &self.content_body()?)
    }

    pub fn validate(&self) -> Result<(), String> {
        for (name, value) in [
            ("claim_id", self.claim_id),
            ("asset_id", self.asset_id),
            ("recipient_commitment", self.recipient_commitment),
            ("source_hold_id", self.source_hold_id),
        ] {
            nonzero(&value, name)?;
        }
        // An exact reserve legitimately leaves a zero refund. The Ristretto
        // identity is therefore valid for a refund commitment, but never for
        // the delivery leg of a non-zero trade.
        if self.value_commitment == ZERO && self.kind != NoteClaimKind::Refund {
            return Err("note claim delivery commitment cannot be zero".into());
        }
        if self.claim_id != self.derived_id()? {
            return Err("note claim identifier differs from its contents".into());
        }
        Ok(())
    }

    pub fn body(&self) -> Result<Value, String> {
        self.validate()?;
        let mut body = self
            .content_body()?
            .as_object()
            .cloned()
            .ok_or_else(|| "note claim body is not an object".to_string())?;
        body.insert("claim_id".into(), Value::String(hex::encode(self.claim_id)));
        Ok(Value::Object(body))
    }
}

/// Commit a private recipient key to one exact claim context. The handle is
/// shown only to the proof committee during later materialization; Avalanche
/// stores this one-use digest rather than a stable account identifier.
pub fn note_claim_recipient_commitment(
    recipient_handle: [u8; 32],
    rfq_nullifier: [u8; 32],
    asset_id: [u8; 32],
    hold_id: [u8; 32],
    kind: NoteClaimKind,
) -> Result<[u8; 32], String> {
    for (name, value) in [
        ("recipient_handle", recipient_handle),
        ("rfq_nullifier", rfq_nullifier),
        ("asset_id", asset_id),
        ("hold_id", hold_id),
    ] {
        nonzero(&value, name)?;
    }
    digest(
        NOTE_CLAIM_RECIPIENT_DOMAIN,
        &json!({
            "recipient_handle": hex::encode(recipient_handle),
            "rfq_nullifier": hex::encode(rfq_nullifier),
            "asset_id": hex::encode(asset_id),
            "hold_id": hex::encode(hold_id),
            "kind": kind.as_str(),
        }),
    )
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EscrowClaimSpend {
    pub asset_id: [u8; 32],
    pub hold_id: [u8; 32],
    pub escrow_note_id: [u8; 32],
    pub delegation_digest: [u8; 32],
    pub proof_digest: [u8; 32],
    pub claims: Vec<NoteClaim>,
}

impl EscrowClaimSpend {
    pub fn body(&self) -> Result<Value, String> {
        for (name, value) in [
            ("asset_id", self.asset_id),
            ("hold_id", self.hold_id),
            ("escrow_note_id", self.escrow_note_id),
            ("delegation_digest", self.delegation_digest),
            ("proof_digest", self.proof_digest),
        ] {
            nonzero(&value, name)?;
        }
        if self.claims.len() != 2 {
            return Err("delegated escrow spend needs delivery and refund claims".into());
        }
        let mut ids = BTreeSet::new();
        let mut kinds = BTreeSet::new();
        for claim in &self.claims {
            claim.validate()?;
            if claim.asset_id != self.asset_id
                || claim.source_hold_id != self.hold_id
                || !ids.insert(claim.claim_id)
                || !kinds.insert(claim.kind)
            {
                return Err("delegated escrow spend repeats or changes a claim".into());
            }
        }
        if !kinds.contains(&NoteClaimKind::Delivery) || !kinds.contains(&NoteClaimKind::Refund) {
            return Err("delegated escrow spend lacks delivery or refund".into());
        }
        Ok(json!({
            "asset_id": hex::encode(self.asset_id),
            "hold_id": hex::encode(self.hold_id),
            "escrow_note_id": hex::encode(self.escrow_note_id),
            "delegation_digest": hex::encode(self.delegation_digest),
            "proof_digest": hex::encode(self.proof_digest),
            "claims": self.claims.iter().map(NoteClaim::body).collect::<Result<Vec<_>, _>>()?,
        }))
    }
}

pub fn escrow_claim_serial(escrow_note_id: [u8; 32], hold_id: [u8; 32]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"QOMM:DEFMI:ESCROW-CLAIM-SERIAL:v1");
    hash.update(escrow_note_id);
    hash.update(hold_id);
    hash.finalize().into()
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DelegatedNoteSettlementOrder {
    pub operation_id: [u8; 32],
    pub nullifier: [u8; 32],
    pub deadline: u64,
    pub payment_instruction_digest: [u8; 32],
    pub market_statement_digest: [u8; 32],
    pub dvp_proof_digest: [u8; 32],
    pub spends: Vec<EscrowClaimSpend>,
}

impl DelegatedNoteSettlementOrder {
    pub fn body(&self) -> Result<Value, String> {
        if self.deadline == 0 || self.deadline > MAX_UNIX_TIME || self.spends.len() != 2 {
            return Err("delegated note settlement has invalid dimensions".into());
        }
        let mut assets = BTreeSet::new();
        let mut holds = BTreeSet::new();
        let mut claims = BTreeSet::new();
        for spend in &self.spends {
            spend.body()?;
            if !assets.insert(spend.asset_id) || !holds.insert(spend.hold_id) {
                return Err("delegated note settlement repeats an asset or hold".into());
            }
            for claim in &spend.claims {
                if !claims.insert(claim.claim_id) {
                    return Err("delegated note settlement repeats a claim".into());
                }
            }
        }
        Ok(json!({
            "operation_id": nonzero(&self.operation_id, "operation_id")?,
            "nullifier": nonzero(&self.nullifier, "nullifier")?,
            "deadline": self.deadline,
            "payment_instruction_digest": nonzero(&self.payment_instruction_digest, "payment_instruction_digest")?,
            "market_statement_digest": nonzero(&self.market_statement_digest, "market_statement_digest")?,
            "dvp_proof_digest": nonzero(&self.dvp_proof_digest, "dvp_proof_digest")?,
            "spends": self.spends.iter().map(EscrowClaimSpend::body).collect::<Result<Vec<_>, _>>()?,
        }))
    }

    pub fn statement(&self) -> Result<[u8; 32], String> {
        digest(DELEGATED_NOTE_SETTLEMENT_DOMAIN, &self.body()?)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NoteClaimMaterialization {
    pub operation_id: [u8; 32],
    pub claim_id: [u8; 32],
    pub output: NoteOutput,
    pub ownership_proof_digest: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClaimOwnershipProof {
    pub nonce: RistrettoPoint,
    pub response: Scalar,
}

pub(super) fn claim_ownership_challenge(
    claim: &NoteClaim,
    rfq_nullifier: [u8; 32],
    recipient_handle: &RistrettoPoint,
    destination: &Address,
    output: &NoteOutput,
    nonce: &RistrettoPoint,
) -> Scalar {
    let mut hash = sha2::Sha512::new();
    hash.update(NOTE_CLAIM_OWNERSHIP_DOMAIN);
    hash.update(claim.claim_id);
    hash.update(rfq_nullifier);
    hash.update(recipient_handle.compress().as_bytes());
    hash.update(destination.view.compress().as_bytes());
    hash.update(destination.spend.compress().as_bytes());
    hash.update(destination.opening_public);
    hash.update(output.note_id);
    hash.update(nonce.compress().as_bytes());
    Scalar::from_bytes_mod_order_wide(&hash.finalize().into())
}

impl ClaimOwnershipProof {
    pub(super) fn prove<R: RngCore + CryptoRng>(
        claim: &NoteClaim,
        rfq_nullifier: [u8; 32],
        recipient_secret: &Scalar,
        destination: &Address,
        output: &NoteOutput,
        rng: &mut R,
    ) -> Self {
        let recipient_handle = G * recipient_secret;
        let witness = Scalar::random(&mut *rng);
        let nonce = G * witness;
        let challenge = claim_ownership_challenge(
            claim,
            rfq_nullifier,
            &recipient_handle,
            destination,
            output,
            &nonce,
        );
        Self {
            nonce,
            response: witness + challenge * recipient_secret,
        }
    }

    pub fn verify(
        &self,
        claim: &NoteClaim,
        rfq_nullifier: [u8; 32],
        recipient_handle: &RistrettoPoint,
        destination: &Address,
        output: &NoteOutput,
    ) -> bool {
        let challenge = claim_ownership_challenge(
            claim,
            rfq_nullifier,
            recipient_handle,
            destination,
            output,
            &self.nonce,
        );
        G * self.response == self.nonce + recipient_handle * challenge
    }

    pub fn digest(
        &self,
        claim: &NoteClaim,
        rfq_nullifier: [u8; 32],
        recipient_handle: &RistrettoPoint,
        destination: &Address,
        output: &NoteOutput,
    ) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(NOTE_CLAIM_OWNERSHIP_DOMAIN);
        hash.update(claim.claim_id);
        hash.update(rfq_nullifier);
        hash.update(recipient_handle.compress().as_bytes());
        hash.update(destination.view.compress().as_bytes());
        hash.update(destination.spend.compress().as_bytes());
        hash.update(destination.opening_public);
        hash.update(output.note_id);
        hash.update(self.nonce.compress().as_bytes());
        hash.update(self.response.to_bytes());
        hash.finalize().into()
    }
}

#[allow(clippy::too_many_arguments)]
pub fn verify_claim_materialization(
    claim: &NoteClaim,
    rfq_nullifier: [u8; 32],
    recipient_handle: &RistrettoPoint,
    destination: &Address,
    materialization: &NoteClaimMaterialization,
    proof: &ClaimOwnershipProof,
) -> Result<(), String> {
    claim.validate()?;
    materialization.body()?;
    if materialization.claim_id != claim.claim_id
        || materialization.output.asset_id != claim.asset_id
        || materialization.output.value_commitment != claim.value_commitment
        || materialization.output.lock_id != ZERO
        || claim.opening_envelope.recipient_view.compress() != recipient_handle.compress()
        || claim.recipient_commitment
            != note_claim_recipient_commitment(
                recipient_handle.compress().to_bytes(),
                rfq_nullifier,
                claim.asset_id,
                claim.source_hold_id,
                claim.kind,
            )?
        || !proof.verify(
            claim,
            rfq_nullifier,
            recipient_handle,
            destination,
            &materialization.output,
        )
        || materialization.ownership_proof_digest
            != proof.digest(
                claim,
                rfq_nullifier,
                recipient_handle,
                destination,
                &materialization.output,
            )
    {
        return Err("claim materialization is not authorized by its one-use recipient".into());
    }
    Ok(())
}

/// Recipient-side construction. Only this caller decrypts the k-of-n opening;
/// the returned proof reveals neither amount nor Pedersen blinding.
#[allow(clippy::too_many_arguments)]
pub fn materialize_claim<R: RngCore + CryptoRng>(
    claim: &NoteClaim,
    key: &Pedersen,
    amount_bits: usize,
    rfq_nullifier: [u8; 32],
    recipient_secret: &Scalar,
    recipient_key: &zkfmi_crypto::hybrid::kem::HybridKemKey,
    destination: &Address,
    quorum: &[usize],
    operation_id: [u8; 32],
    rng: &mut R,
) -> Result<(NoteClaimMaterialization, ClaimOwnershipProof), String> {
    claim.validate()?;
    let recipient_handle = G * recipient_secret;
    if claim.opening_envelope.recipient_view.compress() != recipient_handle.compress() {
        return Err("claim opening belongs to another recipient".into());
    }
    let (amount, blinding) =
        claim
            .opening_envelope
            .decrypt_u64(recipient_secret, recipient_key, quorum, amount_bits)?;
    let commitment = CompressedRistretto(claim.value_commitment)
        .decompress()
        .ok_or_else(|| "claim value commitment is not canonical".to_string())?;
    if key.commit_u64(amount, &blinding).compress() != commitment.compress() {
        return Err("decrypted claim opening does not match its final commitment".into());
    }
    let ledger = NoteLedger::new(key.clone(), amount_bits);
    let note = ledger.build_note(destination, amount, commitment, &blinding, &mut *rng)?;
    let output = NoteOutput::from_note(&note, claim.asset_id, ZERO)?;
    let proof = ClaimOwnershipProof::prove(
        claim,
        rfq_nullifier,
        recipient_secret,
        destination,
        &output,
        rng,
    );
    let mut materialization = NoteClaimMaterialization {
        operation_id,
        claim_id: claim.claim_id,
        output,
        ownership_proof_digest: ZERO,
    };
    materialization.ownership_proof_digest = proof.digest(
        claim,
        rfq_nullifier,
        &recipient_handle,
        destination,
        &materialization.output,
    );
    verify_claim_materialization(
        claim,
        rfq_nullifier,
        &recipient_handle,
        destination,
        &materialization,
        &proof,
    )?;
    Ok((materialization, proof))
}

impl NoteClaimMaterialization {
    pub fn body(&self) -> Result<Value, String> {
        if self.output.lock_id != ZERO {
            return Err("materialized claim output cannot retain a reservation lock".into());
        }
        Ok(json!({
            "operation_id": nonzero(&self.operation_id, "operation_id")?,
            "claim_id": nonzero(&self.claim_id, "claim_id")?,
            "output": self.output.body()?,
            "ownership_proof_digest": nonzero(&self.ownership_proof_digest, "ownership_proof_digest")?,
        }))
    }

    pub fn statement(&self) -> Result<[u8; 32], String> {
        digest(NOTE_CLAIM_MATERIALIZE_DOMAIN, &self.body()?)
    }
}

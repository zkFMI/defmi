use super::*;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CsdIssuerDefinition {
    pub issuer_id: [u8; 32],
    pub code: String,
    pub jurisdiction: String,
    pub operator_entity_commitment: [u8; 32],
    pub public_key: [u8; 32],
    /// Mandatory, independently provisioned ML-DSA-65 authorization key.
    pub pq_public_key: Vec<u8>,
    pub permitted_asset_ids: Vec<[u8; 32]>,
    pub policy_digest: [u8; 32],
    pub valid_from: u64,
    pub valid_until: u64,
}

impl CsdIssuerDefinition {
    pub fn body(&self) -> Result<Value, String> {
        let valid_code = |value: &str, max: usize| {
            !value.is_empty()
                && value.len() <= max
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._:/+-".contains(&byte))
        };
        if !valid_code(&self.code, 64)
            || !valid_code(&self.jurisdiction, 32)
            || self.valid_from == 0
            || self.valid_until <= self.valid_from
            || self.valid_until > MAX_UNIX_TIME
            || self.permitted_asset_ids.is_empty()
            || self.permitted_asset_ids.len() > 64
        {
            return Err("CSD issuer definition has invalid dimensions".into());
        }
        for (name, value) in [
            ("issuer_id", self.issuer_id),
            (
                "operator_entity_commitment",
                self.operator_entity_commitment,
            ),
            ("public_key", self.public_key),
            ("policy_digest", self.policy_digest),
        ] {
            nonzero(&value, name)?;
        }
        VerifyingKey::from_bytes(&self.public_key)
            .map_err(|_| "CSD issuer public key is malformed".to_string())?;
        if self.pq_public_key.len() != 1952 || self.pq_public_key.iter().all(|byte| *byte == 0) {
            return Err("CSD issuer requires an ML-DSA-65 public key".into());
        }
        if self.permitted_asset_ids.contains(&ZERO)
            || self
                .permitted_asset_ids
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
        {
            return Err("CSD permitted assets must be nonzero, sorted and unique".into());
        }
        Ok(json!({
            "issuer_id": hex::encode(self.issuer_id),
            "code": self.code,
            "jurisdiction": self.jurisdiction,
            "operator_entity_commitment": hex::encode(self.operator_entity_commitment),
            "public_key": hex::encode(self.public_key),
            "pq_public_key": hex::encode(&self.pq_public_key),
            "authorization_suite": "ed25519-and-mldsa65-attestation-v1",
            "permitted_asset_ids": self.permitted_asset_ids.iter().map(hex::encode).collect::<Vec<_>>(),
            "policy_digest": hex::encode(self.policy_digest),
            "valid_from": self.valid_from,
            "valid_until": self.valid_until,
        }))
    }

    pub fn statement(&self) -> Result<[u8; 32], String> {
        digest(CSD_ISSUER_DOMAIN, &self.body()?)
    }

    pub fn permits(&self, asset_id: [u8; 32], now: u64) -> bool {
        self.valid_from <= now
            && now <= self.valid_until
            && self.permitted_asset_ids.binary_search(&asset_id).is_ok()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CsdIssuerControlKind {
    Activate,
    Suspend,
    Revoke,
}

impl CsdIssuerControlKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Activate => "activate",
            Self::Suspend => "suspend",
            Self::Revoke => "revoke",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CsdIssuerControl {
    pub operation_id: [u8; 32],
    pub issuer_id: [u8; 32],
    pub kind: CsdIssuerControlKind,
    pub before_sequence: u64,
    pub reason_digest: [u8; 32],
}

impl CsdIssuerControl {
    pub fn body(&self) -> Result<Value, String> {
        if self.before_sequence == u64::MAX {
            return Err("CSD issuer control sequence is invalid".into());
        }
        Ok(json!({
            "operation_id": nonzero(&self.operation_id, "operation_id")?,
            "issuer_id": nonzero(&self.issuer_id, "issuer_id")?,
            "kind": self.kind.as_str(),
            "before_sequence": self.before_sequence,
            "reason_digest": nonzero(&self.reason_digest, "reason_digest")?,
        }))
    }

    pub fn statement(&self) -> Result<[u8; 32], String> {
        digest(CSD_ISSUER_CONTROL_DOMAIN, &self.body()?)
    }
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

#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NoteOutput {
    pub note_id: [u8; 32],
    pub asset_id: [u8; 32],
    pub one_time: [u8; 32],
    pub value_commitment: [u8; 32],
    pub ephemeral: [u8; 32],
    pub encrypted_opening: zkpi_committee::standing_pool::NoteOpening,
    pub lock_id: [u8; 32],
}

impl NoteOutput {
    pub fn from_note(note: &Note, asset_id: [u8; 32], lock_id: [u8; 32]) -> Result<Self, String> {
        if asset_id == ZERO {
            return Err("note output needs an asset rail".into());
        }
        let mut output = Self {
            note_id: ZERO,
            asset_id,
            one_time: note.one_time.compress().to_bytes(),
            value_commitment: note.value_commitment.compress().to_bytes(),
            ephemeral: note.ephemeral.compress().to_bytes(),
            encrypted_opening: note.encrypted_opening.clone(),
            lock_id,
        };
        output.note_id = output.derived_id()?;
        output.validate()?;
        Ok(output)
    }

    pub(super) fn content_body(&self) -> Value {
        json!({
            "asset_id": hex::encode(self.asset_id),
            "one_time": hex::encode(self.one_time),
            "value_commitment": hex::encode(self.value_commitment),
            "ephemeral": hex::encode(self.ephemeral),
            "encrypted_opening": self.encrypted_opening,
            "lock_id": hex::encode(self.lock_id),
        })
    }

    pub fn body(&self) -> Result<Value, String> {
        self.validate()?;
        let mut body = self
            .content_body()
            .as_object()
            .cloned()
            .ok_or_else(|| "note output body is not an object".to_string())?;
        body.insert("note_id".into(), Value::String(hex::encode(self.note_id)));
        Ok(Value::Object(body))
    }

    pub fn from_body(value: &Value) -> Result<Self, String> {
        let object = value
            .as_object()
            .ok_or_else(|| "note output must be an object".to_string())?;
        let expected = [
            "note_id",
            "asset_id",
            "one_time",
            "value_commitment",
            "ephemeral",
            "encrypted_opening",
            "lock_id",
        ];
        if object.len() != expected.len()
            || expected.iter().any(|field| !object.contains_key(*field))
        {
            return Err("note output has missing or unknown fields".into());
        }
        let field = |name: &str| -> Result<[u8; 32], String> {
            hex::decode(
                object
                    .get(name)
                    .and_then(Value::as_str)
                    .ok_or_else(|| format!("note output {name} is not hexadecimal"))?,
            )
            .map_err(|_| format!("note output {name} is not hexadecimal"))?
            .try_into()
            .map_err(|_| format!("note output {name} is not 32 bytes"))
        };
        let output = Self {
            note_id: field("note_id")?,
            asset_id: field("asset_id")?,
            one_time: field("one_time")?,
            value_commitment: field("value_commitment")?,
            ephemeral: field("ephemeral")?,
            encrypted_opening: serde_json::from_value(
                object
                    .get("encrypted_opening")
                    .cloned()
                    .ok_or("missing note opening")?,
            )
            .map_err(|e| e.to_string())?,
            lock_id: field("lock_id")?,
        };
        output.validate()?;
        Ok(output)
    }

    pub fn derived_id(&self) -> Result<[u8; 32], String> {
        digest(NOTE_OUTPUT_DOMAIN, &self.content_body())
    }

    pub fn validate(&self) -> Result<(), String> {
        if [
            self.note_id,
            self.asset_id,
            self.one_time,
            self.value_commitment,
            self.ephemeral,
        ]
        .contains(&ZERO)
        {
            return Err("note output has an empty public field".into());
        }
        match &self.encrypted_opening {
            zkpi_committee::standing_pool::NoteOpening::Recipient(envelope)
                if envelope.ciphertext.len() == 108 =>
            {
                envelope
                    .validate(zkfmi_crypto::sealed::SealingPurpose::NoteOpening, 108)
                    .map_err(|error| error.to_string())?;
            }
            _ => self.encrypted_opening.validate(&self.lock_id)?,
        }
        if self.derived_id()? != self.note_id {
            return Err("note identifier differs from its contents".into());
        }
        Ok(())
    }

    pub fn to_note(&self) -> Result<Note, String> {
        self.validate()?;
        let point = |encoded: [u8; 32], name: &str| {
            CompressedRistretto(encoded)
                .decompress()
                .ok_or_else(|| format!("canonical note {name} is not a Ristretto point"))
        };
        Ok(Note {
            one_time: point(self.one_time, "one-time key")?,
            value_commitment: point(self.value_commitment, "value commitment")?,
            ephemeral: point(self.ephemeral, "ephemeral key")?,
            encrypted_opening: self.encrypted_opening.clone(),
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NoteIssuance {
    pub operation_id: [u8; 32],
    pub issuance_nonce: [u8; 32],
    pub issuer_id: [u8; 32],
    pub issued_at: u64,
    pub output: NoteOutput,
    pub proof_digest: [u8; 32],
    pub issuer_signature: Signature,
    pub issuer_pq_signature: Vec<u8>,
}

impl NoteIssuance {
    pub(super) fn authorization_body(&self) -> Result<Value, String> {
        if self.output.lock_id != ZERO || self.issued_at == 0 || self.issued_at > MAX_UNIX_TIME {
            return Err("issuance has an invalid lock or timestamp".into());
        }
        Ok(json!({
            "operation_id": nonzero(&self.operation_id, "operation_id")?,
            "issuance_nonce": nonzero(&self.issuance_nonce, "issuance_nonce")?,
            "issuer_id": nonzero(&self.issuer_id, "issuer_id")?,
            "issued_at": self.issued_at,
            "authorization_suite": "ed25519-and-mldsa65-attestation-v1",
            "output": self.output.body()?,
            "proof_digest": nonzero(&self.proof_digest, "proof_digest")?,
        }))
    }

    pub fn issuer_message(&self) -> Result<[u8; 32], String> {
        digest(CSD_NOTE_AUTHORIZATION_DOMAIN, &self.authorization_body()?)
    }

    pub fn sign_issuer(
        mut self,
        key: &SigningKey,
        pq: &dyn zkfmi_crypto::traits::Signer,
    ) -> Result<Self, String> {
        if pq.suite() != zkfmi_crypto::suite::Suite::new(zkfmi_crypto::suite::SuiteId::MlDsa65) {
            return Err("CSD signer must use ML-DSA-65".into());
        }
        let message = self.issuer_message()?;
        self.issuer_signature = key.sign(&message);
        self.issuer_pq_signature = pq
            .sign(zkfmi_crypto::key::KeyPurpose::Attestation, &message)
            .map_err(|error| error.to_string())?;
        Ok(self)
    }

    pub fn verify_issuer(&self, issuer: &CsdIssuerDefinition, now: u64) -> Result<(), String> {
        use zkfmi_crypto::traits::Verifier as _;
        issuer.body()?;
        if self.issuer_id != issuer.issuer_id
            || !issuer.permits(self.output.asset_id, now)
            || !issuer.permits(self.output.asset_id, self.issued_at)
            || !crate::signed_time_has_arrived(self.issued_at, now)
            || now.saturating_sub(self.issued_at) > 300
        {
            return Err("CSD issuer, asset or issuance time is not authorized".into());
        }
        VerifyingKey::from_bytes(&issuer.public_key)
            .map_err(|_| "CSD issuer public key is malformed".to_string())?
            .verify_strict(&self.issuer_message()?, &self.issuer_signature)
            .map_err(|_| "CSD issuer signature is invalid".to_string())?;
        zkfmi_crypto::backend::MlDsa65Verifier
            .verify(
                zkfmi_crypto::key::KeyPurpose::Attestation,
                &issuer.pq_public_key,
                &self.issuer_message()?,
                &self.issuer_pq_signature,
            )
            .map_err(|_| "CSD issuer PQ signature is invalid".to_string())
    }

    pub fn body(&self) -> Result<Value, String> {
        if self.issuer_pq_signature.len() != 3309 {
            return Err("CSD issuance requires an ML-DSA-65 signature".into());
        }
        let mut body = self
            .authorization_body()?
            .as_object()
            .cloned()
            .ok_or_else(|| "CSD issuance body is not an object".to_string())?;
        body.insert(
            "issuer_signature".into(),
            Value::String(hex::encode(self.issuer_signature.to_bytes())),
        );
        body.insert(
            "issuer_pq_signature".into(),
            Value::String(hex::encode(&self.issuer_pq_signature)),
        );
        Ok(Value::Object(body))
    }

    pub fn statement(&self) -> Result<[u8; 32], String> {
        digest(NOTE_ISSUE_DOMAIN, &self.body()?)
    }
}

/// Smallest and largest public ring a native note spend may name.
pub const MIN_NOTE_RING: usize = 2;
pub const MAX_NOTE_RING: usize = 64;

/// The one rule for the public dimensions of a native note spend: a ring of
/// 2, 4, …, 64 distinct canonical note identifiers and one or two outputs,
/// the counts the spend's range proof can cover.
/// The membership proof pads a ring to the next power of two and so verifies
/// for sizes this rule refuses; the rule is therefore applied by name, both
/// where consensus reads a spend and where a builder hands one out, so that a
/// spend consensus would refuse on its dimensions is never assembled.
pub fn note_spend_dimensions_are_canonical(ring: &[[u8; 32]], outputs: usize) -> bool {
    (MIN_NOTE_RING..=MAX_NOTE_RING).contains(&ring.len())
        && ring.len().is_power_of_two()
        && ring.iter().collect::<BTreeSet<_>>().len() == ring.len()
        && note_spend_output_count_is_provable(outputs)
}

pub fn note_ring_root(asset_id: [u8; 32], ring: &[[u8; 32]]) -> Result<[u8; 32], String> {
    if asset_id == ZERO || ring.len() < MIN_NOTE_RING || ring.len() > MAX_NOTE_RING {
        return Err("note ring has invalid dimensions".into());
    }
    let mut hash = Sha256::new();
    hash.update(NOTE_RING_DOMAIN);
    hash.update(asset_id);
    hash.update((ring.len() as u16).to_be_bytes());
    for note_id in ring {
        nonzero(note_id, "ring note")?;
        hash.update(note_id);
    }
    Ok(hash.finalize().into())
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NoteSpend {
    pub asset_id: [u8; 32],
    pub ring: Vec<[u8; 32]>,
    pub ring_root: [u8; 32],
    pub serial_point: [u8; 32],
    pub input_lock_id: [u8; 32],
    pub proof_digest: [u8; 32],
    pub outputs: Vec<NoteOutput>,
}

impl NoteSpend {
    /// Verify a complete Rust proof, bind each local ring note to its canonical
    /// chain identifier, and only then create the consensus projection.
    #[allow(clippy::too_many_arguments)]
    pub fn from_verified<R: RngCore + CryptoRng>(
        ledger: &NoteLedger,
        ring: &[usize],
        proof: &SpendProof,
        notes: &[Note],
        asset_id: [u8; 32],
        ring_locks: &[[u8; 32]],
        input_lock_id: [u8; 32],
        output_locks: &[[u8; 32]],
        context: &[u8],
        rng: &mut R,
    ) -> Result<Self, String> {
        if ring.len() != ring_locks.len() || notes.len() != output_locks.len() {
            return Err("note lock metadata does not match proof dimensions".into());
        }
        let eligibility = ring_locks
            .iter()
            .map(|lock| {
                if input_lock_id == ZERO {
                    *lock == ZERO
                } else {
                    *lock == input_lock_id
                }
            })
            .collect::<Vec<_>>();
        ledger
            .check_spend_constrained(ring, proof, &eligibility, context, rng)
            .map_err(str::to_string)?;
        if !proof.matches_output_notes(notes)
            || notes.len() != proof.outputs.len()
            || notes
                .iter()
                .zip(&proof.outputs)
                .any(|(note, output)| note.value_commitment != *output)
        {
            return Err("projected notes differ from the verified spend outputs".into());
        }
        let mut ring_ids = Vec::with_capacity(ring.len());
        for (index, lock_id) in ring.iter().zip(ring_locks) {
            let note = ledger
                .notes
                .get(*index)
                .ok_or_else(|| "ring names a missing local note".to_string())?;
            ring_ids.push(NoteOutput::from_note(note, asset_id, *lock_id)?.note_id);
        }
        let outputs = notes
            .iter()
            .zip(output_locks)
            .map(|(note, lock)| NoteOutput::from_note(note, asset_id, *lock))
            .collect::<Result<Vec<_>, _>>()?;
        let spend = Self {
            asset_id,
            ring_root: note_ring_root(asset_id, &ring_ids)?,
            ring: ring_ids,
            serial_point: proof.serial_point.compress().to_bytes(),
            input_lock_id,
            proof_digest: proof.digest(),
            outputs,
        };
        spend.validate()?;
        Ok(spend)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.asset_id == ZERO
            || self.ring_root == ZERO
            || self.serial_point == ZERO
            || self.proof_digest == ZERO
            || !note_spend_dimensions_are_canonical(&self.ring, self.outputs.len())
            || self
                .outputs
                .iter()
                .map(|o| o.note_id)
                .collect::<BTreeSet<_>>()
                .len()
                != self.outputs.len()
            || note_ring_root(self.asset_id, &self.ring)? != self.ring_root
        {
            return Err("note spend is incomplete, duplicated, or malformed".into());
        }
        for output in &self.outputs {
            output.validate()?;
            if output.asset_id != self.asset_id {
                return Err("note spend changes asset rail".into());
            }
        }
        Ok(())
    }

    pub fn body(&self) -> Result<Value, String> {
        self.validate()?;
        Ok(json!({
            "asset_id": hex::encode(self.asset_id),
            "ring": self.ring.iter().map(hex::encode).collect::<Vec<_>>(),
            "ring_root": hex::encode(self.ring_root),
            "serial_point": hex::encode(self.serial_point),
            "input_lock_id": hex::encode(self.input_lock_id),
            "proof_digest": hex::encode(self.proof_digest),
            "outputs": self.outputs.iter().map(NoteOutput::body).collect::<Result<Vec<_>, _>>()?,
        }))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NoteSettlementOrder {
    pub operation_id: [u8; 32],
    pub nullifier: [u8; 32],
    pub deadline: u64,
    pub payment_instruction_digest: [u8; 32],
    pub market_statement_digest: [u8; 32],
    pub dvp_proof_digest: [u8; 32],
    pub spends: Vec<NoteSpend>,
    /// When present, every same-asset input is proved independently but only
    /// this commitment-sum output is inserted.  This lets a private wallet
    /// defragment notes without exposing their values or minting supply.
    pub consolidated_output: Option<NoteOutput>,
}

impl NoteSettlementOrder {
    pub fn body(&self) -> Result<Value, String> {
        if self.deadline == 0
            || self.deadline > MAX_UNIX_TIME
            || self.spends.is_empty()
            || self.spends.len()
                > if self.consolidated_output.is_some() {
                    8
                } else {
                    2
                }
        {
            return Err("note settlement has invalid dimensions".into());
        }
        let mut assets = BTreeSet::new();
        let mut serials = BTreeSet::new();
        let mut outputs = BTreeSet::new();
        for spend in &self.spends {
            spend.validate()?;
            if !serials.insert(spend.serial_point) {
                return Err("note settlement repeats a serial".into());
            }
            if self.consolidated_output.is_none() && !assets.insert(spend.asset_id) {
                return Err("note settlement repeats an asset rail".into());
            }
            assets.insert(spend.asset_id);
            for output in &spend.outputs {
                if !outputs.insert(output.note_id) {
                    return Err("note settlement repeats an output".into());
                }
            }
        }
        if let Some(consolidated) = &self.consolidated_output {
            consolidated.validate()?;
            if self.spends.len() < 2
                || assets.len() != 1
                || consolidated.asset_id != self.spends[0].asset_id
                || consolidated.lock_id != ZERO
                || self.spends.iter().any(|spend| {
                    spend.input_lock_id != ZERO
                        || spend.outputs.len() != 1
                        || spend.outputs[0].lock_id != ZERO
                })
                || outputs.contains(&consolidated.note_id)
            {
                return Err("note consolidation has incompatible inputs or output".into());
            }
            let mut commitment = RistrettoPoint::identity();
            for spend in &self.spends {
                commitment += CompressedRistretto(spend.outputs[0].value_commitment)
                    .decompress()
                    .ok_or_else(|| {
                        "note consolidation input commitment is not canonical".to_string()
                    })?;
            }
            if commitment.compress().to_bytes() != consolidated.value_commitment {
                return Err("note consolidation changes the committed value".into());
            }
        }
        let mut body = json!({
            "operation_id": nonzero(&self.operation_id, "operation_id")?,
            "nullifier": nonzero(&self.nullifier, "nullifier")?,
            "deadline": self.deadline,
            "payment_instruction_digest": nonzero(&self.payment_instruction_digest, "payment_instruction_digest")?,
            "market_statement_digest": nonzero(&self.market_statement_digest, "market_statement_digest")?,
            "dvp_proof_digest": nonzero(&self.dvp_proof_digest, "dvp_proof_digest")?,
            "spends": self.spends.iter().map(NoteSpend::body).collect::<Result<Vec<_>, _>>()?,
        });
        if let Some(consolidated) = &self.consolidated_output {
            body.as_object_mut()
                .expect("note settlement body is an object")
                .insert("consolidated_output".into(), consolidated.body()?);
        }
        Ok(body)
    }

    pub fn statement(&self) -> Result<[u8; 32], String> {
        digest(NOTE_SETTLEMENT_DOMAIN, &self.body()?)
    }
}

use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AssetKind {
    Cash,
    Security,
    Fund,
    Commodity,
    Carbon,
    Other,
}

impl AssetKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cash => "cash",
            Self::Security => "security",
            Self::Fund => "fund",
            Self::Commodity => "commodity",
            Self::Carbon => "carbon",
            Self::Other => "other",
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "cash" => Ok(Self::Cash),
            "security" => Ok(Self::Security),
            "fund" => Ok(Self::Fund),
            "commodity" => Ok(Self::Commodity),
            "carbon" => Ok(Self::Carbon),
            "other" => Ok(Self::Other),
            _ => Err("stored asset kind is invalid".into()),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AssetDefinition {
    pub asset_id: [u8; 32],
    pub code: String,
    pub kind: AssetKind,
    pub decimals: u8,
    pub terms_digest: [u8; 32],
}

impl AssetDefinition {
    pub fn body(&self) -> Result<Value, String> {
        if self.code.is_empty() || self.decimals > 30 {
            return Err("asset code or decimal precision is invalid".into());
        }
        Ok(json!({
            "asset_id": nonzero(&self.asset_id, "asset_id")?,
            "code": self.code,
            "kind": self.kind.as_str(),
            "decimals": self.decimals,
            "terms_digest": nonzero(&self.terms_digest, "terms_digest")?,
        }))
    }

    pub fn statement(&self) -> Result<[u8; 32], String> {
        digest(ASSET_DOMAIN, &self.body()?)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountOpening {
    pub handle: [u8; 32],
    pub asset_id: [u8; 32],
    pub commitment: [u8; 32],
    pub issuance_nonce: [u8; 32],
}

impl AccountOpening {
    pub fn body(&self) -> Result<Value, String> {
        Ok(json!({
            "handle": nonzero(&self.handle, "handle")?,
            "asset_id": nonzero(&self.asset_id, "asset_id")?,
            "commitment": nonzero(&self.commitment, "commitment")?,
            "issuance_nonce": nonzero(&self.issuance_nonce, "issuance_nonce")?,
        }))
    }

    pub fn statement(&self) -> Result<[u8; 32], String> {
        digest(ACCOUNT_DOMAIN, &self.body()?)
    }
}

/// Legal/economic capacity in which the facility signer stands behind a line.
/// All five kinds use the same confidential cap state machine; the kind is
/// nevertheless consensus data because default handling and loss waterfalls
/// differ materially between a central bank, CCP, bilateral bank, specialist
/// credit/insurance provider, and self-collateral.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GuarantorKind {
    CentralBank,
    CentralCounterparty,
    Bank,
    CreditProvider,
    SelfGuaranteed,
}

impl GuarantorKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CentralBank => "central_bank",
            Self::CentralCounterparty => "ccp",
            Self::Bank => "bank",
            Self::CreditProvider => "credit_provider",
            Self::SelfGuaranteed => "self",
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "central_bank" => Ok(Self::CentralBank),
            "ccp" => Ok(Self::CentralCounterparty),
            "bank" => Ok(Self::Bank),
            "credit_provider" => Ok(Self::CreditProvider),
            "self" => Ok(Self::SelfGuaranteed),
            _ => Err("stored guarantor kind is invalid".into()),
        }
    }
}

/// A central bank, CCP, bank, specialist credit provider, or self-guaranteeing
/// participant whose signatures may create and control committed credit
/// facilities. The policy is public by digest; bilateral limits and utilisation
/// are not.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GuarantorDefinition {
    pub guarantor_id: [u8; 32],
    pub kind: GuarantorKind,
    pub name: String,
    pub public_key: [u8; 32],
    pub pq_public_key: Vec<u8>,
    pub risk_policy_digest: [u8; 32],
}

/// Mandatory composite guarantor authorization over the unchanged purpose/domain
/// message. The raw Ed25519 component and standalone ML-DSA-65 Attestation
/// component are both required; this is distinct from HybridSigner's framing.
pub fn sign_guarantor_message(
    classical: &SigningKey,
    pq: &dyn zkfmi_crypto::traits::Signer,
    message: &[u8],
) -> Result<Vec<u8>, String> {
    if pq.suite() != zkfmi_crypto::suite::Suite::new(zkfmi_crypto::suite::SuiteId::MlDsa65) {
        return Err("guarantor PQ signer must be ML-DSA-65".into());
    }
    let mut signature = classical.sign(message).to_bytes().to_vec();
    signature.extend(
        pq.sign(zkfmi_crypto::key::KeyPurpose::Attestation, message)
            .map_err(|error| error.to_string())?,
    );
    Ok(signature)
}

pub fn verify_guarantor_signature(
    classical: &[u8; 32],
    pq: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    if pq.len() != zkfmi_crypto::suite::ML_DSA_65_PK_BYTES
        || signature.len() != 64 + zkfmi_crypto::suite::ML_DSA_65_SIG_BYTES
    {
        return Err(
            "guarantor authorization requires both Ed25519 and ML-DSA-65 components".into(),
        );
    }
    let key = VerifyingKey::from_bytes(classical)
        .map_err(|_| "guarantor classical key is invalid".to_string())?;
    if key.is_weak() {
        return Err("guarantor classical key is weak".into());
    }
    let classical_signature: [u8; 64] = signature[..64]
        .try_into()
        .map_err(|_| "guarantor signature is malformed".to_string())?;
    key.verify_strict(message, &Signature::from_bytes(&classical_signature))
        .map_err(|_| "guarantor Ed25519 signature is invalid".to_string())?;
    zkfmi_crypto::traits::Verifier::verify(
        &zkfmi_crypto::backend::MlDsa65Verifier,
        zkfmi_crypto::key::KeyPurpose::Attestation,
        pq,
        message,
        &signature[64..],
    )
    .map_err(|_| "guarantor ML-DSA-65 signature is invalid".to_string())
}

impl GuarantorDefinition {
    pub fn body(&self) -> Result<Value, String> {
        if self.name.is_empty() || self.name.len() > 128 || self.public_key == ZERO {
            return Err("guarantor name or public key is invalid".into());
        }
        let key = VerifyingKey::from_bytes(&self.public_key)
            .map_err(|_| "guarantor public key is malformed".to_string())?;
        if key.is_weak() || self.pq_public_key.len() != zkfmi_crypto::suite::ML_DSA_65_PK_BYTES {
            return Err("guarantor requires an enrolled Ed25519 and ML-DSA-65 key pair; explicit re-enrollment is required for legacy keys".into());
        }
        Ok(json!({
            "guarantor_id": nonzero(&self.guarantor_id, "guarantor_id")?,
            "kind": self.kind.as_str(),
            "name": self.name,
            "public_key": hex::encode(self.public_key),
            "pq_public_key": hex::encode(&self.pq_public_key),
            "signature_suite": zkfmi_crypto::suite::Suite::new(zkfmi_crypto::suite::SuiteId::Ed25519MlDsa65),
            "risk_policy_digest": nonzero(&self.risk_policy_digest, "risk_policy_digest")?,
        }))
    }

    pub fn statement(&self) -> Result<[u8; 32], String> {
        digest(GUARANTOR_DOMAIN, &self.body()?)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CreditFacilityStatus {
    Active,
    Frozen,
    Closed,
    Defaulted,
}

impl CreditFacilityStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Frozen => "frozen",
            Self::Closed => "closed",
            Self::Defaulted => "defaulted",
        }
    }

    pub(crate) fn parse(value: &str) -> Result<Self, String> {
        match value {
            "active" => Ok(Self::Active),
            "frozen" => Ok(Self::Frozen),
            "closed" => Ok(Self::Closed),
            "defaulted" => Ok(Self::Defaulted),
            _ => Err("stored credit facility status is invalid".into()),
        }
    }
}

/// Initial authoritative state of one guarantee facility.  Zero utilisation is
/// intentionally represented by the Ristretto identity (`ZERO` encoding): it
/// reveals only the unsurprising fact that a new line has no old exposure.
#[derive(Clone, Debug)]
pub struct CreditFacilityGrant {
    pub operation_id: [u8; 32],
    pub facility_id: [u8; 32],
    pub guarantor_id: [u8; 32],
    pub beneficiary_commitment: [u8; 32],
    pub rail_asset_id: [u8; 32],
    pub cap_commitment: [u8; 32],
    pub available_commitment: [u8; 32],
    pub held_commitment: [u8; 32],
    pub outstanding_commitment: [u8; 32],
    pub collateral_commitment: [u8; 32],
    pub risk_policy_digest: [u8; 32],
    pub relation_proof_digest: [u8; 32],
    pub valid_from: u64,
    pub valid_until: u64,
    pub nonce: [u8; 32],
    pub guarantor_signature: Vec<u8>,
}

impl CreditFacilityGrant {
    pub fn unsigned_body(&self) -> Result<Value, String> {
        if self.valid_from == 0
            || self.valid_until < self.valid_from
            || self.valid_until > MAX_UNIX_TIME
        {
            return Err("credit facility validity interval is invalid".into());
        }
        if self.available_commitment != self.cap_commitment
            || self.held_commitment != ZERO
            || self.outstanding_commitment != ZERO
        {
            return Err("new credit facility must start fully available and unused".into());
        }
        Ok(json!({
            "operation_id": nonzero(&self.operation_id, "operation_id")?,
            "facility_id": nonzero(&self.facility_id, "facility_id")?,
            "guarantor_id": nonzero(&self.guarantor_id, "guarantor_id")?,
            "beneficiary_commitment": nonzero(&self.beneficiary_commitment, "beneficiary_commitment")?,
            "rail_asset_id": nonzero(&self.rail_asset_id, "rail_asset_id")?,
            "cap_commitment": nonzero(&self.cap_commitment, "cap_commitment")?,
            "available_commitment": nonzero(&self.available_commitment, "available_commitment")?,
            "held_commitment": hex::encode(self.held_commitment),
            "outstanding_commitment": hex::encode(self.outstanding_commitment),
            "collateral_commitment": nonzero(&self.collateral_commitment, "collateral_commitment")?,
            "risk_policy_digest": nonzero(&self.risk_policy_digest, "risk_policy_digest")?,
            "relation_proof_digest": nonzero(&self.relation_proof_digest, "relation_proof_digest")?,
            "valid_from": self.valid_from,
            "valid_until": self.valid_until,
            "nonce": nonzero(&self.nonce, "nonce")?,
        }))
    }

    pub fn statement(&self) -> Result<[u8; 32], String> {
        digest(CREDIT_GRANT_DOMAIN, &self.unsigned_body()?)
    }

    pub fn guarantor_message(&self) -> Result<Vec<u8>, String> {
        let mut message = GUARANTOR_SIGNATURE_DOMAIN.to_vec();
        message.extend(self.statement()?);
        Ok(message)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CreditTransitionKind {
    Hold,
    Release,
    Consume,
}

impl CreditTransitionKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hold => "hold",
            Self::Release => "release",
            Self::Consume => "consume",
        }
    }
}

/// A hidden-amount reservation transition.  The threshold signers verify the
/// proof named by `relation_proof_digest` before signing.  DeFMI additionally
/// enforces lifecycle, exact prior commitments, and compare-and-swap sequence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreditFacilityTransition {
    pub operation_id: [u8; 32],
    pub facility_id: [u8; 32],
    pub hold_id: [u8; 32],
    pub kind: CreditTransitionKind,
    pub query_commitment: [u8; 32],
    pub amount_commitment: [u8; 32],
    pub consumed_commitment: [u8; 32],
    pub refund_commitment: [u8; 32],
    pub before_available_commitment: [u8; 32],
    pub after_available_commitment: [u8; 32],
    pub before_held_commitment: [u8; 32],
    pub after_held_commitment: [u8; 32],
    pub before_outstanding_commitment: [u8; 32],
    pub after_outstanding_commitment: [u8; 32],
    pub before_sequence: u64,
    pub expires_at: u64,
    pub settlement_digest: [u8; 32],
    pub relation_proof_digest: [u8; 32],
}

impl CreditFacilityTransition {
    pub fn body(&self) -> Result<Value, String> {
        if self.expires_at == 0
            || self.expires_at > MAX_UNIX_TIME
            || self.before_sequence == u64::MAX
        {
            return Err("credit reservation expiry or sequence is invalid".into());
        }
        if self.kind == CreditTransitionKind::Hold && self.settlement_digest != ZERO {
            return Err("a new hold cannot name a settlement".into());
        }
        if self.kind == CreditTransitionKind::Release && self.settlement_digest != ZERO {
            return Err("a released hold cannot name a settlement".into());
        }
        if self.kind == CreditTransitionKind::Consume && self.settlement_digest == ZERO {
            return Err("a consumed hold must bind the resulting zkPI settlement".into());
        }
        if matches!(
            self.kind,
            CreditTransitionKind::Hold | CreditTransitionKind::Release
        ) && (self.consumed_commitment != ZERO || self.refund_commitment != ZERO)
        {
            return Err("only hold consumption can contain used and refunded amounts".into());
        }
        Ok(json!({
            "operation_id": nonzero(&self.operation_id, "operation_id")?,
            "facility_id": nonzero(&self.facility_id, "facility_id")?,
            "hold_id": nonzero(&self.hold_id, "hold_id")?,
            "kind": self.kind.as_str(),
            "query_commitment": nonzero(&self.query_commitment, "query_commitment")?,
            "amount_commitment": nonzero(&self.amount_commitment, "amount_commitment")?,
            "consumed_commitment": hex::encode(self.consumed_commitment),
            "refund_commitment": hex::encode(self.refund_commitment),
            "before_available_commitment": hex::encode(self.before_available_commitment),
            "after_available_commitment": hex::encode(self.after_available_commitment),
            "before_held_commitment": hex::encode(self.before_held_commitment),
            "after_held_commitment": hex::encode(self.after_held_commitment),
            "before_outstanding_commitment": hex::encode(self.before_outstanding_commitment),
            "after_outstanding_commitment": hex::encode(self.after_outstanding_commitment),
            "before_sequence": self.before_sequence,
            "expires_at": self.expires_at,
            "settlement_digest": hex::encode(self.settlement_digest),
            "relation_proof_digest": nonzero(&self.relation_proof_digest, "relation_proof_digest")?,
        }))
    }

    pub fn statement(&self) -> Result<[u8; 32], String> {
        digest(CREDIT_TRANSITION_DOMAIN, &self.body()?)
    }

    pub(super) fn relation_context(&self) -> Result<[u8; 32], String> {
        digest(
            CREDIT_RELATION_CONTEXT_DOMAIN,
            &json!({
                "operation_id": nonzero(&self.operation_id, "operation_id")?,
                "facility_id": nonzero(&self.facility_id, "facility_id")?,
                "hold_id": nonzero(&self.hold_id, "hold_id")?,
                "kind": self.kind.as_str(),
                "query_commitment": nonzero(&self.query_commitment, "query_commitment")?,
                "amount_commitment": nonzero(&self.amount_commitment, "amount_commitment")?,
                "consumed_commitment": hex::encode(self.consumed_commitment),
                "refund_commitment": hex::encode(self.refund_commitment),
                "before_available_commitment": hex::encode(self.before_available_commitment),
                "after_available_commitment": hex::encode(self.after_available_commitment),
                "before_held_commitment": hex::encode(self.before_held_commitment),
                "after_held_commitment": hex::encode(self.after_held_commitment),
                "before_outstanding_commitment": hex::encode(self.before_outstanding_commitment),
                "after_outstanding_commitment": hex::encode(self.after_outstanding_commitment),
                "before_sequence": self.before_sequence,
                "expires_at": self.expires_at,
                "settlement_digest": hex::encode(self.settlement_digest),
            }),
        )
    }
}

//! Asset-rail-independent, validator-visible workflow SDK. Business approvals
//! attest source facts; they are not ZK proofs of invoices or bank settlement.
//! VM consensus commits these exact transitions. No external IO runs here.

use crate::avalanche_assets::{
    base_units, AssetIdentity, FailedTransferObservation, TransferInstruction, TransferObservation,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zkfmi_crypto::{
    key::{KeyPurpose, KeyRecord},
    mode::DeploymentCryptoPolicy,
    traits::Signer,
};
pub use zkfmi_dsl::{compile, hash, Amount, Clearing, Program, Scope};
use zkfmi_dsl::{identifier, Result, MAX_AMOUNT};

const LIMIT: usize = 10_000;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Actor {
    pub entity: String,
    pub key: KeyRecord,
    pub roles: BTreeSet<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Deployment {
    /// Unique network/application instance identifier, pinned in the host.
    pub domain: String,
    pub crypto_policy: DeploymentCryptoPolicy,
    pub program: Program,
    pub actors: BTreeMap<String, Actor>,
    /// Required distinct keys of each economically affected legal entity.
    pub entity_quorum: BTreeMap<String, usize>,
    #[serde(default)]
    pub token_rails: BTreeMap<String, TokenRail>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TokenRail {
    pub asset: AssetIdentity,
    pub ledger_unit: String,
    pub ledger_decimals: u8,
    pub entity_accounts: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ResourceMigration {
    /// Exhaustive old-to-new names. A resource never changes unit or scope.
    pub resources: BTreeMap<String, String>,
    pub phases: BTreeMap<String, String>,
}

impl TokenRail {
    fn instruction(
        &self,
        domain: &str,
        payment: &Payment,
        after: u64,
        until: u64,
    ) -> Result<TransferInstruction> {
        if payment.unit != self.ledger_unit {
            return Err("payment accounting unit differs from the approved token rail".into());
        }
        let instruction = TransferInstruction {
            operation_id: hash("zkfmi:workflow:token-payment:v1", &(domain, &payment.id))?,
            asset: self.asset.clone(),
            from: self
                .entity_accounts
                .get(&payment.debtor)
                .ok_or("payer has no approved settlement account")?
                .clone(),
            to: self
                .entity_accounts
                .get(&payment.creditor)
                .ok_or("payee has no approved settlement account")?
                .clone(),
            amount: base_units(payment.amount, self.ledger_decimals, self.asset.decimals)?,
            valid_after: after,
            valid_until: until,
        };
        instruction.validate()?;
        Ok(instruction)
    }
}

impl Deployment {
    pub fn validate(&self) -> Result<()> {
        identifier(&self.domain)?;
        self.crypto_policy.validate().map_err(|e| e.to_string())?;
        self.program.validate()?;
        if self.actors.is_empty() || self.actors.len() > 64 || self.entity_quorum.is_empty() {
            return Err("deployment requires 1..=64 actors and entity quorums".into());
        }
        let mut keys = BTreeSet::new();
        let mut key_ids = BTreeSet::new();
        for (id, actor) in &self.actors {
            identifier(id)?;
            identifier(&actor.entity)?;
            actor.key.validate().map_err(|e| e.to_string())?;
            if actor.key.participant_id.as_str() != actor.entity
                || actor.key.purpose != KeyPurpose::Attestation
                || actor.key.suite != self.crypto_policy.signing_suite()
                || !keys.insert(actor.key.public_key.clone())
                || !key_ids.insert(actor.key.key_id.clone())
                || actor.roles.is_empty()
                || actor
                    .roles
                    .iter()
                    .any(|r| !self.program.roles.contains_key(r))
                || !self.entity_quorum.contains_key(&actor.entity)
            {
                return Err("duplicate actor key, unknown role or entity".into());
            }
        }
        if self.token_rails.len() > 32 {
            return Err("too many token rails".into());
        }
        for (channel, rail) in &self.token_rails {
            identifier(channel)?;
            identifier(&rail.ledger_unit)?;
            base_units(1, rail.ledger_decimals, rail.asset.decimals)?;
            if ![
                crate::avalanche_assets::CHAIN_ID,
                crate::avalanche_assets::FUJI_CHAIN_ID,
            ]
            .contains(&rail.asset.chain_id)
                || rail.entity_accounts.is_empty()
                || rail
                    .entity_accounts
                    .keys()
                    .any(|e| !self.entity_quorum.contains_key(e))
            {
                return Err("invalid token rail chain or entity mapping".into());
            }
            let mut accounts = BTreeSet::new();
            for account in rail.entity_accounts.values() {
                let bytes = hex::decode(
                    account
                        .strip_prefix("0x")
                        .ok_or("settlement address requires 0x prefix")?,
                )
                .map_err(|_| "invalid settlement address")?;
                if bytes.len() != 20 || bytes.iter().all(|b| *b == 0) || !accounts.insert(bytes) {
                    return Err("settlement accounts must be nonzero, valid and distinct".into());
                }
            }
        }
        for (entity, quorum) in &self.entity_quorum {
            identifier(entity)?;
            if *quorum == 0
                || *quorum > self.actors.values().filter(|a| &a.entity == entity).count()
            {
                return Err(format!("unattainable quorum for {entity}"));
            }
        }
        for (role, quorum) in &self.program.roles {
            if *quorum
                > self
                    .actors
                    .values()
                    .filter(|a| a.roles.contains(role))
                    .count()
            {
                return Err(format!("unattainable quorum for role {role}"));
            }
        }
        Ok(())
    }
    pub fn digest(&self) -> Result<String> {
        self.validate()?;
        hash("zkfmi:workflow:deployment:v1", self)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub deployment_digest: String,
    pub request_id: String,
    pub case_id: String,
    pub expected_revision: u64,
    pub transition: String,
    pub inputs: BTreeMap<String, u64>,
    pub command: Option<Command>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Record {
        obligation_id: String,
        debtor: String,
        creditor: String,
        unit: String,
        amount: u64,
        document_digest: String,
    },
    Net {
        obligation_ids: BTreeSet<String>,
    },
    Dispatch,
    DispatchTokens {
        valid_until: u64,
    },
    TokenResult {
        payment_id: String,
        observation: TransferObservation,
    },
    TokenFailure {
        payment_id: String,
        observation: FailedTransferObservation,
    },
    RenewTokenInstruction {
        payment_id: String,
        valid_until: u64,
    },
    BindTokenTransaction {
        payment_id: String,
        transaction_hash: String,
    },
    PaymentResult {
        payment_id: String,
        debtor: String,
        creditor: String,
        unit: String,
        amount: u64,
        channel: String,
        external_reference: String,
        evidence_digest: String,
        succeeded: bool,
    },
    Close,
    Archive {
        snapshot_digest: String,
    },
    Control {
        obligation_id: String,
        status: ObligationStatus,
        reason_digest: String,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ObligationStatus {
    Active,
    Disputed,
    Cancelled,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignedRequest {
    pub request: Request,
    pub signatures: BTreeMap<String, String>,
}

impl Request {
    pub fn digest(&self) -> Result<String> {
        hash("zkfmi:workflow:request:v1", self)
    }
    pub fn approve(
        self,
        deployment: &Deployment,
        actor_id: String,
        signing_key: &dyn Signer,
    ) -> Result<SignedRequest> {
        let mut signed = SignedRequest {
            request: self,
            signatures: BTreeMap::new(),
        };
        signed.approve(deployment, actor_id, signing_key)?;
        Ok(signed)
    }
}
impl SignedRequest {
    pub fn approve(
        &mut self,
        deployment: &Deployment,
        actor_id: String,
        signing_key: &dyn Signer,
    ) -> Result<()> {
        identifier(&actor_id)?;
        if self.request.deployment_digest != deployment.digest()? {
            return Err("approval targets another deployment".into());
        }
        let actor = deployment
            .actors
            .get(&actor_id)
            .ok_or("unknown signing actor")?;
        if signing_key.public_key() != actor.key.public_key {
            return Err("signing key is not the enrolled actor key".into());
        }
        self.signatures.insert(
            actor_id,
            hex::encode(
                deployment
                    .crypto_policy
                    .sign(
                        signing_key,
                        KeyPurpose::Attestation,
                        self.request.digest()?.as_bytes(),
                    )
                    .map_err(|e| e.to_string())?,
            ),
        );
        Ok(())
    }
    pub fn rpc_params(&self) -> Result<serde_json::Value> {
        Ok(serde_json::json!({"application":"zkfmi.workflow.v1", "request":self}))
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub phase: String,
    pub balances: BTreeMap<String, u64>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Obligation {
    pub case_id: String,
    pub debtor: String,
    pub creditor: String,
    pub unit: String,
    pub amount: u64,
    pub document_digest: String,
    pub batch: Option<String>,
    pub status: ObligationStatus,
    pub status_history: Vec<ObligationControl>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ObligationControl {
    pub status: ObligationStatus,
    pub reason_digest: String,
    pub request_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ArchivedBatch {
    pub snapshot_digest: String,
    pub obligation_documents: BTreeMap<String, (String, String)>,
    pub external_references: BTreeSet<(String, String)>,
    pub token_transfers: BTreeSet<(u64, String, u64)>,
    pub phase: String,
    pub case_ids: BTreeSet<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Payment {
    pub id: String,
    pub debtor: String,
    pub creditor: String,
    pub unit: String,
    pub amount: u64,
    pub channel: Option<String>,
    pub results: Vec<PaymentResult>,
    pub transfer: Option<TransferInstruction>,
    pub transaction_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attempts: Vec<TokenAttempt>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TokenAttempt {
    pub instruction: TransferInstruction,
    pub transaction_hash: String,
    pub failure: Option<FailedTransferObservation>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PaymentResult {
    pub external_reference: String,
    pub evidence_digest: String,
    pub succeeded: bool,
    pub token_observation: Option<TransferObservation>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Batch {
    pub obligation_ids: BTreeSet<String>,
    pub unit: String,
    /// Positive: receives; negative: pays. Integer minor units, no FX conversion.
    pub positions: BTreeMap<String, i64>,
    pub payments: Vec<Payment>,
    pub closed: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub request_digest: String,
    pub revision: u64,
    pub case_id: String,
    pub phase: String,
    pub state_digest: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Ledger {
    pub deployment_digest: String,
    pub revision: u64,
    pub shared: BTreeMap<String, u64>,
    pub cases: BTreeMap<String, Case>,
    pub obligations: BTreeMap<String, Obligation>,
    pub batches: BTreeMap<String, Batch>,
    pub receipts: BTreeMap<String, Receipt>,
    pub archived_batches: BTreeMap<String, ArchivedBatch>,
}

mod clearing;
mod ledger;

fn external_reference(value: &str) -> Result<()> {
    if value.is_empty() || value.len() > 256 || !value.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("external reference must contain 1..=256 printable ASCII bytes".into());
    }
    Ok(())
}
fn token_reference(observation: &TransferObservation) -> String {
    format!(
        "eip155:{}:{}:{}",
        observation.chain_id, observation.transaction_hash, observation.log_index
    )
}
fn validate_token_observation(
    instruction: &TransferInstruction,
    observation: &TransferObservation,
    now: u64,
) -> Result<()> {
    if observation.chain_id!=instruction.asset.chain_id || observation.instruction_digest!=instruction.digest()? || observation.block_timestamp<instruction.valid_after
        || observation.block_timestamp>=instruction.valid_until || observation.block_timestamp>now
        || observation.trust_model!="accepted C-Chain receipt checked through the configured RPC; not a cross-chain consensus proof" {
        return Err("token observation is not bound to the dispatched instruction and its lifetime".into());
    }
    for v in [&observation.transaction_hash, &observation.block_hash] {
        digest(
            v.strip_prefix("0x")
                .ok_or("EVM digest requires 0x prefix")?,
        )?;
    }
    digest(&observation.receipt_digest)?;
    Ok(())
}

fn validate_token_failure(
    instruction: &TransferInstruction,
    observation: &FailedTransferObservation,
    now: u64,
) -> Result<()> {
    if observation.chain_id!=instruction.asset.chain_id || observation.instruction_digest!=instruction.digest()?
        || observation.block_timestamp>now
        || observation.trust_model!="failed C-Chain receipt checked through the configured RPC; not a cross-chain consensus proof" {
        return Err("failed token observation is not bound to the dispatched instruction".into());
    }
    for v in [&observation.transaction_hash, &observation.block_hash] {
        digest(
            v.strip_prefix("0x")
                .ok_or("EVM digest requires 0x prefix")?,
        )?;
    }
    digest(&observation.receipt_digest)?;
    Ok(())
}

fn digest(value: &str) -> Result<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("expected lowercase SHA-256 hex".into());
    }
    Ok(())
}
fn authenticate<'a>(
    deployment: &'a Deployment,
    signed: &SignedRequest,
    now: u64,
) -> Result<Vec<&'a Actor>> {
    if signed.signatures.is_empty() || signed.signatures.len() > 64 {
        return Err("invalid signature count".into());
    }
    let message = signed.request.digest()?;
    signed
        .signatures
        .iter()
        .map(|(id, signature)| {
            let actor = deployment.actors.get(id).ok_or("unknown signing actor")?;
            let bytes = hex::decode(signature).map_err(|_| "invalid signature hex")?;
            actor.key.valid_at(now).map_err(|e| e.to_string())?;
            deployment
                .crypto_policy
                .verify(
                    KeyPurpose::Attestation,
                    &actor.key.public_key,
                    message.as_bytes(),
                    &bytes,
                )
                .map_err(|_| "invalid business approval or cryptographic suite")?;
            Ok(actor)
        })
        .collect()
}
fn consent<'a>(
    deployment: &Deployment,
    actors: &[&Actor],
    entities: impl IntoIterator<Item = &'a String>,
) -> Result<()> {
    for entity in entities {
        let quorum = deployment
            .entity_quorum
            .get(entity)
            .ok_or("unknown entity")?;
        if actors.iter().filter(|a| &a.entity == entity).count() < *quorum {
            return Err(format!("missing consent of {entity}"));
        }
    }
    Ok(())
}
fn validate_obligation(obligation: &Obligation, deployment: &Deployment) -> Result<()> {
    identifier(&obligation.case_id)?;
    identifier(&obligation.unit)?;
    digest(&obligation.document_digest)?;
    if obligation.debtor == obligation.creditor
        || obligation.amount == 0
        || obligation.amount > MAX_AMOUNT
        || !deployment.entity_quorum.contains_key(&obligation.debtor)
        || !deployment.entity_quorum.contains_key(&obligation.creditor)
    {
        return Err("invalid obligation amount or parties".into());
    }
    if obligation.status_history.len() > 32
        || obligation
            .status_history
            .last()
            .map_or(ObligationStatus::Active, |s| s.status)
            != obligation.status
    {
        return Err("invalid obligation control history".into());
    }
    for control in &obligation.status_history {
        digest(&control.reason_digest)?;
        identifier(&control.request_id)?;
    }
    Ok(())
}

/// Fixed, deterministic multilateral netting. It preserves each entity's net
/// position and constructs payments in lexicographic entity order. It does not
/// infer FX rates, maturity, legal set-off eligibility or minimum-transfer routes.
pub fn net(
    batch_id: &str,
    ids: &BTreeSet<String>,
    unit: &str,
    obligations: &BTreeMap<String, Obligation>,
) -> Result<Batch> {
    if ids.is_empty() || ids.len() > 1_000 {
        return Err("a batch requires 1..=1000 obligations".into());
    }
    let mut positions: BTreeMap<String, i64> = BTreeMap::new();
    for id in ids {
        let o = obligations.get(id).ok_or("unknown obligation")?;
        if o.unit != unit
            || o.amount == 0
            || o.amount > MAX_AMOUNT
            || o.status != ObligationStatus::Active
        {
            return Err("invalid amount or mixed units in netting".into());
        }
        let amount = i64::try_from(o.amount).map_err(|_| "amount overflow")?;
        let debit = positions.entry(o.debtor.clone()).or_default();
        *debit = debit.checked_sub(amount).ok_or("net debit overflow")?;
        let credit = positions.entry(o.creditor.clone()).or_default();
        *credit = credit.checked_add(amount).ok_or("net credit overflow")?;
    }
    if positions.values().map(|v| *v as i128).sum::<i128>() != 0 {
        return Err("net positions do not conserve value".into());
    }
    if positions.values().any(|v| v.unsigned_abs() > MAX_AMOUNT) {
        return Err("net position exceeds the exact integer amount bound".into());
    }
    let mut debtors: Vec<_> = positions
        .iter()
        .filter(|(_, v)| **v < 0)
        .map(|(e, v)| (e.clone(), v.unsigned_abs()))
        .collect();
    let mut creditors: Vec<_> = positions
        .iter()
        .filter(|(_, v)| **v > 0)
        .map(|(e, v)| (e.clone(), *v as u64))
        .collect();
    let mut payments = Vec::new();
    let (mut d, mut c) = (0, 0);
    while d < debtors.len() && c < creditors.len() {
        let amount = debtors[d].1.min(creditors[c].1);
        let id = hash(
            "zkfmi:workflow:payment:v1",
            &(batch_id, unit, &debtors[d].0, &creditors[c].0, amount, ids),
        )?;
        payments.push(Payment {
            id,
            debtor: debtors[d].0.clone(),
            creditor: creditors[c].0.clone(),
            unit: unit.into(),
            amount,
            channel: None,
            results: Vec::new(),
            transfer: None,
            transaction_hash: None,
            attempts: Vec::new(),
        });
        debtors[d].1 -= amount;
        creditors[c].1 -= amount;
        if debtors[d].1 == 0 {
            d += 1;
        }
        if creditors[c].1 == 0 {
            c += 1;
        }
    }
    Ok(Batch {
        obligation_ids: ids.clone(),
        unit: unit.into(),
        positions,
        payments,
        closed: false,
    })
}

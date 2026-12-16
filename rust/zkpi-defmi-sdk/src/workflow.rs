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

impl Ledger {
    pub fn migrate(
        &mut self,
        old: &Deployment,
        new: &Deployment,
        migration: &ResourceMigration,
    ) -> Result<()> {
        self.validate(old)?;
        if old.domain != new.domain
            || old.crypto_policy != new.crypto_policy
            || new.program.version <= old.program.version
        {
            return Err(
                "migration requires the same domain/crypto policy and a higher program version"
                    .into(),
            );
        }
        if migration.resources.keys().collect::<BTreeSet<_>>()
            != old.program.resources.keys().collect()
            || migration.resources.values().collect::<BTreeSet<_>>().len()
                != migration.resources.len()
            || migration.phases.keys().cloned().collect::<BTreeSet<_>>() != old.program.phases
        {
            return Err(
                "migration must exhaustively map old resources and phases without merging balances"
                    .into(),
            );
        }
        for (source, destination) in &migration.resources {
            let before = &old.program.resources[source];
            let after = new
                .program
                .resources
                .get(destination)
                .ok_or("migration destination resource is absent")?;
            if before.unit != after.unit
                || before.scope != after.scope
                || before.initial != after.initial
            {
                return Err(
                    "migration cannot change resource units, scope or initial supply".into(),
                );
            }
        }
        for (name, spec) in &new.program.resources {
            if !migration.resources.values().any(|n| n == name) && spec.initial != 0 {
                return Err("new migration resources must start at zero".into());
            }
        }
        if migration
            .phases
            .values()
            .any(|p| !new.program.phases.contains(p))
        {
            return Err("migration destination phase is absent".into());
        }
        let mut next = self.clone();
        next.shared = new
            .program
            .resources
            .iter()
            .filter(|(_, r)| r.scope == Scope::Shared)
            .map(|(n, _)| (n.clone(), 0))
            .collect();
        for (name, amount) in &self.shared {
            next.shared
                .insert(migration.resources[name].clone(), *amount);
        }
        for (id, case) in &mut next.cases {
            case.phase = migration.phases[&self.cases[id].phase].clone();
            case.balances = new
                .program
                .resources
                .iter()
                .filter(|(_, r)| r.scope == Scope::Case)
                .map(|(n, _)| (n.clone(), 0))
                .collect();
            for (name, amount) in &self.cases[id].balances {
                case.balances
                    .insert(migration.resources[name].clone(), *amount);
            }
        }
        next.deployment_digest = new.digest()?;
        next.validate(new)?;
        *self = next;
        Ok(())
    }
    pub fn new(deployment: &Deployment) -> Result<Self> {
        Ok(Self {
            deployment_digest: deployment.digest()?,
            revision: 0,
            shared: deployment
                .program
                .resources
                .iter()
                .filter(|(_, r)| r.scope == Scope::Shared)
                .map(|(n, r)| (n.clone(), r.initial))
                .collect(),
            cases: BTreeMap::new(),
            obligations: BTreeMap::new(),
            batches: BTreeMap::new(),
            receipts: BTreeMap::new(),
            archived_batches: BTreeMap::new(),
        })
    }

    pub fn validate(&self, deployment: &Deployment) -> Result<()> {
        if self.deployment_digest != deployment.digest()?
            || self.cases.len() > LIMIT
            || self.obligations.len() > LIMIT
            || self.batches.len() > LIMIT
        {
            return Err("wrong deployment or workflow capacity exceeded".into());
        }
        if self.revision != self.receipts.len() as u64 {
            return Err("revision/receipt count mismatch".into());
        }
        let shared: BTreeSet<_> = deployment
            .program
            .resources
            .iter()
            .filter(|(_, r)| r.scope == Scope::Shared)
            .map(|(n, _)| n)
            .collect();
        let local: BTreeSet<_> = deployment
            .program
            .resources
            .iter()
            .filter(|(_, r)| r.scope == Scope::Case)
            .map(|(n, _)| n)
            .collect();
        if self.shared.keys().collect::<BTreeSet<_>>() != shared {
            return Err("invalid shared resource set".into());
        }
        for case in self.cases.values() {
            if !deployment.program.phases.contains(&case.phase)
                || case.balances.keys().collect::<BTreeSet<_>>() != local
            {
                return Err("invalid case phase or resource set".into());
            }
        }
        let mut totals: BTreeMap<String, u128> = BTreeMap::new();
        let mut initial: BTreeMap<String, u128> = BTreeMap::new();
        for (name, spec) in &deployment.program.resources {
            *initial.entry(spec.unit.clone()).or_default() += spec.initial as u128;
            let values: Vec<_> = if spec.scope == Scope::Shared {
                vec![self.shared[name]]
            } else {
                self.cases.values().map(|c| c.balances[name]).collect()
            };
            for value in values {
                if value > spec.maximum {
                    return Err("resource maximum exceeded".into());
                }
                *totals.entry(spec.unit.clone()).or_default() += value as u128;
            }
            totals.entry(spec.unit.clone()).or_default();
        }
        if totals != initial {
            return Err("resource conservation failed".into());
        }
        let mut documents = BTreeSet::new();
        let mut archived_cases = BTreeSet::new();
        for (id, archive) in &self.archived_batches {
            identifier(id)?;
            digest(&archive.snapshot_digest)?;
            if self.cases.contains_key(id) || self.batches.contains_key(id) {
                return Err("archived case recreated".into());
            }
            for case in &archive.case_ids {
                identifier(case)?;
                if self.cases.contains_key(case) || !archived_cases.insert(case) {
                    return Err("archived source case recreated".into());
                }
            }
            for (obligation, (debtor, document)) in &archive.obligation_documents {
                identifier(obligation)?;
                identifier(debtor)?;
                digest(document)?;
                if self.obligations.contains_key(obligation)
                    || !documents.insert((debtor, document))
                {
                    return Err("archived obligation or invoice document reused".into());
                }
            }
        }
        for (id, obligation) in &self.obligations {
            identifier(id)?;
            validate_obligation(obligation, deployment)?;
            if !self.cases.contains_key(&obligation.case_id) {
                return Err("obligation has no source case".into());
            }
            if !documents.insert((&obligation.debtor, &obligation.document_digest)) {
                return Err("duplicate debtor invoice document".into());
            }
            if let Some(batch) = &obligation.batch {
                if !self
                    .batches
                    .get(batch)
                    .is_some_and(|b| b.obligation_ids.contains(id))
                {
                    return Err("orphaned obligation assignment".into());
                }
            }
        }
        let mut external_references = BTreeMap::new();
        let mut token_transaction_hashes = BTreeSet::new();
        for (id, archive) in &self.archived_batches {
            for (chain, tx, _) in &archive.token_transfers {
                token_transaction_hashes.insert((*chain, tx.clone()));
            }
            for (channel, reference) in &archive.external_references {
                if external_references
                    .insert(
                        (Some(channel.clone()), reference.clone()),
                        format!("archived:{id}"),
                    )
                    .is_some()
                {
                    return Err("archived payment reference reused".into());
                }
            }
        }
        for batch in self.batches.values() {
            for payment in &batch.payments {
                if payment.attempts.is_empty() {
                    if let (Some(instruction), Some(tx)) =
                        (&payment.transfer, &payment.transaction_hash)
                    {
                        token_transaction_hashes.insert((instruction.asset.chain_id, tx.clone()));
                    }
                }
            }
        }
        for (id, batch) in &self.batches {
            if !self.cases.contains_key(id) {
                return Err("batch has no case".into());
            }
            let expected = net(id, &batch.obligation_ids, &batch.unit, &self.obligations)?;
            if batch.positions != expected.positions
                || batch.payments.len() != expected.payments.len()
            {
                return Err("netting positions or payment count mismatch".into());
            }
            for (payment, expected) in batch.payments.iter().zip(&expected.payments) {
                if payment.id != expected.id
                    || payment.debtor != expected.debtor
                    || payment.creditor != expected.creditor
                    || payment.unit != expected.unit
                    || payment.amount != expected.amount
                {
                    return Err("payment differs from netting result".into());
                }
                if payment.results.len() > 32 {
                    return Err("payment result history capacity exceeded".into());
                }
                if let Some(transfer) = &payment.transfer {
                    transfer.validate()?;
                    if payment.channel.is_none() {
                        return Err("undispatched token instruction".into());
                    }
                }
                if let Some(tx) = &payment.transaction_hash {
                    digest(
                        tx.strip_prefix("0x")
                            .ok_or("transaction hash requires 0x prefix")?,
                    )?;
                    if payment.transfer.is_none() {
                        return Err("transaction binding requires a token instruction".into());
                    }
                }
                if payment.attempts.len() > 32 {
                    return Err("token attempt history capacity exceeded".into());
                }
                if !payment.attempts.is_empty()
                    && payment.transaction_hash.as_ref()
                        != payment.attempts.last().map(|a| &a.transaction_hash)
                    && !(payment.transaction_hash.is_none()
                        && payment.attempts.last().is_some_and(|a| a.failure.is_some()))
                {
                    return Err("current token transaction differs from latest attempt".into());
                }
                for (i, attempt) in payment.attempts.iter().enumerate() {
                    let rail = deployment
                        .token_rails
                        .get(
                            payment
                                .channel
                                .as_ref()
                                .ok_or("token attempt has no channel")?,
                        )
                        .ok_or("token attempt has no approved rail")?;
                    if attempt.instruction
                        != rail.instruction(
                            &deployment.domain,
                            payment,
                            attempt.instruction.valid_after,
                            attempt.instruction.valid_until,
                        )?
                    {
                        return Err(
                            "token attempt instruction differs from approved payment".into()
                        );
                    }
                    digest(
                        attempt
                            .transaction_hash
                            .strip_prefix("0x")
                            .ok_or("transaction hash requires 0x prefix")?,
                    )?;
                    if !token_transaction_hashes.insert((
                        attempt.instruction.asset.chain_id,
                        attempt.transaction_hash.clone(),
                    )) {
                        return Err("token transaction hash reused".into());
                    }
                    if let Some(failure) = &attempt.failure {
                        validate_token_failure(&attempt.instruction, failure, u64::MAX)?;
                        if failure.transaction_hash != attempt.transaction_hash {
                            return Err("failed receipt differs from bound attempt".into());
                        }
                    } else if i + 1 != payment.attempts.len() {
                        return Err("unknown token attempt was replaced".into());
                    }
                }
                if let Some(last) = payment.attempts.last() {
                    if last.failure.is_none()
                        && payment.transfer.as_ref() != Some(&last.instruction)
                    {
                        return Err("pending token attempt instruction was replaced".into());
                    }
                }
                for (index, result) in payment.results.iter().enumerate() {
                    if payment.channel.is_none() {
                        return Err("undispatched payment has result".into());
                    }
                    digest(&result.evidence_digest)?;
                    external_reference(&result.external_reference)?;
                    match (&payment.transfer, &result.token_observation) {
                        (Some(instruction), Some(observation)) => {
                            if payment.transaction_hash.as_ref()
                                != Some(&observation.transaction_hash)
                            {
                                return Err("result transaction was not bound by the payer".into());
                            }
                            validate_token_observation(instruction, observation, u64::MAX)?;
                            if payment.attempts.last().is_some_and(|a| a.failure.is_some()) {
                                return Err("failed attempt cannot settle".into());
                            }
                            if !result.succeeded
                                || result.evidence_digest != observation.receipt_digest
                                || result.external_reference != token_reference(observation)
                            {
                                return Err(
                                    "token result differs from its accepted observation".into()
                                );
                            }
                        }
                        (None, None) => (),
                        _ => {
                            return Err("token payments require typed finality observations".into())
                        }
                    }
                    if result.succeeded && index + 1 != payment.results.len() {
                        return Err("successful payment result was replaced".into());
                    }
                    if external_references
                        .insert(
                            (payment.channel.clone(), result.external_reference.clone()),
                            payment.id.clone(),
                        )
                        .is_some_and(|old| old != payment.id)
                    {
                        return Err("external reference reused for another payment".into());
                    }
                }
                if batch.closed && !payment.results.last().is_some_and(|r| r.succeeded) {
                    return Err("unpaid closed batch".into());
                }
            }
            if batch
                .obligation_ids
                .iter()
                .any(|o| self.obligations[o].batch.as_ref() != Some(id))
            {
                return Err("batch does not own every obligation".into());
            }
        }
        Ok(())
    }

    /// Transactional: authentication, stale revision, limits or a later action
    /// failing leaves the caller's state unchanged. Same request ID+bytes returns
    /// the original receipt; changed bytes never reuse that identity.
    pub fn apply(
        &mut self,
        deployment: &Deployment,
        signed: &SignedRequest,
        now: u64,
    ) -> Result<Receipt> {
        self.validate(deployment)?;
        let request = &signed.request;
        identifier(&request.request_id)?;
        identifier(&request.case_id)?;
        if request.deployment_digest != self.deployment_digest {
            return Err("request targets a different deployment".into());
        }
        let transition = deployment
            .program
            .transitions
            .get(&request.transition)
            .ok_or("unknown transition")?;
        let actors = authenticate(deployment, signed, now)?;
        for role in &transition.roles {
            if actors.iter().filter(|a| a.roles.contains(role)).count()
                < deployment.program.roles[role]
            {
                return Err(format!("missing approval quorum for {role}"));
            }
        }
        let request_digest = request.digest()?;
        if let Some(receipt) = self.receipts.get(&request.request_id) {
            if receipt.request_digest == request_digest {
                return Ok(receipt.clone());
            }
            return Err("request ID was reused with different bytes".into());
        }
        if request.expected_revision != self.revision {
            return Err("stale workflow revision; read back and obtain fresh approvals".into());
        }
        if self.archived_batches.contains_key(&request.case_id)
            || self
                .archived_batches
                .values()
                .any(|a| a.case_ids.contains(&request.case_id))
        {
            return Err("archived case cannot be reopened".into());
        }
        let mut next = self.clone();
        let case = next
            .cases
            .entry(request.case_id.clone())
            .or_insert_with(|| Case {
                phase: deployment.program.initial_phase.clone(),
                balances: deployment
                    .program
                    .resources
                    .iter()
                    .filter(|(_, r)| r.scope == Scope::Case)
                    .map(|(n, r)| (n.clone(), r.initial))
                    .collect(),
            });
        if case.phase != transition.from {
            return Err("transition is not allowed in this phase".into());
        }
        if request.inputs.keys().collect::<BTreeSet<_>>()
            != transition.inputs.keys().collect::<BTreeSet<_>>()
        {
            return Err("wrong input fields".into());
        }
        for (name, spec) in &transition.inputs {
            if !(spec.minimum..=spec.maximum).contains(&request.inputs[name]) {
                return Err(format!("input {name} outside declared bounds"));
            }
        }
        if transition.external.is_some() {
            return Err(
                "resource external adapter is not installed; use clearing payment actions".into(),
            );
        }
        for movement in &transition.moves {
            let from_spec = &deployment.program.resources[&movement.from];
            let to_spec = &deployment.program.resources[&movement.to];
            let source = if from_spec.scope == Scope::Shared {
                next.shared[&movement.from]
            } else {
                case.balances[&movement.from]
            };
            let destination = if to_spec.scope == Scope::Shared {
                next.shared[&movement.to]
            } else {
                case.balances[&movement.to]
            };
            let amount = match &movement.amount {
                Amount::Input { name } => request.inputs[name],
                Amount::Remaining => source,
            };
            let source = source
                .checked_sub(amount)
                .ok_or("insufficient resource balance")?;
            let destination = destination
                .checked_add(amount)
                .filter(|v| *v <= to_spec.maximum)
                .ok_or("resource overflow or maximum exceeded")?;
            if from_spec.scope == Scope::Shared {
                next.shared.insert(movement.from.clone(), source);
            } else {
                case.balances.insert(movement.from.clone(), source);
            }
            if to_spec.scope == Scope::Shared {
                next.shared.insert(movement.to.clone(), destination);
            } else {
                case.balances.insert(movement.to.clone(), destination);
            }
        }
        case.phase = transition.to.clone();
        next.clearing(
            deployment,
            request,
            transition.clearing.as_ref(),
            &actors,
            now,
        )?;
        next.revision = next.revision.checked_add(1).ok_or("revision overflow")?;
        let state_digest = hash(
            "zkfmi:workflow:result:v1",
            &(
                &next.deployment_digest,
                next.revision,
                &next.shared,
                &next.cases,
                &next.obligations,
                &next.batches,
                &next.archived_batches,
            ),
        )?;
        let receipt = Receipt {
            request_digest,
            revision: next.revision,
            case_id: request.case_id.clone(),
            phase: transition.to.clone(),
            state_digest,
        };
        next.receipts
            .insert(request.request_id.clone(), receipt.clone());
        next.validate(deployment)?;
        *self = next;
        Ok(receipt)
    }

    fn clearing(
        &mut self,
        deployment: &Deployment,
        request: &Request,
        action: Option<&Clearing>,
        actors: &[&Actor],
        now: u64,
    ) -> Result<()> {
        match (action, request.command.as_ref()) {
            (None, None) => Ok(()),
            (
                Some(Clearing::RecordObligation { unit: expected }),
                Some(Command::Record {
                    obligation_id,
                    debtor,
                    creditor,
                    unit,
                    amount,
                    document_digest,
                }),
            ) => {
                identifier(obligation_id)?;
                let obligation = Obligation {
                    case_id: request.case_id.clone(),
                    debtor: debtor.clone(),
                    creditor: creditor.clone(),
                    unit: unit.clone(),
                    amount: *amount,
                    document_digest: document_digest.clone(),
                    batch: None,
                    status: ObligationStatus::Active,
                    status_history: Vec::new(),
                };
                validate_obligation(&obligation, deployment)?;
                if unit != expected
                    || self.obligations.contains_key(obligation_id)
                    || self
                        .obligations
                        .values()
                        .any(|o| o.case_id == request.case_id)
                {
                    return Err("unit mismatch or duplicate obligation ID".into());
                }
                consent(deployment, actors, [debtor, creditor])?;
                self.obligations.insert(obligation_id.clone(), obligation);
                Ok(())
            }
            (Some(Clearing::NetObligations { unit }), Some(Command::Net { obligation_ids })) => {
                if self.batches.contains_key(&request.case_id) {
                    return Err("batch already exists".into());
                }
                let batch = net(&request.case_id, obligation_ids, unit, &self.obligations)?;
                for id in obligation_ids {
                    let obligation = &self.obligations[id];
                    if obligation.batch.is_some() {
                        return Err("obligation is already assigned to a batch".into());
                    }
                    consent(
                        deployment,
                        actors,
                        [&obligation.debtor, &obligation.creditor],
                    )?;
                }
                for id in obligation_ids {
                    self.obligations.get_mut(id).unwrap().batch = Some(request.case_id.clone());
                }
                self.batches.insert(request.case_id.clone(), batch);
                Ok(())
            }
            (Some(Clearing::DispatchPayments { channel }), Some(Command::Dispatch)) => {
                if deployment.token_rails.contains_key(channel) {
                    return Err("token rail requires a bounded token dispatch".into());
                }
                let batch = self
                    .batches
                    .get_mut(&request.case_id)
                    .ok_or("batch not found")?;
                if batch.closed || batch.payments.iter().any(|p| p.channel.is_some()) {
                    return Err("batch closed or already dispatched".into());
                }
                // Every payer authorizes its actual net payment, not just the
                // company operating the clearing service.
                for payment in &mut batch.payments {
                    consent(deployment, actors, [&payment.debtor])?;
                    payment.channel = Some(channel.clone());
                }
                Ok(())
            }
            (
                Some(Clearing::DispatchPayments { channel }),
                Some(Command::DispatchTokens { valid_until }),
            ) => {
                let rail = deployment
                    .token_rails
                    .get(channel)
                    .ok_or("token channel is not configured")?;
                let batch = self
                    .batches
                    .get_mut(&request.case_id)
                    .ok_or("batch not found")?;
                if batch.closed || batch.payments.iter().any(|p| p.channel.is_some()) {
                    return Err("batch closed or already dispatched".into());
                }
                for payment in &mut batch.payments {
                    consent(deployment, actors, [&payment.debtor])?;
                    payment.transfer =
                        Some(rail.instruction(&deployment.domain, payment, now, *valid_until)?);
                    payment.channel = Some(channel.clone());
                }
                Ok(())
            }
            (
                Some(Clearing::RecordPaymentResult { channel }),
                Some(Command::TokenResult {
                    payment_id,
                    observation,
                }),
            ) => {
                let batch = self
                    .batches
                    .get_mut(&request.case_id)
                    .ok_or("batch not found")?;
                let payment = batch
                    .payments
                    .iter_mut()
                    .find(|p| &p.id == payment_id)
                    .ok_or("payment not found")?;
                if batch.closed
                    || payment.channel.as_ref() != Some(channel)
                    || payment.results.last().is_some_and(|r| r.succeeded)
                {
                    return Err(
                        "wrong token channel, closed batch or already successful payment".into(),
                    );
                }
                validate_token_observation(
                    payment
                        .transfer
                        .as_ref()
                        .ok_or("payment has no token instruction")?,
                    observation,
                    now,
                )?;
                if payment.transaction_hash.as_ref() != Some(&observation.transaction_hash) {
                    return Err("token receipt does not match the payer-bound transaction".into());
                }
                if payment.attempts.last().is_some_and(|a| a.failure.is_some()) {
                    return Err("failed token attempt cannot settle".into());
                }
                // The configured adapter quorum signs a typed RPC observation.
                // This trust model is explicit; it is not a light-client proof.
                payment.results.push(PaymentResult {
                    external_reference: token_reference(observation),
                    evidence_digest: observation.receipt_digest.clone(),
                    succeeded: true,
                    token_observation: Some(observation.clone()),
                });
                Ok(())
            }
            (
                Some(Clearing::RecordPaymentResult { channel }),
                Some(Command::TokenFailure {
                    payment_id,
                    observation,
                }),
            ) => {
                let batch = self
                    .batches
                    .get_mut(&request.case_id)
                    .ok_or("batch not found")?;
                let payment = batch
                    .payments
                    .iter_mut()
                    .find(|p| &p.id == payment_id)
                    .ok_or("payment not found")?;
                if batch.closed
                    || payment.channel.as_ref() != Some(channel)
                    || payment.results.last().is_some_and(|r| r.succeeded)
                {
                    return Err(
                        "wrong token channel, closed batch or already successful payment".into(),
                    );
                }
                let instruction = payment
                    .transfer
                    .as_ref()
                    .ok_or("payment has no token instruction")?;
                validate_token_failure(instruction, observation, now)?;
                if payment.transaction_hash.as_ref() != Some(&observation.transaction_hash) {
                    return Err("failed receipt differs from payer-bound transaction".into());
                }
                if payment.attempts.is_empty() {
                    payment.attempts.push(TokenAttempt {
                        instruction: instruction.clone(),
                        transaction_hash: observation.transaction_hash.clone(),
                        failure: None,
                    });
                }
                let attempt = payment.attempts.last_mut().ok_or("missing token attempt")?;
                if attempt.failure.is_some()
                    || attempt.instruction != *instruction
                    || attempt.transaction_hash != observation.transaction_hash
                {
                    return Err("failed receipt differs from pending token attempt".into());
                }
                attempt.failure = Some(observation.clone());
                Ok(())
            }
            (
                Some(Clearing::BindTokenTransaction { channel }),
                Some(Command::RenewTokenInstruction {
                    payment_id,
                    valid_until,
                }),
            ) => {
                let rail = deployment
                    .token_rails
                    .get(channel)
                    .ok_or("token channel is not configured")?;
                let batch = self
                    .batches
                    .get_mut(&request.case_id)
                    .ok_or("batch not found")?;
                let payment = batch
                    .payments
                    .iter_mut()
                    .find(|p| &p.id == payment_id)
                    .ok_or("payment not found")?;
                if batch.closed
                    || payment.channel.as_ref() != Some(channel)
                    || payment.results.last().is_some_and(|r| r.succeeded)
                    || !payment.attempts.last().is_some_and(|a| a.failure.is_some())
                {
                    return Err("renewal requires an affirmatively failed token attempt".into());
                }
                consent(deployment, actors, [&payment.debtor])?;
                payment.transfer =
                    Some(rail.instruction(&deployment.domain, payment, now, *valid_until)?);
                payment.transaction_hash = None;
                Ok(())
            }
            (
                Some(Clearing::BindTokenTransaction { channel }),
                Some(Command::BindTokenTransaction {
                    payment_id,
                    transaction_hash,
                }),
            ) => {
                digest(
                    transaction_hash
                        .strip_prefix("0x")
                        .ok_or("transaction hash requires 0x prefix")?,
                )?;
                let batch = self
                    .batches
                    .get_mut(&request.case_id)
                    .ok_or("batch not found")?;
                let payment = batch
                    .payments
                    .iter_mut()
                    .find(|p| &p.id == payment_id)
                    .ok_or("payment not found")?;
                if batch.closed
                    || payment.channel.as_ref() != Some(channel)
                    || payment.transfer.is_none()
                    || payment.results.last().is_some_and(|r| r.succeeded)
                    || (payment.transaction_hash.is_some()
                        && !payment.attempts.last().is_some_and(|a| a.failure.is_some()))
                    || payment
                        .transfer
                        .as_ref()
                        .is_some_and(|i| now < i.valid_after || now >= i.valid_until)
                {
                    return Err(
                        "token transaction can only be bound once to an open dispatched payment"
                            .into(),
                    );
                }
                consent(deployment, actors, [&payment.debtor])?;
                if payment
                    .attempts
                    .iter()
                    .any(|a| a.transaction_hash == *transaction_hash)
                {
                    return Err("token transaction hash already attempted".into());
                }
                payment.attempts.push(TokenAttempt {
                    instruction: payment
                        .transfer
                        .as_ref()
                        .ok_or("missing token instruction")?
                        .clone(),
                    transaction_hash: transaction_hash.clone(),
                    failure: None,
                });
                payment.transaction_hash = Some(transaction_hash.clone());
                Ok(())
            }
            (
                Some(Clearing::RecordPaymentResult { channel: expected }),
                Some(Command::PaymentResult {
                    payment_id,
                    debtor,
                    creditor,
                    unit,
                    amount,
                    channel,
                    external_reference,
                    evidence_digest,
                    succeeded,
                }),
            ) => {
                self::external_reference(external_reference)?;
                digest(evidence_digest)?;
                let batch = self
                    .batches
                    .get_mut(&request.case_id)
                    .ok_or("batch not found")?;
                let payment = batch
                    .payments
                    .iter_mut()
                    .find(|p| &p.id == payment_id)
                    .ok_or("payment not found")?;
                if payment.transfer.is_some() || deployment.token_rails.contains_key(channel) {
                    return Err("token payments require a typed accepted-chain observation".into());
                }
                if batch.closed || channel != expected || payment.channel.as_ref() != Some(channel)
                {
                    return Err("wrong external channel or closed batch".into());
                }
                if &payment.debtor != debtor
                    || &payment.creditor != creditor
                    || &payment.unit != unit
                    || &payment.amount != amount
                {
                    return Err("external result parties, amount or unit differ from the payment instruction".into());
                }
                if payment.results.last().is_some_and(|r| r.succeeded) {
                    return Err("successful payment cannot be replaced".into());
                }
                // The transition's configured adapter role attests the result.
                // This is a trust boundary; the host never claims to inspect a bank.
                payment.results.push(PaymentResult {
                    external_reference: external_reference.clone(),
                    evidence_digest: evidence_digest.clone(),
                    succeeded: *succeeded,
                    token_observation: None,
                });
                Ok(())
            }
            (Some(Clearing::CloseBatch), Some(Command::Close)) => {
                let batch = self
                    .batches
                    .get_mut(&request.case_id)
                    .ok_or("batch not found")?;
                if batch.closed
                    || batch
                        .payments
                        .iter()
                        .any(|p| !p.results.last().is_some_and(|r| r.succeeded))
                {
                    return Err("batch has unconfirmed payments or is already closed".into());
                }
                batch.closed = true;
                Ok(())
            }
            (
                Some(Clearing::ControlObligation),
                Some(Command::Control {
                    obligation_id,
                    status,
                    reason_digest,
                }),
            ) => {
                digest(reason_digest)?;
                let obligation = self
                    .obligations
                    .get_mut(obligation_id)
                    .ok_or("obligation not found")?;
                if obligation.case_id != request.case_id {
                    return Err("obligation control must use its original case".into());
                }
                if obligation.batch.is_some()
                    || obligation.status == ObligationStatus::Cancelled
                    || obligation.status == *status
                {
                    return Err(
                        "assigned, cancelled or unchanged obligation cannot be controlled".into(),
                    );
                }
                consent(
                    deployment,
                    actors,
                    [&obligation.debtor, &obligation.creditor],
                )?;
                obligation.status = *status;
                obligation.status_history.push(ObligationControl {
                    status: *status,
                    reason_digest: reason_digest.clone(),
                    request_id: request.request_id.clone(),
                });
                Ok(())
            }
            (Some(Clearing::ArchiveBatch), Some(Command::Archive { snapshot_digest })) => {
                digest(snapshot_digest)?;
                let payload = self.archive_payload(&request.case_id)?;
                if hash("zkfmi:workflow:archive:v1", &payload)? != *snapshot_digest {
                    return Err("archive does not match the exact closed batch snapshot".into());
                }
                let batch = &self.batches[&request.case_id];
                for id in &batch.obligation_ids {
                    let obligation = &self.obligations[id];
                    consent(
                        deployment,
                        actors,
                        [&obligation.debtor, &obligation.creditor],
                    )?;
                }
                let archive = ArchivedBatch {
                    snapshot_digest: snapshot_digest.clone(),
                    obligation_documents: batch
                        .obligation_ids
                        .iter()
                        .map(|id| {
                            let o = &self.obligations[id];
                            (id.clone(), (o.debtor.clone(), o.document_digest.clone()))
                        })
                        .collect(),
                    external_references: batch
                        .payments
                        .iter()
                        .flat_map(|p| {
                            p.results
                                .iter()
                                .map(|r| (p.channel.clone().unwrap(), r.external_reference.clone()))
                        })
                        .collect(),
                    token_transfers: batch
                        .payments
                        .iter()
                        .flat_map(|p| {
                            if p.attempts.is_empty() {
                                p.results
                                    .iter()
                                    .filter_map(|r| {
                                        r.token_observation.as_ref().map(|o| {
                                            (o.chain_id, o.transaction_hash.clone(), o.log_index)
                                        })
                                    })
                                    .collect::<Vec<_>>()
                            } else {
                                p.attempts
                                    .iter()
                                    .map(|a| {
                                        (
                                            a.instruction.asset.chain_id,
                                            a.transaction_hash.clone(),
                                            u64::MAX,
                                        )
                                    })
                                    .collect::<Vec<_>>()
                            }
                        })
                        .collect(),
                    phase: self.cases[&request.case_id].phase.clone(),
                    case_ids: batch
                        .obligation_ids
                        .iter()
                        .map(|id| self.obligations[id].case_id.clone())
                        .collect(),
                };
                for case in &archive.case_ids {
                    if self.batches.contains_key(case)
                        || self.cases[case].balances.values().any(|v| *v != 0)
                    {
                        return Err(
                            "obligation source case still holds resources or a batch".into()
                        );
                    }
                }
                for case in &archive.case_ids {
                    self.cases.remove(case);
                }
                for id in &batch.obligation_ids {
                    self.obligations.remove(id);
                }
                self.batches.remove(&request.case_id);
                self.cases.remove(&request.case_id);
                self.archived_batches
                    .insert(request.case_id.clone(), archive);
                Ok(())
            }
            _ => Err("command does not match the compiled clearing action".into()),
        }
    }

    /// Export before submitting archive. Consensus reconstructs this exact
    /// payload; replay/document/transfer tombstones remain in canonical state.
    pub fn archive_payload(&self, id: &str) -> Result<serde_json::Value> {
        let batch = self.batches.get(id).ok_or("batch not found")?;
        let case = self.cases.get(id).ok_or("case not found")?;
        if !batch.closed || case.balances.values().any(|v| *v != 0) {
            return Err("only a closed batch with no resource balances can be archived".into());
        }
        let obligations: BTreeMap<_, _> = batch
            .obligation_ids
            .iter()
            .map(|id| {
                Ok((
                    id,
                    self.obligations
                        .get(id)
                        .ok_or("archive obligation not found")?,
                ))
            })
            .collect::<Result<_>>()?;
        // Do not include the mutable phase, revision or deployment digest: the
        // archive transition may change the phase but cannot change its payload.
        Ok(
            serde_json::json!({"domain_schema":"zkfmi:workflow:archive:v1","batch_id":id,"batch":batch,"obligations":obligations}),
        )
    }
}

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

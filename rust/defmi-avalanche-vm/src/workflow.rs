//! Native workflow execution on the standard DeFMI consensus path.
use crate::{
    application::{authorize, require_keys, ApplicationRuntime},
    state::State,
};
use defmi::facility::QuorumAuthorizer;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use zkfmi_crypto::{
    backend::Provider,
    key::{KeyRegistry, RegistrySnapshot},
    suite::Version,
};
use zkpi_defmi_sdk::workflow::{hash, Deployment, Ledger, ResourceMigration, SignedRequest};

pub const NAMESPACE: &str = "zkfmi.workflow.v1";
#[derive(Default)]
pub struct WorkflowRuntime;
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowState {
    pub deployment: Deployment,
    pub ledger: Ledger,
    pub configuration_history: Vec<String>,
}
fn storage_key(domain: &str) -> String {
    format!("{NAMESPACE}/{domain}")
}
fn decode(bytes: &[u8]) -> Result<WorkflowState, String> {
    serde_json::from_slice(bytes).map_err(|e| format!("invalid persisted workflow: {e}"))
}
fn check_policy(state: &State, deployment: &Deployment) -> Result<(), String> {
    state
        .deployment_crypto_policy
        .as_ref()
        .ok_or("workflow requires the canonical cryptographic policy")?
        .require_same(&deployment.crypto_policy)
        .map_err(|e| e.to_string())
}
impl WorkflowRuntime {
    pub fn load(&self, state: &State, domain: &str) -> Result<WorkflowState, String> {
        let value = decode(
            state
                .application_states
                .get(&storage_key(domain))
                .ok_or("workflow is not configured on this chain")?,
        )?;
        check_policy(state, &value.deployment)?;
        value.ledger.validate(&value.deployment)?;
        Ok(value)
    }
    fn configure(
        &self,
        state: &mut State,
        params: &Map<String, Value>,
        authorizer: &QuorumAuthorizer,
        now: u64,
    ) -> Result<[u8; 32], String> {
        let mut fields = vec![
            "application",
            "configuration",
            "previousDeploymentDigest",
            "approval",
            "expectedBeforeRoot",
        ];
        let migration: Option<ResourceMigration> = if let Some(value) = params.get("migration") {
            fields.push("migration");
            Some(serde_json::from_value(value.clone()).map_err(|e| e.to_string())?)
        } else {
            None
        };
        require_keys(params, &fields)?;
        let deployment: Deployment =
            serde_json::from_value(params["configuration"].clone()).map_err(|e| e.to_string())?;
        deployment.validate()?;
        check_policy(state, &deployment)?;
        let previous = params["previousDeploymentDigest"]
            .as_str()
            .ok_or("previousDeploymentDigest must be a string")?;
        let statement = if let Some(migration) = &migration {
            hash(
                "zkfmi:workflow:configuration-migration:v1",
                &(previous, &deployment, migration),
            )?
        } else {
            hash("zkfmi:workflow:configuration:v1", &(previous, &deployment))?
        };
        let digest: [u8; 32] = hex::decode(&statement)
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|_| "invalid configuration digest")?;
        authorize(state, params, digest, authorizer)?;
        let key = storage_key(&deployment.domain);
        let value = if let Some(bytes) = state.application_states.get(&key) {
            let mut old = decode(bytes)?;
            old.ledger.validate(&old.deployment)?;
            if previous != old.deployment.digest()? {
                return Err("stale workflow configuration".into());
            }
            if deployment.program.application != old.deployment.program.application
                || deployment.program.version < old.deployment.program.version
            {
                return Err("workflow application identity and version cannot roll back".into());
            }
            if deployment.program != old.deployment.program
                && deployment.program.version == old.deployment.program.version
            {
                return Err(
                    "changed workflow program requires a higher application version".into(),
                );
            }
            if old.configuration_history.len() >= 10_000 {
                return Err("configuration history requires archival".into());
            }
            let provider = Provider::rustcrypto().map_err(|e| e.to_string())?;
            for (id, actor) in &deployment.actors {
                if let Some(prior) = old.deployment.actors.get(id) {
                    if actor.entity != prior.entity {
                        return Err(
                            "actor cannot change legal entity during configuration update".into(),
                        );
                    }
                    if actor.key.public_key != prior.key.public_key {
                        let mut registry = KeyRegistry::from_snapshot(RegistrySnapshot {
                            version: Version::V1,
                            records: vec![prior.key.clone()],
                        })
                        .map_err(|e| e.to_string())?;
                        registry
                            .rotate(actor.key.clone(), now, &provider)
                            .map_err(|e| e.to_string())?;
                    } else {
                        let mut expected = prior.key.clone();
                        if let Some(at) = actor.key.revoked_at {
                            if at > now {
                                return Err("revocation must already be effective at the accepted timestamp".into());
                            }
                            expected.revoked_at =
                                Some(expected.revoked_at.map_or(at, |old| old.min(at)));
                        }
                        if expected != actor.key {
                            return Err("key metadata requires a verified rotation".into());
                        }
                    }
                } else {
                    let mut registry = KeyRegistry::default();
                    registry
                        .insert_initial(actor.key.clone())
                        .map_err(|e| e.to_string())?;
                    actor.key.valid_at(now).map_err(|e| e.to_string())?;
                }
            }
            if let Some(migration) = &migration {
                old.ledger
                    .migrate(&old.deployment, &deployment, migration)?;
            } else {
                if old.deployment.program.resources != deployment.program.resources {
                    return Err("resource changes require an explicit approved migration".into());
                }
                old.ledger.deployment_digest = deployment.digest()?;
                old.ledger.validate(&deployment)?;
            }
            old.configuration_history.push(statement);
            old.deployment = deployment;
            old
        } else {
            if migration.is_some() {
                return Err("new workflow has no state to migrate".into());
            }
            if !previous.is_empty() {
                return Err("new workflow has no previous deployment".into());
            }
            if state.application_states.len() >= 64 {
                return Err("workflow deployment limit reached".into());
            }
            for actor in deployment.actors.values() {
                let mut registry = KeyRegistry::default();
                registry
                    .insert_initial(actor.key.clone())
                    .map_err(|e| e.to_string())?;
                actor.key.valid_at(now).map_err(|e| e.to_string())?;
            }
            WorkflowState {
                ledger: Ledger::new(&deployment)?,
                deployment,
                configuration_history: vec![statement],
            }
        };
        state
            .application_states
            .insert(key, serde_json::to_vec(&value).map_err(|e| e.to_string())?);
        Ok(digest)
    }
}

fn collect_consumed_transfers(
    value: &WorkflowState,
    consumed: &mut std::collections::BTreeSet<(u64, String, u64)>,
) -> Result<(), String> {
    for archive in value.ledger.archived_batches.values() {
        for transfer in &archive.token_transfers {
            if !consumed.insert(transfer.clone()) {
                return Err("archived C-Chain transfer reused".into());
            }
        }
    }
    for batch in value.ledger.batches.values() {
        for payment in &batch.payments {
            for result in &payment.results {
                if let Some(observation) = &result.token_observation {
                    if !consumed.insert((
                        observation.chain_id,
                        observation.transaction_hash.clone(),
                        observation.log_index,
                    )) {
                        return Err(
                            "C-Chain transfer already consumed by another workflow payment".into(),
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

impl ApplicationRuntime for WorkflowRuntime {
    fn validate_pqc_request(
        &self,
        state: &State,
        params: &Map<String, Value>,
    ) -> Result<(), String> {
        if params.get("application").and_then(Value::as_str) != Some(NAMESPACE) {
            return Err("unknown PQC-on application namespace".into());
        }
        // This runtime uses the canonical policy for both native governance
        // and every enrolled business approval. No classical proof or note
        // operation is executed by these workflow transitions.
        let policy = state
            .deployment_crypto_policy
            .as_ref()
            .ok_or("missing canonical crypto policy")?;
        if policy.mode != zkfmi_crypto::mode::PqcMode::On {
            return Err("PQC-on application requires PQC-on canonical policy".into());
        }
        self.validate_state(state)
    }
    fn requires_accepted_state_admission(&self) -> bool {
        true
    }
    fn validate_state(&self, state: &State) -> Result<(), String> {
        let mut consumed = std::collections::BTreeSet::new();
        for (key, bytes) in &state.application_states {
            let value = decode(bytes)?;
            if *key != storage_key(&value.deployment.domain) {
                return Err("unknown application namespace in standard workflow host".into());
            }
            check_policy(state, &value.deployment)?;
            value.ledger.validate(&value.deployment)?;
            if value.configuration_history.is_empty() {
                return Err("workflow has no authorized configuration history".into());
            }
            collect_consumed_transfers(&value, &mut consumed)?;
        }
        Ok(())
    }
    fn execute(
        &self,
        state: &mut State,
        params: &Map<String, Value>,
        authorizer: &QuorumAuthorizer,
        now: u64,
    ) -> Result<[u8; 32], String> {
        if params.get("application").and_then(Value::as_str) != Some(NAMESPACE) {
            return Err("unknown application".into());
        }
        if params.contains_key("configuration") {
            return self.configure(state, params, authorizer, now);
        }
        require_keys(params, &["application", "request"])?;
        let request: SignedRequest =
            serde_json::from_value(params["request"].clone()).map_err(|e| e.to_string())?;
        // Decode once into a single-pass deployment lookup + cross-deployment
        // transfer-uniqueness index instead of repeatedly decoding every stored
        // workflow on lookup and post-execution validation.
        let mut target: Option<(String, WorkflowState)> = None;
        let mut other_consumed = std::collections::BTreeSet::new();
        for (key, bytes) in &state.application_states {
            let decoded = decode(bytes)?;
            if *key != storage_key(&decoded.deployment.domain) {
                return Err("unknown application namespace in standard workflow host".into());
            }
            if decoded.ledger.deployment_digest == request.request.deployment_digest {
                if target.is_some() {
                    return Err("duplicate workflow deployment digest".into());
                }
                target = Some((key.clone(), decoded));
                continue;
            }
            collect_consumed_transfers(&decoded, &mut other_consumed)?;
        }
        let (key, mut value) =
            target.ok_or("request targets an unregistered workflow deployment")?;
        check_policy(state, &value.deployment)?;
        let receipt = value.ledger.apply(&value.deployment, &request, now)?;
        value.ledger.validate(&value.deployment)?;
        if value.configuration_history.is_empty() {
            return Err("workflow has no authorized configuration history".into());
        }
        collect_consumed_transfers(&value, &mut other_consumed)?;
        state
            .application_states
            .insert(key, serde_json::to_vec(&value).map_err(|e| e.to_string())?);
        hex::decode(receipt.request_digest)
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|_| "invalid request digest".into())
    }
    fn query(&self, state: &State, params: &Map<String, Value>) -> Result<Value, String> {
        let query = params
            .get("query")
            .and_then(Value::as_str)
            .ok_or("missing query")?;
        if query == "workflows" {
            let values:Result<Vec<_>,String>=state.application_states.values().map(|bytes|decode(bytes).map(|v|json!({"domain":v.deployment.domain,"deploymentDigest":v.ledger.deployment_digest,"revision":v.ledger.revision}))).collect();
            return Ok(json!({"stateRoot":hex::encode(state.root()),"value":values?}));
        }
        let domain = params
            .get("domain")
            .and_then(Value::as_str)
            .ok_or("workflow query requires domain")?;
        let stored = self.load(state, domain)?;
        let ledger = &stored.ledger;
        let id = || {
            params
                .get("id")
                .and_then(Value::as_str)
                .ok_or("query requires id")
        };
        let value=match query {
            "configuration"=>serde_json::to_value(&stored.deployment),
            "configuration_history"=>serde_json::to_value(&stored.configuration_history),
            "archive_payload"=>return Ok(json!({"stateRoot":hex::encode(state.root()),"revision":ledger.revision,"value":ledger.archive_payload(id()?)?})),
            "archive"=>serde_json::to_value(ledger.archived_batches.get(id()?).ok_or("archive not found")?),
            "summary"=>Ok(json!({"deploymentDigest":ledger.deployment_digest,"revision":ledger.revision,"cases":ledger.cases.len(),"obligations":ledger.obligations.len(),"batches":ledger.batches.len()})),
            "case"=>serde_json::to_value(ledger.cases.get(id()?).ok_or("case not found")?),
            "obligation"=>serde_json::to_value(ledger.obligations.get(id()?).ok_or("obligation not found")?),
            "batch"=>serde_json::to_value(ledger.batches.get(id()?).ok_or("batch not found")?),
            "receipt"=>serde_json::to_value(ledger.receipts.get(id()?).ok_or("receipt not found")?),
            _=>return Err("unknown workflow query".into()),
        }.map_err(|e|e.to_string())?;
        Ok(json!({"stateRoot":hex::encode(state.root()),"revision":ledger.revision,"value":value}))
    }
}

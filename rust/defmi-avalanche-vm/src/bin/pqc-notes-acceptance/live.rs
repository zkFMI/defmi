//! The five validators: submitting to each in turn, and reading all of them.

use std::{
    cell::Cell,
    collections::BTreeSet,
    process::Command,
    thread,
    time::{Duration, Instant},
};

use defmi::avalanche::{AvalancheClient, AvalancheRpcClient};
use defmi_avalanche_vm::{
    research_pqc_notes::ListedNote, state::TransitionReceipt, transaction::TransactionEnvelope,
};
use serde::Serialize;
use serde_json::{json, Value};

use crate::{Config, Outage};

pub const VALIDATORS: usize = 5;

pub struct Live {
    clients: Vec<AvalancheRpcClient>,
    /// The identity each validator reports for itself; all different.
    pub node_ids: Vec<String>,
    /// The validator that is stopped at the moment. It is neither asked nor submitted to.
    down: Cell<Option<usize>>,
    /// How many transactions were submitted; each goes to the next validator in turn.
    submitted: Cell<usize>,
    acceptance_timeout: Duration,
    rejection_timeout: Duration,
    poll: Duration,
}

/// A transaction every running validator accepted with the receipt the local copy produced.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Accepted {
    pub label: String,
    pub method: String,
    /// The validator the transaction was submitted to.
    pub entry_validator: usize,
    /// The validators whose receipts were compared: all five unless one was stopped.
    pub validators: Vec<usize>,
    pub tx_id: String,
    pub block_id: String,
    pub height: u64,
    pub before_root: String,
    pub after_root: String,
    pub transaction_bytes: usize,
    pub seconds: f64,
}

/// A transaction that must be refused, with the reason the local copy gives.
pub struct Gate {
    pub gate: String,
    pub transaction: Vec<u8>,
    pub local_refusal: String,
}

/// A transaction all five validators explicitly rejected.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Rejected {
    pub gate: String,
    pub method: String,
    /// The validator the transaction was submitted to.
    pub entry_validator: usize,
    pub tx_id: String,
    pub local_refusal: String,
    pub validator_reasons: Vec<String>,
    pub seconds: f64,
}

impl Live {
    pub fn connect(config: &Config) -> Result<Self, String> {
        let uris: BTreeSet<&str> = config
            .node_uris
            .iter()
            .map(|uri| uri.trim_end_matches('/'))
            .collect();
        if config.node_uris.len() != VALIDATORS || uris.len() != VALIDATORS {
            return Err(format!("the run needs {VALIDATORS} different validators"));
        }
        let acceptance_timeout = Duration::from_secs(config.acceptance_timeout_seconds);
        let client = |uri: &String, path: &str| {
            let endpoint = format!("{}{path}", uri.trim_end_matches('/'));
            AvalancheRpcClient::new(&endpoint, acceptance_timeout, true)
        };
        let node_ids = config
            .node_uris
            .iter()
            .map(|uri| {
                let reply = client(uri, "/ext/info")?.call("info.getNodeID", json!({}))?;
                let node_id = reply.get("nodeID").and_then(Value::as_str);
                Ok(node_id
                    .ok_or("a validator did not name itself")?
                    .to_string())
            })
            .collect::<Result<Vec<_>, String>>()?;
        if node_ids.iter().collect::<BTreeSet<_>>().len() != VALIDATORS {
            return Err("two of the endpoints are the same validator".into());
        }
        let chain = format!("/ext/bc/{}", config.chain_id);
        Ok(Self {
            clients: config
                .node_uris
                .iter()
                .map(|uri| client(uri, &chain))
                .collect::<Result<_, _>>()?,
            node_ids,
            down: Cell::new(None),
            submitted: Cell::new(0),
            acceptance_timeout,
            rejection_timeout: Duration::from_secs(config.rejection_timeout_seconds),
            poll: Duration::from_millis(config.poll_interval_millis),
        })
    }

    /// The validators that are running, with their positions.
    fn running(&self) -> impl Iterator<Item = (usize, &AvalancheRpcClient)> {
        let down = self.down.get();
        self.clients
            .iter()
            .enumerate()
            .filter(move |(validator, _)| Some(*validator) != down)
    }

    /// One reply from every running validator, which must all be the same.
    pub fn agreed(&self, method: &str, params: Value) -> Result<Value, String> {
        let mut replies = self
            .running()
            .map(|(_, client)| client.call(method, params.clone()));
        let first = replies.next().ok_or("no validators")??;
        for reply in replies {
            if reply? != first {
                return Err(format!("the validators disagree on {method}"));
            }
        }
        Ok(first)
    }

    pub fn require_roots(&self, expected: [u8; 32]) -> Result<(), String> {
        for (validator, client) in self.running() {
            let root = client.state_root()?;
            if root != expected {
                return Err(format!(
                    "validator {validator} is at state root {} and not {}",
                    hex::encode(root),
                    hex::encode(expected)
                ));
            }
        }
        Ok(())
    }

    /// Submits a transaction to the next running validator in turn. Returns its method,
    /// its identifier and the validator that took it.
    fn submit(&self, transaction: &[u8]) -> Result<(String, String, usize), String> {
        let envelope = TransactionEnvelope::decode(transaction)?;
        let entry = loop {
            let next = self.submitted.get() % VALIDATORS;
            self.submitted.set(self.submitted.get() + 1);
            if Some(next) != self.down.get() {
                break next;
            }
        };
        self.submit_to(entry, &envelope)?;
        let tx_id = envelope.id()?.to_string();
        Ok((envelope.method, tx_id, entry))
    }

    fn submit_to(&self, validator: usize, envelope: &TransactionEnvelope) -> Result<(), String> {
        let reply = self.clients[validator].call(&envelope.method, envelope.params.clone())?;
        if reply.get("txID").and_then(Value::as_str) != Some(envelope.id()?.to_string().as_str()) {
            return Err("the validator did not name the transaction that was submitted".into());
        }
        Ok(())
    }

    /// Submits a transaction and requires every running validator to accept it with
    /// exactly the receipt of the local transition, and to stand at its resulting root.
    pub fn accept(
        &self,
        label: &str,
        transaction: &[u8],
        expected: &TransitionReceipt,
    ) -> Result<Accepted, String> {
        let started = Instant::now();
        let (method, tx_id, entry_validator) = self.submit(transaction)?;
        let receipts = self
            .running()
            .map(|(_, client)| client.wait_accepted(&tx_id, self.acceptance_timeout, self.poll))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| format!("{label}: {error}"))?;
        let first = &receipts[0];
        if receipts.iter().any(|receipt| receipt != first)
            || first.tx_id != expected.transaction_id.to_string()
            || first.statement != expected.statement
            || first.before_root != expected.before_root
            || first.after_root != expected.after_root
        {
            return Err(format!(
                "{label}: the validators' receipt differs from the local transition"
            ));
        }
        self.require_roots(expected.after_root)?;
        Ok(Accepted {
            label: label.to_string(),
            method,
            entry_validator,
            validators: self.running().map(|(validator, _)| validator).collect(),
            tx_id,
            block_id: first.block_id.clone(),
            height: first.height,
            before_root: hex::encode(first.before_root),
            after_root: hex::encode(first.after_root),
            transaction_bytes: transaction.len(),
            seconds: started.elapsed().as_secs_f64(),
        })
    }

    /// Requires one validator to hold exactly the recorded receipt of a transaction.
    pub fn holds(&self, validator: usize, accepted: &Accepted) -> Result<(), String> {
        let receipt = self.clients[validator].wait_accepted(
            &accepted.tx_id,
            self.acceptance_timeout,
            self.poll,
        )?;
        if receipt.block_id != accepted.block_id
            || receipt.height != accepted.height
            || hex::encode(receipt.before_root) != accepted.before_root
            || hex::encode(receipt.after_root) != accepted.after_root
        {
            return Err(format!(
                "validator {validator} holds another receipt for {}",
                accepted.label
            ));
        }
        Ok(())
    }

    /// Whether a validator that was stopped while a transaction was accepted holds its
    /// receipt now. A validator that fetched the block does, and the receipt must be the
    /// recorded one. A validator that installed the state its peers vouch for does not:
    /// it knows from that state that the transaction was applied, and nothing more.
    pub fn holds_missed(&self, validator: usize, accepted: &Accepted) -> Result<bool, String> {
        let status = json!({"txID": accepted.tx_id});
        let reply = self.clients[validator].call("defmivm.txStatus", status)?;
        if reply == json!({"status": "accepted", "txID": accepted.tx_id}) {
            return Ok(false);
        }
        self.holds(validator, accepted).map(|()| true)
    }

    /// Submits an accepted transaction again, unchanged, to every validator. Each must
    /// name the same transaction, keep its one receipt, and stay at `root`.
    pub fn resubmit(
        &self,
        transaction: &[u8],
        accepted: &Accepted,
        root: [u8; 32],
    ) -> Result<(), String> {
        let envelope = TransactionEnvelope::decode(transaction)?;
        if envelope.id()?.to_string() != accepted.tx_id || self.down.get().is_some() {
            return Err("only an accepted transaction is resubmitted, to all five".into());
        }
        for validator in 0..VALIDATORS {
            self.submit_to(validator, &envelope)?;
            self.holds(validator, accepted)?;
        }
        self.require_roots(root)
    }

    /// Submits transactions that must all be refused and waits until every validator
    /// reports each of them rejected, for the reason the local copy gave. No root may move.
    pub fn reject(&self, gates: &[Gate], root: [u8; 32]) -> Result<Vec<Rejected>, String> {
        if self.down.get().is_some() {
            return Err("refusals are shown on all five validators".into());
        }
        self.require_roots(root)?;
        let started = Instant::now();
        let mut waiting = gates
            .iter()
            .map(|gate| Ok((gate, self.submit(&gate.transaction)?)))
            .collect::<Result<Vec<_>, String>>()?;
        let mut rejected = Vec::new();
        while !waiting.is_empty() {
            let mut still_waiting = Vec::new();
            for (gate, (method, tx_id, entry_validator)) in waiting {
                let replies = self
                    .clients
                    .iter()
                    .map(|client| client.call("defmivm.txStatus", json!({"txID": tx_id})))
                    .collect::<Result<Vec<_>, _>>()?;
                let has = |reply: &Value, status: &str| reply["status"] == json!(status);
                if replies.iter().any(|reply| has(reply, "accepted")) {
                    return Err(format!("{} was accepted by a validator", gate.gate));
                }
                if !replies.iter().all(|reply| has(reply, "rejected")) {
                    still_waiting.push((gate, (method, tx_id, entry_validator)));
                    continue;
                }
                let validator_reasons: Vec<String> = replies
                    .iter()
                    .map(|reply| reply.get("reason").and_then(Value::as_str).unwrap_or(""))
                    .map(str::to_string)
                    .collect();
                if validator_reasons
                    .iter()
                    .any(|reason| !reason.contains(&gate.local_refusal))
                {
                    return Err(format!(
                        "{}: the validators rejected for {validator_reasons:?}, the local copy for {:?}",
                        gate.gate, gate.local_refusal
                    ));
                }
                rejected.push(Rejected {
                    gate: gate.gate.clone(),
                    method,
                    entry_validator,
                    tx_id,
                    local_refusal: gate.local_refusal.clone(),
                    validator_reasons,
                    seconds: started.elapsed().as_secs_f64(),
                });
            }
            waiting = still_waiting;
            if !waiting.is_empty() {
                if started.elapsed() >= self.rejection_timeout {
                    let names: Vec<_> = waiting.iter().map(|(gate, _)| &gate.gate).collect();
                    return Err(format!(
                        "not rejected by every validator in time: {names:?}"
                    ));
                }
                thread::sleep(self.poll);
            }
        }
        self.require_roots(root)?;
        Ok(rejected)
    }

    /// Requires every running validator to answer a query, at the given root, exactly as
    /// expected.
    pub fn require_query(
        &self,
        method: &str,
        params: &Value,
        expected: &Value,
        root: [u8; 32],
    ) -> Result<(), String> {
        let root = hex::encode(root);
        for (validator, client) in self.running() {
            let reply = client.call(method, params.clone())?;
            if reply.get("stateRoot").and_then(Value::as_str) != Some(root.as_str())
                || reply.get("result") != Some(expected)
            {
                return Err(format!(
                    "validator {validator} answers {method} {params} differently from the local copy"
                ));
            }
        }
        Ok(())
    }

    /// The notes one validator lists at the given root.
    pub fn list(
        &self,
        validator: usize,
        start: u64,
        count: u64,
        root: [u8; 32],
    ) -> Result<Vec<ListedNote>, String> {
        let reply = self.clients[validator].call(
            "defmivm.listResearchPqcNotes",
            json!({"start": start, "count": count}),
        )?;
        if reply.get("stateRoot").and_then(Value::as_str) != Some(hex::encode(root).as_str()) {
            return Err(format!("validator {validator} lists notes at another root"));
        }
        let notes = reply
            .get("result")
            .and_then(|result| result.get("notes"))
            .ok_or("the validator listed no notes")?;
        let notes: Vec<ListedNote> =
            serde_json::from_value(notes.clone()).map_err(|error| error.to_string())?;
        if notes.len() as u64 != count {
            return Err(format!("validator {validator} did not list {count} notes"));
        }
        Ok(notes)
    }

    /// Stops one validator and requires that it no longer answers. Returns the error its
    /// endpoint gives.
    pub fn stop(&self, outage: &Outage) -> Result<String, String> {
        run(&outage.stop)?;
        let started = Instant::now();
        loop {
            match self.clients[outage.validator].state_root() {
                Err(unreachable) => {
                    self.down.set(Some(outage.validator));
                    return Ok(unreachable);
                }
                Ok(_) if started.elapsed() >= self.acceptance_timeout => {
                    return Err("the stopped validator still answers".into());
                }
                Ok(_) => thread::sleep(self.poll),
            }
        }
    }

    /// Starts the stopped validator and waits until it stands at `root`, which the other
    /// four reached without it.
    pub fn start(&self, outage: &Outage, root: [u8; 32]) -> Result<(), String> {
        if self.down.get() != Some(outage.validator) {
            return Err("the validator to start was not stopped".into());
        }
        run(&outage.start)?;
        let started = Instant::now();
        loop {
            match self.clients[outage.validator].state_root() {
                Ok(found) if found == root => break,
                found if started.elapsed() >= self.acceptance_timeout => {
                    return Err(format!(
                        "the started validator did not reach the others' root: {found:?}"
                    ));
                }
                _ => thread::sleep(self.poll),
            }
        }
        self.down.set(None);
        self.require_roots(root)
    }
}

/// Runs commands, each a program and its arguments, in order. All must succeed.
fn run(commands: &[Vec<String>]) -> Result<(), String> {
    if commands.is_empty() {
        return Err("no command is configured for this step".into());
    }
    for command in commands {
        let (program, arguments) = command.split_first().ok_or("empty command")?;
        let output = Command::new(program)
            .args(arguments)
            .output()
            .map_err(|error| format!("{program}: {error}"))?;
        if !output.status.success() {
            return Err(format!(
                "{program} {arguments:?} failed: {}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }
    }
    Ok(())
}

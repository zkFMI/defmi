//! The machinery of a run: the local copy of the state beside the five validators, the
//! parties who hold notes, and the record of what was accepted, rejected and read back.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use defmi::facility::QuorumAuthorizer;
use defmi::governance::{public_development_keys_for_policy, GovernanceSigner};
use defmi::pqc_notes::proof::{self, Basis, Recipient, SpentNote, Window};
use defmi::pqc_notes::{Digest512, NoteOpening, SpendingKey};
use defmi_avalanche_vm::{
    research_pqc_notes::{
        Action, BasisRequest, ListedNote, ProofChunk, ResearchPqcNotesState, TransitionRequest,
        PROOF_CHUNK_BYTES,
    },
    state::State,
    transaction::TransactionEnvelope,
};
use rand_core::OsRng;
use serde::Serialize;
use serde_json::{json, Value};
use zkfmi_crypto::{
    hybrid::kem::HybridKemKey, mode::DeploymentCryptoPolicy, traits::KemDecapsulator,
};

use crate::{
    live::{Accepted, Gate, Live, Rejected, VALIDATORS},
    policy, Config, Outage, EPOCH, THRESHOLD,
};

/// The one asset of the run.
pub const GOLD: [u8; 32] = [0x11; 32];
/// The public development keys: seven, of which three approve.
const COMMITTEE: usize = 7;

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Evidence {
    pub outcome: String,
    chain_id: String,
    node_uris: Vec<String>,
    node_ids: Vec<String>,
    deployment: Value,
    transitions: Vec<Transition>,
    outage: Option<OutageRecord>,
    openings: Vec<Opening>,
    readbacks: Vec<Readback>,
    ended: Vec<Ended>,
    pub abandoned: Option<Value>,
    replays: Vec<Replay>,
    holdings: Vec<Holding>,
    accepted: Vec<Accepted>,
    rejected: Vec<Rejected>,
}

/// A transition that was begun, uploaded and committed.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Transition {
    label: String,
    operation_id: Digest512,
    basis: BasisRequest,
    nullifiers: usize,
    outputs: usize,
    proof_bytes: usize,
    proof_chunks: usize,
    prove_seconds: f64,
    begin_to_commit_seconds: f64,
    commit_seconds: f64,
}

/// A transition that was begun and ended without committing.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Ended {
    label: String,
    operation_id: Digest512,
    /// "refused proof": its commit was accepted and the validators refused its proof.
    /// "abort": it was aborted.
    by: &'static str,
    /// What the verifier says of the uploaded proof, where one was refused.
    verifier_refusal: Option<String>,
}

/// One validator stopped while a proof was being uploaded, and started again.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OutageRecord {
    validator: usize,
    during: String,
    /// Chunks all five accepted before the stop.
    chunks_before: usize,
    /// Chunks the other four accepted while it was stopped.
    chunks_while_stopped: usize,
    chunks_in_all: usize,
    /// What the stopped validator's endpoint answered.
    unreachable: String,
    root_when_stopped: String,
    /// The root the four reached without it, which it stood at after its start.
    root_when_started: String,
    /// How it came to stand there: it fetched the "block" it missed and holds the
    /// receipt of the chunk, or it installed the "state" its peers vouch for and knows
    /// only that the chunk was applied.
    caught_up_from: &'static str,
    seconds_stopped: f64,
}

/// An accepted transaction submitted again, unchanged, to every validator.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Replay {
    label: String,
    tx_id: String,
    validators: usize,
}

/// One note of the final ledger: who alone could open it, and whether it is spent.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Holding {
    position: u64,
    owner: &'static str,
    value: u64,
    spent: bool,
    nullifier: Digest512,
    /// Pairings of an envelope key and a spending key that were tried and refused.
    refused_openings: usize,
}

/// A note one validator listed and its recipient opened.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Opening {
    party: &'static str,
    position: u64,
    validator: usize,
    value: u64,
}

/// A point at which every validator answered every query exactly as the local copy.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Readback {
    after: String,
    state_root: String,
    ledger: Value,
    queries_per_validator: usize,
    spent_nullifiers: Vec<Digest512>,
    unspent_nullifiers: Vec<Digest512>,
    abandoned_operations: Vec<Digest512>,
}

/// A transition request, its proof, and how long proving took.
pub struct Proved {
    pub request: TransitionRequest,
    pub proof: Vec<u8>,
    seconds: f64,
}

/// Runs a prover and keeps the time it took.
pub fn timed(
    prove: impl FnOnce() -> Result<(TransitionRequest, Vec<u8>), String>,
) -> Result<Proved, String> {
    let started = Instant::now();
    let (request, proof) = prove()?;
    Ok(Proved {
        request,
        proof,
        seconds: started.elapsed().as_secs_f64(),
    })
}

/// A holder of notes: the key notes are sealed to, and the key that spends them.
pub struct Party {
    pub name: &'static str,
    pub delivery: HybridKemKey,
    pub key: SpendingKey,
    pub payee: Recipient,
}

impl Party {
    pub fn new(name: &'static str, policy: &DeploymentCryptoPolicy) -> Result<Self, String> {
        let delivery = HybridKemKey::generate().map_err(|error| error.to_string())?;
        let key = SpendingKey::generate(&mut OsRng)?;
        let payee = Recipient {
            owner: key.commitment(policy)?,
            delivery_key: delivery.public_key(),
        };
        Ok(Self {
            name,
            delivery,
            key,
            payee,
        })
    }

    pub fn spends<'a>(&'a self, opening: &'a NoteOpening, position: u64) -> SpentNote<'a> {
        SpentNote {
            opening,
            spending_key: &self.key,
            position,
        }
    }
}

pub struct Harness {
    pub policy: DeploymentCryptoPolicy,
    /// The local copy of the state, advanced only by what the validators accepted.
    state: State,
    authorizer: QuorumAuthorizer,
    signers: BTreeMap<String, GovernanceSigner>,
    pub live: Live,
    outage: Outage,
    committed: Vec<TransitionRequest>,
    /// Operations that were begun and ended without committing, by a refused proof or
    /// by an abort: they must never have a receipt.
    abandoned: Vec<Digest512>,
    pub evidence: Evidence,
}

impl Harness {
    pub fn connect(config: &Config) -> Result<Self, String> {
        let policy = policy(&config.deployment_id);
        let keys = public_development_keys_for_policy(&policy)?;
        let live = Live::connect(config)?;
        if config.outage.validator >= VALIDATORS {
            return Err("the validator to stop is not one of the five".into());
        }

        // The network must be the fresh PQC-on deployment governed by these keys.
        let network = live.agreed("defmivm.network", json!({}))?;
        let genesis = live.agreed("defmivm.genesis", json!({}))?;
        let committee = &genesis["genesis"]["committee"];
        let members: Vec<_> = keys
            .iter()
            .map(|(node, signer)| json!({"nodeID": node, "key": signer.verifying_key()}))
            .collect();
        if network["chainID"] != json!(config.chain_id)
            || genesis["genesis"]["deployment_crypto_policy"] != json!(policy)
            || committee["epoch"] != json!(EPOCH)
            || committee["threshold"] != json!(THRESHOLD)
            || committee["members"] != json!(members)
            || members.len() != COMMITTEE
        {
            return Err("the network is not the expected fresh PQC-on deployment".into());
        }
        let state = State {
            deployment_crypto_policy: Some(policy.clone()),
            ..State::default()
        };
        live.require_roots(state.root())?;
        let authorizer = QuorumAuthorizer::new_for_deployment(
            keys.iter()
                .map(|(node, signer)| (node.clone(), signer.verifying_key()))
                .collect(),
            usize::from(THRESHOLD),
            EPOCH,
            config.chain_id.clone(),
            policy.clone(),
        )?;
        let evidence = Evidence {
            chain_id: config.chain_id.clone(),
            node_uris: config.node_uris.clone(),
            node_ids: live.node_ids.clone(),
            deployment: json!({
                "network": network,
                "deploymentCryptoPolicy": policy,
                "committeeEpoch": EPOCH,
                "committeeThreshold": THRESHOLD,
                "committeeMembers": members.len(),
                "governanceSuite": policy.signing_suite(),
                "genesisStateRoot": hex::encode(state.root()),
            }),
            ..Evidence::default()
        };
        Ok(Self {
            policy,
            state,
            authorizer,
            signers: keys.into_iter().take(usize::from(THRESHOLD)).collect(),
            live,
            outage: config.outage.clone(),
            committed: Vec::new(),
            abandoned: Vec::new(),
            evidence,
        })
    }

    pub fn root(&self) -> [u8; 32] {
        self.state.root()
    }

    pub fn ledger(&self) -> &ResearchPqcNotesState {
        &self.state.research_pqc_notes
    }

    /// The whole ledger of the local copy as it is stored, without its sequence number.
    pub fn ledger_contents(&self) -> Result<Value, String> {
        let mut ledger = serde_json::to_value(self.ledger()).map_err(|error| error.to_string())?;
        let fields = ledger.as_object_mut().ok_or("the ledger is not a record")?;
        fields
            .remove("sequence")
            .ok_or("the ledger stores no sequence")?;
        Ok(ledger)
    }

    /// The transaction of an action, approved by the quorum at the present root.
    pub fn encode(&self, action: &Action) -> Result<Vec<u8>, String> {
        let statement = action.approval_statement()?;
        let approval = self
            .authorizer
            .approve(statement, self.root(), &self.signers)?;
        action.encode(&approval, self.root())
    }

    /// Approves an action and has it accepted. Returns the transaction as submitted.
    pub fn accept(&mut self, label: &str, action: &Action) -> Result<Vec<u8>, String> {
        let transaction = self.encode(action)?;
        self.accept_encoded(label, &transaction)?;
        Ok(transaction)
    }

    /// Applies a transaction to the local copy and requires every running validator to
    /// accept it with the same receipt.
    fn accept_encoded(&mut self, label: &str, transaction: &[u8]) -> Result<(), String> {
        let mut next = self.state.clone();
        let receipt = next
            .apply(transaction, &self.authorizer, now()?)
            .map_err(|error| format!("{label}: the local copy refused: {error}"))?;
        let accepted = self.live.accept(label, transaction, &receipt)?;
        eprintln!(
            "accepted  {label} (height {}, validator {} of {}, {:.1} s)",
            accepted.height,
            accepted.entry_validator,
            accepted.validators.len(),
            accepted.seconds
        );
        self.state = next;
        self.evidence.accepted.push(accepted);
        Ok(())
    }

    /// Requires that the local copy would accept a transaction as it stands.
    pub fn acceptable(&self, transaction: &[u8]) -> Result<(), String> {
        self.state
            .clone()
            .apply(transaction, &self.authorizer, now()?)
            .map(drop)
    }

    /// A transaction the local copy refuses for the reason the gate is about.
    pub fn gate(&self, gate: &str, expected: &str, transaction: Vec<u8>) -> Result<Gate, String> {
        match self
            .state
            .clone()
            .apply(&transaction, &self.authorizer, now()?)
        {
            Ok(_) => Err(format!("{gate}: the local copy accepted it")),
            Err(refusal) if !refusal.contains(expected) => Err(format!(
                "{gate}: the local copy refused for {refusal:?} and not for {expected:?}"
            )),
            Err(local_refusal) => Ok(Gate {
                gate: gate.to_string(),
                transaction,
                local_refusal,
            }),
        }
    }

    /// Requires all five validators to reject every gate and leave their roots alone.
    pub fn reject(&mut self, gates: Vec<Gate>) -> Result<(), String> {
        let rejected = self.live.reject(&gates, self.root())?;
        for refusal in &rejected {
            eprintln!(
                "rejected  {} ({:.0} s): {}",
                refusal.gate, refusal.seconds, refusal.local_refusal
            );
        }
        self.evidence.rejected.extend(rejected);
        Ok(())
    }

    /// Submits a transaction this run had accepted once more, byte for byte, to every
    /// validator. Nothing may change: each keeps the one receipt it has.
    pub fn replay(&mut self, label: &str, transaction: &[u8]) -> Result<(), String> {
        let tx_id = TransactionEnvelope::decode(transaction)?.id()?.to_string();
        let accepted = self.evidence.accepted.iter().find(|a| a.tx_id == tx_id);
        let accepted = accepted.ok_or("only an accepted transaction can be replayed")?;
        self.live.resubmit(transaction, accepted, self.root())?;
        eprintln!("replayed  {label}: nothing changed");
        self.evidence.replays.push(Replay {
            label: label.to_string(),
            tx_id,
            validators: VALIDATORS,
        });
        Ok(())
    }

    fn upload(
        &mut self,
        label: &str,
        request: &TransitionRequest,
        proof: &[u8],
        chunks: std::ops::Range<usize>,
    ) -> Result<(), String> {
        for index in chunks {
            let chunk =
                ProofChunk::from_proof(request.statement.operation_id, proof, index as u32)?;
            self.accept(
                &format!("{label}: proof chunk {index}"),
                &Action::Chunk(chunk),
            )?;
        }
        Ok(())
    }

    /// Begins a transition and uploads its whole proof. Returns the begin transaction.
    pub fn begin_and_upload(
        &mut self,
        label: &str,
        request: &TransitionRequest,
        proof: &[u8],
    ) -> Result<Vec<u8>, String> {
        let begun = self.accept(&format!("{label}: begin"), &Action::begin(request.clone()))?;
        self.upload(label, request, proof, 0..chunk_count(proof))?;
        Ok(begun)
    }

    /// Commits a transition whose whole proof is uploaded and does not verify. Every
    /// validator accepts the commit as a transaction and ends the transition by it: no
    /// receipt, no note, and what the transition held is free again. Returns the commit
    /// as it was submitted.
    pub fn commit_refused(
        &mut self,
        label: &str,
        request: &TransitionRequest,
        window: &[ListedNote],
        proof: &[u8],
    ) -> Result<Vec<u8>, String> {
        let operation_id = request.statement.operation_id;
        // What the verifier itself says of these bytes, outside any ledger.
        let listed = Window {
            start: window.first().ok_or("a window holds a note")?.position,
            commitments: window.iter().map(|l| l.note.commitment).collect(),
        };
        let verifier_refusal = proof::verify(&request.statement, Basis::Transfer(&listed), proof)
            .err()
            .ok_or(format!("{label}: the proof verifies"))?;
        let commit = self.accept(&format!("{label}: commit"), &Action::Commit(operation_id))?;
        if self.ledger().receipt(&operation_id).is_some()
            || self.ledger().uploaded_chunks(&operation_id).is_some()
        {
            return Err(format!(
                "{label}: the local copy committed the transition or still holds it"
            ));
        }
        self.end(label, operation_id, "refused proof", Some(verifier_refusal));
        Ok(commit)
    }

    /// Begins a transition, uploads the first chunk of its proof, and aborts it.
    pub fn begin_and_withdraw(
        &mut self,
        label: &str,
        request: &TransitionRequest,
        proof: &[u8],
    ) -> Result<(), String> {
        let operation_id = request.statement.operation_id;
        self.accept(&format!("{label}: begin"), &Action::begin(request.clone()))?;
        self.upload(label, request, proof, 0..1)?;
        self.accept(&format!("{label}: abort"), &Action::Abort(operation_id))?;
        self.end(label, operation_id, "abort", None);
        Ok(())
    }

    fn end(
        &mut self,
        label: &str,
        operation_id: Digest512,
        by: &'static str,
        verifier_refusal: Option<String>,
    ) {
        self.abandoned.push(operation_id);
        self.evidence.ended.push(Ended {
            label: label.to_string(),
            operation_id,
            by,
            verifier_refusal,
        });
    }

    /// Begin, every chunk, commit.
    pub fn transition(&mut self, label: &str, proved: &Proved) -> Result<(), String> {
        let begin = self.encode(&Action::begin(proved.request.clone()))?;
        self.transition_from(label, proved, &begin, None)
    }

    /// Begin with the given transaction, every chunk, commit.
    ///
    /// With `outage_after`, one validator is stopped once that many chunks are uploaded.
    /// The other four accept the next chunk without it. It is then started and must reach
    /// the root the four reached, knowing the chunk it missed as applied. The rest of the
    /// upload and the commit, which verifies the whole proof, are accepted by all five.
    pub fn transition_from(
        &mut self,
        label: &str,
        proved: &Proved,
        begin: &[u8],
        outage_after: Option<usize>,
    ) -> Result<(), String> {
        let (request, proof) = (&proved.request, &proved.proof);
        let started = Instant::now();
        let chunks = chunk_count(proof);
        self.accept_encoded(&format!("{label}: begin"), begin)?;
        let resumed = match outage_after {
            None => 0,
            Some(before) if before == 0 || before + 2 > chunks => {
                return Err(format!(
                    "{label}: {chunks} chunks leave no room for an outage after {before}"
                ));
            }
            Some(before) => {
                self.upload(label, request, proof, 0..before)?;
                let (stopped, root_when_stopped) = (Instant::now(), self.root());
                let unreachable = self.live.stop(&self.outage)?;
                let validator = self.outage.validator;
                eprintln!("stopped   validator {validator} during {label}: {unreachable}");
                self.upload(label, request, proof, before..before + 1)?;
                self.live.start(&self.outage, self.root())?;
                let missed = self
                    .evidence
                    .accepted
                    .last()
                    .ok_or("nothing was accepted")?;
                let caught_up_from = match self.live.holds_missed(validator, missed)? {
                    true => "block",
                    false => "state",
                };
                let seconds_stopped = stopped.elapsed().as_secs_f64();
                eprintln!(
                    "started   validator {validator} after {seconds_stopped:.0} s: caught up from the {caught_up_from}"
                );
                self.evidence.outage = Some(OutageRecord {
                    validator,
                    during: label.to_string(),
                    chunks_before: before,
                    chunks_while_stopped: 1,
                    chunks_in_all: chunks,
                    unreachable,
                    root_when_stopped: hex::encode(root_when_stopped),
                    root_when_started: hex::encode(self.root()),
                    caught_up_from,
                    seconds_stopped,
                });
                before + 1
            }
        };
        self.upload(label, request, proof, resumed..chunks)?;
        let committing = Instant::now();
        self.accept(
            &format!("{label}: commit"),
            &Action::Commit(request.statement.operation_id),
        )?;
        self.committed.push(request.clone());
        self.evidence.transitions.push(Transition {
            label: label.to_string(),
            operation_id: request.statement.operation_id,
            basis: request.basis.clone(),
            nullifiers: request.statement.nullifiers.len(),
            outputs: request.statement.outputs.len(),
            proof_bytes: proof.len(),
            proof_chunks: chunks,
            prove_seconds: proved.seconds,
            begin_to_commit_seconds: started.elapsed().as_secs_f64(),
            commit_seconds: committing.elapsed().as_secs_f64(),
        });
        Ok(())
    }

    /// Requires every validator to answer every query of the ledger exactly as the local
    /// copy does: its summary, every note, the nullifiers of every committed transition
    /// and of the given unspent notes, the receipt of every committed transition, and
    /// the absence of a receipt for every abandoned one.
    pub fn read_back(&mut self, after: &str, unspent: &[Digest512]) -> Result<(), String> {
        let (root, notes) = (self.root(), self.ledger().note_count());
        let mut queries = vec![("defmivm.researchPqcNoteLedger", json!({}))];
        for start in (0..notes).step_by(64) {
            let count = (notes - start).min(64);
            queries.push((
                "defmivm.listResearchPqcNotes",
                json!({"start": start, "count": count}),
            ));
        }
        let spent: Vec<_> = self
            .committed
            .iter()
            .flat_map(|request| request.statement.nullifiers.iter().copied())
            .collect();
        if spent.iter().any(|n| !self.ledger().is_spent(n))
            || unspent.iter().any(|n| self.ledger().is_spent(n))
            || self
                .abandoned
                .iter()
                .any(|id| self.ledger().receipt(id).is_some())
        {
            return Err(format!(
                "{after}: the local copy marks the wrong notes spent or operations committed"
            ));
        }
        let nullifiers: Vec<_> = spent.iter().chain(unspent).collect();
        queries.push((
            "defmivm.researchPqcNullifiers",
            json!({"nullifiers": nullifiers}),
        ));
        let committed = self.committed.iter().map(|r| &r.statement.operation_id);
        for operation_id in committed.chain(&self.abandoned) {
            queries.push((
                "defmivm.researchPqcNoteReceipt",
                json!({"operationId": operation_id}),
            ));
        }
        for (method, params) in &queries {
            let expected = self.ledger().query(method, params)?;
            self.live.require_query(method, params, &expected, root)?;
        }
        let ledger = self.ledger().query(queries[0].0, &queries[0].1)?;
        eprintln!("read back {after}: {ledger}");
        self.evidence.readbacks.push(Readback {
            after: after.to_string(),
            state_root: hex::encode(root),
            ledger,
            queries_per_validator: queries.len(),
            spent_nullifiers: spent,
            unspent_nullifiers: unspent.to_vec(),
            abandoned_operations: self.abandoned.clone(),
        });
        Ok(())
    }

    /// The notes one validator lists at the present root.
    pub fn list(
        &self,
        validator: usize,
        start: u64,
        count: u64,
    ) -> Result<Vec<ListedNote>, String> {
        self.live.list(validator, start, count, self.root())
    }

    /// A recipient opens the note at `position` as one validator lists it.
    pub fn open(
        &mut self,
        party: &Party,
        position: u64,
        validator: usize,
        value: u64,
    ) -> Result<NoteOpening, String> {
        let listed = self.list(validator, position, 1)?;
        let listed = listed.first().ok_or("the validator listed no note")?;
        let opening = listed.open(&self.policy, &party.delivery, &party.key)?;
        if listed.position != position || opening.value() != value || opening.asset_id() != GOLD {
            return Err(format!(
                "{} opened note {position} to {} and not {value}",
                party.name,
                opening.value()
            ));
        }
        self.evidence.openings.push(Opening {
            party: party.name,
            position,
            validator,
            value,
        });
        Ok(opening)
    }

    /// Accounts for every note of the ledger. `owners` names, position by position, who
    /// holds the note and what it is worth. Every pairing of one party's envelope key
    /// with one party's spending key is tried on every note: only the owner's own pair
    /// opens it, the owner's envelope key with another spending key is refused as not
    /// owning it, and every other envelope key fails to authenticate. The notes that
    /// are spent are exactly those the committed transitions spent, and the unspent
    /// values add up to the published supply. Ends with a read-back on all validators.
    pub fn account(
        &mut self,
        after: &str,
        parties: &[&Party],
        owners: &[(&Party, u64)],
    ) -> Result<(), String> {
        if owners.len() as u64 != self.ledger().note_count() {
            return Err(format!("{after}: every note needs a named owner"));
        }
        let mut holdings = Vec::new();
        for (position, (owner, value)) in owners.iter().enumerate() {
            let listed = self.list(position % VALIDATORS, position as u64, 1)?;
            let listed = listed.first().ok_or("the validator listed no note")?;
            let (mut opening, mut refused_openings) = (None, 0);
            for envelope in parties {
                for spending in parties {
                    let attempt = listed.open(&self.policy, &envelope.delivery, &spending.key);
                    let refusal = if !std::ptr::eq(*envelope, *owner) {
                        Some("PQC opening authentication failed")
                    } else if !std::ptr::eq(*spending, *owner) {
                        Some("PQC spending key does not own the opening")
                    } else {
                        None
                    };
                    match (attempt, refusal) {
                        (Ok(found), None)
                            if found.value() == *value && found.asset_id() == GOLD =>
                        {
                            opening = Some(found);
                        }
                        (Err(found), Some(expected)) if found == expected => refused_openings += 1,
                        (attempt, _) => {
                            return Err(format!(
                                "note {position} of {}: {}'s envelope key with {}'s spending key gave {:?}",
                                owner.name,
                                envelope.name,
                                spending.name,
                                attempt.map(|found| found.value())
                            ));
                        }
                    }
                }
            }
            let opening = opening.ok_or(format!("note {position}: its owner is not a party"))?;
            let nullifier = opening.nullifier(&self.policy, &owner.key)?;
            holdings.push(Holding {
                position: position as u64,
                owner: owner.name,
                value: *value,
                spent: self.ledger().is_spent(&nullifier),
                nullifier,
                refused_openings,
            });
        }
        let nullifiers = |spent| {
            let of_kind = holdings.iter().filter(move |held| held.spent == spent);
            of_kind.map(|held| held.nullifier).collect::<BTreeSet<_>>()
        };
        let committed: BTreeSet<_> = self
            .committed
            .iter()
            .flat_map(|request| request.statement.nullifiers.iter().copied())
            .collect();
        let unspent_value: u64 = holdings
            .iter()
            .filter(|held| !held.spent)
            .map(|held| held.value)
            .sum();
        if nullifiers(true) != committed || unspent_value != self.ledger().issued(&GOLD) {
            return Err(format!(
                "{after}: the notes do not account for the published supply"
            ));
        }
        let unspent: Vec<_> = nullifiers(false).into_iter().collect();
        self.evidence.holdings = holdings;
        self.read_back(after, &unspent)
    }
}

fn chunk_count(proof: &[u8]) -> usize {
    proof.len().div_ceil(PROOF_CHUNK_BYTES)
}

fn now() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|error| error.to_string())
}

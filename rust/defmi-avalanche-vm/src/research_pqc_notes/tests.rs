//! Every test drives the ledger through `State::apply`: the transaction decoder, the PQC-on
//! allowlist, the quorum approval and the whole-state validation are the deployed ones.

use std::collections::BTreeMap;
use std::time::Instant;

use defmi::facility::QuorumAuthorizer;
use defmi::governance::{public_development_keys_for_policy, GovernanceSigner};
use defmi::pqc_notes::proof::{self, Basis, IssuanceTerms, Recipient, SpentNote, Window};
use defmi::pqc_notes::{
    delivery_context, Digest512, NoteOpening, SpendingKey, TransitionStatement,
};
use rand_core::{OsRng, RngCore};
use serde_json::json;
use zkfmi_crypto::{
    hybrid::kem::HybridKemKey,
    mode::{DeploymentCryptoPolicy, PqcMode},
    suite::Version,
    traits::KemDecapsulator,
};

use super::*;
use crate::state::State;

const GOLD: [u8; 32] = [0x11; 32];
const TIME: u64 = 1_788_865_472;

fn policy() -> DeploymentCryptoPolicy {
    DeploymentCryptoPolicy {
        version: Version::V1,
        deployment_id: "pqc-notes-vm-test".into(),
        mode: PqcMode::On,
    }
}

fn fresh_id() -> Digest512 {
    let mut bytes = [0u8; 64];
    OsRng.fill_bytes(&mut bytes);
    Digest512::from_bytes(bytes)
}

struct Party {
    delivery: HybridKemKey,
    key: SpendingKey,
}

impl Party {
    fn new() -> Self {
        Self {
            delivery: HybridKemKey::generate().unwrap(),
            key: SpendingKey::generate(&mut OsRng).unwrap(),
        }
    }

    fn payee(&self) -> Recipient {
        Recipient {
            owner: self.key.commitment(&policy()).unwrap(),
            delivery_key: self.delivery.public_key(),
        }
    }

    /// Reads a note of the ledger as a wallet does: from the query a node answers.
    fn read(&self, chain: &Chain, position: u64) -> NoteOpening {
        chain.list(position..position + 1)[0]
            .open(&policy(), &self.delivery, &self.key)
            .unwrap()
    }
}

/// A PQC-on state with its governance, as a validator holds them.
#[derive(Clone)]
struct Chain {
    state: State,
    authorizer: QuorumAuthorizer,
    signers: std::sync::Arc<BTreeMap<String, GovernanceSigner>>,
}

impl Chain {
    fn new() -> Self {
        let keys = public_development_keys_for_policy(&policy()).unwrap();
        let nodes = keys
            .iter()
            .map(|(node, signer)| (node.clone(), signer.verifying_key()))
            .collect();
        Self {
            state: State {
                deployment_crypto_policy: Some(policy()),
                ..State::default()
            },
            authorizer: QuorumAuthorizer::new_for_deployment(
                nodes,
                3,
                1,
                "pqc-notes-vm-test",
                policy(),
            )
            .unwrap(),
            signers: std::sync::Arc::new(keys.into_iter().take(3).collect()),
        }
    }

    fn ledger(&self) -> &ResearchPqcNotesState {
        &self.state.research_pqc_notes
    }

    fn root(&self) -> [u8; 32] {
        self.state.root()
    }

    /// The ledger apart from its sequence: what a refused or abandoned transition leaves
    /// exactly as it was.
    fn holdings(&self) -> ResearchPqcNotesState {
        ResearchPqcNotesState {
            sequence: 0,
            ..self.ledger().clone()
        }
    }

    fn encode(&self, action: &Action) -> Vec<u8> {
        let approval = self
            .authorizer
            .approve(
                action.approval_statement().unwrap(),
                self.root(),
                &self.signers,
            )
            .unwrap();
        action.encode(&approval, self.root()).unwrap()
    }

    /// Applies one transaction. A refused transaction leaves the state exactly as it was.
    fn submit(&mut self, action: Action) -> Result<(), String> {
        let bytes = self.encode(&action);
        let before = self.state.clone();
        let result = self.state.apply(&bytes, &self.authorizer, TIME);
        if result.is_err() {
            assert!(
                self.state == before,
                "a refused transaction changed the state"
            );
        }
        result.map(drop)
    }

    fn upload(&mut self, operation_id: Digest512, proof: &[u8]) -> Result<(), String> {
        for index in 0..proof.len().div_ceil(PROOF_CHUNK_BYTES) {
            let chunk = ProofChunk::from_proof(operation_id, proof, index as u32)?;
            self.submit(Action::Chunk(chunk))?;
        }
        Ok(())
    }

    /// Begin and every chunk.
    fn begin_and_upload(
        &mut self,
        request: &TransitionRequest,
        proof: &[u8],
    ) -> Result<(), String> {
        self.submit(Action::begin(request.clone()))?;
        self.upload(request.statement.operation_id, proof)
    }

    /// Begin, every chunk, commit.
    fn run(&mut self, request: &TransitionRequest, proof: &[u8]) -> Result<(), String> {
        self.begin_and_upload(request, proof)?;
        self.submit(Action::Commit(request.statement.operation_id))
    }

    /// Commits a transition whose proof the ledger must refuse, and checks what that
    /// leaves: an accepted transaction, the holdings of `before`, and an approval that
    /// cannot reach the proof check again.
    fn commit_refused(&mut self, operation_id: Digest512, before: &ResearchPqcNotesState) {
        let commit = Action::Commit(operation_id);
        let (approved_at, sequence) = (self.root(), self.ledger().sequence);
        let approval = self
            .authorizer
            .approve(
                commit.approval_statement().unwrap(),
                approved_at,
                &self.signers,
            )
            .unwrap();
        let mut reordered = approval.clone();
        reordered.approvals.reverse();
        let reordered = commit.encode(&reordered, approved_at).unwrap();
        let commit = commit.encode(&approval, approved_at).unwrap();

        let mut twin = self.state.clone();
        self.state
            .apply(&commit, &self.authorizer, TIME)
            .expect("a commit that reaches the proof check is accepted whatever the proof says");
        // The order of the signatures is free, so the approval has a second encoding. It is
        // a transaction of its own, and as good as the first while the state stands.
        twin.apply(&reordered, &self.authorizer, TIME)
            .expect("the approval in its other encoding admits the same commit");
        assert!(
            self.holdings() == *before,
            "a refused proof left something in the ledger"
        );
        assert_eq!(self.ledger().sequence, sequence + 1);
        assert_ne!(self.root(), approved_at);
        // Neither the same bytes nor the same approval in its other encoding reaches the
        // check a second time, and nothing is left to commit or to abort.
        let again = |bytes: &[u8]| self.state.clone().apply(bytes, &self.authorizer, TIME);
        refused(again(&commit).map(drop), "already applied");
        refused(again(&reordered).map(drop), "stale state root");
        refused(self.submit(Action::Commit(operation_id)), "not pending");
        refused(self.submit(Action::Abort(operation_id)), "not pending");
    }

    fn issue(&mut self, amount: u64, to: &[(u64, &Party)]) -> Result<(), String> {
        let (request, proof) = self.issuance(amount, to);
        self.run(&request, &proof)
    }

    /// The notes at `run`, as a node lists them.
    fn list(&self, run: std::ops::Range<u64>) -> Vec<ListedNote> {
        let reply = self
            .ledger()
            .query(
                "defmivm.listResearchPqcNotes",
                &json!({"start": run.start, "count": run.end - run.start}),
            )
            .unwrap();
        field(&reply, "notes").unwrap()
    }

    fn issuance(&self, amount: u64, to: &[(u64, &Party)]) -> (TransitionRequest, Vec<u8>) {
        let terms = IssuanceTerms {
            asset_id: GOLD,
            amount,
        };
        let payees: Vec<_> = to.iter().map(|(_, party)| party.payee()).collect();
        let outputs: Vec<_> = to.iter().map(|(value, _)| *value).zip(&payees).collect();
        prove_issue(&policy(), self.root(), terms, &outputs, &mut OsRng).unwrap()
    }

    /// A transfer of the notes at `positions`, all owned by `from`, hidden among the notes
    /// at `window`.
    fn transfer(
        &self,
        from: &Party,
        positions: &[u64],
        window: std::ops::Range<u64>,
        to: &[(u64, &Party)],
    ) -> (TransitionRequest, Vec<u8>) {
        let held: Vec<_> = positions.iter().map(|p| from.read(self, *p)).collect();
        let inputs: Vec<_> = held
            .iter()
            .zip(positions)
            .map(|(opening, position)| SpentNote {
                opening,
                spending_key: &from.key,
                position: *position,
            })
            .collect();
        let payees: Vec<_> = to.iter().map(|(_, party)| party.payee()).collect();
        let outputs: Vec<_> = to.iter().map(|(value, _)| *value).zip(&payees).collect();
        prove_transfer(
            &policy(),
            self.root(),
            &self.list(window),
            &inputs,
            &outputs,
            &mut OsRng,
        )
        .unwrap()
    }
}

/// An issuance of `outputs` notes of one unit each, announced without being proved: `begin`
/// reads the statement and the length of the proof, not the proof.
fn announced(chain: &Chain, to: &Party, outputs: usize) -> TransitionRequest {
    let terms = IssuanceTerms {
        asset_id: GOLD,
        amount: outputs as u64,
    };
    let payee = to.payee();
    let notes = vec![(1u64, &payee); outputs];
    let draft = proof::draft_issue(
        &policy(),
        chain.root(),
        fresh_id(),
        &terms,
        &notes,
        &mut OsRng,
    )
    .unwrap();
    let len = proof::proof_len(&draft.statement, Basis::Issue(&terms)).unwrap();
    TransitionRequest::new(
        draft.statement,
        BasisRequest::Issue { terms },
        &vec![0; len],
    )
}

/// The most notes one issuance can create with a proof inside the limit for one proof.
fn largest_issuance(chain: &Chain, to: &Party) -> usize {
    (1..64)
        .find(|outputs| announced(chain, to, outputs + 1).proof_len > MAX_PROOF_BYTES as u64)
        .expect("some issuance has a proof over the limit")
}

fn refused(result: Result<(), String>, expected: &str) {
    match result {
        Ok(()) => panic!("accepted, but expected a refusal containing {expected:?}"),
        Err(error) => assert!(error.contains(expected), "{error} (expected {expected:?})"),
    }
}

#[test]
fn notes_are_issued_transferred_and_spent_once() {
    let (alice, bob, carol) = (Party::new(), Party::new(), Party::new());
    let mut chain = Chain::new();
    let empty = chain.root();

    // Issue 100 to Alice as two notes, checking the ledger at every transaction.
    let (request, proof) = chain.issuance(100, &[(70, &alice), (30, &alice)]);
    let operation_id = request.statement.operation_id;
    chain.submit(Action::begin(request.clone())).unwrap();
    assert_eq!(chain.ledger().uploaded_chunks(&operation_id), Some(0));
    assert_eq!(chain.ledger().note_count(), 0);
    refused(chain.submit(Action::Commit(operation_id)), "incomplete");
    chain.upload(operation_id, &proof).unwrap();
    assert_eq!(chain.ledger().note_count(), 0);

    // A validator that restarts in the middle of an upload reads the same state back.
    let stored = chain.state.encode().unwrap();
    let restored = State::decode(&stored).unwrap();
    assert!(restored == chain.state);
    assert_eq!(restored.root(), chain.root());

    chain.submit(Action::Commit(operation_id)).unwrap();
    assert_eq!(chain.ledger().note_count(), 2);
    assert_eq!(chain.ledger().issued(&GOLD), 100);
    assert_eq!(chain.ledger().uploaded_chunks(&operation_id), None);
    let receipt = *chain.ledger().receipt(&operation_id).unwrap();
    assert_eq!((receipt.first_output, receipt.outputs), (0, 2));
    assert_eq!(
        receipt.statement_digest,
        request.statement.digest().unwrap()
    );
    assert_ne!(chain.root(), empty);
    refused(chain.submit(Action::Commit(operation_id)), "not pending");
    refused(
        chain.submit(Action::begin(request.clone())),
        "another parent",
    );

    // A second issuance, so that Alice's notes are not the whole list.
    chain.issue(9, &[(9, &bob)]).unwrap();
    assert_eq!(chain.ledger().issued(&GOLD), 109);

    // Alice pays Carol 64 out of her two notes, hidden among all three.
    let (request, proof) = chain.transfer(&alice, &[0, 1], 0..3, &[(64, &carol), (36, &alice)]);
    let spent = request.statement.nullifiers.clone();
    assert!(spent.iter().all(|n| !chain.ledger().is_spent(n)));
    chain.run(&request, &proof).unwrap();
    assert_eq!(chain.ledger().note_count(), 5);
    assert_eq!(chain.ledger().issued(&GOLD), 109);
    assert!(spent.iter().all(|n| chain.ledger().is_spent(n)));
    let spent_reply = chain
        .ledger()
        .query(
            "defmivm.researchPqcNullifiers",
            &json!({"nullifiers": [spent[0], fresh_id()]}),
        )
        .unwrap();
    assert_eq!(spent_reply, json!({"spent": [true, false]}));

    // Carol reads her note from the ledger and spends it on, from a window that does not
    // start at the first note.
    assert_eq!(carol.read(&chain, 3).value(), 64);
    assert_eq!(alice.read(&chain, 4).value(), 36);
    let (request, proof) = chain.transfer(&carol, &[3], 2..5, &[(64, &bob)]);
    chain.run(&request, &proof).unwrap();
    assert_eq!(bob.read(&chain, 5).value(), 64);
    assert_eq!(bob.read(&chain, 2).value(), 9);

    // What was spent cannot be spent again, by a proof that is otherwise perfectly valid.
    let (again, proof) = chain.transfer(&carol, &[3], 2..5, &[(64, &carol)]);
    proof::verify(
        &again.statement,
        Basis::Transfer(&Window {
            start: 2,
            commitments: chain
                .ledger()
                .notes(2, 3)
                .unwrap()
                .iter()
                .map(|n| n.commitment)
                .collect(),
        }),
        &proof,
    )
    .expect("the double spend carries a valid proof");
    refused(
        chain.submit(Action::begin(again.clone())),
        "already spent or reserved",
    );

    let ledger = chain
        .ledger()
        .query("defmivm.researchPqcNoteLedger", &json!({}))
        .unwrap();
    assert_eq!(ledger["noteCount"], 6);
    assert_eq!(ledger["nullifierCount"], 3);
    assert_eq!(ledger["supply"], json!({hex::encode(GOLD): 109}));
    assert_eq!(ledger["receiptCount"], 4);
    assert_eq!(ledger["pending"], json!([]));

    // The final state survives its own encoding, and its root covers each part of it. What a
    // transition that is still waiting adds to the root has a test of its own below.
    let restored = State::decode(&chain.state.encode().unwrap()).unwrap();
    assert!(restored == chain.state);
    let root = chain.root();
    let mut changed = chain.state.clone();
    changed.research_pqc_notes.nullifiers.insert(fresh_id());
    assert_ne!(changed.root(), root);
    let mut changed = chain.state.clone();
    changed
        .research_pqc_notes
        .supply
        .insert(hex::encode(GOLD), 110);
    assert_ne!(changed.root(), root);
    let mut changed = chain.state.clone();
    changed.research_pqc_notes.notes.swap(0, 1);
    assert_ne!(changed.root(), root);
    let mut changed = chain.state.clone();
    changed.research_pqc_notes.sequence += 1;
    assert_ne!(changed.root(), root);
    let mut changed = chain.state.clone();
    let receipts = &mut changed.research_pqc_notes.receipts;
    receipts.values_mut().next().unwrap().proof_sha512 = fresh_id();
    assert_ne!(changed.root(), root);
    let mut changed = chain.state.clone();
    changed.research_pqc_notes.notes.pop();
    assert!(changed.validate().is_err());
}

#[test]
fn a_transition_is_refused_unless_every_part_holds() {
    let (alice, bob) = (Party::new(), Party::new());
    let mut chain = Chain::new();
    chain.issue(100, &[(70, &alice), (30, &alice)]).unwrap();
    chain.issue(9, &[(9, &bob)]).unwrap();
    let base = chain.clone();
    let (request, proof) = chain.transfer(&alice, &[0], 0..3, &[(70, &bob)]);
    let operation_id = request.statement.operation_id;

    // Begin: the statement and its window must be the ledger's own.
    let begin = |change: &dyn Fn(&mut TransitionRequest)| {
        let mut altered = request.clone();
        change(&mut altered);
        base.clone().submit(Action::begin(altered.clone()))
    };
    refused(
        begin(&|r| r.statement.canonical_parent[0] ^= 1),
        "another parent",
    );
    refused(
        begin(&|r| r.statement.policy.deployment_id.push('x')),
        "misfiled",
    );
    // The announced length of the proof is held to the limit for one proof and to nothing
    // else: no validator sizes a circuit before a commit, so a length that is not the
    // proof's is found out there (see the test of proofs that do not verify).
    refused(
        begin(&|r| r.proof_len = MAX_PROOF_BYTES as u64 + 1),
        "at most",
    );
    refused(begin(&|r| r.proof_len = u64::MAX), "at most");
    for off_by_one in [request.proof_len + 1, request.proof_len - 1] {
        begin(&|r| r.proof_len = off_by_one).unwrap();
    }
    // Another run of the ledger's notes than the one the statement names, and windows that
    // are no run of the ledger's notes at all.
    const ANOTHER_WINDOW: &str = "differs from its membership window";
    const NOT_A_RUN: &str = "not a run of the ledger's notes";
    for (start, notes, reason) in [
        (1, 2, ANOTHER_WINDOW),
        (0, 2, ANOTHER_WINDOW),
        (0, 4, NOT_A_RUN),
        (3, 1, NOT_A_RUN),
        (0, 0, NOT_A_RUN),
        (u64::MAX, 3, NOT_A_RUN),
    ] {
        refused(
            begin(&|r| {
                r.basis = BasisRequest::Transfer {
                    window_start: start,
                    window_notes: notes,
                }
            }),
            reason,
        );
    }
    refused(
        begin(&|r| {
            r.basis = BasisRequest::Issue {
                terms: IssuanceTerms {
                    asset_id: GOLD,
                    amount: 70,
                },
            }
        }),
        "no proved relation",
    );
    let existing = base.ledger().notes(2, 1).unwrap()[0].clone();
    refused(
        begin(&|r| r.statement.outputs[0] = existing.clone()),
        "already exists or is reserved",
    );
    refused(begin(&|r| r.statement.outputs.clear()), "creates notes");

    // Only the quorum's approval over exactly this request and this state admits it.
    let mut elsewhere = base.clone();
    elsewhere.issue(1, &[(1, &bob)]).unwrap();
    let mut target = base.clone();
    let mut submit = |bytes: Vec<u8>| target.state.apply(&bytes, &base.authorizer, TIME).map(drop);
    // A transaction built against another state is refused before its approval is read.
    let stale = elsewhere.encode(&Action::begin(TransitionRequest {
        statement: TransitionStatement {
            canonical_parent: elsewhere.root(),
            ..request.statement.clone()
        },
        ..request.clone()
    }));
    refused(submit(stale), "stale state root");
    // One built against this state needs an approval of this request at this state. An
    // approval given at another state, one given here for another request, either of those
    // relabelled as this one, and one with too few signers are all refused.
    let begin_request = Action::begin(request.clone());
    let wanted = begin_request.approval_statement().unwrap();
    let approve = |statement: [u8; 32], root: [u8; 32]| {
        base.authorizer
            .approve(statement, root, &base.signers)
            .unwrap()
    };
    let at_another_state = approve(wanted, elsewhere.root());
    let of_another_request = approve(
        Action::Abort(operation_id).approval_statement().unwrap(),
        base.root(),
    );
    let mut relabelled_state = at_another_state.clone();
    relabelled_state.before_root = base.root();
    let mut relabelled_request = of_another_request.clone();
    relabelled_request.statement = wanted;
    let mut too_few = approve(wanted, base.root());
    too_few.approvals.truncate(2);
    for (approval, why) in [
        (at_another_state, "given at another state"),
        (relabelled_state, "given at another state and relabelled"),
        (of_another_request, "given for another request"),
        (
            relabelled_request,
            "given for another request and relabelled",
        ),
        (too_few, "with too few signers"),
    ] {
        match submit(begin_request.encode(&approval, base.root()).unwrap()) {
            Ok(()) => panic!("admitted under an approval {why}"),
            Err(error) => assert!(error.contains("approval is invalid"), "{why}: {error}"),
        }
    }
    assert!(target.state == base.state);
    // The approval the quorum gives for it here does admit it, so each refusal above was
    // about the approval and nothing else.
    target
        .state
        .apply(&base.encode(&begin_request), &base.authorizer, TIME)
        .unwrap();

    // Chunks arrive in order, whole, and only for a pending transition.
    chain.submit(Action::begin(request.clone())).unwrap();
    let chunk = |index| ProofChunk::from_proof(operation_id, &proof, index).unwrap();
    refused(chain.submit(Action::Chunk(chunk(1))), "out of order");
    let mut short = chunk(0);
    short.data.pop();
    refused(chain.submit(Action::Chunk(short)), "wrong length");
    let mut stray = chunk(0);
    stray.operation_id = fresh_id();
    refused(chain.submit(Action::Chunk(stray)), "not pending");
    chain.upload(operation_id, &proof).unwrap();
    let last = (proof.len().div_ceil(PROOF_CHUNK_BYTES) - 1) as u32;
    refused(chain.submit(Action::Chunk(chunk(last))), "out of order");

    // While it is pending, what it will write is reserved.
    let (rival, _) = chain.transfer(&alice, &[0], 0..3, &[(70, &alice)]);
    refused(
        chain.submit(Action::begin(rival.clone())),
        "already spent or reserved",
    );
    let mut replayed = request.clone();
    replayed.statement.canonical_parent = chain.root();
    refused(
        chain.submit(Action::begin(replayed.clone())),
        "already begun",
    );

    // Commit applies it once; afterwards neither it nor its operation identifier returns.
    refused(chain.submit(Action::Abort(fresh_id())), "not pending");
    chain.submit(Action::Commit(operation_id)).unwrap();
    assert_eq!(bob.read(&chain, 3).value(), 70);
    refused(chain.submit(Action::Abort(operation_id)), "not pending");
    replayed.statement.canonical_parent = chain.root();
    refused(
        chain.submit(Action::begin(replayed.clone())),
        "already begun",
    );
}

/// What the verifier itself says of a proof that must be refused, outside any ledger.
fn unproved(statement: &TransitionStatement, basis: Basis<'_>, proof: &[u8]) {
    refused(proof::verify(statement, basis, proof), "does not verify")
}

#[test]
fn a_proof_that_does_not_verify_ends_its_transition_and_spends_the_approval() {
    let (alice, bob) = (Party::new(), Party::new());
    let mut chain = Chain::new();
    chain.issue(100, &[(100, &alice)]).unwrap();
    let before = chain.holdings();
    let window = Window {
        start: 0,
        commitments: chain.list(0..1).iter().map(|n| n.note.commitment).collect(),
    };

    // One changed bit in an honest proof.
    let (request, proof) = chain.transfer(&alice, &[0], 0..1, &[(100, &bob)]);
    let mut damaged = proof.clone();
    damaged[proof.len() / 2] ^= 1;
    let altered =
        TransitionRequest::new(request.statement.clone(), request.basis.clone(), &damaged);
    chain.begin_and_upload(&altered, &damaged).unwrap();
    unproved(&altered.statement, Basis::Transfer(&window), &damaged);
    chain.commit_refused(altered.statement.operation_id, &before);

    // A transfer that creates more than it spends. The prover refuses it. What its
    // algorithm computes without that refusal is a whole proof of the right length, which
    // uploads like any other and ends at commit with nothing listed.
    let (honest, honest_proof) = chain.transfer(&alice, &[0], 0..1, &[(100, &bob)]);
    let (held, listed, payee) = (alice.read(&chain, 0), chain.list(0..1), bob.payee());
    let spent = [SpentNote {
        opening: &held,
        spending_key: &alice.key,
        position: 0,
    }];
    let more = [(101, &payee)];
    refused(
        prove_transfer(&policy(), chain.root(), &listed, &spent, &more, &mut OsRng).map(drop),
        "does not satisfy the relation",
    );
    let (inflated, forged) =
        prove_transfer_unchecked(&policy(), chain.root(), &listed, &spent, &more, &mut OsRng)
            .unwrap();
    assert_eq!(forged.len() as u64, honest.proof_len);
    chain.begin_and_upload(&inflated, &forged).unwrap();
    unproved(&inflated.statement, Basis::Transfer(&window), &forged);
    chain.commit_refused(inflated.statement.operation_id, &before);

    // A proof that does verify, of another statement, is no better: the honest proof of
    // 100 into 100, uploaded for 100 into 101.
    proof::verify(&honest.statement, Basis::Transfer(&window), &honest_proof)
        .expect("the borrowed proof is a valid proof of its own statement");
    let (inflated, _) =
        prove_transfer_unchecked(&policy(), chain.root(), &listed, &spent, &more, &mut OsRng)
            .unwrap();
    let borrowed = TransitionRequest::new(
        inflated.statement.clone(),
        inflated.basis.clone(),
        &honest_proof,
    );
    chain.begin_and_upload(&borrowed, &honest_proof).unwrap();
    unproved(&borrowed.statement, Basis::Transfer(&window), &honest_proof);
    chain.commit_refused(borrowed.statement.operation_id, &before);

    // An issuance of more than its terms fares the same.
    let terms = IssuanceTerms {
        asset_id: GOLD,
        amount: 50,
    };
    let greedy = [(51, &payee)];
    refused(
        prove_issue(&policy(), chain.root(), terms, &greedy, &mut OsRng).map(drop),
        "does not satisfy the relation",
    );
    let (greedy, forged) =
        prove_issue_unchecked(&policy(), chain.root(), terms, &greedy, &mut OsRng).unwrap();
    chain.begin_and_upload(&greedy, &forged).unwrap();
    unproved(&greedy.statement, Basis::Issue(&terms), &forged);
    chain.commit_refused(greedy.statement.operation_id, &before);

    // Nor does a valid proof of the very statement commit it, if it is not the proof that
    // was announced: the begin fixes the bytes, and a prover makes other bytes each time.
    let exact = [(50, &payee)];
    let draft = proof::draft_issue(
        &policy(),
        chain.root(),
        fresh_id(),
        &terms,
        &exact,
        &mut OsRng,
    )
    .unwrap();
    let openings: Vec<_> = draft.outputs.iter().collect();
    let prove = || proof::prove(&draft.statement, Basis::Issue(&terms), &[], &openings).unwrap();
    let (announced, uploaded) = (prove(), prove());
    assert_ne!(announced, uploaded);
    proof::verify(&draft.statement, Basis::Issue(&terms), &uploaded)
        .expect("the uploaded proof is a valid proof of the statement");
    let request = TransitionRequest::new(
        draft.statement.clone(),
        BasisRequest::Issue { terms },
        &announced,
    );
    chain.begin_and_upload(&request, &uploaded).unwrap();
    chain.commit_refused(request.statement.operation_id, &before);

    // Nor a proof of another length. A begin takes the announced length as it is, because
    // no validator sizes a circuit before a commit. The verifier finds there that the
    // relation needs a different length.
    let (request, proof) = chain.transfer(&alice, &[0], 0..1, &[(100, &bob)]);
    let mut longer = proof.clone();
    longer.push(0);
    let padded = TransitionRequest::new(request.statement.clone(), request.basis.clone(), &longer);
    assert_eq!(padded.proof_len, request.proof_len + 1);
    chain.begin_and_upload(&padded, &longer).unwrap();
    refused(
        proof::verify(&padded.statement, Basis::Transfer(&window), &longer),
        "needs exactly",
    );
    chain.commit_refused(padded.statement.operation_id, &before);

    // After all that, the honest transfer still goes through, restated against the state
    // as it is now.
    refused(
        chain.submit(Action::begin(honest.clone())),
        "another parent",
    );
    let (request, proof) = chain.transfer(&alice, &[0], 0..1, &[(100, &bob)]);
    chain.run(&request, &proof).unwrap();
    assert_eq!(bob.read(&chain, 1).value(), 100);
}

#[test]
fn only_a_pqc_on_deployment_holds_these_notes() {
    let alice = Party::new();
    let on = Chain::new();
    let (request, _) = on.issuance(5, &[(5, &alice)]);
    for mode in [None, Some(PqcMode::Off)] {
        let deployment = mode.map(|mode| DeploymentCryptoPolicy { mode, ..policy() });
        let keys = match &deployment {
            Some(policy) => public_development_keys_for_policy(policy).unwrap(),
            None => defmi::governance::public_development_keys().unwrap(),
        };
        let nodes = keys
            .iter()
            .map(|(node, signer)| (node.clone(), signer.verifying_key()))
            .collect();
        let authorizer = match &deployment {
            Some(policy) => {
                QuorumAuthorizer::new_for_deployment(nodes, 3, 1, "other", policy.clone())
            }
            None => QuorumAuthorizer::new(nodes, 3, 1, "other"),
        }
        .unwrap();
        let mut chain = Chain {
            state: State {
                deployment_crypto_policy: deployment,
                ..State::default()
            },
            authorizer,
            signers: std::sync::Arc::new(keys.into_iter().take(3).collect()),
        };
        let mut moved = request.clone();
        moved.statement.canonical_parent = chain.root();
        assert!(chain.submit(Action::begin(moved.clone())).is_err());
        assert!(chain.ledger().is_empty());
    }
    assert_eq!(
        hex::encode(State::default().root()),
        "521319db58f6bfced1198c186828bda021dcf35141f804d19a0b792ed4028f60",
        "an unused ledger leaves the established empty root alone"
    );
}

#[test]
fn the_ledger_stops_at_its_capacity_and_fits_one_stored_document() {
    let alice = Party::new();
    let mut chain = Chain::new();

    // No more than four transitions wait at once.
    let waiting: Vec<_> = (0..MAX_PENDING_TRANSITIONS + 1)
        .map(|_| {
            let (mut request, _) = chain.issuance(1, &[(1, &alice)]);
            request.statement.canonical_parent = [0xee; 32];
            request
        })
        .collect();
    for (index, request) in waiting.iter().enumerate() {
        let mut request = request.clone();
        request.statement.canonical_parent = chain.root();
        let result = chain.submit(Action::begin(request.clone()));
        if index < MAX_PENDING_TRANSITIONS {
            result.unwrap();
        } else {
            refused(result, "at capacity");
        }
    }
    // It is their number that stops the fifth: even five would fit in MAX_PENDING_PROOF_BYTES.
    let waiting_bytes: u64 = waiting[..MAX_PENDING_TRANSITIONS]
        .iter()
        .map(|request| request.proof_len)
        .sum();
    assert!(
        waiting_bytes + waiting[MAX_PENDING_TRANSITIONS].proof_len
            <= MAX_PENDING_PROOF_BYTES as u64
    );

    // An issuance reserves its amount of the published supply when it begins.
    let mut minted = Chain::new();
    let most = u64::MAX - 5;
    minted.issue(most, &[(most, &alice)]).unwrap();
    let (five, proof) = minted.issuance(5, &[(5, &alice)]);
    minted.submit(Action::begin(five.clone())).unwrap();
    let (one, _) = minted.issuance(1, &[(1, &alice)]);
    refused(minted.submit(Action::begin(one)), "supply would overflow");
    minted.upload(five.statement.operation_id, &proof).unwrap();
    minted
        .submit(Action::Commit(five.statement.operation_id))
        .unwrap();
    assert_eq!(minted.ledger().issued(&GOLD), u64::MAX);
    let (one, _) = minted.issuance(1, &[(1, &alice)]);
    refused(minted.submit(Action::begin(one)), "supply would overflow");

    // Fill a ledger to its last note directly, in the shape that takes the most room: one
    // transition and one spent note per note.
    let owner = alice.payee();
    let mut full = Chain::new();
    let ledger = &mut full.state.research_pqc_notes;
    for position in 0..MAX_NOTES as u64 {
        let operation_id = fresh_id();
        let opening = NoteOpening::generate(GOLD, 1, owner.owner, &mut OsRng).unwrap();
        let context = delivery_context(&policy(), &operation_id, 0).unwrap();
        let note = opening
            .seal(&policy(), &owner.delivery_key, &context)
            .unwrap();
        ledger.notes.push(note.into());
        ledger.receipts.insert(
            operation_id,
            NoteReceipt {
                statement_digest: fresh_id(),
                proof_sha512: fresh_id(),
                first_output: position,
                outputs: 1,
                committed_height: 0,
                committed_tx_id: [0u8; 32],
                committed_before_root: [0u8; 32],
            },
        );
        ledger.nullifiers.insert(fresh_id());
    }
    ledger.supply.insert(hex::encode(GOLD), MAX_NOTES as u64);
    let started = Instant::now();
    full.state.validate().unwrap();
    let validate_ms = started.elapsed().as_millis();
    let started = Instant::now();
    let root = full.root();
    let first_root_ms = started.elapsed().as_millis();
    let started = Instant::now();
    assert_eq!(full.root(), root);
    let root_ms = started.elapsed().as_millis();
    let encoded = full.state.encode().unwrap();
    assert!(State::decode(&encoded).unwrap().root() == root);
    println!(
        "full ledger: {MAX_NOTES} notes, {} bytes encoded ({} per note), validate {validate_ms} ms, \
         first root {first_root_ms} ms, later roots {root_ms} ms",
        encoded.len(),
        encoded.len() / MAX_NOTES
    );
    // Pending proofs are stored as base64, a third larger than their bytes, next to their
    // statements. The rest of the state, which this ledger does not bound, keeps 8 MiB.
    let pending = MAX_PENDING_PROOF_BYTES * 4 / 3 + MAX_PENDING_TRANSITIONS * (1 << 20);
    let limit = avalanche_rpcchainvm_qomm::DEFAULT_MAX_MESSAGE_BYTES
        .min(crate::state_sync::MAX_SNAPSHOT_BYTES);
    assert!(
        encoded.len() + pending + (8 << 20) < limit,
        "a full ledger must fit one stored document: {} + {pending}",
        encoded.len()
    );

    let (request, _) = full.issuance(1, &[(1, &alice)]);
    refused(full.submit(Action::begin(request.clone())), "at capacity");

    // Quorum-authorized epoch rollover archives epoch 0 into compact commitments and
    // immediately unlocks 4,096 fresh active slots (eliminating any lifetime cap!).
    full.submit(Action::rollover_epoch(0)).unwrap();
    assert_eq!(full.ledger().epoch(), 1);
    assert_eq!(full.ledger().active_note_count(), 0);
    assert_eq!(full.ledger().archived_note_count(), MAX_NOTES as u64);
    assert_eq!(full.ledger().note_count(), MAX_NOTES as u64);

    // Note #4097 now issues and commits cleanly into epoch 1
    let (next_req, next_proof) = full.issuance(1, &[(1, &alice)]);
    let op = next_req.statement.operation_id;
    full.submit(Action::begin(next_req)).unwrap();
    for idx in 0..next_proof.len().div_ceil(PROOF_CHUNK_BYTES) {
        full.submit(Action::Chunk(
            ProofChunk::from_proof(op, &next_proof, idx as u32).unwrap(),
        ))
        .unwrap();
    }
    full.submit(Action::Commit(op)).unwrap();
    assert_eq!(full.ledger().note_count(), (MAX_NOTES as u64) + 1);
    assert_eq!(full.ledger().active_note_count(), 1);
    // Cross-epoch commitment window seamlessly spans archived epoch 0 + active epoch 1
    assert_eq!(
        full.ledger()
            .commitments((MAX_NOTES as u64) - 2, 3)
            .unwrap()
            .len(),
        3
    );
    // Premature rollover of a non-full epoch (only 1 active note) must fail closed
    refused(
        full.submit(Action::rollover_epoch(1)),
        "requires a full active epoch",
    );
}

#[test]
fn one_proof_has_a_size_limit() {
    let alice = Party::new();
    let mut chain = Chain::new();
    // The proof of an issuance grows with its notes. Both requests announce the length their
    // statement calls for, so what refuses the larger one is the limit.
    let outputs = largest_issuance(&chain, &alice);
    let fits = announced(&chain, &alice, outputs);
    let too_large = announced(&chain, &alice, outputs + 1);
    assert!(fits.proof_len <= MAX_PROOF_BYTES as u64);
    let over = too_large.proof_len;
    assert!(over > MAX_PROOF_BYTES as u64);
    println!(
        "an issuance of {outputs} notes has a proof of {} bytes; of {} notes, {over} bytes",
        fits.proof_len,
        outputs + 1
    );
    refused(
        chain.submit(Action::begin(too_large)),
        &format!("at most {MAX_PROOF_BYTES} bytes, not {over}"),
    );
    chain.submit(Action::begin(fits)).unwrap();
}

#[test]
fn the_proofs_in_waiting_have_a_size_limit_together() {
    let alice = Party::new();
    let mut chain = Chain::new();
    let outputs = largest_issuance(&chain, &alice);
    let each = announced(&chain, &alice, outputs).proof_len as usize;
    assert!(2 * each <= MAX_PENDING_PROOF_BYTES && 3 * each > MAX_PENDING_PROOF_BYTES);
    for _ in 0..2 {
        let request = announced(&chain, &alice, outputs);
        chain.submit(Action::begin(request)).unwrap();
    }
    // A third is refused for the bytes: with it three would wait, which is fewer than may,
    // and the notes the three would create are a small part of what the list may hold.
    let third = announced(&chain, &alice, outputs);
    assert!(chain.ledger().pending.len() + 1 < MAX_PENDING_TRANSITIONS);
    assert!(chain.ledger().note_count() as usize + 3 * outputs < MAX_NOTES / 2);
    refused(chain.submit(Action::begin(third)), "at capacity");
}

#[test]
fn the_root_covers_a_waiting_transition_and_each_chunk_of_its_proof() {
    let alice = Party::new();
    let chain = Chain::new();
    let (request, proof) = chain.issuance(100, &[(70, &alice), (30, &alice)]);
    let operation_id = request.statement.operation_id;
    assert!(proof.len() > PROOF_CHUNK_BYTES && proof.len() <= MAX_PROOF_BYTES);
    let mut damaged = proof.clone();
    *damaged.last_mut().unwrap() ^= 1;
    let chunk =
        |bytes: &[u8], index: u32| ProofChunk::from_proof(operation_id, bytes, index).unwrap();

    // The same statement announced with two proofs that differ in their last bit: the
    // requests differ in the digest of the proof alone, and the roots differ.
    let other = TransitionRequest::new(request.statement.clone(), request.basis.clone(), &damaged);
    let (mut a, mut b) = (chain.clone(), chain.clone());
    a.submit(Action::begin(request.clone())).unwrap();
    b.submit(Action::begin(other)).unwrap();
    assert_ne!(a.root(), b.root());

    // The same request and the same first chunk give the same root. A second chunk is
    // admitted whatever it holds, because the proof is compared with the announced digest
    // only when it is complete. The root tells the two second chunks apart all the same.
    let mut b = chain.clone();
    b.submit(Action::begin(request.clone())).unwrap();
    assert_eq!(a.root(), b.root());
    let last_chunk = (proof.len().div_ceil(PROOF_CHUNK_BYTES) - 1) as u32;
    for index in 0..last_chunk {
        for validator in [&mut a, &mut b] {
            validator
                .submit(Action::Chunk(chunk(&proof, index)))
                .unwrap();
        }
        assert_eq!(a.root(), b.root());
    }
    a.submit(Action::Chunk(chunk(&proof, last_chunk))).unwrap();
    b.submit(Action::Chunk(chunk(&damaged, last_chunk)))
        .unwrap();
    assert_ne!(a.root(), b.root());
    // Both commits are accepted. The validator that holds the announced bytes lists the
    // notes; the other one's transition ends with nothing.
    a.submit(Action::Commit(operation_id)).unwrap();
    b.commit_refused(operation_id, &chain.holdings());
    assert_eq!(a.ledger().note_count(), 2);
    assert!(a.ledger().receipt(&operation_id).is_some());
}

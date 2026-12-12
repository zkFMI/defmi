//! Every test drives the ledger through `State::apply`: the transaction decoder, the PQC-on
//! allowlist, the quorum approval and the whole-state validation are the deployed ones.

use std::collections::BTreeMap;
use std::time::Instant;

use defmi::facility::QuorumAuthorizer;
use defmi::governance::{public_development_keys_for_policy, GovernanceSigner};
use defmi::pqc_notes::proof::{
    self, draft_issue, draft_transfer, Basis, Draft, IssuanceTerms, Recipient, SpentNote, Window,
};
use defmi::pqc_notes::{
    delivery_context, Digest512, NoteOpening, PqcNote, SpendingKey, TransitionStatement,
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
        let reply = chain
            .ledger()
            .query(
                "defmivm.listResearchPqcNotes",
                &json!({"start": position, "count": 1}),
            )
            .unwrap();
        let entry = &reply["notes"][0];
        let note: PqcNote = field(entry, "note").unwrap();
        let operation_id: Digest512 = field(entry, "operationId").unwrap();
        let output: u32 = field(entry, "output").unwrap();
        let context = delivery_context(&policy(), &operation_id, output).unwrap();
        note.open(&policy(), &self.delivery, &self.key, &context)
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

    /// Begin, every chunk, commit.
    fn run(&mut self, request: &TransitionRequest, proof: &[u8]) -> Result<(), String> {
        let operation_id = request.statement.operation_id;
        self.submit(Action::begin(request.clone()))?;
        self.upload(operation_id, proof)?;
        self.submit(Action::Commit(operation_id))
    }

    fn issue(&mut self, amount: u64, to: &[(u64, &Party)]) -> Result<(), String> {
        let (request, proof) = self.issuance(amount, to);
        self.run(&request, &proof)
    }

    fn issuance(&self, amount: u64, to: &[(u64, &Party)]) -> (TransitionRequest, Vec<u8>) {
        let terms = IssuanceTerms {
            asset_id: GOLD,
            amount,
        };
        let payees: Vec<_> = to
            .iter()
            .map(|(value, party)| (*value, party.payee()))
            .collect();
        let payees: Vec<_> = payees
            .iter()
            .map(|(value, payee)| (*value, payee))
            .collect();
        let draft = draft_issue(
            &policy(),
            self.root(),
            fresh_id(),
            &terms,
            &payees,
            &mut OsRng,
        )
        .unwrap();
        let outputs: Vec<_> = draft.outputs.iter().collect();
        let proof = proof::prove(&draft.statement, Basis::Issue(&terms), &[], &outputs).unwrap();
        (
            TransitionRequest::new(draft.statement, BasisRequest::Issue { terms }, &proof),
            proof,
        )
    }

    /// A transfer of the notes at `positions`, all owned by `from`, hidden among the notes
    /// at `window`.
    fn transfer(
        &self,
        from: &Party,
        positions: &[u64],
        window: std::ops::Range<u64>,
        to: &[(u64, &Party)],
    ) -> (TransitionRequest, Vec<u8>, Draft) {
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
        let count = (window.end - window.start) as usize;
        let listed = Window {
            start: window.start,
            commitments: self
                .ledger()
                .notes(window.start, count)
                .unwrap()
                .iter()
                .map(|note| note.commitment)
                .collect(),
        };
        let payees: Vec<_> = to
            .iter()
            .map(|(value, party)| (*value, party.payee()))
            .collect();
        let payees: Vec<_> = payees
            .iter()
            .map(|(value, payee)| (*value, payee))
            .collect();
        let draft = draft_transfer(
            &policy(),
            self.root(),
            fresh_id(),
            &listed,
            &inputs,
            &payees,
            &mut OsRng,
        )
        .unwrap();
        let outputs: Vec<_> = draft.outputs.iter().collect();
        let basis = BasisRequest::Transfer {
            window_start: window.start,
            window_notes: count as u32,
        };
        let proof = proof::prove(
            &draft.statement,
            Basis::Transfer(&listed),
            &inputs,
            &outputs,
        )
        .unwrap_or_else(|_| vec![0x5a; self.proof_len(&draft, &listed)]);
        (
            TransitionRequest::new(draft.statement.clone(), basis, &proof),
            proof,
            draft,
        )
    }

    fn proof_len(&self, draft: &Draft, listed: &Window) -> usize {
        proof::proof_len(&draft.statement, Basis::Transfer(listed)).unwrap()
    }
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
    let (request, proof, _) = chain.transfer(&alice, &[0, 1], 0..3, &[(64, &carol), (36, &alice)]);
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
    let (request, proof, _) = chain.transfer(&carol, &[3], 2..5, &[(64, &bob)]);
    chain.run(&request, &proof).unwrap();
    assert_eq!(bob.read(&chain, 5).value(), 64);
    assert_eq!(bob.read(&chain, 2).value(), 9);

    // What was spent cannot be spent again, by a proof that is otherwise perfectly valid.
    let (again, proof, _) = chain.transfer(&carol, &[3], 2..5, &[(64, &carol)]);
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

    // The final state survives its own encoding, and its root covers every part.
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
    let (request, proof, draft) = chain.transfer(&alice, &[0], 0..3, &[(70, &bob)]);
    let operation_id = request.statement.operation_id;

    // Begin: the statement, its window and its proof length must be the ledger's own.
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
    refused(begin(&|r| r.proof_len += 1), "must have");
    refused(begin(&|r| r.proof_len -= 1), "must have");
    for (start, notes) in [(1, 2), (0, 2), (0, 4), (3, 1), (0, 0), (u64::MAX, 3)] {
        let result = begin(&|r| {
            r.basis = BasisRequest::Transfer {
                window_start: start,
                window_notes: notes,
            }
        });
        assert!(result.is_err(), "window {start}+{notes} was accepted");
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
    let other_root = {
        let mut elsewhere = base.clone();
        elsewhere.issue(1, &[(1, &bob)]).unwrap();
        elsewhere.encode(&Action::begin(TransitionRequest {
            statement: TransitionStatement {
                canonical_parent: elsewhere.root(),
                ..request.statement.clone()
            },
            ..request.clone()
        }))
    };
    let mut target = base.clone();
    assert!(target
        .state
        .apply(&other_root, &target.authorizer, TIME)
        .is_err());
    let unsigned = {
        let mut approval = base
            .authorizer
            .approve(
                Action::begin(request.clone()).approval_statement().unwrap(),
                base.root(),
                &base.signers,
            )
            .unwrap();
        approval.approvals.truncate(2);
        Action::begin(request.clone())
            .encode(&approval, base.root())
            .unwrap()
    };
    assert!(target
        .state
        .apply(&unsigned, &target.authorizer, TIME)
        .unwrap_err()
        .contains("approval is invalid"));
    assert!(target.state == base.state);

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
    let (rival, _, _) = chain.transfer(&alice, &[0], 0..3, &[(70, &alice)]);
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
    drop(draft);
}

#[test]
fn a_proof_that_does_not_verify_changes_nothing_and_can_be_abandoned() {
    let (alice, bob) = (Party::new(), Party::new());
    let mut chain = Chain::new();
    chain.issue(100, &[(100, &alice)]).unwrap();
    let before = chain.holdings();

    // One changed bit in an honest proof.
    let (request, proof, _) = chain.transfer(&alice, &[0], 0..1, &[(100, &bob)]);
    let mut damaged = proof.clone();
    damaged[proof.len() / 2] ^= 1;
    let altered = TransitionRequest::new(request.statement.clone(), request.basis, &damaged);
    let operation_id = altered.statement.operation_id;
    let begin = Action::begin(altered.clone());
    let approved_at = chain.root();
    let approval = chain
        .authorizer
        .approve(
            begin.approval_statement().unwrap(),
            approved_at,
            &chain.signers,
        )
        .unwrap();
    let mut reordered = approval.clone();
    reordered.approvals.reverse();
    let reordered = begin.encode(&reordered, approved_at).unwrap();
    let mut twin = chain.clone();
    twin.state
        .apply(&reordered, &twin.authorizer, TIME)
        .expect("the order of the signatures is free, so one approval has many encodings");
    chain
        .state
        .apply(
            &begin.encode(&approval, approved_at).unwrap(),
            &chain.authorizer,
            TIME,
        )
        .unwrap();
    chain.upload(operation_id, &damaged).unwrap();
    refused(
        chain.submit(Action::Commit(operation_id)),
        "does not verify",
    );
    chain.submit(Action::Abort(operation_id)).unwrap();
    assert!(chain.holdings() == before);
    // The ledger holds what it held, but this is not the state the begin was approved at,
    // so the same approval in another encoding admits nothing.
    assert_ne!(chain.root(), approved_at);
    assert!(chain
        .state
        .apply(&reordered, &chain.authorizer, TIME)
        .is_err());

    // A transfer that creates more than it spends: no proof exists, so the best a cheat
    // can upload is a proof of something else of the same size.
    let (honest, honest_proof, _) = chain.transfer(&alice, &[0], 0..1, &[(100, &bob)]);
    let (inflated, filler, _) = chain.transfer(&alice, &[0], 0..1, &[(101, &bob)]);
    assert_eq!(
        filler,
        vec![0x5a; honest_proof.len()],
        "nothing proves an inflation"
    );
    let borrowed =
        TransitionRequest::new(inflated.statement.clone(), inflated.basis, &honest_proof);
    let operation_id = borrowed.statement.operation_id;
    chain.run(&borrowed, &honest_proof).unwrap_err();
    refused(
        chain.submit(Action::Commit(operation_id)),
        "does not verify",
    );
    chain.submit(Action::Abort(operation_id)).unwrap();
    assert!(chain.holdings() == before);

    // An issuance of more than its terms fares the same.
    let (issue, issue_proof) = chain.issuance(50, &[(50, &bob)]);
    let BasisRequest::Issue { terms } = issue.basis else {
        unreachable!()
    };
    let payee = bob.payee();
    let greedy = draft_issue(
        &policy(),
        chain.root(),
        fresh_id(),
        &terms,
        &[(51, &payee)],
        &mut OsRng,
    )
    .unwrap();
    let greedy = TransitionRequest::new(greedy.statement, issue.basis, &issue_proof);
    let operation_id = greedy.statement.operation_id;
    chain.run(&greedy, &issue_proof).unwrap_err();
    refused(
        chain.submit(Action::Commit(operation_id)),
        "does not verify",
    );
    chain.submit(Action::Abort(operation_id)).unwrap();
    assert!(chain.holdings() == before);

    // After all that, the honest transfer still goes through, restated against the state
    // as it is now.
    refused(
        chain.submit(Action::begin(honest.clone())),
        "another parent",
    );
    let (request, proof, _) = chain.transfer(&alice, &[0], 0..1, &[(100, &bob)]);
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
}

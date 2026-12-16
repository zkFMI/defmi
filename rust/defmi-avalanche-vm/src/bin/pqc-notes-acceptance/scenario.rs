//! What is issued, moved and refused, in order.

use defmi::pqc_notes::proof::{self, Basis, IssuanceTerms, Window};
use defmi::pqc_notes::{Digest512, NoteOpening};
use defmi_avalanche_vm::{
    research_pqc_notes::{
        prove_issue, prove_transfer, prove_transfer_unchecked, Action, BasisRequest,
        TransitionRequest, MAX_PROOF_BYTES,
    },
    transaction::TransactionEnvelope,
};
use rand_core::{OsRng, RngCore};
use serde_json::{json, Value};
use zkfmi_crypto::suite::ML_DSA_65_SIG_BYTES;

use crate::{
    harness::{timed, Evidence, Harness, Party, GOLD},
    Config,
};

pub fn run(config: &Config) -> (Evidence, Result<(), String>) {
    let (mut evidence, outcome) = match Harness::connect(config) {
        Ok(mut harness) => {
            let outcome = scenario(&mut harness);
            (harness.evidence, outcome)
        }
        Err(error) => (Evidence::default(), Err(error)),
    };
    evidence.outcome = match &outcome {
        Ok(()) => "passed".to_string(),
        Err(error) => format!("failed: {error}"),
    };
    (evidence, outcome)
}

/// Under a PQC-on policy a governance signature is an Ed25519 signature followed by an
/// ML-DSA-65 signature.
const ED25519_SIGNATURE_BYTES: usize = 64;

fn scenario(h: &mut Harness) -> Result<(), String> {
    let policy = h.policy.clone();
    let alice = Party::new("Alice", &policy)?;
    let bob = Party::new("Bob", &policy)?;
    let carol = Party::new("Carol", &policy)?;
    let parties = [&alice, &bob, &carol];
    let terms = |amount| IssuanceTerms {
        asset_id: GOLD,
        amount,
    };
    let nullifier = |party: &Party, opening: &NoteOpening| opening.nullifier(&policy, &party.key);

    // Issue 100 to Alice as 70 and 30, then 9 to Bob.
    let outputs = [(70, &alice.payee), (30, &alice.payee)];
    let issued = timed(|| prove_issue(&policy, h.root(), terms(100), &outputs, &mut OsRng))?;
    h.transition("issue 100 to Alice as 70 and 30", &issued)?;
    let outputs = [(9, &bob.payee)];
    let issued = timed(|| prove_issue(&policy, h.root(), terms(9), &outputs, &mut OsRng))?;
    h.transition("issue 9 to Bob", &issued)?;

    // Each recipient reads their notes from a validator.
    let alice_70 = h.open(&alice, 0, 1, 70)?;
    let alice_30 = h.open(&alice, 1, 2, 30)?;
    let bob_9 = h.open(&bob, 2, 3, 9)?;
    let unspent = [
        nullifier(&alice, &alice_70)?,
        nullifier(&alice, &alice_30)?,
        nullifier(&bob, &bob_9)?,
    ];
    h.read_back("the two issuances", &unspent)?;

    // Alice pays Carol 64 out of both her notes, hidden among all three. One validator is
    // stopped while the proof is being uploaded and has to catch up.
    let window = h.list(3, 0, 3)?;
    let spent = [alice.spends(&alice_70, 0), alice.spends(&alice_30, 1)];
    let outputs = [(64, &carol.payee), (36, &alice.payee)];
    let paid = timed(|| prove_transfer(&policy, h.root(), &window, &spent, &outputs, &mut OsRng))?;
    let begin = h.encode(&Action::begin(paid.request.clone()))?;
    h.transition_from("Alice pays Carol 64 out of 100", &paid, &begin, Some(3))?;
    let carol_64 = h.open(&carol, 3, 4, 64)?;
    let alice_36 = h.open(&alice, 4, 0, 36)?;
    let unspent = [
        nullifier(&bob, &bob_9)?,
        nullifier(&carol, &carol_64)?,
        nullifier(&alice, &alice_36)?,
    ];
    h.read_back("Alice's payment to Carol", &unspent)?;

    // Carol pays Bob all 64, hidden among notes 2 to 4.
    let carol_window = h.list(1, 2, 3)?;
    let spent_by_carol = [carol.spends(&carol_64, 3)];
    let to_bob = [(64, &bob.payee)];
    let paid = timed(|| {
        prove_transfer(
            &policy,
            h.root(),
            &carol_window,
            &spent_by_carol,
            &to_bob,
            &mut OsRng,
        )
    })?;
    h.transition("Carol pays Bob 64", &paid)?;
    let bob_64 = h.open(&bob, 5, 2, 64)?;
    let unspent = [
        nullifier(&bob, &bob_9)?,
        nullifier(&alice, &alice_36)?,
        nullifier(&bob, &bob_64)?,
    ];
    h.read_back("Carol's payment to Bob", &unspent)?;

    // Four transitions that are begun and must leave nothing behind.
    let (summary_before, contents_before) = (summary(h)?, h.ledger_contents()?);
    //  - Bob's honest payment of his 64 to Alice, with one bit of the proof changed.
    let bob_window = h.list(0, 3, 3)?;
    let spent_by_bob = [bob.spends(&bob_64, 5)];
    let to_alice = [(64, &alice.payee)];
    let (honest, honest_proof) = prove_transfer(
        &policy,
        h.root(),
        &bob_window,
        &spent_by_bob,
        &to_alice,
        &mut OsRng,
    )?;
    let mut damaged_proof = honest_proof.clone();
    damaged_proof[honest_proof.len() / 2] ^= 1;
    let damaged = TransitionRequest::new(
        honest.statement.clone(),
        honest.basis.clone(),
        &damaged_proof,
    );
    let refused_begin = h.begin_and_upload("a damaged proof", &damaged, &damaged_proof)?;
    //  - Alice's 36 turned into 37 for Bob. The prover refuses that statement. The proof
    //    its algorithm computes when the refusal is skipped is uploaded in full.
    let alice_window = h.list(2, 2, 3)?;
    let spent_by_alice = [alice.spends(&alice_36, 4)];
    let more = [(37, &bob.payee)];
    let unprovable = prove_transfer(
        &policy,
        h.root(),
        &alice_window,
        &spent_by_alice,
        &more,
        &mut OsRng,
    )
    .err()
    .ok_or("a transfer of 36 into 37 was proved")?;
    if !unprovable.contains("the witness does not satisfy the relation") {
        return Err(format!("36 into 37 was not proved, but for {unprovable:?}"));
    }
    let (inflated, forged) = prove_transfer_unchecked(
        &policy,
        h.root(),
        &alice_window,
        &spent_by_alice,
        &more,
        &mut OsRng,
    )?;
    h.begin_and_upload("36 turned into 37", &inflated, &forged)?;
    //  - While the first of them is pending, Bob's note is held for it: a second, honest
    //    payment of the same note cannot even begin.
    let (rival, _) = prove_transfer(
        &policy,
        h.root(),
        &bob_window,
        &spent_by_bob,
        &to_alice,
        &mut OsRng,
    )?;
    if h.ledger().is_spent(&nullifier(&bob, &bob_64)?) {
        return Err("Bob's note is already spent".into());
    }
    let held = "PQC nullifier is already spent or reserved";
    let gates = vec![h.gate(
        "begin spending a note that a pending transition holds",
        held,
        h.encode(&Action::begin(rival))?,
    )?];
    h.reject(gates)?;
    //  - Both are committed. A commit whose proof has arrived in full is an accepted
    //    transaction whatever the proof says: every validator checks the proof, and where
    //    it does not verify the transition ends with nothing listed. The approval is used
    //    up with it, so no validator can be made to check the same proof again.
    let refused_commit =
        h.commit_refused("a damaged proof", &damaged, &bob_window, &damaged_proof)?;
    h.commit_refused("36 turned into 37", &inflated, &alice_window, &forged)?;
    //  - Bob's honest payment again, with one byte added to its proof and that length
    //    announced. It can begin because the refused commit released his note, and
    //    because no validator sizes a circuit before a commit: the begin and the upload
    //    are accepted like any other. At the commit the verifier finds that the relation
    //    needs another length, and the transition ends like the two above.
    let (exact, mut padded_proof) = prove_transfer(
        &policy,
        h.root(),
        &bob_window,
        &spent_by_bob,
        &to_alice,
        &mut OsRng,
    )?;
    padded_proof.push(0);
    let padded = TransitionRequest::new(exact.statement, exact.basis, &padded_proof);
    h.begin_and_upload("one byte more than the proof", &padded, &padded_proof)?;
    h.commit_refused(
        "one byte more than the proof",
        &padded,
        &bob_window,
        &padded_proof,
    )?;
    //  - Bob's payment once more, begun and withdrawn after one chunk of its proof.
    let (withdrawn, withdrawn_proof) = prove_transfer(
        &policy,
        h.root(),
        &bob_window,
        &spent_by_bob,
        &to_alice,
        &mut OsRng,
    )?;
    h.begin_and_withdraw("a payment that is withdrawn", &withdrawn, &withdrawn_proof)?;
    // The ledger holds exactly what it held before the four were begun: every note,
    // nullifier, supply and receipt. Only its sequence moved on, which is why the
    // approvals given in between admit nothing any more.
    let (summary_after, contents_after) = (summary(h)?, h.ledger_contents()?);
    if contents_before != contents_after || summary_before == summary_after {
        return Err("four transitions that did not commit changed the ledger".into());
    }
    h.evidence.abandoned = Some(json!({
        "ledgerBefore": summary_before,
        "ledgerAfter": summary_after,
        "storedLedgerEqualExceptSequence": true,
    }));
    h.read_back("four transitions that did not commit", &unspent)?;

    // Refusals at one unchanged state.
    let (again, again_proof) = prove_transfer(
        &policy,
        h.root(),
        &carol_window,
        &spent_by_carol,
        &[(64, &carol.payee)],
        &mut OsRng,
    )?;
    let listed = Window {
        start: 2,
        commitments: carol_window.iter().map(|l| l.note.commitment).collect(),
    };
    proof::verify(&again.statement, Basis::Transfer(&listed), &again_proof).map_err(|error| {
        format!("the second spend must be valid but for the spent note: {error}")
    })?;
    // Bob's payment, which is accepted at the end, is proved by the same unchecked prover
    // as the 37 for 36: what the validators refused there is the statement.
    let next = timed(|| {
        prove_transfer_unchecked(
            &policy,
            h.root(),
            &bob_window,
            &spent_by_bob,
            &to_alice,
            &mut OsRng,
        )
    })?;
    let begin = |request: &TransitionRequest| h.encode(&Action::begin(request.clone()));
    let beyond = TransitionRequest {
        basis: BasisRequest::Transfer {
            window_start: h.ledger().note_count(),
            window_notes: 3,
        },
        ..next.request.clone()
    };
    let oversized = TransitionRequest {
        proof_len: MAX_PROOF_BYTES as u64 + 1,
        ..next.request.clone()
    };
    // The begin of Bob's payment as the quorum approves it now. The validators accept
    // exactly these bytes below; here they refuse them with one signature fewer, and
    // with one bit changed in either half of one signature.
    let approved = begin(&next.request)?;
    h.acceptable(&approved)?;
    let unapproved = "k-of-n DeFMI approval is invalid";
    let stale = "transaction was built against a stale state root";
    let gates = vec![
        h.gate(
            "begin spending a spent note, valid in everything else",
            held,
            begin(&again)?,
        )?,
        h.gate(
            "window beyond the list",
            "PQC membership window is not a run of the ledger's notes",
            begin(&beyond)?,
        )?,
        h.gate(
            "statement against an older state",
            "stated against another parent state",
            begin(&honest)?,
        )?,
        h.gate(
            "a proof announced as one byte over the limit for one proof",
            "PQC note proof may have at most",
            begin(&oversized)?,
        )?,
        h.gate(
            "approval by two of the three needed",
            unapproved,
            with_approvals(&approved, |approvals| {
                approvals.truncate(2);
                Ok(())
            })?,
        )?,
        h.gate(
            "approval with one Ed25519 signature damaged",
            unapproved,
            with_approvals(&approved, |approvals| flip_signature_bit(approvals, 0))?,
        )?,
        h.gate(
            "approval with one ML-DSA-65 signature damaged",
            unapproved,
            with_approvals(&approved, |approvals| {
                flip_signature_bit(approvals, ED25519_SIGNATURE_BYTES)
            })?,
        )?,
        h.gate(
            "the accepted begin of a refused transition under a new identifier",
            stale,
            with_approvals(&refused_begin, |approvals| {
                approvals.reverse();
                Ok(())
            })?,
        )?,
        h.gate(
            "the accepted commit of a refused proof under a new identifier",
            stale,
            with_approvals(&refused_commit, |approvals| {
                approvals.reverse();
                Ok(())
            })?,
        )?,
        h.gate(
            "abort of a transition that a refused commit ended",
            "PQC note transition is not pending",
            h.encode(&Action::Abort(damaged.statement.operation_id))?,
        )?,
        h.gate(
            "commit of nothing",
            "PQC note transition is not pending",
            h.encode(&Action::Commit(fresh_id()))?,
        )?,
        h.gate(
            "classical note settlement on a PQC-on network",
            "is not enabled under the fresh PQC-on transaction allowlist",
            TransactionEnvelope::new("defmivm.issueNoteSettlement", json!({}))?.encode()?,
        )?,
    ];
    h.reject(gates)?;
    h.replay(
        "the accepted begin of a refused transition, unchanged",
        &refused_begin,
    )?;
    h.replay(
        "the accepted commit of a refused proof, unchanged",
        &refused_commit,
    )?;

    // After all of that, Bob's payment of the note the damaged proof named goes through,
    // beginning with the very bytes whose damaged copies were refused.
    h.transition_from("Bob pays Alice 64", &next, &approved, None)?;

    // Every note is accounted for: who alone can open it, which are spent, and that the
    // unspent ones add up to the 109 that were issued.
    let owners = [
        (&alice, 70),
        (&alice, 30),
        (&bob, 9),
        (&carol, 64),
        (&alice, 36),
        (&bob, 64),
        (&alice, 64),
    ];
    h.account("Bob's payment to Alice", &parties, &owners)?;
    if h.ledger().issued(&GOLD) != 109 {
        return Err("the published supply is not what was issued".into());
    }
    Ok(())
}

fn summary(h: &Harness) -> Result<Value, String> {
    h.ledger()
        .query("defmivm.researchPqcNoteLedger", &json!({}))
}

/// The same transaction with the signatures of its approval changed.
fn with_approvals(
    transaction: &[u8],
    change: impl FnOnce(&mut Vec<Value>) -> Result<(), String>,
) -> Result<Vec<u8>, String> {
    let mut envelope = TransactionEnvelope::decode(transaction)?;
    let approvals = envelope
        .params
        .get_mut("approval")
        .and_then(|approval| approval.get_mut("approvals"))
        .and_then(Value::as_array_mut)
        .ok_or("the transaction carries no approval")?;
    change(approvals)?;
    TransactionEnvelope::new(&envelope.method, envelope.params)?.encode()
}

/// Changes one bit, in the byte at `byte`, of the first signature of an approval.
fn flip_signature_bit(approvals: &mut [Value], byte: usize) -> Result<(), String> {
    let signature = approvals
        .first_mut()
        .and_then(|approval| approval.get_mut("signature"))
        .ok_or("the approval carries no signature")?;
    let mut bytes = hex::decode(signature.as_str().ok_or("the signature is not text")?)
        .map_err(|error| error.to_string())?;
    if bytes.len() != ED25519_SIGNATURE_BYTES + ML_DSA_65_SIG_BYTES {
        return Err("the approval is not signed with Ed25519 and ML-DSA-65".into());
    }
    bytes[byte] ^= 1;
    *signature = json!(hex::encode(bytes));
    Ok(())
}

fn fresh_id() -> Digest512 {
    let mut bytes = [0u8; 64];
    OsRng.fill_bytes(&mut bytes);
    Digest512::from_bytes(bytes)
}

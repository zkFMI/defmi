//! What a holder of notes does with the ledger: read the notes a node lists, and state and
//! prove an issuance or a transfer as the request a begin transaction carries.

use defmi::pqc_notes::proof::{
    self, draft_issue, draft_transfer, Basis, Draft, IssuanceTerms, Recipient, SpentNote, Window,
};
use defmi::pqc_notes::{
    delivery_context, Digest512, NoteOpening, PqcNote, SpendingKey, TransitionStatement,
};
use rand_core::CryptoRngCore;
use serde::{Deserialize, Serialize};
use zkfmi_crypto::{mode::DeploymentCryptoPolicy, traits::KemDecapsulator};

use super::{BasisRequest, TransitionRequest};

/// A note as `defmivm.listResearchPqcNotes` lists it: where it is in the list and which
/// output of which operation created it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListedNote {
    pub position: u64,
    pub operation_id: Digest512,
    pub output: u32,
    pub note: PqcNote,
}

impl ListedNote {
    /// Opens the note with its recipient's keys. Fails for anyone else.
    pub fn open(
        &self,
        policy: &DeploymentCryptoPolicy,
        delivery_key: &dyn KemDecapsulator,
        spending_key: &SpendingKey,
    ) -> Result<NoteOpening, String> {
        let sealed_under = delivery_context(policy, &self.operation_id, self.output)?;
        self.note
            .open(policy, delivery_key, spending_key, &sealed_under)
    }
}

/// How a drafted statement is proved: by the prover that first checks its own witness, or
/// by the same prover without that check.
type Prover = fn(
    &TransitionStatement,
    Basis<'_>,
    &[SpentNote<'_>],
    &[&NoteOpening],
) -> Result<Vec<u8>, String>;

/// States an issuance of `terms` against the state root `parent` and proves it.
pub fn prove_issue(
    policy: &DeploymentCryptoPolicy,
    parent: [u8; 32],
    terms: IssuanceTerms,
    outputs: &[(u64, &Recipient)],
    rng: &mut impl CryptoRngCore,
) -> Result<(TransitionRequest, Vec<u8>), String> {
    issue(proof::prove, policy, parent, terms, outputs, rng)
}

/// As [`prove_issue`], without the prover's check of its own witness. See
/// [`prove_transfer_unchecked`].
pub fn prove_issue_unchecked(
    policy: &DeploymentCryptoPolicy,
    parent: [u8; 32],
    terms: IssuanceTerms,
    outputs: &[(u64, &Recipient)],
    rng: &mut impl CryptoRngCore,
) -> Result<(TransitionRequest, Vec<u8>), String> {
    issue(proof::prove_unchecked, policy, parent, terms, outputs, rng)
}

/// States a transfer of `inputs` against the state root `parent` and proves it. `window`
/// is a run of the list, as a node lists it, that holds every spent note; the proof shows
/// only that the spent notes are among its entries.
pub fn prove_transfer(
    policy: &DeploymentCryptoPolicy,
    parent: [u8; 32],
    window: &[ListedNote],
    inputs: &[SpentNote<'_>],
    outputs: &[(u64, &Recipient)],
    rng: &mut impl CryptoRngCore,
) -> Result<(TransitionRequest, Vec<u8>), String> {
    transfer(proof::prove, policy, parent, window, inputs, outputs, rng)
}

/// As [`prove_transfer`], but the prover does not first check that the spent notes are
/// the spender's and listed and that value is conserved. Where they are not, this still
/// returns a request and a proof of the right length, which every validator must refuse
/// at commit. An acceptance run uses it to show that they do; a true statement proved
/// this way is accepted like any other.
pub fn prove_transfer_unchecked(
    policy: &DeploymentCryptoPolicy,
    parent: [u8; 32],
    window: &[ListedNote],
    inputs: &[SpentNote<'_>],
    outputs: &[(u64, &Recipient)],
    rng: &mut impl CryptoRngCore,
) -> Result<(TransitionRequest, Vec<u8>), String> {
    let prover = proof::prove_unchecked;
    transfer(prover, policy, parent, window, inputs, outputs, rng)
}

fn issue(
    prover: Prover,
    policy: &DeploymentCryptoPolicy,
    parent: [u8; 32],
    terms: IssuanceTerms,
    outputs: &[(u64, &Recipient)],
    rng: &mut impl CryptoRngCore,
) -> Result<(TransitionRequest, Vec<u8>), String> {
    let operation_id = fresh_operation_id(rng);
    let draft = draft_issue(policy, parent, operation_id, &terms, outputs, rng)?;
    let proof = prove(prover, &draft, Basis::Issue(&terms), &[])?;
    let basis = BasisRequest::Issue { terms };
    Ok((
        TransitionRequest::new(draft.statement, basis, &proof),
        proof,
    ))
}

fn transfer(
    prover: Prover,
    policy: &DeploymentCryptoPolicy,
    parent: [u8; 32],
    window: &[ListedNote],
    inputs: &[SpentNote<'_>],
    outputs: &[(u64, &Recipient)],
    rng: &mut impl CryptoRngCore,
) -> Result<(TransitionRequest, Vec<u8>), String> {
    let start = window
        .first()
        .ok_or("a transfer is proved against at least one listed note")?
        .position;
    if window
        .iter()
        .zip(start..)
        .any(|(listed, position)| listed.position != position)
    {
        return Err("the listed notes are not a run of the list".into());
    }
    let listed = Window {
        start,
        commitments: window.iter().map(|listed| listed.note.commitment).collect(),
    };
    let operation_id = fresh_operation_id(rng);
    let draft = draft_transfer(policy, parent, operation_id, &listed, inputs, outputs, rng)?;
    let proof = prove(prover, &draft, Basis::Transfer(&listed), inputs)?;
    let basis = BasisRequest::Transfer {
        window_start: start,
        window_notes: u32::try_from(window.len()).map_err(|_| "the window is too long")?,
    };
    Ok((
        TransitionRequest::new(draft.statement, basis, &proof),
        proof,
    ))
}

fn prove(
    prover: Prover,
    draft: &Draft,
    basis: Basis<'_>,
    inputs: &[SpentNote<'_>],
) -> Result<Vec<u8>, String> {
    let outputs: Vec<_> = draft.outputs.iter().collect();
    prover(&draft.statement, basis, inputs, &outputs)
}

fn fresh_operation_id(rng: &mut impl CryptoRngCore) -> Digest512 {
    let mut bytes = [0u8; 64];
    rng.fill_bytes(&mut bytes);
    Digest512::from_bytes(bytes)
}

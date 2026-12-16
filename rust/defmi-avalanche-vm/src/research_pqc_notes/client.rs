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

/// Explicit three-stage finality distinction for research PQC note operations:
///
/// 1. `VmTransactionAccepted`: the commit transaction itself entered an accepted block.
/// 2. `ProofVerdictFinalized`: the validator set finalized whether the VOLE-in-the-head
///    proof passed or failed (a failed proof still spends the approval without mutating notes).
/// 3. `OperationSettled`: the operation receipt and resulting output note balance were
///    independently observed in the accepted ledger state.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "stage", rename_all = "snake_case", deny_unknown_fields)]
pub enum PqcNoteFinalityStage {
    VmTransactionAccepted {
        commit_tx_id: String,
        block_height: Option<u64>,
    },
    ProofRejected {
        operation_id: Digest512,
        commit_tx_id: String,
        reason: String,
    },
    OperationSettled {
        operation_id: Digest512,
        commit_tx_id: String,
        commit_height: u64,
        before_root: [u8; 32],
        first_output: u64,
        output_count: u32,
    },
}

/// Structured summary combining all three PQC note finality layers for SDK/CLI/monitoring.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PqcOperationFinality {
    pub operation_id: Digest512,
    pub vm_tx_final: bool,
    pub proof_verified: Option<bool>,
    pub receipt_observed: bool,
    pub stage: PqcNoteFinalityStage,
}

impl PqcOperationFinality {
    pub fn from_vm_and_receipt(
        operation_id: Digest512,
        commit_tx_id: impl Into<String>,
        commit_height: Option<u64>,
        receipt: Option<&super::NoteReceipt>,
        rejection_reason: Option<&str>,
    ) -> Self {
        let commit_tx_id = commit_tx_id.into();
        if let Some(receipt) = receipt {
            return Self {
                operation_id,
                vm_tx_final: true,
                proof_verified: Some(true),
                receipt_observed: true,
                stage: PqcNoteFinalityStage::OperationSettled {
                    operation_id,
                    commit_tx_id,
                    commit_height: receipt.committed_height,
                    before_root: receipt.committed_before_root,
                    first_output: receipt.first_output,
                    output_count: receipt.outputs,
                },
            };
        }
        if let Some(reason) = rejection_reason {
            return Self {
                operation_id,
                vm_tx_final: true,
                proof_verified: Some(false),
                receipt_observed: false,
                stage: PqcNoteFinalityStage::ProofRejected {
                    operation_id,
                    commit_tx_id,
                    reason: reason.to_string(),
                },
            };
        }
        Self {
            operation_id,
            vm_tx_final: true,
            proof_verified: None,
            receipt_observed: false,
            stage: PqcNoteFinalityStage::VmTransactionAccepted {
                commit_tx_id,
                block_height: commit_height,
            },
        }
    }
}

#[cfg(test)]
mod finality_tests {
    use super::*;

    #[test]
    fn distinguishes_vm_acceptance_proof_rejection_and_settlement() {
        let op = Digest512::from_bytes([0x11; 64]);
        let vm_only = PqcOperationFinality::from_vm_and_receipt(op, "tx1", Some(10), None, None);
        assert!(vm_only.vm_tx_final);
        assert_eq!(vm_only.proof_verified, None);
        assert!(!vm_only.receipt_observed);
        assert!(matches!(
            vm_only.stage,
            PqcNoteFinalityStage::VmTransactionAccepted {
                block_height: Some(10),
                ..
            }
        ));

        let rejected = PqcOperationFinality::from_vm_and_receipt(
            op,
            "tx1",
            Some(10),
            None,
            Some("voleith proof invalid"),
        );
        assert!(rejected.vm_tx_final);
        assert_eq!(rejected.proof_verified, Some(false));
        assert!(!rejected.receipt_observed);

        let receipt = super::super::NoteReceipt {
            statement_digest: Digest512::from_bytes([0x22; 64]),
            proof_sha512: Digest512::from_bytes([0x33; 64]),
            first_output: 4,
            outputs: 2,
            committed_height: 11,
            committed_tx_id: [0x44; 32],
            committed_before_root: [0x55; 32],
        };
        let settled =
            PqcOperationFinality::from_vm_and_receipt(op, "tx1", Some(11), Some(&receipt), None);
        assert!(settled.vm_tx_final);
        assert_eq!(settled.proof_verified, Some(true));
        assert!(settled.receipt_observed);
        assert!(matches!(
            settled.stage,
            PqcNoteFinalityStage::OperationSettled {
                commit_height: 11,
                first_output: 4,
                output_count: 2,
                ..
            }
        ));
    }
}

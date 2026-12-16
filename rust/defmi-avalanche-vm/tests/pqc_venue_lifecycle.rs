#![cfg(feature = "research-pqc-notes")]
//! End-to-end DeFMI VM test driving the full post-quantum note lifecycle through
//! mainline `defmivm.issuePqcNote*` transactions:
//!   1. Issue (securities + cash)
//!   2. Reserve (seller reserves securities, buyer reserves cash)
//!   3. Fill (7-node shared-witness VOLE-in-the-head joint proof across both reservations)
//!   4. Release (venue-approved Cancellation + clock-enforced Expired release)

use std::collections::BTreeMap;

use defmi::facility::QuorumAuthorizer;
use defmi::governance::{public_development_keys_for_policy, GovernanceSigner};
use defmi::pqc_notes::proof::{self, Basis, Escrow, IssuanceTerms, Recipient, SpentNote, Window};
use defmi::pqc_notes::venue::{self, FillShares, FillTerms};
use defmi::pqc_notes::{Digest512, NoteOpening, ReleaseReason, SpendingKey};
use defmi_avalanche_vm::research_pqc_notes::{
    Action, BasisRequest, ProofChunk, TransitionRequest, PROOF_CHUNK_BYTES,
};
use defmi_avalanche_vm::state::State;
use rand_core::{OsRng, RngCore};
use serde_json::json;
use zkfmi_crypto::{
    hybrid::kem::HybridKemKey,
    mode::{DeploymentCryptoPolicy, PqcMode},
    suite::Version,
    traits::KemDecapsulator,
};

const SECURITIES: [u8; 32] = [0x11; 32];
const CASH: [u8; 32] = [0x22; 32];
const START_TIME: u64 = 1_790_000_000;

fn policy() -> DeploymentCryptoPolicy {
    DeploymentCryptoPolicy {
        version: Version::V1,
        deployment_id: "defmi-pqc-venue-e2e".into(),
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

    fn owner(&self) -> Digest512 {
        self.key.commitment(&policy()).unwrap()
    }

    fn payee(&self) -> Recipient {
        Recipient {
            owner: self.owner(),
            delivery_key: self.delivery.public_key(),
        }
    }
}

struct TestChain {
    state: State,
    authorizer: QuorumAuthorizer,
    signers: BTreeMap<String, GovernanceSigner>,
}

impl TestChain {
    fn new() -> Self {
        let signers = public_development_keys_for_policy(&policy()).unwrap();
        let nodes = signers
            .iter()
            .map(|(node, signer)| (node.clone(), signer.verifying_key()))
            .collect();
        let authorizer =
            QuorumAuthorizer::new_for_deployment(nodes, 3, 1, "defmi-pqc-venue-e2e", policy())
                .unwrap();
        let quorum_signers = signers.into_iter().take(3).collect();
        Self {
            state: State {
                deployment_crypto_policy: Some(policy()),
                ..State::default()
            },
            authorizer,
            signers: quorum_signers,
        }
    }

    fn apply_action(&mut self, action: Action, timestamp: u64) -> Result<(), String> {
        let before = self.state.root();
        let statement = action.approval_statement()?;
        let approval = self
            .authorizer
            .approve(statement, before, &self.signers)
            .unwrap();
        let bytes = action.encode(&approval, before)?;
        self.state
            .apply(&bytes, &self.authorizer, timestamp)
            .map(drop)
    }

    fn commit_transition(
        &mut self,
        request: TransitionRequest,
        proof: &[u8],
        timestamp: u64,
    ) -> Result<(), String> {
        let op = request.statement.operation_id;
        self.apply_action(Action::begin(request), timestamp)?;
        let chunks = proof.len().div_ceil(PROOF_CHUNK_BYTES);
        for index in 0..chunks {
            let chunk = ProofChunk::from_proof(op, proof, index as u32)?;
            self.apply_action(Action::Chunk(chunk), timestamp)?;
        }
        self.apply_action(Action::Commit(op), timestamp)?;
        if self.state.research_pqc_notes.receipt(&op).is_none() {
            return Err("proof verification failed during commit".into());
        }
        Ok(())
    }
}

#[test]
fn full_pqc_note_venue_lifecycle_issue_reserve_fill_cancel_and_expire() {
    let mut chain = TestChain::new();
    let seller = Party::new();
    let buyer = Party::new();
    let nodes = venue::deal_nodes(&mut OsRng).unwrap();
    let venue_authority = venue::authority(&policy(), &nodes, &mut OsRng).unwrap();

    // 1. Issue 100 securities to seller and 10_000 cash to buyer.
    let sec_terms = IssuanceTerms {
        asset_id: SECURITIES,
        amount: 100,
    };
    let sec_issue = proof::draft_issue(
        &policy(),
        chain.state.root(),
        fresh_id(),
        &sec_terms,
        &[(100, &seller.payee())],
        &mut OsRng,
    )
    .unwrap();
    let sec_issue_refs: Vec<&NoteOpening> = sec_issue.outputs.iter().collect();
    let sec_issue_proof = proof::prove(
        &sec_issue.statement,
        Basis::Issue(&sec_terms),
        &[],
        &sec_issue_refs,
    )
    .unwrap();
    chain
        .commit_transition(
            TransitionRequest::new(
                sec_issue.statement,
                BasisRequest::Issue { terms: sec_terms },
                &sec_issue_proof,
            ),
            &sec_issue_proof,
            START_TIME,
        )
        .unwrap();
    let sec_opening = sec_issue.outputs.into_iter().next().unwrap();

    let cash_terms = IssuanceTerms {
        asset_id: CASH,
        amount: 10_000,
    };
    let cash_issue = proof::draft_issue(
        &policy(),
        chain.state.root(),
        fresh_id(),
        &cash_terms,
        &[(10_000, &buyer.payee())],
        &mut OsRng,
    )
    .unwrap();
    let cash_issue_refs: Vec<&NoteOpening> = cash_issue.outputs.iter().collect();
    let cash_issue_proof = proof::prove(
        &cash_issue.statement,
        Basis::Issue(&cash_terms),
        &[],
        &cash_issue_refs,
    )
    .unwrap();
    chain
        .commit_transition(
            TransitionRequest::new(
                cash_issue.statement,
                BasisRequest::Issue { terms: cash_terms },
                &cash_issue_proof,
            ),
            &cash_issue_proof,
            START_TIME + 1,
        )
        .unwrap();
    let cash_opening = cash_issue.outputs.into_iter().next().unwrap();
    assert_eq!(chain.state.research_pqc_notes.note_count(), 2);

    // 2. Reserve: seller reserves 100 securities (no change), buyer reserves 8_000 cash (2_000 change).
    let window = Window {
        start: 0,
        commitments: chain
            .state
            .research_pqc_notes
            .notes(0, 2)
            .unwrap()
            .into_iter()
            .map(|n| n.commitment)
            .collect(),
    };
    let sec_res_op = fresh_id();
    let sec_res_draft = proof::draft_reserve(
        &policy(),
        chain.state.root(),
        sec_res_op,
        &window,
        &[SpentNote {
            opening: &sec_opening,
            spending_key: &seller.key,
            position: 0,
        }],
        &Escrow {
            value: 100,
            owner: seller.owner(),
            venue: venue_authority,
            mandate: fresh_id(),
            expires_at: START_TIME + 3600,
        },
        &[],
        &mut OsRng,
    )
    .unwrap();
    let sec_res_refs: Vec<&NoteOpening> = sec_res_draft.outputs.iter().collect();
    let sec_res_proof = proof::prove(
        &sec_res_draft.statement,
        Basis::Transfer(&window),
        &[SpentNote {
            opening: &sec_opening,
            spending_key: &seller.key,
            position: 0,
        }],
        &sec_res_refs,
    )
    .unwrap();
    chain
        .commit_transition(
            TransitionRequest::new(
                sec_res_draft.statement,
                BasisRequest::Transfer {
                    window_start: 0,
                    window_notes: 2,
                },
                &sec_res_proof,
            ),
            &sec_res_proof,
            START_TIME + 2,
        )
        .unwrap();
    let sec_reserved_opening = sec_res_draft.outputs.into_iter().next().unwrap();

    let cash_res_op = fresh_id();
    let cash_res_draft = proof::draft_reserve(
        &policy(),
        chain.state.root(),
        cash_res_op,
        &window,
        &[SpentNote {
            opening: &cash_opening,
            spending_key: &buyer.key,
            position: 1,
        }],
        &Escrow {
            value: 8_000,
            owner: buyer.owner(),
            venue: venue_authority,
            mandate: fresh_id(),
            expires_at: START_TIME + 3600,
        },
        &[(2_000, &buyer.payee())],
        &mut OsRng,
    )
    .unwrap();
    let cash_res_refs: Vec<&NoteOpening> = cash_res_draft.outputs.iter().collect();
    let cash_res_proof = proof::prove(
        &cash_res_draft.statement,
        Basis::Transfer(&window),
        &[SpentNote {
            opening: &cash_opening,
            spending_key: &buyer.key,
            position: 1,
        }],
        &cash_res_refs,
    )
    .unwrap();
    chain
        .commit_transition(
            TransitionRequest::new(
                cash_res_draft.statement,
                BasisRequest::Transfer {
                    window_start: 0,
                    window_notes: 2,
                },
                &cash_res_proof,
            ),
            &cash_res_proof,
            START_TIME + 3,
        )
        .unwrap();
    let cash_reserved_opening = cash_res_draft.outputs.into_iter().next().unwrap();
    assert_eq!(chain.state.research_pqc_notes.reservation_count(), 2);
    assert_eq!(chain.state.research_pqc_notes.note_count(), 3); // 2 issued + 1 buyer change

    // Verify query endpoint returns live reservation.
    let queried = chain
        .state
        .research_pqc_notes
        .query(
            "defmivm.pqcReservation",
            &json!({ "reservationId": sec_res_op }),
        )
        .unwrap();
    assert!(queried["reservation"].is_object());

    // 3. Fill: 7 venue nodes jointly prove fill of 40 securities at price 101 (= 4_040 cash)
    //    without ever reconstructing either reservation or the trade in one place.
    let sec_res = chain
        .state
        .research_pqc_notes
        .reservation(&sec_res_op)
        .unwrap()
        .clone();
    let cash_res = chain
        .state
        .research_pqc_notes
        .reservation(&cash_res_op)
        .unwrap()
        .clone();
    let sec_shares = venue::deal_reservation(&sec_reserved_opening, &mut OsRng).unwrap();
    let cash_shares = venue::deal_reservation(&cash_reserved_opening, &mut OsRng).unwrap();
    let amount_shares = venue::deal_number(40, &mut OsRng).unwrap();
    let price_shares = venue::deal_number(101, &mut OsRng).unwrap();
    let fill_shares = FillShares {
        securities: &sec_shares,
        cash: &cash_shares,
        amount: &amount_shares,
        price: &price_shares,
    };
    let fill_terms = FillTerms {
        canonical_parent: chain.state.root(),
        operation_id: fresh_id(),
        round_id: [0xAB; 32],
        slot: 0,
        public_output_digest: [0xCD; 32],
        securities: &sec_res,
        cash: &cash_res,
    };
    let fill_draft =
        venue::draft_fill(&policy(), &fill_terms, &nodes, &fill_shares, &mut OsRng).unwrap();
    let (filled_qty, filled_cash) = venue::read_report(&fill_draft.report).unwrap();
    assert_eq!((filled_qty, filled_cash), (40, 4_040));
    let (fill_proof, _) = venue::prove_fill(
        &fill_draft.statement,
        &[sec_res.clone(), cash_res.clone()],
        &nodes,
        &fill_shares,
        &mut OsRng,
    )
    .unwrap();
    // Fill must be refused once block timestamp reaches reservation expiry.
    assert!(chain
        .apply_action(
            Action::begin(TransitionRequest::new(
                fill_draft.statement.clone(),
                BasisRequest::Reservations {
                    reservation_ids: vec![sec_res_op, cash_res_op],
                },
                &fill_proof,
            )),
            START_TIME + 3600,
        )
        .is_err());
    chain
        .commit_transition(
            TransitionRequest::new(
                fill_draft.statement,
                BasisRequest::Reservations {
                    reservation_ids: vec![sec_res_op, cash_res_op],
                },
                &fill_proof,
            ),
            &fill_proof,
            START_TIME + 4,
        )
        .unwrap();
    assert_eq!(chain.state.research_pqc_notes.note_count(), 5); // +2 fill proceeds notes
    assert_eq!(
        chain
            .state
            .research_pqc_notes
            .reservation(&sec_res_op)
            .unwrap()
            .head
            .sequence,
        1
    );

    // 4a. Venue-approved Cancellation of remaining securities reservation (60 securities).
    let sec_res_after = chain
        .state
        .research_pqc_notes
        .reservation(&sec_res_op)
        .unwrap()
        .clone();
    let cancel_stmt = venue::draft_release(
        &policy(),
        chain.state.root(),
        fresh_id(),
        &sec_res_after,
        ReleaseReason::Cancelled,
    )
    .unwrap();
    let (cancel_proof, _) =
        venue::prove_cancellation(&cancel_stmt, &[sec_res_after], &nodes, &mut OsRng).unwrap();
    chain
        .commit_transition(
            TransitionRequest::new(
                cancel_stmt,
                BasisRequest::Reservations {
                    reservation_ids: vec![sec_res_op],
                },
                &cancel_proof,
            ),
            &cancel_proof,
            START_TIME + 5,
        )
        .unwrap();
    assert!(chain
        .state
        .research_pqc_notes
        .reservation(&sec_res_op)
        .is_none());
    assert_eq!(chain.state.research_pqc_notes.note_count(), 6);

    // 4b. Expired release of remaining cash reservation: refused before expiry, accepted after.
    let cash_res_after = chain
        .state
        .research_pqc_notes
        .reservation(&cash_res_op)
        .unwrap()
        .clone();
    let early_stmt = venue::draft_release(
        &policy(),
        chain.state.root(),
        fresh_id(),
        &cash_res_after,
        ReleaseReason::Expired,
    )
    .unwrap();
    assert!(chain
        .apply_action(
            Action::begin(TransitionRequest::new(
                early_stmt,
                BasisRequest::Reservations {
                    reservation_ids: vec![cash_res_op],
                },
                &[],
            )),
            START_TIME + 100, // before expires_at (START_TIME + 3600)
        )
        .is_err());

    let expire_stmt = venue::draft_release(
        &policy(),
        chain.state.root(),
        fresh_id(),
        &cash_res_after,
        ReleaseReason::Expired,
    )
    .unwrap();
    chain
        .commit_transition(
            TransitionRequest::new(
                expire_stmt,
                BasisRequest::Reservations {
                    reservation_ids: vec![cash_res_op],
                },
                &[],
            ),
            &[],
            START_TIME + 3600,
        )
        .unwrap();
    assert_eq!(chain.state.research_pqc_notes.reservation_count(), 0);
    assert_eq!(chain.state.research_pqc_notes.note_count(), 7);
}

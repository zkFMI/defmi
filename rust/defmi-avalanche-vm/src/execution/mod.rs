//! Domain transition decoding and validation.
//!
//! JSON is only a transport envelope. Every accepted action is reconstructed
//! as the corresponding `defmi` domain type, so statement hashing and
//! k-of-n approval verification are shared with the native Rust facility.

use std::collections::BTreeSet;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
};
use defmi::asset_link::{self, AssetLinkProof};
use defmi::central_bank_liquidity::{
    operation_statement as boj_operation_statement, ApplyFundsReceipt, BojParticipant,
    EndBusinessDay, JgbCollateralLot, OpenBusinessDay, ParticipantStatus, PledgeCollateral,
    RegisterParticipant, ReleaseIntradayLiquidity, ReserveIntradayLiquidity, ReturnCollateral,
    RevalueCollateral, SimultaneousCollateralDvp, UpdateOtherSecuredExposure,
};
use defmi::cross_domain::{
    asset_id_commitment, cross_domain_configuration_statement, cross_domain_statement,
    handle_commitment, Committee as CrossDomainCommittee,
    CommitteeMember as CrossDomainCommitteeMember, Domain as CrossDomain, FinalityReceipt,
    PrepareLeg as CrossDomainPrepareLeg, ReceiptEvent, ReceiptSignature,
};
use defmi::facility::{
    AccountOpening, AdmissionBatchPlan, AdmissionCommitteePlan, AdmissionSlotAdvance,
    AssetDefinition, AssetKind, CreditAmendmentMode, CreditControlAction, CreditFacilityAmendment,
    CreditFacilityControl, CreditFacilityGrant, CreditFacilityTransition, CreditTransitionKind,
    GuarantorDefinition, GuarantorKind, NodeApproval, ProductReleaseOrder, ProductSettlementBatch,
    ProductSettlementBatchMember, ProductSettlementOrder, QuorumApproval, QuorumAuthorizer,
    ReservationAuthorization, ReservationConsumption, ReservationEscrow, ReservationRole,
    SettlementOrder, StateLeg, ZERO,
};
use defmi::note_chain::{
    escrow_claim_serial, standing_pool_product_settlement_statement, CsdIssuerControl,
    CsdIssuerControlKind, CsdIssuerDefinition, DelegatedNoteSettlementOrder, EscrowClaimSpend,
    NoteClaim, NoteClaimKind, NoteClaimMaterialization, NoteIssuance, NoteOutput,
    NoteReservationEscrow, NoteSettlementOrder, NoteSpend, ProductNoteNoFillReleaseOrder,
    ProductNoteReleaseOrder, ProductNoteSettlementBatch, ProductNoteSettlementOrder,
    StandingNotePoolAllocation, StandingNotePoolRegistration,
};
use defmi::product_evidence::{MpcNoFillEvidence, ProductSettlementEvidence};
use defmi::settlement::{build_threshold_package_from_proofs, Sides};
use defmi::settlement_verifier::{settlement_verifier_key, SettlementVerifierConfig};
use ed25519_dalek::Signature;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use zkfmi_zk::pedersen::Pedersen;
use zkpi::{frost, typed, typed_wire, Bounds, Venue};
use zkpi_committee::mpc_result::verify_public_result_lane;
use zkpi_committee::order::{
    complete_quote_context, decode_execution_attestations, live_proof_job_id,
    verify_admission_lane, verify_execution_lane, CertifiedAdmissionLane, NodeAdmissionAttestation,
};
use zkpi_committee::proof_codec::{decode_dvp_proofs, decode_threshold_range};
use zkpi_proofs::opening_envelope::{EncryptedOpeningShare, OpeningEnvelope};
use zkpi_proofs::price_limit::{from_threshold as threshold_price_limit, PriceLimitDirection};
use zkpi_proofs::quote_proof::registered_policy_digest;

use crate::{
    state::{
        admission_committee_key, admission_entry_key, cross_domain_committee_key, id_key,
        AccountRecord, AdmissionBatchRecord, AdmissionCommitteeRecord, AdmissionEntryRecord,
        AssetRecord, CreditFacilityRecord, CreditHoldRecord, CsdIssuerRecord, GuarantorRecord,
        NoteClaimRecord, NoteRecord, NoteReservationRecord, NoteSerialRecord, NullifierRecord,
        OpeningEnvelopeRecord, ReservationBindingRecord, ReservationEscrowRecord,
        SettlementVerifierRecord, StandingNotePoolRecord, State,
    },
    transaction::TransactionEnvelope,
};

mod application_reservation;
mod application_settlement;
mod confidential;
mod optimistic;
mod participant;

mod admission;
mod boj;
mod credit;
mod cross_domain;
mod dto;
mod note_product_settlement;
mod notes;
mod notes_spend;
mod product_release;
mod product_reserve;
mod product_settlement;

use admission::*;
use boj::*;
use credit::*;
use cross_domain::*;
use dto::*;
use note_product_settlement::*;
use notes::*;
pub(crate) use notes_spend::preview_standing_note_pool_allocation;
use notes_spend::*;
use product_release::*;
use product_reserve::*;
use product_settlement::*;

#[allow(clippy::too_many_arguments)]
#[cfg_attr(not(feature = "research-pqc-notes"), allow(unused_variables))]
pub(crate) fn execute(
    state: &mut State,
    transaction: &TransactionEnvelope,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
    block_height: u64,
    transaction_id: [u8; 32],
    before_root: [u8; 32],
    application: &dyn crate::application::ApplicationRuntime,
) -> Result<[u8; 32], String> {
    let authorizer = &authorizer.at(timestamp);
    let params = transaction
        .params
        .as_object()
        .ok_or_else(|| "transaction parameters must be an object".to_string())?;
    if transaction.method == "defmivm.issueApplication"
        && state
            .deployment_crypto_policy
            .as_ref()
            .is_some_and(|p| p.mode == zkfmi_crypto::mode::PqcMode::On)
    {
        application.validate_pqc_request(state, params)?;
    } else {
        require_supported_deployment_crypto_path(state, &transaction.method)?;
    }
    match transaction.method.as_str() {
        "defmivm.issueOptimisticPolicy" => {
            optimistic::enroll(state, params, authorizer, application)
        }
        "defmivm.issueOptimisticExecution" => optimistic::register(state, params, authorizer),
        "defmivm.issueOptimisticBond" => optimistic::bond(state, params, authorizer),
        "defmivm.issueOptimisticProposal" => optimistic::propose(state, params, timestamp),
        "defmivm.issueOptimisticChallenge" => optimistic::challenge(state, params, timestamp),
        "defmivm.issueOptimisticAnswer" => {
            optimistic::answer(state, params, timestamp, application)
        }
        "defmivm.issueOptimisticAdvance" => optimistic::advance(state, params, timestamp),
        "defmivm.issueApplication" => application.execute(state, params, authorizer, timestamp),
        "defmivm.issueAsset" => register_asset(state, params, authorizer),
        "defmivm.issueCSDIssuer" => register_csd_issuer(state, params, authorizer, timestamp),
        "defmivm.issueCSDIssuerControl" => control_csd_issuer(state, params, authorizer),
        "defmivm.issueNote" => issue_note(state, params, authorizer, timestamp),
        "defmivm.issueConfidentialAssetIdentity" => {
            confidential::register_identity(state, params, authorizer)
        }
        "defmivm.issueConfidentialNote" => {
            confidential::issue(state, params, authorizer, timestamp)
        }
        "defmivm.issueConfidentialNoteTransfer" => {
            confidential::transfer(state, params, authorizer, timestamp)
        }
        "defmivm.issueConfidentialNoteReservation" => {
            confidential::reserve(state, params, authorizer, timestamp)
        }
        "defmivm.issueConfidentialNoteFill" => {
            application_settlement::confidential_fill(state, params, timestamp, application)
        }
        "defmivm.issueStandingNotePool" => {
            register_standing_note_pool(state, params, authorizer, timestamp)
        }
        "defmivm.issueStandingNotePoolAllocation" => {
            allocate_standing_note_pool(state, params, authorizer, timestamp)
        }
        "defmivm.issueNoteClaimMaterialization" => {
            materialize_note_claim(state, params, authorizer)
        }
        "defmivm.issueNoteClaimRedemption" => {
            redeem_note_claim(state, params, authorizer, timestamp)
        }
        "defmivm.issueNoteSettlement" => settle_notes(state, params, authorizer, timestamp),
        "defmivm.issueAdmissionCommittee" => {
            register_admission_committee(state, params, authorizer, timestamp)
        }
        "defmivm.issueSettlementVerifier" => {
            register_settlement_verifier(state, params, authorizer, timestamp)
        }
        "defmivm.issueAdmissionBatch" => {
            register_admission_batch(state, params, authorizer, timestamp)
        }
        "defmivm.issueAdmissionAdvance" => advance_admission(state, params, authorizer, timestamp),
        "defmivm.issueProductReservation" => reserve_product(state, params, authorizer, timestamp),
        "defmivm.issueNoteProductReservation" => {
            reserve_note_product(state, params, authorizer, timestamp)
        }
        "defmivm.issueApplicationReserveScope" => {
            application_reservation::register_scope(state, params, authorizer)
        }
        "defmivm.issueApplicationNoteReservation" => {
            application_reservation::reserve(state, params, authorizer, timestamp)
        }
        "defmivm.issueApplicationNoteFill" => {
            application_settlement::fill(state, params, timestamp, application)
        }
        "defmivm.issueApplicationNoteFillBatch" => {
            application_settlement::fill_batch(state, params, timestamp, application)
        }
        "defmivm.issueApplicationNoteRelease" => {
            application_settlement::release(state, params, timestamp)
        }
        "defmivm.issueProductRelease" => release_product(state, params, authorizer, timestamp),
        "defmivm.issueNoteProductRelease" => {
            release_note_product(state, params, authorizer, timestamp)
        }
        "defmivm.issueNoteProductNoFillRelease" => {
            release_note_product_no_fill(state, params, authorizer, timestamp)
        }
        "defmivm.issueProductSettlement" => settle_product(state, params, authorizer, timestamp),
        "defmivm.issueProductSettlementBatch" => {
            settle_product_batch(state, params, authorizer, timestamp)
        }
        "defmivm.issueNoteProductSettlement" => {
            settle_note_product(state, params, authorizer, timestamp)
        }
        "defmivm.issueStandingPoolProductSettlement" => {
            settle_standing_pool_product(state, params, authorizer, timestamp)
        }
        "defmivm.issueNoteProductSettlementBatch" => {
            settle_note_product_batch(state, params, authorizer, timestamp)
        }
        "defmivm.issueAccount" => open_account(state, params, authorizer),
        "defmivm.issueGuarantor" => register_guarantor(state, params, authorizer),
        "defmivm.issueCreditGrant" => grant_credit(state, params, authorizer, timestamp),
        "defmivm.issueCreditTransition" => transition_credit(state, params, authorizer, timestamp),
        "defmivm.issueCreditControl" => control_credit(state, params, authorizer, timestamp),
        "defmivm.issueCreditAmendment" => amend_credit(state, params, authorizer, timestamp),
        "defmivm.issueSettlement" => settle(state, params, authorizer, timestamp),
        "defmivm.issueOptimisticAccountSettlement" => {
            require_keys(params, &["settlement", "approval", "expectedBeforeRoot"])?;
            let settlement: defmi::application_settlement::OptimisticAccountSettlement =
                field(params, "settlement")?;
            let statement = settlement.statement()?;
            authorize(state, params, statement, authorizer)?;
            let reference = &settlement.reference;
            state.optimistic.require_finalized(
                reference.claim,
                &reference.context,
                reference.output_root,
            )?;
            application.verify_optimistic_transition(reference)?;
            apply_settlement_order(state, &settlement.order, timestamp, statement)
        }
        "defmivm.issueCrossDomainDomain" => register_cross_domain_domain(state, params, authorizer),
        "defmivm.issueCrossDomainCommittee" => {
            register_cross_domain_committee(state, params, authorizer)
        }
        "defmivm.issueCrossDomainPrepare" => {
            prepare_cross_domain(state, params, authorizer, timestamp)
        }
        "defmivm.issueCrossDomainArm"
        | "defmivm.issueCrossDomainObserveClaim"
        | "defmivm.issueCrossDomainObservePeer" => {
            apply_cross_domain_receipt(state, &transaction.method, params, timestamp)
        }
        "defmivm.issueCrossDomainEnableRecovery" => {
            enable_cross_domain_recovery(state, params, authorizer)
        }
        "defmivm.issueCrossDomainClaim" => claim_cross_domain(state, params, authorizer, timestamp),
        "defmivm.issueCrossDomainRefund" => {
            refund_cross_domain(state, params, authorizer, timestamp)
        }
        "defmivm.issueBojParticipant" => {
            register_boj_participant(state, params, authorizer, timestamp)
        }
        "defmivm.issueBojCollateralPledge" => {
            pledge_boj_collateral(state, params, authorizer, timestamp)
        }
        "defmivm.issueBojCollateralRevalue" => {
            revalue_boj_collateral(state, params, authorizer, timestamp)
        }
        "defmivm.issueBojIntradayReserve" => {
            reserve_boj_intraday_liquidity(state, params, authorizer, timestamp)
        }
        "defmivm.issueBojIntradayRelease" => {
            release_boj_intraday_liquidity(state, params, authorizer, timestamp)
        }
        "defmivm.issueBojCollateralReturn" => {
            return_boj_collateral(state, params, authorizer, timestamp)
        }
        "defmivm.issueBojFundsReceipt" => {
            apply_boj_funds_receipt(state, params, authorizer, timestamp)
        }
        "defmivm.issueBojOtherExposure" => {
            update_boj_other_exposure(state, params, authorizer, timestamp)
        }
        "defmivm.issueBojSimultaneousDvp" => {
            settle_boj_simultaneous_dvp(state, params, authorizer, timestamp)
        }
        "defmivm.issueBojEndOfDay" => close_boj_business_day(state, params, authorizer, timestamp),
        "defmivm.issueBojOpenBusinessDay" => {
            open_boj_business_day(state, params, authorizer, timestamp)
        }
        "defmivm.issueParticipantRegistry" => {
            participant::configure_registry(state, params, authorizer)
        }
        "defmivm.issueParticipant" => {
            participant::register_participant(state, params, authorizer, timestamp)
        }
        "defmivm.issueParticipantControl" => {
            participant::control_participant(state, params, authorizer)
        }
        "defmivm.issueParticipantKeyRotation" => {
            participant::rotate_participant_key(state, params, authorizer)
        }
        "defmivm.issueMpcService" => {
            participant::register_mpc_service(state, params, authorizer, timestamp)
        }
        "defmivm.issueParticipantAccountBinding" => {
            participant::bind_account(state, params, authorizer, timestamp)
        }
        "defmivm.issueParticipantServiceBinding" => {
            participant::bind_service(state, params, authorizer, timestamp)
        }
        "defmivm.issueStandingMandate" => {
            participant::create_standing_mandate(state, params, authorizer, timestamp)
        }
        "defmivm.issueStandingMandateControl" => {
            participant::control_standing_mandate(state, params, authorizer)
        }
        "defmivm.issueMandateReservation" => {
            participant::reserve_under_mandate(state, params, authorizer, timestamp)
        }
        "defmivm.issueMandateReservationTransition" => {
            participant::transition_mandate_reservation(state, params, authorizer, timestamp)
        }
        "defmivm.issueParticipantProductReservation" => {
            participant::reserve_product_with_mandate(state, params, authorizer, timestamp, false)
        }
        "defmivm.issueParticipantNoteProductReservation" => {
            participant::reserve_product_with_mandate(state, params, authorizer, timestamp, true)
        }
        #[cfg(feature = "research-cocode")]
        "defmivm.issueResearchCoCodePolicy" => {
            crate::research_cocode::register_policy(state, params, authorizer)
        }
        #[cfg(feature = "research-cocode")]
        "defmivm.issueResearchCoCodeBook" => {
            crate::research_cocode::register_book(state, params, authorizer)
        }
        #[cfg(feature = "research-cocode")]
        "defmivm.issueResearchCoCodeProofBegin" => {
            crate::research_cocode::begin_proof(state, params, authorizer)
        }
        #[cfg(feature = "research-cocode")]
        "defmivm.issueResearchCoCodeProofChunk" => {
            crate::research_cocode::append_proof_chunk(state, params, authorizer)
        }
        #[cfg(feature = "research-cocode")]
        "defmivm.issueResearchCoCodeCommit" => {
            crate::research_cocode::commit_settlement(state, params, authorizer)
        }
        #[cfg(feature = "research-pqc-notes")]
        method if crate::research_pqc_notes::METHODS.contains(&method) => {
            crate::research_pqc_notes::execute(
                method,
                state,
                params,
                authorizer,
                timestamp,
                block_height,
                transaction_id,
                before_root,
            )
        }
        method => Err(format!(
            "{method} has no Rust consensus executor in this build"
        )),
    }
}

fn require_supported_deployment_crypto_path(state: &State, method: &str) -> Result<(), String> {
    if state
        .deployment_crypto_policy
        .as_ref()
        .is_none_or(|policy| policy.mode != zkfmi_crypto::mode::PqcMode::On)
    {
        return Ok(());
    }
    const PQC_ON_SUPPORTED_METHODS: &[&str] = &[
        #[cfg(feature = "research-cocode")]
        "defmivm.issueResearchCoCodePolicy",
        #[cfg(feature = "research-cocode")]
        "defmivm.issueResearchCoCodeBook",
        #[cfg(feature = "research-cocode")]
        "defmivm.issueResearchCoCodeProofBegin",
        #[cfg(feature = "research-cocode")]
        "defmivm.issueResearchCoCodeProofChunk",
        #[cfg(feature = "research-cocode")]
        "defmivm.issueResearchCoCodeCommit",
        "defmivm.issueApplication",
        #[cfg(feature = "research-pqc-notes")]
        "defmivm.issuePqcNoteBegin",
        #[cfg(feature = "research-pqc-notes")]
        "defmivm.issuePqcNoteProofChunk",
        #[cfg(feature = "research-pqc-notes")]
        "defmivm.issuePqcNoteCommit",
        #[cfg(feature = "research-pqc-notes")]
        "defmivm.issuePqcNoteAbort",
        #[cfg(feature = "research-pqc-notes")]
        "defmivm.issueResearchPqcNoteBegin",
        #[cfg(feature = "research-pqc-notes")]
        "defmivm.issueResearchPqcNoteProofChunk",
        #[cfg(feature = "research-pqc-notes")]
        "defmivm.issueResearchPqcNoteCommit",
        #[cfg(feature = "research-pqc-notes")]
        "defmivm.issueResearchPqcNoteAbort",
    ];

    if PQC_ON_SUPPORTED_METHODS.contains(&method) {
        Ok(())
    } else {
        Err(format!(
            "{method} is not enabled under the fresh PQC-on transaction allowlist"
        ))
    }
}

pub fn authorize(
    state: &State,
    params: &Map<String, Value>,
    statement: [u8; 32],
    authorizer: &QuorumAuthorizer,
) -> Result<(), String> {
    let before_root = state.root();
    let expected = params
        .get("expectedBeforeRoot")
        .and_then(Value::as_str)
        .ok_or_else(|| "expectedBeforeRoot must be a 32-byte hex string".to_string())?;
    if hex_array::<32>(expected, "expectedBeforeRoot")? != before_root {
        return Err("transaction was built against a stale state root".into());
    }
    let dto: ApprovalDto = field(params, "approval")?;
    if dto.approvals.len() > 64 {
        return Err("approval contains too many signers".into());
    }
    let mut node_ids = BTreeSet::new();
    let approvals = dto
        .approvals
        .into_iter()
        .map(|signed| {
            if !node_ids.insert(signed.node_id.clone()) {
                return Err("approval repeats a node identity".to_string());
            }
            Ok(NodeApproval {
                node_id: signed.node_id,
                signature: {
                    let bytes = hex::decode(&signed.signature)
                        .map_err(|_| "approval signature is not hex")?;
                    match authorizer
                        .deployment_crypto_policy()
                        .map(|policy| policy.mode)
                    {
                        Some(zkfmi_crypto::mode::PqcMode::Off) => {
                            ed25519_dalek::Signature::from_slice(&bytes).map_err(|_| {
                                "PQC-off approval requires a complete Ed25519 signature"
                            })?;
                        }
                        Some(zkfmi_crypto::mode::PqcMode::On) | None => {
                            zkfmi_crypto::hybrid::signature::HybridSignature::decode(&bytes)
                                .map_err(|_| "approval requires a complete hybrid signature")?;
                        }
                    }
                    bytes
                },
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let approval = QuorumApproval {
        suite: dto.suite,
        committee_digest: hex_array(&dto.committee_digest, "approval.committeeDigest")?,
        statement: hex_array(&dto.statement, "approval.statement")?,
        signer_epoch: dto.signer_epoch,
        domain: dto.domain,
        before_root: hex_array(&dto.before_root, "approval.beforeRoot")?,
        approvals,
    };
    if !authorizer.verify(&statement, &before_root, &approval) {
        return Err("k-of-n DeFMI approval is invalid".into());
    }
    Ok(())
}

fn field<T: DeserializeOwned>(params: &Map<String, Value>, name: &str) -> Result<T, String> {
    serde_json::from_value(
        params
            .get(name)
            .cloned()
            .ok_or_else(|| format!("missing transaction field {name}"))?,
    )
    .map_err(|error| format!("invalid transaction field {name}: {error}"))
}

pub fn require_keys(params: &Map<String, Value>, expected: &[&str]) -> Result<(), String> {
    if params.len() != expected.len() || expected.iter().any(|key| !params.contains_key(*key)) {
        return Err(format!(
            "transaction parameters must contain exactly {}",
            expected.join(", ")
        ));
    }
    Ok(())
}

fn hex_array<const N: usize>(value: &str, name: &str) -> Result<[u8; N], String> {
    hex::decode(value)
        .map_err(|_| format!("{name} is not hexadecimal"))?
        .try_into()
        .map_err(|bytes: Vec<u8>| format!("{name} has {} bytes; expected {N}", bytes.len()))
}

#[cfg(test)]
mod cross_domain_tests;

#[cfg(test)]
mod participant_tests;

#[cfg(test)]
#[cfg(test)]
mod tests;

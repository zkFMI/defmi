//! Application-neutral proof that a DeFMI reservation already exists.
//!
//! The full permit is confidential settlement material: its asset and note
//! references may reveal the order side through canonical ledger records.
//! Each matching node receives only a [`crate::admission::ReservationAdmission`]
//! and a share of the key protecting the full permit. The settlement service
//! opens the permit only after threshold authorization of the matched order.

use crate::application::ApplicationManifest;
use crate::{SdkError, SdkResult};
use curve25519_dalek::ristretto::CompressedRistretto;
use defmi::application_reservation::{ApplicationReserveMandate, ApplicationReserveScope};
use defmi::avalanche::{AvalancheClient, CanonicalCreditHold, CanonicalNoteReservation};
use defmi::facility::{
    CreditFacilityTransition, CreditTransitionKind, ReservationAuthorization,
    ReservationRole as DefmiReservationRole,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zkfmi_crypto::{
    hybrid::signature::{HybridSigner, HybridVerifier},
    key::KeyPurpose,
    traits::{Signer, Verifier},
};

const PERMIT_DOMAIN: &[u8] = b"ZKPI:DEFMI:APPLICATION-RESERVATION-PERMIT:v3";
const PERMIT_DIGEST_DOMAIN: &[u8] = b"ZKPI:DEFMI:APPLICATION-RESERVATION-DIGEST:v2";
const PERMIT_VERSION: u16 = 3;
const MAX_WIRE_BYTES: usize = 32 * 1024;
const MAX_UNIX_TIME: u64 = 253_402_300_799;
const ZERO: [u8; 32] = [0; 32];

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReservationRole {
    /// Inventory or cash committed by a standing liquidity provider.
    Maker,
    /// Inventory or cash committed when an arriving order is submitted.
    Taker,
    /// A role-neutral application hold. A CLOB order may take liquidity on
    /// arrival and supply its remainder later, without becoming an RFQ.
    Application,
}

impl ReservationRole {
    const fn tag(self) -> u8 {
        match self {
            Self::Maker => 1,
            Self::Taker => 2,
            Self::Application => 3,
        }
    }
}

/// DeFMI-signed, privacy-preserving reservation authority for one application
/// order.  The permit is intentionally application-neutral: QOMM, OCLOB, and
/// future SDK applications can use the same verifier without sharing their
/// private order schema.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReservationPermit {
    pub version: u16,
    pub role: ReservationRole,
    pub application_binding: [u8; 32],
    pub venue_id: [u8; 32],
    pub defmi_id: [u8; 32],
    pub canonical_state_root: [u8; 32],
    pub accepted_height: u64,
    pub order_commitment: [u8; 32],
    pub participant_handle: [u8; 32],
    /// Anonymous legal-entity commitment accepted by the identity boundary.
    /// It is not an account address and cannot be used to recover the owner.
    pub entity_commitment: [u8; 32],
    pub reservation_id: [u8; 32],
    pub facility_id: [u8; 32],
    pub asset_id: [u8; 32],
    pub amount_commitment: [u8; 32],
    /// One-time covenant note locked by the canonical reservation. Settlement
    /// consumes this identifier rather than naming an owner account.
    pub escrow_note_id: [u8; 32],
    /// Scope under which the application committee may consume the covenant.
    pub delegation_digest: [u8; 32],
    /// Pedersen commitment to the private buy/sell tag.  Its opening remains
    /// in the participant wallet and is Shamir-shared with the MPC nodes.
    pub side_commitment: [u8; 32],
    pub authority_digest: [u8; 32],
    pub reserve_receipt_digest: [u8; 32],
    pub reservation_sequence: u64,
    pub valid_until: u64,
    pub signer_public: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Private request to an authorized DeFMI permit issuer. The issuer obtains
/// canonical evidence from its own trusted Avalanche client; the caller cannot
/// supply a purported readback. The authorization must bind this exact order
/// commitment, and the participant proves the commitment opening to the MPC.
#[derive(Clone, Copy)]
pub struct ReservationPermitIssue<'a> {
    pub application: &'a ApplicationManifest,
    pub role: ReservationRole,
    pub venue_id: [u8; 32],
    pub defmi_id: [u8; 32],
    pub order_commitment: [u8; 32],
    /// Fresh wallet secret used only at the private issuance boundary. The
    /// ledger must not publish the application's order commitment verbatim.
    pub order_authorization_salt: [u8; 32],
    pub participant_handle: [u8; 32],
    pub side_commitment: [u8; 32],
    pub transition: &'a CreditFacilityTransition,
    pub authorization: &'a ReservationAuthorization,
    pub valid_until: u64,
    pub observed_at: u64,
}

#[derive(Clone, Copy)]
pub struct ApplicationReservationPermitIssue<'a> {
    pub application: &'a ApplicationManifest,
    pub scope: &'a ApplicationReserveScope,
    pub mandate: &'a ApplicationReserveMandate,
    pub order_commitment: [u8; 32],
    pub order_authorization_salt: [u8; 32],
    pub observed_at: u64,
}

impl ReservationPermit {
    /// Issue only after the role-neutral note reserve is finalized on the
    /// configured DeFMI deployment. The private mandate is checked against its
    /// exact canonical digest, never inserted into an RPC transaction itself.
    pub fn issue_from_application_reservation<C: AvalancheClient + ?Sized>(
        client: &C,
        input: ApplicationReservationPermitIssue<'_>,
        signer: &HybridSigner,
    ) -> SdkResult<Self> {
        let ApplicationReservationPermitIssue {
            application,
            scope,
            mandate,
            order_commitment,
            order_authorization_salt,
            observed_at,
        } = input;
        mandate.verify(scope, observed_at).map_err(invalid)?;
        let application_binding = application.digest()?;
        if scope.application_binding != application_binding
            || mandate.request_commitment
                != order_authorization_commitment(order_commitment, order_authorization_salt)?
        {
            return Err(invalid(
                "application reserve belongs to another request or application",
            ));
        }
        let before = client.state_root().map_err(SdkError::InvalidFinality)?;
        let canonical = client
            .application_reservation_snapshot(mandate.hold_id)
            .map_err(SdkError::InvalidFinality)?;
        let hold = client
            .credit_hold_snapshot(mandate.hold_id)
            .map_err(SdkError::InvalidFinality)?;
        let after = client.state_root().map_err(SdkError::InvalidFinality)?;
        if before == ZERO
            || before != after
            || canonical.state_root != before
            || hold.state_root != before
        {
            return Err(invalid(
                "application reservation readbacks do not share a stable root",
            ));
        }
        if canonical.binding != mandate.binding().map_err(invalid)?
            || canonical.sequence != 0
            || canonical.remaining_commitment != mandate.amount_commitment
            || canonical.head_receipt != canonical.reserve_receipt_digest
            || canonical.remaining_opening.is_some()
            || canonical.accepted_height == 0
            || canonical.status != "active"
            || canonical.settlement_digest != ZERO
            || canonical.escrow_note_id == ZERO
            || canonical.proof_digest == ZERO
            || canonical.reserve_receipt_digest == ZERO
            || hold.hold_id != mandate.hold_id
            || hold.facility_id != mandate.facility_id
            || hold.query_commitment != mandate.request_commitment
            || hold.amount_commitment != mandate.amount_commitment
            || hold.expires_at != mandate.valid_until
            || hold.status != "active"
            || hold.settlement_digest != ZERO
            || hold.created_sequence == 0
            || hold.created_sequence != hold.updated_sequence
        {
            return Err(invalid(
                "application reservation is not the untouched canonical hold for this mandate",
            ));
        }
        Self {
            version: PERMIT_VERSION,
            role: ReservationRole::Application,
            application_binding,
            venue_id: scope.venue_id,
            defmi_id: scope.defmi_id,
            canonical_state_root: before,
            accepted_height: canonical.accepted_height,
            order_commitment,
            participant_handle: mandate.participant_handle,
            entity_commitment: mandate.entity_commitment,
            reservation_id: mandate.hold_id,
            facility_id: mandate.facility_id,
            asset_id: mandate.asset_id,
            amount_commitment: mandate.amount_commitment,
            escrow_note_id: canonical.escrow_note_id,
            delegation_digest: canonical.binding.delegation_digest,
            side_commitment: mandate.settlement_terms_commitment,
            authority_digest: canonical.binding.mandate_digest,
            reserve_receipt_digest: canonical.reserve_receipt_digest,
            reservation_sequence: hold.created_sequence,
            valid_until: mandate.valid_until,
            signer_public: signer.public_key(),
            signature: Vec::new(),
        }
        .sign(signer)
    }

    /// Read an active anonymous-note reservation and credit hold at one stable
    /// canonical root before signing an application permit. Any read error or
    /// concurrent state change fails closed; callers can retry the whole read.
    ///
    /// `client` must be configured by the issuer, not selected by a requesting
    /// participant. The permit is an issuer attestation to a canonical readback,
    /// not a consensus proof or a substitute for checking the live hold when
    /// settling. No owner account or post-match owner signature is required.
    pub fn issue_from_avalanche<C: AvalancheClient + ?Sized>(
        client: &C,
        input: ReservationPermitIssue<'_>,
        signer: &HybridSigner,
    ) -> SdkResult<Self> {
        let before_root = client.state_root().map_err(SdkError::InvalidFinality)?;
        let canonical = client
            .note_reservation_snapshot(input.transition.hold_id)
            .map_err(SdkError::InvalidFinality)?;
        let hold = client
            .credit_hold_snapshot(input.transition.hold_id)
            .map_err(SdkError::InvalidFinality)?;
        let after_root = client.state_root().map_err(SdkError::InvalidFinality)?;
        if before_root == ZERO
            || before_root != after_root
            || canonical.state_root != before_root
            || hold.state_root != before_root
        {
            return Err(SdkError::InvalidFinality(
                "reservation reads do not share one stable canonical state root".into(),
            ));
        }
        Self::issue_from_canonical_note(input, &canonical, &hold, signer)
    }

    fn issue_from_canonical_note(
        input: ReservationPermitIssue<'_>,
        canonical: &CanonicalNoteReservation,
        hold: &CanonicalCreditHold,
        signer: &HybridSigner,
    ) -> SdkResult<Self> {
        let ReservationPermitIssue {
            application,
            role,
            venue_id,
            defmi_id,
            order_commitment,
            order_authorization_salt,
            participant_handle,
            side_commitment,
            transition,
            authorization,
            valid_until,
            observed_at,
        } = input;

        let expected_role = match role {
            ReservationRole::Maker => DefmiReservationRole::Maker,
            ReservationRole::Taker => DefmiReservationRole::Taker,
            ReservationRole::Application => {
                return Err(invalid(
                    "application reservations must use their dedicated canonical issuer",
                ))
            }
        };
        if authorization.role != expected_role {
            return Err(invalid(
                "reservation permit role does not match the DeFMI authorization",
            ));
        }
        if transition.kind != CreditTransitionKind::Hold
            || canonical.status != "active"
            || canonical.settlement_digest != ZERO
        {
            return Err(invalid(
                "reservation permit requires an active, unconsumed canonical hold",
            ));
        }
        if canonical.accepted_height == 0
            || canonical.state_root == ZERO
            || canonical.proof_digest == ZERO
            || canonical.escrow_note_id == ZERO
            || canonical.delegation_digest == ZERO
        {
            return Err(invalid(
                "canonical note reservation lacks accepted readback evidence",
            ));
        }
        if canonical.hold_id != transition.hold_id
            || canonical.amount_commitment != transition.amount_commitment
            || canonical.asset_id != authorization.asset_id
        {
            return Err(invalid(
                "canonical note reservation does not match its transition or authorization",
            ));
        }
        let reserve_receipt_digest = authorization.statement(transition).map_err(|error| {
            invalid(format!(
                "DeFMI reservation authorization is invalid: {error}"
            ))
        })?;
        if canonical.reserve_receipt_digest != reserve_receipt_digest {
            return Err(invalid(
                "canonical note reservation names another reserve receipt",
            ));
        }
        if observed_at == 0
            || valid_until < observed_at
            || valid_until > transition.expires_at
            || valid_until > MAX_UNIX_TIME
        {
            return Err(invalid(
                "reservation permit validity is outside the canonical hold lifetime",
            ));
        }
        let reservation_sequence = transition
            .before_sequence
            .checked_add(1)
            .ok_or_else(|| invalid("reservation sequence overflows"))?;
        let authority = order_authorization_commitment(order_commitment, order_authorization_salt)?;
        if transition.query_commitment != authority
            || hold.hold_id != transition.hold_id
            || hold.facility_id != transition.facility_id
            || hold.query_commitment != authority
            || hold.amount_commitment != transition.amount_commitment
            || hold.expires_at != transition.expires_at
            || hold.status != "active"
            || hold.settlement_digest != ZERO
            || hold.created_sequence != reservation_sequence
            || hold.updated_sequence != reservation_sequence
        {
            return Err(invalid(
                "canonical credit hold is not the untouched reservation for this exact order",
            ));
        }

        Self {
            version: PERMIT_VERSION,
            role,
            application_binding: application.digest()?,
            venue_id,
            defmi_id,
            canonical_state_root: canonical.state_root,
            accepted_height: canonical.accepted_height,
            order_commitment,
            participant_handle,
            entity_commitment: authorization.entity_commitment,
            reservation_id: transition.hold_id,
            facility_id: transition.facility_id,
            asset_id: authorization.asset_id,
            amount_commitment: transition.amount_commitment,
            escrow_note_id: canonical.escrow_note_id,
            delegation_digest: canonical.delegation_digest,
            side_commitment,
            authority_digest: authorization.authorization_digest,
            reserve_receipt_digest,
            reservation_sequence,
            valid_until,
            signer_public: signer.public_key(),
            signature: Vec::new(),
        }
        .sign(signer)
    }

    pub fn validate(&self) -> SdkResult<()> {
        if self.version != PERMIT_VERSION
            || self.accepted_height == 0
            || self.valid_until == 0
            || self.valid_until > MAX_UNIX_TIME
            || self.signature.len() > 3373
        {
            return Err(invalid("reservation permit header is invalid"));
        }
        for (name, value) in [
            ("application binding", self.application_binding),
            ("venue id", self.venue_id),
            ("DeFMI id", self.defmi_id),
            ("canonical state root", self.canonical_state_root),
            ("order commitment", self.order_commitment),
            ("participant handle", self.participant_handle),
            ("entity commitment", self.entity_commitment),
            ("reservation id", self.reservation_id),
            ("facility id", self.facility_id),
            ("asset id", self.asset_id),
            ("amount commitment", self.amount_commitment),
            ("escrow note id", self.escrow_note_id),
            ("delegation digest", self.delegation_digest),
            ("side commitment", self.side_commitment),
            ("authority digest", self.authority_digest),
            ("reserve receipt digest", self.reserve_receipt_digest),
        ] {
            if value == ZERO {
                return Err(invalid(format!("{name} cannot be zero")));
            }
        }
        for (name, point) in [
            ("participant handle", self.participant_handle),
            ("amount commitment", self.amount_commitment),
            ("side commitment", self.side_commitment),
        ] {
            if CompressedRistretto(point).decompress().is_none() {
                return Err(invalid(format!("{name} is not a canonical point")));
            }
        }
        if self.signer_public.len() != 1984 {
            return Err(invalid("reservation permit requires a hybrid signer"));
        }
        Ok(())
    }

    fn unsigned_body(&self) -> SdkResult<Vec<u8>> {
        self.validate()?;
        let mut body = Vec::with_capacity(PERMIT_DOMAIN.len() + 32 * 17 + 32);
        body.extend_from_slice(PERMIT_DOMAIN);
        body.extend_from_slice(&self.version.to_be_bytes());
        body.push(self.role.tag());
        for value in [
            self.application_binding,
            self.venue_id,
            self.defmi_id,
            self.canonical_state_root,
        ] {
            body.extend_from_slice(&value);
        }
        body.extend_from_slice(&self.accepted_height.to_be_bytes());
        for value in [
            self.order_commitment,
            self.participant_handle,
            self.entity_commitment,
            self.reservation_id,
            self.facility_id,
            self.asset_id,
            self.amount_commitment,
            self.escrow_note_id,
            self.delegation_digest,
            self.side_commitment,
            self.authority_digest,
            self.reserve_receipt_digest,
        ] {
            body.extend_from_slice(&value);
        }
        body.extend_from_slice(&self.reservation_sequence.to_be_bytes());
        body.extend_from_slice(&self.valid_until.to_be_bytes());
        body.extend_from_slice(&self.signer_public);
        Ok(body)
    }

    pub fn sign(mut self, key: &HybridSigner) -> SdkResult<Self> {
        if self.signer_public != key.public_key() || !self.signature.is_empty() {
            return Err(invalid(
                "reservation permit signing key or initial signature is invalid",
            ));
        }
        self.signature = key
            .sign(KeyPurpose::SettlementInstruction, &self.unsigned_body()?)
            .map_err(|_| invalid("reservation permit signing failed"))?;
        Ok(self)
    }

    pub fn verify(
        &self,
        expected_application: [u8; 32],
        expected_defmi: [u8; 32],
        trusted_signer: &[u8],
        now: u64,
    ) -> SdkResult<()> {
        if self.application_binding != expected_application
            || self.defmi_id != expected_defmi
            || self.signer_public != trusted_signer
            || now > self.valid_until
            || self.signature.len() != 3373
        {
            return Err(invalid(
                "reservation permit application, DeFMI, signer, time, or signature is invalid",
            ));
        }
        HybridVerifier
            .verify(
                KeyPurpose::SettlementInstruction,
                trusted_signer,
                &self.unsigned_body()?,
                &self.signature,
            )
            .map_err(|_| invalid("reservation permit signature does not verify"))
    }

    pub fn digest(&self) -> SdkResult<[u8; 32]> {
        if self.signature.len() != 3373 {
            return Err(invalid("reservation permit is not signed"));
        }
        Ok(Sha256::new()
            .chain_update(PERMIT_DIGEST_DOMAIN)
            .chain_update(self.unsigned_body()?)
            .chain_update(&self.signature)
            .finalize()
            .into())
    }

    pub fn encode(&self) -> SdkResult<Vec<u8>> {
        self.digest()?;
        let wire = serde_json::to_vec(self)
            .map_err(|error| invalid(format!("reservation permit cannot be encoded: {error}")))?;
        if wire.len() > MAX_WIRE_BYTES {
            return Err(invalid("reservation permit exceeds its wire bound"));
        }
        Ok(wire)
    }

    pub fn decode(wire: &[u8]) -> SdkResult<Self> {
        if wire.is_empty() || wire.len() > MAX_WIRE_BYTES {
            return Err(invalid("reservation permit wire is outside its bound"));
        }
        let permit: Self = serde_json::from_slice(wire)
            .map_err(|error| invalid(format!("reservation permit wire is invalid: {error}")))?;
        permit.digest()?;
        Ok(permit)
    }
}

fn invalid(message: impl Into<String>) -> SdkError {
    SdkError::InvalidExecution(message.into())
}

/// Private wallet binding used as the DeFMI authorization/query commitment.
/// The random 32-byte salt is never sent to matching nodes or the coordinator.
pub fn order_authorization_commitment(order: [u8; 32], salt: [u8; 32]) -> SdkResult<[u8; 32]> {
    if order == ZERO || salt == ZERO {
        return Err(invalid(
            "order authorization needs an order and a fresh secret salt",
        ));
    }
    Ok(Sha256::new()
        .chain_update(b"ZKPI:DEFMI:PRIVATE-ORDER-AUTHORIZATION:v1")
        .chain_update(order)
        .chain_update(salt)
        .finalize()
        .into())
}

#[cfg(test)]
mod tests;

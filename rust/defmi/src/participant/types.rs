use super::*;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParticipantRole {
    CentralBank,
    Csd,
    Ccp,
    SettlementBank,
    Custodian,
    BrokerDealer,
    Maker,
    Taker,
    StreamAttestor,
    CreditAssessor,
    Guarantor,
    LiquidityProvider,
    Servicer,
    Regulator,
    MpcOperator,
    CredentialIssuer,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyPurpose {
    Admin,
    Settlement,
    Quote,
    MpcInput,
    Emergency,
}

impl KeyPurpose {
    pub(super) fn tag(self) -> u8 {
        match self {
            Self::Admin => 1,
            Self::Settlement => 2,
            Self::Quote => 3,
            Self::MpcInput => 4,
            Self::Emergency => 5,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PurposeKey {
    pub public_key: [u8; 32],
    pub pq_public_key: Vec<u8>,
    pub epoch: u64,
}

impl PurposeKey {
    pub(super) fn validate(&self) -> Result<(), ParticipantError> {
        if self.epoch == 0 || self.pq_public_key.len() != zkfmi_crypto::suite::ML_DSA_65_PK_BYTES {
            return Err(ParticipantError::InvalidKey);
        }
        verifying_key(&self.public_key).map(|_| ())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ParticipantKeys {
    pub admin: PurposeKey,
    pub settlement: PurposeKey,
    pub quote: PurposeKey,
    pub mpc_input: PurposeKey,
    pub emergency: PurposeKey,
}

impl ParticipantKeys {
    pub fn key(&self, purpose: KeyPurpose) -> &PurposeKey {
        match purpose {
            KeyPurpose::Admin => &self.admin,
            KeyPurpose::Settlement => &self.settlement,
            KeyPurpose::Quote => &self.quote,
            KeyPurpose::MpcInput => &self.mpc_input,
            KeyPurpose::Emergency => &self.emergency,
        }
    }

    pub(super) fn key_mut(&mut self, purpose: KeyPurpose) -> &mut PurposeKey {
        match purpose {
            KeyPurpose::Admin => &mut self.admin,
            KeyPurpose::Settlement => &mut self.settlement,
            KeyPurpose::Quote => &mut self.quote,
            KeyPurpose::MpcInput => &mut self.mpc_input,
            KeyPurpose::Emergency => &mut self.emergency,
        }
    }

    pub(super) fn validate(&self) -> Result<(), ParticipantError> {
        let keys = [
            &self.admin,
            &self.settlement,
            &self.quote,
            &self.mpc_input,
            &self.emergency,
        ];
        for key in keys {
            key.validate()?;
        }
        if keys
            .iter()
            .map(|key| key.public_key)
            .collect::<BTreeSet<_>>()
            .len()
            != keys.len()
            || keys
                .iter()
                .map(|key| &key.pq_public_key)
                .collect::<BTreeSet<_>>()
                .len()
                != keys.len()
        {
            return Err(ParticipantError::InvalidKey);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParticipantStatus {
    Active,
    Suspended,
    Revoked,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ParticipantRecord {
    pub participant_id: Identifier,
    pub legal_entity_credential_commitment: Commitment,
    pub credential_issuer_id: Identifier,
    pub credential_scheme_digest: Commitment,
    pub jurisdiction: String,
    pub roles: BTreeSet<ParticipantRole>,
    pub keys: ParticipantKeys,
    pub policy_digest: Commitment,
    pub valid_from: u64,
    pub valid_until: u64,
    pub sequence: u64,
    pub status: ParticipantStatus,
}

impl ParticipantRecord {
    pub fn validate(&self) -> Result<(), ParticipantError> {
        if [
            self.participant_id,
            self.legal_entity_credential_commitment,
            self.credential_issuer_id,
            self.credential_scheme_digest,
            self.policy_digest,
        ]
        .contains(&ZERO)
            || !valid_ascii(&self.jurisdiction, 32)
            || self.roles.is_empty()
            || !valid_window(self.valid_from, self.valid_until)
            || self.sequence != 0
            || self.status != ParticipantStatus::Active
        {
            return Err(ParticipantError::InvalidParticipant);
        }
        self.keys.validate()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegistryConfiguration {
    pub operation_id: Identifier,
    pub domain_id: Identifier,
    pub template_digest: Commitment,
    pub schema_digest: Commitment,
    pub template_version: u32,
}

impl RegistryConfiguration {
    pub fn statement(&self) -> Result<Commitment, ParticipantError> {
        if [
            self.operation_id,
            self.domain_id,
            self.template_digest,
            self.schema_digest,
        ]
        .contains(&ZERO)
            || self.template_version == 0
        {
            return Err(ParticipantError::InvalidConfiguration);
        }
        digest(CONFIG_DOMAIN, self)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegisterParticipant {
    pub operation_id: Identifier,
    pub participant: ParticipantRecord,
}

impl RegisterParticipant {
    pub fn statement(&self) -> Result<Commitment, ParticipantError> {
        if self.operation_id == ZERO {
            return Err(ParticipantError::InvalidParticipant);
        }
        self.participant.validate()?;
        digest(PARTICIPANT_DOMAIN, self)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParticipantControlKind {
    Activate,
    Suspend,
    Revoke,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ParticipantControl {
    pub operation_id: Identifier,
    pub participant_id: Identifier,
    pub expected_sequence: u64,
    pub kind: ParticipantControlKind,
    pub reason_digest: Commitment,
}

impl ParticipantControl {
    pub fn statement(&self) -> Result<Commitment, ParticipantError> {
        if [self.operation_id, self.participant_id, self.reason_digest].contains(&ZERO) {
            return Err(ParticipantError::InvalidControl);
        }
        digest(CONTROL_DOMAIN, self)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RotateParticipantKey {
    pub operation_id: Identifier,
    pub participant_id: Identifier,
    pub expected_sequence: u64,
    pub purpose: KeyPurpose,
    pub new_key: PurposeKey,
}

impl RotateParticipantKey {
    pub fn statement(&self) -> Result<Commitment, ParticipantError> {
        if [self.operation_id, self.participant_id].contains(&ZERO) {
            return Err(ParticipantError::InvalidControl);
        }
        self.new_key.validate()?;
        digest(KEY_ROTATION_DOMAIN, self)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EntityApproval {
    pub participant_id: Identifier,
    pub key_purpose: KeyPurpose,
    pub key_epoch: u64,
    pub statement: Commitment,
    pub signature: Vec<u8>,
}

impl EntityApproval {
    pub fn sign(
        participant_id: Identifier,
        domain_id: &Identifier,
        purpose: KeyPurpose,
        epoch: u64,
        statement: Commitment,
        classical: &ed25519_dalek::SigningKey,
        pq: &zkfmi_crypto::backend::MlDsa65Signer,
    ) -> Result<Self, ParticipantError> {
        let body = Self::signing_body(domain_id, purpose, epoch, &statement);
        let mut signature = ed25519_dalek::Signer::sign(classical, &body)
            .to_bytes()
            .to_vec();
        signature.extend(
            zkfmi_crypto::traits::Signer::sign(
                pq,
                zkfmi_crypto::key::KeyPurpose::Attestation,
                &body,
            )
            .map_err(|_| ParticipantError::InvalidEntityApproval)?,
        );
        Ok(Self {
            participant_id,
            key_purpose: purpose,
            key_epoch: epoch,
            statement,
            signature,
        })
    }

    pub fn verify_signature(
        &self,
        domain_id: &Identifier,
        key: &PurposeKey,
    ) -> Result<(), ParticipantError> {
        key.validate()?;
        if self.key_epoch != key.epoch
            || self.signature.len() != 64 + zkfmi_crypto::suite::ML_DSA_65_SIG_BYTES
        {
            return Err(ParticipantError::InvalidEntityApproval);
        }
        let body = Self::signing_body(domain_id, self.key_purpose, self.key_epoch, &self.statement);
        let classical: [u8; 64] = self.signature[..64]
            .try_into()
            .map_err(|_| ParticipantError::InvalidEntityApproval)?;
        verifying_key(&key.public_key)?
            .verify(&body, &Signature::from_bytes(&classical))
            .map_err(|_| ParticipantError::InvalidEntityApproval)?;
        zkfmi_crypto::traits::Verifier::verify(
            &zkfmi_crypto::backend::MlDsa65Verifier,
            zkfmi_crypto::key::KeyPurpose::Attestation,
            &key.pq_public_key,
            &body,
            &self.signature[64..],
        )
        .map_err(|_| ParticipantError::InvalidEntityApproval)
    }

    pub fn signing_body(
        domain_id: &Identifier,
        purpose: KeyPurpose,
        epoch: u64,
        statement: &Commitment,
    ) -> Vec<u8> {
        let mut body = Vec::with_capacity(32 + 32 + 8 + 1 + ENTITY_SIGNATURE_DOMAIN.len());
        body.extend(ENTITY_SIGNATURE_DOMAIN);
        body.extend(domain_id);
        body.push(purpose.tag());
        body.extend(epoch.to_be_bytes());
        body.extend(statement);
        body
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountBindingKind {
    Cash,
    Securities,
    Collateral,
    Fee,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccountBinding {
    pub operation_id: Identifier,
    pub binding_id: Identifier,
    pub participant_id: Identifier,
    pub account_commitment: Commitment,
    pub asset_id: Identifier,
    pub kind: AccountBindingKind,
    pub control_proof_digest: Commitment,
    pub valid_from: u64,
    pub valid_until: u64,
    pub expected_participant_sequence: u64,
    pub sequence: u64,
    pub active: bool,
}

impl AccountBinding {
    pub fn statement(&self) -> Result<Commitment, ParticipantError> {
        if [
            self.operation_id,
            self.binding_id,
            self.participant_id,
            self.account_commitment,
            self.asset_id,
            self.control_proof_digest,
        ]
        .contains(&ZERO)
            || !valid_window(self.valid_from, self.valid_until)
            || self.sequence != 0
            || !self.active
        {
            return Err(ParticipantError::InvalidBinding);
        }
        digest(ACCOUNT_BINDING_DOMAIN, self)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MpcServiceKind {
    QommMatching,
    PrivateAnalytics,
    CrossDomainDvp,
    Other,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceStatus {
    Active,
    Suspended,
    Retired,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MpcServiceMember {
    pub node_id: Identifier,
    pub operator_participant_id: Identifier,
    pub public_key: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MpcService {
    pub operation_id: Identifier,
    pub service_id: Identifier,
    pub kind: MpcServiceKind,
    pub program_digest: Commitment,
    pub schema_digest: Commitment,
    pub committee_epoch: u64,
    pub threshold: u16,
    pub members: Vec<MpcServiceMember>,
    pub valid_from: u64,
    pub valid_until: u64,
    pub sequence: u64,
    pub status: ServiceStatus,
}

impl MpcService {
    pub fn statement(&self) -> Result<Commitment, ParticipantError> {
        if [
            self.operation_id,
            self.service_id,
            self.program_digest,
            self.schema_digest,
        ]
        .contains(&ZERO)
            || self.committee_epoch == 0
            || self.sequence != 0
            || self.status != ServiceStatus::Active
            || !valid_window(self.valid_from, self.valid_until)
            || self.members.is_empty()
            || self.members.len() > 64
            || !(1..=self.members.len()).contains(&usize::from(self.threshold))
        {
            return Err(ParticipantError::InvalidService);
        }
        let mut previous = None;
        let mut operators = BTreeSet::new();
        let mut keys = BTreeSet::new();
        for member in &self.members {
            if [member.node_id, member.operator_participant_id].contains(&ZERO)
                || previous.is_some_and(|node_id| node_id >= member.node_id)
                || !operators.insert(member.operator_participant_id)
                || !keys.insert(member.public_key)
            {
                return Err(ParticipantError::InvalidService);
            }
            verifying_key(&member.public_key)?;
            previous = Some(member.node_id);
        }
        digest(SERVICE_DOMAIN, self)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ParticipantServiceBinding {
    pub operation_id: Identifier,
    pub binding_id: Identifier,
    pub participant_id: Identifier,
    pub service_id: Identifier,
    pub service_epoch: u64,
    pub input_public_key: [u8; 32],
    pub capability_digest: Commitment,
    pub valid_from: u64,
    pub valid_until: u64,
    pub expected_participant_sequence: u64,
    pub sequence: u64,
    pub active: bool,
}

impl ParticipantServiceBinding {
    pub fn statement(&self) -> Result<Commitment, ParticipantError> {
        if [
            self.operation_id,
            self.binding_id,
            self.participant_id,
            self.service_id,
            self.input_public_key,
            self.capability_digest,
        ]
        .contains(&ZERO)
            || self.service_epoch == 0
            || !valid_window(self.valid_from, self.valid_until)
            || self.sequence != 0
            || !self.active
        {
            return Err(ParticipantError::InvalidBinding);
        }
        verifying_key(&self.input_public_key)?;
        digest(SERVICE_BINDING_DOMAIN, self)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MandateRole {
    Maker,
    Taker,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MandateStatus {
    Active,
    Suspended,
    Revoked,
    Expired,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StandingMandate {
    pub operation_id: Identifier,
    pub mandate_id: Identifier,
    pub participant_id: Identifier,
    pub service_id: Identifier,
    pub service_binding_id: Identifier,
    pub role: MandateRole,
    pub account_binding_ids: Vec<Identifier>,
    pub permitted_asset_ids: Vec<Identifier>,
    pub permitted_destination_domains: Vec<Identifier>,
    pub limit_commitment: Commitment,
    pub limit_policy_digest: Commitment,
    pub settlement_policy_digest: Commitment,
    pub max_active_reservations: u32,
    pub active_reservations: u32,
    pub valid_from: u64,
    pub valid_until: u64,
    pub expected_participant_sequence: u64,
    pub sequence: u64,
    pub automatic_settlement: bool,
    pub status: MandateStatus,
}

impl StandingMandate {
    pub fn statement(&self) -> Result<Commitment, ParticipantError> {
        if [
            self.operation_id,
            self.mandate_id,
            self.participant_id,
            self.service_id,
            self.service_binding_id,
            self.limit_commitment,
            self.limit_policy_digest,
            self.settlement_policy_digest,
        ]
        .contains(&ZERO)
            || self.account_binding_ids.is_empty()
            || self.permitted_asset_ids.is_empty()
            || self.account_binding_ids.len() > 64
            || self.permitted_asset_ids.len() > 64
            || self.permitted_destination_domains.len() > 64
            || !strict_identifiers(&self.account_binding_ids)
            || !strict_identifiers(&self.permitted_asset_ids)
            || !strict_identifiers(&self.permitted_destination_domains)
            || self.max_active_reservations == 0
            || self.active_reservations != 0
            || !valid_window(self.valid_from, self.valid_until)
            || self.sequence != 0
            || !self.automatic_settlement
            || self.status != MandateStatus::Active
        {
            return Err(ParticipantError::InvalidMandate);
        }
        digest(MANDATE_DOMAIN, self)
    }
}

pub(super) fn strict_identifiers(values: &[Identifier]) -> bool {
    values.windows(2).all(|pair| pair[0] < pair[1]) && !values.contains(&ZERO)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MandateControlKind {
    Activate,
    Suspend,
    Revoke,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MandateControl {
    pub operation_id: Identifier,
    pub mandate_id: Identifier,
    pub expected_mandate_sequence: u64,
    pub kind: MandateControlKind,
    pub reason_digest: Commitment,
}

impl MandateControl {
    pub fn statement(&self) -> Result<Commitment, ParticipantError> {
        if [self.operation_id, self.mandate_id, self.reason_digest].contains(&ZERO) {
            return Err(ParticipantError::InvalidControl);
        }
        digest(MANDATE_CONTROL_DOMAIN, self)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReservationStatus {
    Active,
    Consumed,
    Released,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MandateReservation {
    pub operation_id: Identifier,
    pub reservation_id: Identifier,
    pub mandate_id: Identifier,
    pub service_id: Identifier,
    pub service_epoch: u64,
    pub account_binding_id: Identifier,
    pub asset_id: Identifier,
    pub amount_commitment: Commitment,
    pub underlying_reservation_digest: Commitment,
    pub admission_receipt_digest: Commitment,
    pub limit_proof_digest: Commitment,
    pub zkpi_digest: Commitment,
    pub expires_at: u64,
    pub expected_mandate_sequence: u64,
    pub status: ReservationStatus,
    pub settlement_digest: Commitment,
}

impl MandateReservation {
    pub fn statement(&self) -> Result<Commitment, ParticipantError> {
        if [
            self.operation_id,
            self.reservation_id,
            self.mandate_id,
            self.service_id,
            self.account_binding_id,
            self.asset_id,
            self.amount_commitment,
            self.underlying_reservation_digest,
            self.limit_proof_digest,
            self.zkpi_digest,
        ]
        .contains(&ZERO)
            || self.service_epoch == 0
            || self.expires_at == 0
            || self.expires_at > MAX_UNIX_TIME
            || self.status != ReservationStatus::Active
            || self.settlement_digest != ZERO
        {
            return Err(ParticipantError::InvalidReservation);
        }
        digest(RESERVATION_DOMAIN, self)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReservationTransitionKind {
    Consume,
    Release,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MandateReservationTransition {
    pub operation_id: Identifier,
    pub reservation_id: Identifier,
    pub expected_mandate_sequence: u64,
    pub kind: ReservationTransitionKind,
    pub settlement_digest: Commitment,
    pub transition_proof_digest: Commitment,
}

/// Evidence already verified by the enclosing QOMM/zkPI settlement executor.
/// It lets the standing mandate follow the canonical reserve into settlement
/// without a second Maker or Taker signature.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AutomaticReservationEvidence {
    pub underlying_reservation_digest: Commitment,
    pub amount_commitment: Commitment,
    pub asset_id: Identifier,
    pub role: MandateRole,
    pub settlement_digest: Commitment,
    pub transition_proof_digest: Commitment,
}

impl MandateReservationTransition {
    pub fn statement(&self) -> Result<Commitment, ParticipantError> {
        if [
            self.operation_id,
            self.reservation_id,
            self.transition_proof_digest,
        ]
        .contains(&ZERO)
            || (self.kind == ReservationTransitionKind::Consume && self.settlement_digest == ZERO)
            || (self.kind == ReservationTransitionKind::Release && self.settlement_digest != ZERO)
        {
            return Err(ParticipantError::InvalidReservation);
        }
        digest(RESERVATION_TRANSITION_DOMAIN, self)
    }
}

use super::*;

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ParticipantRegistry {
    pub configuration: Option<RegistryConfiguration>,
    pub participants: BTreeMap<String, ParticipantRecord>,
    pub account_bindings: BTreeMap<String, AccountBinding>,
    pub services: BTreeMap<String, MpcService>,
    pub service_bindings: BTreeMap<String, ParticipantServiceBinding>,
    pub mandates: BTreeMap<String, StandingMandate>,
    pub reservations: BTreeMap<String, MandateReservation>,
    pub consumed_operations: BTreeSet<String>,
}

impl ParticipantRegistry {
    pub fn is_empty(&self) -> bool {
        self.configuration.is_none()
            && self.participants.is_empty()
            && self.account_bindings.is_empty()
            && self.services.is_empty()
            && self.service_bindings.is_empty()
            && self.mandates.is_empty()
            && self.reservations.is_empty()
            && self.consumed_operations.is_empty()
    }

    pub fn validate(&self) -> Result<(), ParticipantError> {
        if self.is_empty() {
            return Ok(());
        }
        let configuration = self
            .configuration
            .as_ref()
            .ok_or(ParticipantError::RegistryNotConfigured)?;
        configuration.statement()?;
        if !self
            .consumed_operations
            .contains(&id_key(&configuration.operation_id))
        {
            return Err(ParticipantError::InvalidState);
        }
        for (key, participant) in &self.participants {
            let mut initial = participant.clone();
            initial.sequence = 0;
            initial.status = ParticipantStatus::Active;
            initial.validate()?;
            if key != &id_key(&participant.participant_id) {
                return Err(ParticipantError::InvalidState);
            }
        }
        for (key, service) in &self.services {
            service.statement()?;
            if key != &id_key(&service.service_id) {
                return Err(ParticipantError::InvalidState);
            }
            for member in &service.members {
                let operator = self.participant(&member.operator_participant_id)?;
                if !operator.roles.contains(&ParticipantRole::MpcOperator) {
                    return Err(ParticipantError::InvalidState);
                }
            }
        }
        for (key, binding) in &self.account_bindings {
            binding.statement()?;
            if key != &id_key(&binding.binding_id)
                || !self
                    .participants
                    .contains_key(&id_key(&binding.participant_id))
            {
                return Err(ParticipantError::InvalidState);
            }
        }
        for (key, binding) in &self.service_bindings {
            binding.statement()?;
            if key != &id_key(&binding.binding_id)
                || !self
                    .participants
                    .contains_key(&id_key(&binding.participant_id))
                || !self.services.contains_key(&id_key(&binding.service_id))
            {
                return Err(ParticipantError::InvalidState);
            }
        }
        let mut active_by_mandate: BTreeMap<String, u32> = BTreeMap::new();
        for (key, reservation) in &self.reservations {
            let mut initial = reservation.clone();
            initial.status = ReservationStatus::Active;
            initial.settlement_digest = ZERO;
            initial.statement()?;
            if key != &id_key(&reservation.reservation_id)
                || !self.mandates.contains_key(&id_key(&reservation.mandate_id))
            {
                return Err(ParticipantError::InvalidState);
            }
            if reservation.status == ReservationStatus::Active {
                let count = active_by_mandate
                    .entry(id_key(&reservation.mandate_id))
                    .or_default();
                *count = count
                    .checked_add(1)
                    .ok_or(ParticipantError::ArithmeticOverflow)?;
            }
        }
        for (key, mandate) in &self.mandates {
            let mut initial = mandate.clone();
            initial.active_reservations = 0;
            initial.sequence = 0;
            initial.status = MandateStatus::Active;
            initial.statement()?;
            if key != &id_key(&mandate.mandate_id)
                || !self
                    .participants
                    .contains_key(&id_key(&mandate.participant_id))
                || !self.services.contains_key(&id_key(&mandate.service_id))
                || mandate.active_reservations
                    != active_by_mandate.get(key).copied().unwrap_or_default()
            {
                return Err(ParticipantError::InvalidState);
            }
        }
        if self
            .consumed_operations
            .iter()
            .any(|key| key.len() != 64 || hex::decode(key).map_or(true, |bytes| bytes.len() != 32))
        {
            return Err(ParticipantError::InvalidState);
        }
        Ok(())
    }

    pub fn configure(
        &mut self,
        configuration: RegistryConfiguration,
    ) -> Result<Commitment, ParticipantError> {
        if self.configuration.is_some() {
            return Err(ParticipantError::RegistryAlreadyConfigured);
        }
        let statement = configuration.statement()?;
        self.consume_operation(&configuration.operation_id)?;
        self.configuration = Some(configuration);
        Ok(statement)
    }

    pub fn register_participant(
        &mut self,
        request: RegisterParticipant,
        now: u64,
    ) -> Result<Commitment, ParticipantError> {
        self.configuration()?;
        let statement = request.statement()?;
        if now < request.participant.valid_from || now > request.participant.valid_until {
            return Err(ParticipantError::OutsideValidityWindow);
        }
        let key = id_key(&request.participant.participant_id);
        if self.participants.contains_key(&key) {
            return Err(ParticipantError::DuplicateParticipant);
        }
        self.consume_operation(&request.operation_id)?;
        self.participants.insert(key, request.participant);
        Ok(statement)
    }

    pub fn control_participant(
        &mut self,
        request: ParticipantControl,
    ) -> Result<Commitment, ParticipantError> {
        self.configuration()?;
        let statement = request.statement()?;
        self.ensure_operation_unused(&request.operation_id)?;
        let participant = self.participant_mut(&request.participant_id)?;
        if participant.sequence != request.expected_sequence
            || participant.status == ParticipantStatus::Revoked
            || (request.kind == ParticipantControlKind::Activate
                && participant.status == ParticipantStatus::Active)
            || (request.kind == ParticipantControlKind::Suspend
                && participant.status != ParticipantStatus::Active)
        {
            return Err(ParticipantError::InvalidControl);
        }
        participant.status = match request.kind {
            ParticipantControlKind::Activate => ParticipantStatus::Active,
            ParticipantControlKind::Suspend => ParticipantStatus::Suspended,
            ParticipantControlKind::Revoke => ParticipantStatus::Revoked,
        };
        participant.sequence = participant
            .sequence
            .checked_add(1)
            .ok_or(ParticipantError::ArithmeticOverflow)?;
        self.consume_operation(&request.operation_id)?;
        Ok(statement)
    }

    pub fn rotate_key(
        &mut self,
        request: RotateParticipantKey,
        approval: &EntityApproval,
    ) -> Result<Commitment, ParticipantError> {
        let statement = request.statement()?;
        self.verify_approval(
            &request.participant_id,
            KeyPurpose::Admin,
            &statement,
            approval,
        )?;
        self.ensure_operation_unused(&request.operation_id)?;
        let participant = self.active_participant_mut(&request.participant_id)?;
        if participant.sequence != request.expected_sequence {
            return Err(ParticipantError::StaleSequence);
        }
        let current = participant.keys.key(request.purpose);
        if request.new_key.epoch != current.epoch + 1
            || request.new_key.public_key == current.public_key
            || request.new_key.pq_public_key == current.pq_public_key
        {
            return Err(ParticipantError::InvalidKey);
        }
        let mut rotated = participant.keys.clone();
        *rotated.key_mut(request.purpose) = request.new_key;
        rotated.validate()?;
        participant.keys = rotated;
        participant.sequence = participant
            .sequence
            .checked_add(1)
            .ok_or(ParticipantError::ArithmeticOverflow)?;
        participant.keys.validate()?;
        self.consume_operation(&request.operation_id)?;
        Ok(statement)
    }

    pub fn register_service(
        &mut self,
        service: MpcService,
        now: u64,
    ) -> Result<Commitment, ParticipantError> {
        self.configuration()?;
        let statement = service.statement()?;
        if now < service.valid_from || now > service.valid_until {
            return Err(ParticipantError::OutsideValidityWindow);
        }
        for member in &service.members {
            let operator = self.active_participant(&member.operator_participant_id, now)?;
            if !operator.roles.contains(&ParticipantRole::MpcOperator) {
                return Err(ParticipantError::MissingRole);
            }
        }
        let key = id_key(&service.service_id);
        if self.services.contains_key(&key) {
            return Err(ParticipantError::DuplicateService);
        }
        self.consume_operation(&service.operation_id)?;
        self.services.insert(key, service);
        Ok(statement)
    }

    pub fn bind_account(
        &mut self,
        binding: AccountBinding,
        approval: &EntityApproval,
        now: u64,
    ) -> Result<Commitment, ParticipantError> {
        let statement = binding.statement()?;
        self.verify_approval(
            &binding.participant_id,
            KeyPurpose::Settlement,
            &statement,
            approval,
        )?;
        self.ensure_operation_unused(&binding.operation_id)?;
        let participant = self.active_participant(&binding.participant_id, now)?;
        if participant.sequence != binding.expected_participant_sequence
            || binding.valid_from < participant.valid_from
            || binding.valid_until > participant.valid_until
        {
            return Err(ParticipantError::StaleSequence);
        }
        if self
            .account_bindings
            .contains_key(&id_key(&binding.binding_id))
        {
            return Err(ParticipantError::DuplicateBinding);
        }
        self.bump_participant_sequence(&binding.participant_id)?;
        self.consume_operation(&binding.operation_id)?;
        self.account_bindings
            .insert(id_key(&binding.binding_id), binding);
        Ok(statement)
    }

    pub fn bind_service(
        &mut self,
        binding: ParticipantServiceBinding,
        approval: &EntityApproval,
        now: u64,
    ) -> Result<Commitment, ParticipantError> {
        let statement = binding.statement()?;
        self.verify_approval(
            &binding.participant_id,
            KeyPurpose::MpcInput,
            &statement,
            approval,
        )?;
        self.ensure_operation_unused(&binding.operation_id)?;
        let participant = self.active_participant(&binding.participant_id, now)?;
        if participant.sequence != binding.expected_participant_sequence
            || binding.valid_from < participant.valid_from
            || binding.valid_until > participant.valid_until
        {
            return Err(ParticipantError::StaleSequence);
        }
        let service = self.active_service(&binding.service_id, now)?;
        if service.committee_epoch != binding.service_epoch
            || binding.valid_from < service.valid_from
            || binding.valid_until > service.valid_until
        {
            return Err(ParticipantError::InvalidBinding);
        }
        if self
            .service_bindings
            .contains_key(&id_key(&binding.binding_id))
        {
            return Err(ParticipantError::DuplicateBinding);
        }
        self.bump_participant_sequence(&binding.participant_id)?;
        self.consume_operation(&binding.operation_id)?;
        self.service_bindings
            .insert(id_key(&binding.binding_id), binding);
        Ok(statement)
    }

    pub fn create_mandate(
        &mut self,
        mandate: StandingMandate,
        approval: &EntityApproval,
        now: u64,
    ) -> Result<Commitment, ParticipantError> {
        let statement = mandate.statement()?;
        self.verify_approval(
            &mandate.participant_id,
            KeyPurpose::Settlement,
            &statement,
            approval,
        )?;
        self.ensure_operation_unused(&mandate.operation_id)?;
        let participant = self.active_participant(&mandate.participant_id, now)?;
        if participant.sequence != mandate.expected_participant_sequence
            || mandate.valid_from < participant.valid_from
            || mandate.valid_until > participant.valid_until
        {
            return Err(ParticipantError::StaleSequence);
        }
        let required_role = match mandate.role {
            MandateRole::Maker => ParticipantRole::Maker,
            MandateRole::Taker => ParticipantRole::Taker,
        };
        if !participant.roles.contains(&required_role) {
            return Err(ParticipantError::MissingRole);
        }
        let service = self.active_service(&mandate.service_id, now)?;
        if mandate.valid_from < service.valid_from || mandate.valid_until > service.valid_until {
            return Err(ParticipantError::InvalidMandate);
        }
        let service_binding = self
            .service_bindings
            .get(&id_key(&mandate.service_binding_id))
            .ok_or(ParticipantError::UnknownBinding)?;
        if !service_binding.active
            || service_binding.participant_id != mandate.participant_id
            || service_binding.service_id != mandate.service_id
            || service_binding.service_epoch != service.committee_epoch
            || mandate.valid_from < service_binding.valid_from
            || mandate.valid_until > service_binding.valid_until
        {
            return Err(ParticipantError::InvalidMandate);
        }
        for binding_id in &mandate.account_binding_ids {
            let binding = self
                .account_bindings
                .get(&id_key(binding_id))
                .ok_or(ParticipantError::UnknownBinding)?;
            if !binding.active
                || binding.participant_id != mandate.participant_id
                || !mandate.permitted_asset_ids.contains(&binding.asset_id)
                || mandate.valid_from < binding.valid_from
                || mandate.valid_until > binding.valid_until
            {
                return Err(ParticipantError::InvalidMandate);
            }
        }
        if self.mandates.contains_key(&id_key(&mandate.mandate_id)) {
            return Err(ParticipantError::DuplicateMandate);
        }
        self.bump_participant_sequence(&mandate.participant_id)?;
        self.consume_operation(&mandate.operation_id)?;
        self.mandates.insert(id_key(&mandate.mandate_id), mandate);
        Ok(statement)
    }

    pub fn control_mandate(
        &mut self,
        request: MandateControl,
        approval: &EntityApproval,
    ) -> Result<Commitment, ParticipantError> {
        let statement = request.statement()?;
        let participant_id = self
            .mandates
            .get(&id_key(&request.mandate_id))
            .ok_or(ParticipantError::UnknownMandate)?
            .participant_id;
        self.verify_approval(
            &participant_id,
            KeyPurpose::Settlement,
            &statement,
            approval,
        )?;
        self.ensure_operation_unused(&request.operation_id)?;
        let mandate = self
            .mandates
            .get_mut(&id_key(&request.mandate_id))
            .ok_or(ParticipantError::UnknownMandate)?;
        if mandate.sequence != request.expected_mandate_sequence
            || mandate.status == MandateStatus::Revoked
            || (mandate.active_reservations != 0 && request.kind == MandateControlKind::Revoke)
        {
            return Err(ParticipantError::InvalidControl);
        }
        mandate.status = match request.kind {
            MandateControlKind::Activate => MandateStatus::Active,
            MandateControlKind::Suspend => MandateStatus::Suspended,
            MandateControlKind::Revoke => MandateStatus::Revoked,
        };
        mandate.sequence = mandate
            .sequence
            .checked_add(1)
            .ok_or(ParticipantError::ArithmeticOverflow)?;
        self.consume_operation(&request.operation_id)?;
        Ok(statement)
    }

    /// Reserves one lane under an already signed standing mandate.
    ///
    /// This transition intentionally takes no fresh entity signature.  The
    /// standing mandate, pinned service epoch, zkPI digest, limit proof and
    /// underlying canonical-ledger reservation are the authorisation.
    pub fn reserve_under_mandate(
        &mut self,
        reservation: MandateReservation,
        now: u64,
    ) -> Result<Commitment, ParticipantError> {
        let statement = reservation.statement()?;
        self.ensure_operation_unused(&reservation.operation_id)?;
        let mandate = self
            .mandates
            .get(&id_key(&reservation.mandate_id))
            .cloned()
            .ok_or(ParticipantError::UnknownMandate)?;
        self.active_participant(&mandate.participant_id, now)?;
        let service = self.active_service(&mandate.service_id, now)?;
        if mandate.status != MandateStatus::Active
            || !mandate.automatic_settlement
            || now < mandate.valid_from
            || now > mandate.valid_until
            || reservation.expires_at > mandate.valid_until
            || reservation.expected_mandate_sequence != mandate.sequence
            || reservation.service_id != mandate.service_id
            || reservation.service_epoch != service.committee_epoch
            || !mandate
                .account_binding_ids
                .contains(&reservation.account_binding_id)
            || !mandate.permitted_asset_ids.contains(&reservation.asset_id)
            || mandate.active_reservations >= mandate.max_active_reservations
            || (mandate.role == MandateRole::Taker && reservation.admission_receipt_digest == ZERO)
            || (mandate.role == MandateRole::Maker && reservation.admission_receipt_digest != ZERO)
        {
            return Err(ParticipantError::InvalidReservation);
        }
        if self
            .reservations
            .contains_key(&id_key(&reservation.reservation_id))
            || self.reservations.values().any(|existing| {
                existing.underlying_reservation_digest == reservation.underlying_reservation_digest
            })
        {
            return Err(ParticipantError::DuplicateReservation);
        }
        let mandate = self
            .mandates
            .get_mut(&id_key(&reservation.mandate_id))
            .expect("mandate was validated");
        mandate.active_reservations = mandate
            .active_reservations
            .checked_add(1)
            .ok_or(ParticipantError::ArithmeticOverflow)?;
        mandate.sequence = mandate
            .sequence
            .checked_add(1)
            .ok_or(ParticipantError::ArithmeticOverflow)?;
        self.consume_operation(&reservation.operation_id)?;
        self.reservations
            .insert(id_key(&reservation.reservation_id), reservation);
        Ok(statement)
    }

    /// Consumes or expires a reservation without asking the participant to
    /// sign again.  The caller must apply the underlying balance/title
    /// transition atomically in the enclosing DeFMI state transition.
    pub fn transition_reservation(
        &mut self,
        request: MandateReservationTransition,
        now: u64,
    ) -> Result<Commitment, ParticipantError> {
        let statement = request.statement()?;
        self.ensure_operation_unused(&request.operation_id)?;
        let key = id_key(&request.reservation_id);
        let reservation = self
            .reservations
            .get(&key)
            .cloned()
            .ok_or(ParticipantError::UnknownReservation)?;
        if reservation.status != ReservationStatus::Active {
            return Err(ParticipantError::InvalidReservation);
        }
        let mandate = self
            .mandates
            .get(&id_key(&reservation.mandate_id))
            .ok_or(ParticipantError::UnknownMandate)?;
        if mandate.sequence != request.expected_mandate_sequence
            || (request.kind == ReservationTransitionKind::Consume
                && (now > reservation.expires_at || !mandate.automatic_settlement))
            || (request.kind == ReservationTransitionKind::Release && now < reservation.expires_at)
        {
            return Err(ParticipantError::InvalidReservation);
        }
        let mandate = self
            .mandates
            .get_mut(&id_key(&reservation.mandate_id))
            .expect("mandate was validated");
        mandate.active_reservations = mandate
            .active_reservations
            .checked_sub(1)
            .ok_or(ParticipantError::ArithmeticOverflow)?;
        mandate.sequence = mandate
            .sequence
            .checked_add(1)
            .ok_or(ParticipantError::ArithmeticOverflow)?;
        let reservation = self
            .reservations
            .get_mut(&key)
            .expect("reservation was validated");
        reservation.status = match request.kind {
            ReservationTransitionKind::Consume => ReservationStatus::Consumed,
            ReservationTransitionKind::Release => ReservationStatus::Released,
        };
        reservation.settlement_digest = request.settlement_digest;
        self.consume_operation(&request.operation_id)?;
        Ok(statement)
    }

    /// Atomically follows a proof-verified QOMM reserve into consumption.
    /// Returns `Ok(None)` for an older reserve that was not created through a
    /// participant module, preserving the existing settlement path.
    pub fn consume_linked_reservation(
        &mut self,
        evidence: AutomaticReservationEvidence,
        now: u64,
    ) -> Result<Option<Commitment>, ParticipantError> {
        self.automatic_transition(evidence, ReservationTransitionKind::Consume, now)
    }

    /// Atomically follows an expired underlying reserve into release.
    pub fn release_linked_reservation(
        &mut self,
        evidence: AutomaticReservationEvidence,
        now: u64,
    ) -> Result<Option<Commitment>, ParticipantError> {
        self.automatic_transition(evidence, ReservationTransitionKind::Release, now)
    }

    fn automatic_transition(
        &mut self,
        evidence: AutomaticReservationEvidence,
        kind: ReservationTransitionKind,
        now: u64,
    ) -> Result<Option<Commitment>, ParticipantError> {
        if [
            evidence.underlying_reservation_digest,
            evidence.amount_commitment,
            evidence.asset_id,
            evidence.transition_proof_digest,
        ]
        .contains(&ZERO)
            || (kind == ReservationTransitionKind::Consume && evidence.settlement_digest == ZERO)
            || (kind == ReservationTransitionKind::Release && evidence.settlement_digest != ZERO)
        {
            return Err(ParticipantError::InvalidReservation);
        }
        let matches = self
            .reservations
            .values()
            .filter(|reservation| {
                reservation.underlying_reservation_digest == evidence.underlying_reservation_digest
            })
            .map(|reservation| reservation.reservation_id)
            .collect::<Vec<_>>();
        let Some(reservation_id) = matches.first().copied() else {
            return Ok(None);
        };
        if matches.len() != 1 {
            return Err(ParticipantError::InvalidState);
        }
        let reservation = self
            .reservations
            .get(&id_key(&reservation_id))
            .ok_or(ParticipantError::UnknownReservation)?;
        let mandate = self
            .mandates
            .get(&id_key(&reservation.mandate_id))
            .ok_or(ParticipantError::UnknownMandate)?;
        if reservation.amount_commitment != evidence.amount_commitment
            || reservation.asset_id != evidence.asset_id
            || mandate.role != evidence.role
        {
            return Err(ParticipantError::InvalidReservation);
        }
        let expected_mandate_sequence = mandate.sequence;
        let operation_id = digest(
            AUTOMATIC_TRANSITION_DOMAIN,
            &(
                reservation_id,
                kind,
                evidence.settlement_digest,
                evidence.transition_proof_digest,
            ),
        )?;
        self.transition_reservation(
            MandateReservationTransition {
                operation_id,
                reservation_id,
                expected_mandate_sequence,
                kind,
                settlement_digest: evidence.settlement_digest,
                transition_proof_digest: evidence.transition_proof_digest,
            },
            now,
        )
        .map(Some)
    }

    pub fn participant(
        &self,
        participant_id: &Identifier,
    ) -> Result<&ParticipantRecord, ParticipantError> {
        self.participants
            .get(&id_key(participant_id))
            .ok_or(ParticipantError::UnknownParticipant)
    }

    fn participant_mut(
        &mut self,
        participant_id: &Identifier,
    ) -> Result<&mut ParticipantRecord, ParticipantError> {
        self.participants
            .get_mut(&id_key(participant_id))
            .ok_or(ParticipantError::UnknownParticipant)
    }

    fn active_participant(
        &self,
        participant_id: &Identifier,
        now: u64,
    ) -> Result<&ParticipantRecord, ParticipantError> {
        let participant = self.participant(participant_id)?;
        if participant.status != ParticipantStatus::Active
            || now < participant.valid_from
            || now > participant.valid_until
        {
            return Err(ParticipantError::ParticipantUnavailable);
        }
        Ok(participant)
    }

    fn active_participant_mut(
        &mut self,
        participant_id: &Identifier,
    ) -> Result<&mut ParticipantRecord, ParticipantError> {
        let participant = self.participant_mut(participant_id)?;
        if participant.status != ParticipantStatus::Active {
            return Err(ParticipantError::ParticipantUnavailable);
        }
        Ok(participant)
    }

    fn active_service(
        &self,
        service_id: &Identifier,
        now: u64,
    ) -> Result<&MpcService, ParticipantError> {
        let service = self
            .services
            .get(&id_key(service_id))
            .ok_or(ParticipantError::UnknownService)?;
        if service.status != ServiceStatus::Active
            || now < service.valid_from
            || now > service.valid_until
        {
            return Err(ParticipantError::ServiceUnavailable);
        }
        Ok(service)
    }

    fn configuration(&self) -> Result<&RegistryConfiguration, ParticipantError> {
        self.configuration
            .as_ref()
            .ok_or(ParticipantError::RegistryNotConfigured)
    }

    fn verify_approval(
        &self,
        participant_id: &Identifier,
        purpose: KeyPurpose,
        statement: &Commitment,
        approval: &EntityApproval,
    ) -> Result<(), ParticipantError> {
        let configuration = self.configuration()?;
        let participant = self.participant(participant_id)?;
        let key = participant.keys.key(purpose);
        if approval.participant_id != *participant_id
            || approval.key_purpose != purpose
            || approval.key_epoch != key.epoch
            || approval.statement != *statement
            || approval.signature.len() != 64 + zkfmi_crypto::suite::ML_DSA_65_SIG_BYTES
        {
            return Err(ParticipantError::InvalidEntityApproval);
        }
        approval.verify_signature(&configuration.domain_id, key)
    }

    fn bump_participant_sequence(
        &mut self,
        participant_id: &Identifier,
    ) -> Result<(), ParticipantError> {
        let participant = self.participant_mut(participant_id)?;
        participant.sequence = participant
            .sequence
            .checked_add(1)
            .ok_or(ParticipantError::ArithmeticOverflow)?;
        Ok(())
    }

    fn ensure_operation_unused(&self, operation_id: &Identifier) -> Result<(), ParticipantError> {
        if *operation_id == ZERO || self.consumed_operations.contains(&id_key(operation_id)) {
            return Err(ParticipantError::OperationAlreadyUsed);
        }
        Ok(())
    }

    fn consume_operation(&mut self, operation_id: &Identifier) -> Result<(), ParticipantError> {
        self.ensure_operation_unused(operation_id)?;
        self.consumed_operations.insert(id_key(operation_id));
        Ok(())
    }
}

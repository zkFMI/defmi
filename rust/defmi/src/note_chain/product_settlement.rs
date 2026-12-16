use super::*;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProductNoteReleaseOrder {
    pub transition: CreditFacilityTransition,
    pub role: ReservationRole,
    pub reserve_receipt_digest: [u8; 32],
    pub typed_instruction_digest: [u8; 32],
    pub release_nullifier: [u8; 32],
    pub release_deadline: u64,
    pub asset_id: [u8; 32],
    pub asset_link_proof_digest: [u8; 32],
    pub escrow_note_id: [u8; 32],
    pub spend: NoteSpend,
}

impl ProductNoteReleaseOrder {
    pub fn body(&self) -> Result<Value, String> {
        if self.transition.kind != CreditTransitionKind::Release
            || self.release_deadline <= self.transition.expires_at
            || self.release_deadline > MAX_UNIX_TIME
            || self.spend.asset_id != self.asset_id
            || self.spend.input_lock_id != self.transition.hold_id
            || self
                .spend
                .outputs
                .iter()
                .any(|output| output.lock_id != ZERO)
        {
            return Err("anonymous product release is inconsistent".into());
        }
        Ok(json!({
            "transition": self.transition.body()?,
            "role": self.role.as_str(),
            "reserve_receipt_digest": nonzero(&self.reserve_receipt_digest, "reserve_receipt_digest")?,
            "typed_instruction_digest": nonzero(&self.typed_instruction_digest, "typed_instruction_digest")?,
            "release_nullifier": nonzero(&self.release_nullifier, "release_nullifier")?,
            "release_deadline": self.release_deadline,
            "asset_id": nonzero(&self.asset_id, "asset_id")?,
            "asset_link_proof_digest": nonzero(&self.asset_link_proof_digest, "asset_link_proof_digest")?,
            "escrow_note_id": nonzero(&self.escrow_note_id, "escrow_note_id")?,
            "spend": self.spend.body()?,
        }))
    }

    pub fn statement(&self) -> Result<[u8; 32], String> {
        digest(PRODUCT_NOTE_RELEASE_DOMAIN, &self.body()?)
    }
}

/// Early release of a Taker reservation after the resident committee has
/// certified a no-fill. The ordinary expiry release remains unchanged; this
/// wrapper binds the exact validator-verifiable no-fill evidence and admission
/// lane to the same atomic note/facility refund transition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProductNoteNoFillReleaseOrder {
    pub release: ProductNoteReleaseOrder,
    pub venue_id: [u8; 32],
    pub defmi_id: [u8; 32],
    pub admission_epoch: u64,
    pub admission_sequence: u64,
    pub no_fill_evidence_digest: [u8; 32],
}

impl ProductNoteNoFillReleaseOrder {
    pub fn body(&self) -> Result<Value, String> {
        if self.release.role != ReservationRole::Taker
            || self.venue_id == ZERO
            || self.defmi_id == ZERO
            || self.admission_epoch == 0
            || self.admission_sequence == 0
            || self.no_fill_evidence_digest == ZERO
        {
            return Err("no-fill release lacks its Taker, venue, epoch, or evidence".into());
        }
        Ok(json!({
            "release": self.release.body()?,
            "venue_id": hex::encode(self.venue_id),
            "defmi_id": hex::encode(self.defmi_id),
            "admission_epoch": self.admission_epoch,
            "admission_sequence": self.admission_sequence,
            "no_fill_evidence_digest": hex::encode(self.no_fill_evidence_digest),
        }))
    }

    pub fn statement(&self) -> Result<[u8; 32], String> {
        digest(PRODUCT_NOTE_NO_FILL_RELEASE_DOMAIN, &self.body()?)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProductNoteSettlementOrder {
    pub settlement: DelegatedNoteSettlementOrder,
    pub venue_id: [u8; 32],
    pub defmi_id: [u8; 32],
    pub maker_entity_commitment: [u8; 32],
    pub taker_entity_commitment: [u8; 32],
    pub rfq_nullifier: [u8; 32],
    pub taker_authorization_digest: [u8; 32],
    pub maker_policy_digest: [u8; 32],
    pub maker_mandate_digest: [u8; 32],
    pub taker_mandate_digest: [u8; 32],
    pub typed_instruction_digest: [u8; 32],
    pub quote_proof_digest: [u8; 32],
    pub price_limit_proof_digest: [u8; 32],
    pub dvp_proof_digest: [u8; 32],
    pub quantity_commitment: [u8; 32],
    pub cash_commitment: [u8; 32],
    pub traded_asset_id: [u8; 32],
    pub asset_link_proof_digest: [u8; 32],
    pub admission_receipt_digest: [u8; 32],
    pub admission_epoch: u64,
    pub admission_sequence: u64,
    pub reservations: Vec<ReservationConsumption>,
}

pub struct NoteLegProjection<'a> {
    pub asset_id: [u8; 32],
    pub ring_locks: &'a [[u8; 32]],
    pub input_lock_id: [u8; 32],
    pub output_locks: &'a [[u8; 32]],
}

/// Result of verifying both the typed zkPI and the complete confidential DvP.
/// The remaining product metadata can be attached only after the two credit
/// consumption transitions have been built against `settlement.statement()`.
pub struct VerifiedNoteSettlementProjection {
    pub settlement: NoteSettlementOrder,
    pub typed_instruction_digest: [u8; 32],
    pub quote_proof_digest: [u8; 32],
    pub dvp_proof_digest: [u8; 32],
    pub quantity_commitment: [u8; 32],
    pub cash_commitment: [u8; 32],
}

pub struct ProductNoteBindings {
    pub maker_entity_commitment: [u8; 32],
    pub taker_entity_commitment: [u8; 32],
    pub traded_asset_id: [u8; 32],
    pub price_limit_proof_digest: [u8; 32],
    pub asset_link_proof_digest: [u8; 32],
    pub admission_receipt_digest: [u8; 32],
    pub admission_epoch: u64,
    pub admission_sequence: u64,
    pub reservations: Vec<ReservationConsumption>,
}

impl VerifiedNoteSettlementProjection {
    #[allow(clippy::too_many_arguments)]
    pub fn verify_and_project<R: RngCore + CryptoRng>(
        defmi: &NoteDefmi,
        typed: &TypedInstruction,
        package: &NoteDvpPackage,
        operation_id: [u8; 32],
        securities: NoteLegProjection<'_>,
        cash: NoteLegProjection<'_>,
        market_statement_digest: [u8; 32],
        context: &[u8],
        now: u64,
        rng: &mut R,
    ) -> Result<Self, String> {
        if !matches!(
            typed.context.operation,
            OperationKind::Consume | OperationKind::Settle
        ) {
            return Err("account-free DvP needs a consume or settle zkPI".into());
        }
        defmi
            .venue
            .verify_typed(typed, now)
            .map_err(str::to_string)?;
        if zkpi::wire::encode(&typed.payment) != zkpi::wire::encode(&package.instruction) {
            return Err("typed zkPI and note DvP contain different payments".into());
        }
        if typed.context.market_statement_digest != market_statement_digest {
            return Err("note DvP names another reference-market statement".into());
        }
        defmi
            .verify(package, now, context, rng)
            .map_err(str::to_string)?;
        let securities_context = [context, b":sec"].concat();
        let cash_context = [context, b":cash"].concat();
        let securities_spend = NoteSpend::from_verified(
            &defmi.securities,
            &package.securities.ring,
            &package.securities.spend,
            &package.securities.notes,
            securities.asset_id,
            securities.ring_locks,
            securities.input_lock_id,
            securities.output_locks,
            &securities_context,
            rng,
        )?;
        let cash_spend = NoteSpend::from_verified(
            &defmi.cash,
            &package.cash.ring,
            &package.cash.spend,
            &package.cash.notes,
            cash.asset_id,
            cash.ring_locks,
            cash.input_lock_id,
            cash.output_locks,
            &cash_context,
            rng,
        )?;
        let typed_instruction_digest: [u8; 32] =
            Sha256::digest(zkpi::typed_wire::encode(typed)).into();
        let quote_proof_digest = typed
            .payment
            .quote_proof_digest()
            .ok_or_else(|| "account-free product zkPI lacks a quote-proof digest".to_string())?;
        if quote_proof_digest != typed.context.quote_proof_digest {
            return Err("typed zkPI has inconsistent quote-proof bindings".into());
        }
        let dvp_proof_digest = package.digest();
        let settlement = NoteSettlementOrder {
            operation_id,
            nullifier: typed.payment.nullifier(),
            deadline: typed.payment.deadline,
            payment_instruction_digest: typed_instruction_digest,
            market_statement_digest,
            dvp_proof_digest,
            spends: vec![securities_spend, cash_spend],
            consolidated_output: None,
        };
        settlement.body()?;
        Ok(Self {
            settlement,
            typed_instruction_digest,
            quote_proof_digest,
            dvp_proof_digest,
            quantity_commitment: typed.payment.amount_commitment.compress().to_bytes(),
            cash_commitment: package.cash_value_commitment.compress().to_bytes(),
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DelegatedNoteLegProjection {
    pub asset_id: [u8; 32],
    pub hold_id: [u8; 32],
    pub escrow_note_id: [u8; 32],
    pub delegation_digest: [u8; 32],
    pub reserve_commitment: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DelegatedClaimOpenings {
    pub proof_job_id: [u8; 32],
    pub securities_delivery: OpeningEnvelope,
    pub securities_refund: OpeningEnvelope,
    pub cash_delivery: OpeningEnvelope,
    pub cash_refund: OpeningEnvelope,
    pub authorizations: [ClaimAuthorizationCommitment; 4],
}

impl DelegatedClaimOpenings {
    pub fn validate(&self) -> Result<(), String> {
        nonzero(&self.proof_job_id, "proof_job_id")?;
        for authorization in &self.authorizations {
            authorization.validate()?;
        }
        if self
            .authorizations
            .iter()
            .enumerate()
            .any(|(index, authorization)| {
                self.authorizations[..index]
                    .iter()
                    .any(|prior| prior.key_fingerprint == authorization.key_fingerprint)
            })
        {
            return Err("delegated claim authorization keys must be one-time".into());
        }
        for (leg, envelope) in [
            ("securities_delivery", &self.securities_delivery),
            ("securities_refund", &self.securities_refund),
            ("cash_delivery", &self.cash_delivery),
            ("cash_refund", &self.cash_refund),
        ] {
            envelope.validate()?;
            if envelope.context != opening_context(&self.proof_job_id, leg)? {
                return Err(format!("{leg} opening is bound to another proof job"));
            }
        }
        Ok(())
    }
}

/// Threshold-proof-gated product settlement projection. Unlike
/// `VerifiedNoteSettlementProjection`, this constructor consumes no wallet
/// spend created after the quote: both source notes were delegated when their
/// reservations were made.
pub struct VerifiedDelegatedNoteSettlementProjection {
    pub settlement: DelegatedNoteSettlementOrder,
    pub typed_instruction_digest: [u8; 32],
    pub quote_proof_digest: [u8; 32],
    pub dvp_proof_digest: [u8; 32],
    pub quantity_commitment: [u8; 32],
    pub cash_commitment: [u8; 32],
    pub(super) context: zkpi::typed::ExecutionContext,
}

pub(super) struct ProjectedClaim<'a> {
    pub(super) asset_id: [u8; 32],
    pub(super) hold_id: [u8; 32],
    pub(super) value_commitment: [u8; 32],
    pub(super) recipient_handle: [u8; 32],
    pub(super) rfq_nullifier: [u8; 32],
    pub(super) authorization: ClaimAuthorizationCommitment,
    pub(super) kind: NoteClaimKind,
    pub(super) proof_job_id: [u8; 32],
    pub(super) opening_leg: &'a str,
    pub(super) opening_envelope: OpeningEnvelope,
}

pub(super) fn projected_claim(input: ProjectedClaim<'_>) -> Result<NoteClaim, String> {
    let ProjectedClaim {
        asset_id,
        hold_id,
        value_commitment,
        recipient_handle,
        rfq_nullifier,
        authorization,
        kind,
        proof_job_id,
        opening_leg,
        opening_envelope,
    } = input;
    let recipient = CompressedRistretto(recipient_handle)
        .decompress()
        .ok_or_else(|| "note claim recipient handle is not canonical".to_string())?;
    opening_envelope.validate()?;
    if opening_envelope.context != opening_context(&proof_job_id, opening_leg)?
        || opening_envelope.recipient_view.compress() != recipient.compress()
    {
        return Err("note claim opening is bound to another job or recipient".into());
    }
    let mut claim = NoteClaim {
        claim_id: ZERO,
        asset_id,
        value_commitment,
        recipient_commitment: note_claim_recipient_commitment(
            recipient_handle,
            rfq_nullifier,
            asset_id,
            hold_id,
            kind,
        )?,
        authorization,
        source_hold_id: hold_id,
        kind,
        opening_envelope,
    };
    claim.claim_id = claim.derived_id()?;
    claim.validate()?;
    Ok(claim)
}

impl VerifiedDelegatedNoteSettlementProjection {
    #[allow(clippy::too_many_arguments)]
    pub fn verify_and_project(
        venue: &zkpi::Venue,
        typed: &TypedInstruction,
        package: &ThresholdDvpPackage,
        operation_id: [u8; 32],
        securities: DelegatedNoteLegProjection,
        cash: DelegatedNoteLegProjection,
        openings: DelegatedClaimOpenings,
        market_statement_digest: [u8; 32],
        now: u64,
    ) -> Result<Self, String> {
        openings.validate()?;
        if !matches!(
            typed.context.operation,
            OperationKind::Consume | OperationKind::Settle
        ) {
            return Err("delegated DvP needs a consume or settle zkPI".into());
        }
        venue.verify_typed(typed, now).map_err(str::to_string)?;
        if zkpi::wire::encode(&typed.payment) != zkpi::wire::encode(&package.instruction) {
            return Err("typed zkPI and threshold DvP contain different payments".into());
        }
        if typed.context.market_statement_digest != market_statement_digest {
            return Err("delegated DvP names another reference-market statement".into());
        }
        if package.securities_remainder_range.bits != package.cash_remainder_range.bits {
            return Err("threshold DvP remainder proofs use different range widths".into());
        }
        let securities_reserve = CompressedRistretto(securities.reserve_commitment)
            .decompress()
            .ok_or_else(|| "securities reserve commitment is not canonical".to_string())?;
        let cash_reserve = CompressedRistretto(cash.reserve_commitment)
            .decompress()
            .ok_or_else(|| "cash reserve commitment is not canonical".to_string())?;
        crate::settlement::verify_threshold_package(
            &venue.key,
            package,
            &securities_reserve,
            &cash_reserve,
            package.securities_remainder_range.bits,
        )?;
        let expected_sides = crate::settlement::Sides::of(&typed.payment);
        if package.securities_to != expected_sides.securities_to
            || package.cash_to != expected_sides.cash_to
        {
            return Err("threshold DvP pays recipients other than the signed zkPI".into());
        }
        let quote_proof_digest = typed
            .payment
            .quote_proof_digest()
            .ok_or_else(|| "delegated product zkPI lacks a quote-proof digest".to_string())?;
        if quote_proof_digest != typed.context.quote_proof_digest {
            return Err("typed zkPI has inconsistent quote-proof bindings".into());
        }
        let maker = typed.context.maker_handle.compress().to_bytes();
        let taker = typed.context.taker_handle.compress().to_bytes();
        let (securities_owner, securities_recipient, cash_owner, cash_recipient) =
            match typed.context.direction {
                TradeDirection::TakerBuys => (maker, taker, taker, maker),
                TradeDirection::TakerSells => (taker, maker, maker, taker),
            };
        let dvp_proof_digest = package.digest();
        let proof_job_id = openings.proof_job_id;
        let authorizations = openings.authorizations;
        let spend = |leg: DelegatedNoteLegProjection,
                     delivery_value: [u8; 32],
                     refund_value: [u8; 32],
                     delivery_recipient: [u8; 32],
                     refund_recipient: [u8; 32],
                     delivery_leg: &str,
                     refund_leg: &str,
                     delivery_opening: OpeningEnvelope,
                     refund_opening: OpeningEnvelope,
                     delivery_authorization: ClaimAuthorizationCommitment,
                     refund_authorization: ClaimAuthorizationCommitment|
         -> Result<EscrowClaimSpend, String> {
            let value = EscrowClaimSpend {
                asset_id: leg.asset_id,
                hold_id: leg.hold_id,
                escrow_note_id: leg.escrow_note_id,
                delegation_digest: leg.delegation_digest,
                proof_digest: dvp_proof_digest,
                claims: vec![
                    projected_claim(ProjectedClaim {
                        asset_id: leg.asset_id,
                        hold_id: leg.hold_id,
                        value_commitment: delivery_value,
                        recipient_handle: delivery_recipient,
                        rfq_nullifier: typed.context.rfq_nullifier,
                        authorization: delivery_authorization,
                        kind: NoteClaimKind::Delivery,
                        proof_job_id,
                        opening_leg: delivery_leg,
                        opening_envelope: delivery_opening,
                    })?,
                    projected_claim(ProjectedClaim {
                        asset_id: leg.asset_id,
                        hold_id: leg.hold_id,
                        value_commitment: refund_value,
                        recipient_handle: refund_recipient,
                        rfq_nullifier: typed.context.rfq_nullifier,
                        authorization: refund_authorization,
                        kind: NoteClaimKind::Refund,
                        proof_job_id,
                        opening_leg: refund_leg,
                        opening_envelope: refund_opening,
                    })?,
                ],
            };
            value.body()?;
            Ok(value)
        };
        let settlement = DelegatedNoteSettlementOrder {
            operation_id,
            nullifier: typed.payment.nullifier(),
            deadline: typed.payment.deadline,
            payment_instruction_digest: Sha256::digest(zkpi::typed_wire::encode(typed)).into(),
            market_statement_digest,
            dvp_proof_digest,
            spends: vec![
                spend(
                    securities,
                    typed.payment.amount_commitment.compress().to_bytes(),
                    package.securities_remainder.compress().to_bytes(),
                    securities_recipient,
                    securities_owner,
                    "securities_delivery",
                    "securities_refund",
                    openings.securities_delivery,
                    openings.securities_refund,
                    authorizations[0],
                    authorizations[1],
                )?,
                spend(
                    cash,
                    package.cash_commitment.compress().to_bytes(),
                    package.cash_remainder.compress().to_bytes(),
                    cash_recipient,
                    cash_owner,
                    "cash_delivery",
                    "cash_refund",
                    openings.cash_delivery,
                    openings.cash_refund,
                    authorizations[2],
                    authorizations[3],
                )?,
            ],
        };
        settlement.body()?;
        Ok(Self {
            typed_instruction_digest: settlement.payment_instruction_digest,
            quote_proof_digest,
            dvp_proof_digest,
            quantity_commitment: typed.payment.amount_commitment.compress().to_bytes(),
            cash_commitment: package.cash_commitment.compress().to_bytes(),
            settlement,
            context: typed.context.clone(),
        })
    }

    pub fn into_product(
        self,
        bindings: ProductNoteBindings,
    ) -> Result<ProductNoteSettlementOrder, String> {
        if self.context.maker_reservation_id == ZERO
            || self.context.taker_reservation_id == ZERO
            || self.context.maker_reservation_sequence == u64::MAX
            || self.context.taker_reservation_sequence == u64::MAX
        {
            return Err("typed zkPI has invalid reservation bindings".into());
        }
        let order = ProductNoteSettlementOrder {
            settlement: self.settlement,
            venue_id: self.context.venue_id,
            defmi_id: self.context.defmi_id,
            maker_entity_commitment: bindings.maker_entity_commitment,
            taker_entity_commitment: bindings.taker_entity_commitment,
            rfq_nullifier: self.context.rfq_nullifier,
            taker_authorization_digest: self.context.taker_mandate_digest,
            maker_policy_digest: self.context.maker_policy_digest,
            maker_mandate_digest: self.context.maker_mandate_digest,
            taker_mandate_digest: self.context.taker_mandate_digest,
            typed_instruction_digest: self.typed_instruction_digest,
            quote_proof_digest: self.quote_proof_digest,
            price_limit_proof_digest: bindings.price_limit_proof_digest,
            dvp_proof_digest: self.dvp_proof_digest,
            quantity_commitment: self.quantity_commitment,
            cash_commitment: self.cash_commitment,
            traded_asset_id: bindings.traded_asset_id,
            asset_link_proof_digest: bindings.asset_link_proof_digest,
            admission_receipt_digest: bindings.admission_receipt_digest,
            admission_epoch: bindings.admission_epoch,
            admission_sequence: bindings.admission_sequence,
            reservations: bindings.reservations,
        };
        let maker = order
            .reservations
            .iter()
            .find(|item| item.role == ReservationRole::Maker);
        let taker = order
            .reservations
            .iter()
            .find(|item| item.role == ReservationRole::Taker);
        if maker.map(|item| item.transition.hold_id) != Some(self.context.maker_reservation_id)
            || taker.map(|item| item.transition.hold_id) != Some(self.context.taker_reservation_id)
            || maker.map(|item| item.reserve_receipt_digest)
                != Some(self.context.maker_reserve_receipt_digest)
            || taker.map(|item| item.reserve_receipt_digest)
                != Some(self.context.taker_reserve_receipt_digest)
        {
            return Err("credit consumption differs from typed zkPI reservations".into());
        }
        order.body()?;
        Ok(order)
    }
}

impl ProductNoteSettlementOrder {
    pub fn body(&self) -> Result<Value, String> {
        if self.reservations.len() != 2
            || self.settlement.spends.len() != 2
            || self.admission_epoch == 0
            || self.admission_sequence == 0
            || self.settlement.payment_instruction_digest != self.typed_instruction_digest
            || self.settlement.dvp_proof_digest != self.dvp_proof_digest
        {
            return Err("anonymous product settlement is incomplete".into());
        }
        for value in [
            self.venue_id,
            self.defmi_id,
            self.maker_entity_commitment,
            self.taker_entity_commitment,
            self.rfq_nullifier,
            self.taker_authorization_digest,
            self.maker_policy_digest,
            self.maker_mandate_digest,
            self.taker_mandate_digest,
            self.typed_instruction_digest,
            self.quote_proof_digest,
            self.price_limit_proof_digest,
            self.dvp_proof_digest,
            self.quantity_commitment,
            self.cash_commitment,
            self.traded_asset_id,
            self.asset_link_proof_digest,
            self.admission_receipt_digest,
        ] {
            nonzero(&value, "anonymous product binding")?;
        }
        let mut assets = BTreeSet::new();
        for spend in &self.settlement.spends {
            assets.insert(spend.asset_id);
        }
        if assets.len() != 2 || !assets.contains(&self.traded_asset_id) {
            return Err("anonymous DvP does not contain traded and cash rails".into());
        }
        let base_statement = self.settlement.statement()?;
        let mut roles = BTreeSet::new();
        let mut holds = BTreeSet::new();
        let mut facilities = BTreeSet::new();
        for reservation in &self.reservations {
            let matching = self
                .settlement
                .spends
                .iter()
                .filter(|spend| spend.hold_id == reservation.transition.hold_id)
                .collect::<Vec<_>>();
            if reservation.transition.kind != CreditTransitionKind::Consume
                || reservation.transition.settlement_digest != base_statement
                || !roles.insert(reservation.role.as_str())
                || !holds.insert(reservation.transition.hold_id)
                || !facilities.insert(reservation.transition.facility_id)
                || matching.len() != 1
            {
                return Err("anonymous product reservation is not consumed exactly once".into());
            }
            let delivery = matching[0]
                .claims
                .iter()
                .find(|claim| claim.kind == NoteClaimKind::Delivery)
                .map(|claim| claim.value_commitment);
            let refund = matching[0]
                .claims
                .iter()
                .find(|claim| claim.kind == NoteClaimKind::Refund)
                .map(|claim| claim.value_commitment);
            if delivery != Some(reservation.transition.consumed_commitment)
                || refund != Some(reservation.transition.refund_commitment)
            {
                return Err("anonymous claims differ from credit consumption and refund".into());
            }
        }
        if !roles.contains(ReservationRole::Maker.as_str())
            || !roles.contains(ReservationRole::Taker.as_str())
        {
            return Err("anonymous product settlement lacks Maker or Taker reservation".into());
        }
        let reservations = self
            .reservations
            .iter()
            .map(|reservation| {
                Ok(json!({
                    "role": reservation.role.as_str(),
                    "reserve_receipt_digest": hex::encode(reservation.reserve_receipt_digest),
                    "transition": reservation.transition.body()?,
                }))
            })
            .collect::<Result<Vec<Value>, String>>()?;
        Ok(json!({
            "settlement": self.settlement.body()?,
            "venue_id": hex::encode(self.venue_id),
            "defmi_id": hex::encode(self.defmi_id),
            "maker_entity_commitment": hex::encode(self.maker_entity_commitment),
            "taker_entity_commitment": hex::encode(self.taker_entity_commitment),
            "rfq_nullifier": hex::encode(self.rfq_nullifier),
            "taker_authorization_digest": hex::encode(self.taker_authorization_digest),
            "maker_policy_digest": hex::encode(self.maker_policy_digest),
            "maker_mandate_digest": hex::encode(self.maker_mandate_digest),
            "taker_mandate_digest": hex::encode(self.taker_mandate_digest),
            "typed_instruction_digest": hex::encode(self.typed_instruction_digest),
            "quote_proof_digest": hex::encode(self.quote_proof_digest),
            "price_limit_proof_digest": hex::encode(self.price_limit_proof_digest),
            "dvp_proof_digest": hex::encode(self.dvp_proof_digest),
            "quantity_commitment": hex::encode(self.quantity_commitment),
            "cash_commitment": hex::encode(self.cash_commitment),
            "traded_asset_id": hex::encode(self.traded_asset_id),
            "asset_link_proof_digest": hex::encode(self.asset_link_proof_digest),
            "admission_receipt_digest": hex::encode(self.admission_receipt_digest),
            "admission_epoch": self.admission_epoch,
            "admission_sequence": self.admission_sequence,
            "reservations": reservations,
        }))
    }

    pub fn statement(&self) -> Result<[u8; 32], String> {
        digest(PRODUCT_NOTE_SETTLEMENT_DOMAIN, &self.body()?)
    }
}

/// One governance statement for the Maker standing-pool split and the final
/// anonymous DvP. Validators execute both state changes on a private candidate
/// state and commit only when the complete proof bundle succeeds.
pub fn standing_pool_product_settlement_statement(
    allocation_transition: &CreditFacilityTransition,
    authorization: &ReservationAuthorization,
    allocation: &StandingNotePoolAllocation,
    order: &ProductNoteSettlementOrder,
    evidence_digest: [u8; 32],
) -> Result<[u8; 32], String> {
    let allocation_statement = allocation.statement(allocation_transition, authorization)?;
    let reserve_receipt_digest = authorization.statement(allocation_transition)?;
    let maker = order
        .reservations
        .iter()
        .find(|reservation| reservation.role == ReservationRole::Maker)
        .ok_or_else(|| "atomic standing-pool settlement has no Maker reservation".to_string())?;
    let maker_spend = order
        .settlement
        .spends
        .iter()
        .find(|spend| spend.hold_id == maker.transition.hold_id)
        .ok_or_else(|| "atomic standing-pool settlement omits the Maker covenant".to_string())?;
    let post_allocation_sequence = allocation_transition
        .before_sequence
        .checked_add(1)
        .ok_or_else(|| "standing-pool facility sequence overflow".to_string())?;

    if evidence_digest == ZERO
        || authorization.escrow_digest != allocation_statement
        || allocation_transition.kind != CreditTransitionKind::Hold
        || maker.transition.kind != CreditTransitionKind::Consume
        || maker.reserve_receipt_digest != reserve_receipt_digest
        || maker.transition.hold_id != allocation_transition.hold_id
        || maker.transition.facility_id != allocation_transition.facility_id
        || maker.transition.query_commitment != allocation_transition.query_commitment
        || maker.transition.amount_commitment != allocation_transition.amount_commitment
        || maker.transition.expires_at != allocation_transition.expires_at
        || maker.transition.before_sequence != post_allocation_sequence
        || maker.transition.before_available_commitment
            != allocation_transition.after_available_commitment
        || maker.transition.before_held_commitment != allocation_transition.after_held_commitment
        || maker.transition.before_outstanding_commitment
            != allocation_transition.after_outstanding_commitment
        || authorization.entity_commitment != order.maker_entity_commitment
        || authorization.authorization_digest != order.maker_policy_digest
        || authorization.mandate_digest != order.maker_mandate_digest
        || authorization.asset_id != maker_spend.asset_id
        || allocation.quote_proof_digest != order.quote_proof_digest
        || allocation.dvp_proof_digest != order.dvp_proof_digest
        || allocation.escrow_note.note_id != maker_spend.escrow_note_id
        || allocation.escrow_note.value_commitment != maker.transition.amount_commitment
        || allocation.delegation_digest != maker_spend.delegation_digest
        || allocation_transition.operation_id == maker.transition.operation_id
    {
        return Err(
            "standing-pool allocation and anonymous DvP are not one atomic settlement".into(),
        );
    }

    let body = json!({
        "allocation_transition": allocation_transition.body()?,
        "allocation_authorization": authorization.body(allocation_transition)?,
        "allocation": allocation.body(allocation_transition, authorization)?,
        "product_settlement": order.body()?,
        "evidence_digest": hex::encode(evidence_digest),
    });
    digest(STANDING_POOL_PRODUCT_SETTLEMENT_DOMAIN, &body)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProductNoteSettlementBatch {
    pub batch_id: [u8; 32],
    pub venue_id: [u8; 32],
    pub defmi_id: [u8; 32],
    pub admission_epoch: u64,
    pub members: Vec<ProductSettlementBatchMember>,
}

impl ProductNoteSettlementBatch {
    pub fn from_orders(
        batch_id: [u8; 32],
        orders: &[ProductNoteSettlementOrder],
    ) -> Result<Self, String> {
        let first = orders
            .first()
            .ok_or_else(|| "anonymous product batch cannot be empty".to_string())?;
        let batch = Self {
            batch_id,
            venue_id: first.venue_id,
            defmi_id: first.defmi_id,
            admission_epoch: first.admission_epoch,
            members: orders
                .iter()
                .map(|order| {
                    Ok(ProductSettlementBatchMember {
                        admission_sequence: order.admission_sequence,
                        settlement_statement: order.statement()?,
                    })
                })
                .collect::<Result<Vec<_>, String>>()?,
        };
        batch.validate_orders(orders)?;
        Ok(batch)
    }

    pub fn validate_orders(&self, orders: &[ProductNoteSettlementOrder]) -> Result<(), String> {
        if self.batch_id == ZERO
            || self.venue_id == ZERO
            || self.defmi_id == ZERO
            || self.admission_epoch == 0
            || self.members.is_empty()
            || self.members.len() > 4096
            || self.members.len() != orders.len()
        {
            return Err("anonymous product batch is incomplete".into());
        }
        let mut previous = 0;
        let mut statements = BTreeSet::new();
        let mut operations = BTreeSet::from([self.batch_id]);
        let mut nullifiers = BTreeSet::new();
        let mut rfq_nullifiers = BTreeSet::new();
        let mut facilities = BTreeSet::new();
        let mut holds = BTreeSet::new();
        let mut escrow_serials = BTreeSet::new();
        let mut claims = BTreeSet::new();
        for (member, order) in self.members.iter().zip(orders) {
            if order.venue_id != self.venue_id
                || order.defmi_id != self.defmi_id
                || order.admission_epoch != self.admission_epoch
                || order.admission_sequence != member.admission_sequence
                || member.admission_sequence <= previous
                || member.settlement_statement != order.statement()?
                || !statements.insert(member.settlement_statement)
                || !operations.insert(order.settlement.operation_id)
                || !nullifiers.insert(order.settlement.nullifier)
                || !rfq_nullifiers.insert(order.rfq_nullifier)
            {
                return Err("anonymous product batch repeats or reorders a settlement".into());
            }
            for reservation in &order.reservations {
                if !operations.insert(reservation.transition.operation_id)
                    || !facilities.insert(reservation.transition.facility_id)
                    || !holds.insert(reservation.transition.hold_id)
                {
                    return Err(
                        "anonymous product batch reuses an operation, facility or hold".into(),
                    );
                }
            }
            for spend in &order.settlement.spends {
                if !escrow_serials.insert(escrow_claim_serial(spend.escrow_note_id, spend.hold_id))
                {
                    return Err("anonymous product batch reuses an escrow note".into());
                }
                for claim in &spend.claims {
                    if !claims.insert(claim.claim_id) {
                        return Err("anonymous product batch repeats a note claim".into());
                    }
                }
            }
            previous = member.admission_sequence;
        }
        Ok(())
    }

    pub fn body(&self) -> Result<Value, String> {
        if self.batch_id == ZERO || self.members.is_empty() || self.members.len() > 4096 {
            return Err("anonymous product batch is incomplete".into());
        }
        Ok(json!({
            "batch_id": hex::encode(self.batch_id),
            "venue_id": hex::encode(self.venue_id),
            "defmi_id": hex::encode(self.defmi_id),
            "admission_epoch": self.admission_epoch,
            "members": self.members.iter().map(|member| json!({
                "admission_sequence": member.admission_sequence,
                "settlement_statement": hex::encode(member.settlement_statement),
            })).collect::<Vec<_>>(),
        }))
    }

    pub fn statement(&self) -> Result<[u8; 32], String> {
        digest(PRODUCT_SETTLEMENT_BATCH_DOMAIN, &self.body()?)
    }
}

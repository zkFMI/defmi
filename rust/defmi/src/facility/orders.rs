use super::*;

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateLeg {
    pub handle: [u8; 32],
    pub asset_id: [u8; 32],
    pub before_commitment: [u8; 32],
    pub after_commitment: [u8; 32],
    pub before_sequence: u64,
}

impl StateLeg {
    pub(super) fn body(&self) -> Result<Value, String> {
        Ok(json!({
            "handle": nonzero(&self.handle, "handle")?,
            "asset_id": nonzero(&self.asset_id, "asset_id")?,
            "before_commitment": nonzero(&self.before_commitment, "before_commitment")?,
            "after_commitment": nonzero(&self.after_commitment, "after_commitment")?,
            "before_sequence": self.before_sequence,
        }))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettlementOrder {
    pub operation_id: [u8; 32],
    pub nullifier: [u8; 32],
    pub deadline: u64,
    pub payment_instruction_digest: [u8; 32],
    pub proof_digest: [u8; 32],
    pub market_statement_digest: [u8; 32],
    pub legs: Vec<StateLeg>,
}

impl SettlementOrder {
    pub fn body(&self) -> Result<Value, String> {
        if self.deadline == 0 || self.deadline > MAX_UNIX_TIME || self.legs.is_empty() {
            return Err("settlement needs a positive deadline and at least one leg".into());
        }
        let mut handles = BTreeSet::new();
        if self.legs.iter().any(|leg| !handles.insert(leg.handle)) {
            return Err("a settlement cannot update one handle twice".into());
        }
        Ok(json!({
            "operation_id": nonzero(&self.operation_id, "operation_id")?,
            "nullifier": nonzero(&self.nullifier, "nullifier")?,
            "deadline": self.deadline,
            "payment_instruction_digest": nonzero(&self.payment_instruction_digest, "payment_instruction_digest")?,
            "proof_digest": nonzero(&self.proof_digest, "proof_digest")?,
            "market_statement_digest": nonzero(&self.market_statement_digest, "market_statement_digest")?,
            "legs": self.legs.iter().map(StateLeg::body).collect::<Result<Vec<_>, _>>()?,
        }))
    }

    pub fn statement(&self) -> Result<[u8; 32], String> {
        digest(SETTLEMENT_DOMAIN, &self.body()?)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReservationRole {
    Maker,
    Taker,
}

/// Public state transition that removes the pre-authorised maximum from the
/// owner's spendable account and places it under one reservation identifier.
/// The confidential transfer proof itself is verified by the Rust admission
/// service; Avalanche stores this canonical projection and its proof digest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReservationEscrow {
    pub source_handle: [u8; 32],
    pub escrow_handle: [u8; 32],
    pub asset_id: [u8; 32],
    pub amount_commitment: [u8; 32],
    pub source_before_commitment: [u8; 32],
    pub source_after_commitment: [u8; 32],
    pub source_before_sequence: u64,
    pub proof_digest: [u8; 32],
}

impl ReservationEscrow {
    pub fn body(&self) -> Result<Value, String> {
        if self.source_before_sequence == u64::MAX {
            return Err("reservation escrow source sequence overflows".into());
        }
        Ok(json!({
            "source_handle": nonzero(&self.source_handle, "source_handle")?,
            "escrow_handle": nonzero(&self.escrow_handle, "escrow_handle")?,
            "asset_id": nonzero(&self.asset_id, "asset_id")?,
            "amount_commitment": nonzero(&self.amount_commitment, "amount_commitment")?,
            "source_before_commitment": hex::encode(self.source_before_commitment),
            "source_after_commitment": hex::encode(self.source_after_commitment),
            "source_before_sequence": self.source_before_sequence,
            "proof_digest": nonzero(&self.proof_digest, "proof_digest")?,
        }))
    }

    pub fn statement(&self) -> Result<[u8; 32], String> {
        digest(RESERVATION_ESCROW_DOMAIN, &self.body()?)
    }
}

impl ReservationRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Maker => "maker",
            Self::Taker => "taker",
        }
    }
}

pub(super) fn threshold_dvp_relation_digest(
    transition: &CreditFacilityTransition,
    role: ReservationRole,
    dvp_proof_digest: [u8; 32],
) -> Result<[u8; 32], String> {
    if transition.kind != CreditTransitionKind::Consume
        || transition.settlement_digest == ZERO
        || dvp_proof_digest == ZERO
    {
        return Err("threshold DvP relation must bind a consumption and its settlement".into());
    }
    digest(
        CREDIT_THRESHOLD_DVP_RELATION_DOMAIN,
        &json!({
            "credit_relation_context": hex::encode(transition.relation_context()?),
            "reservation_role": role.as_str(),
            "dvp_proof_digest": hex::encode(dvp_proof_digest),
        }),
    )
}

/// Bind a product-consumption transition directly to the verifier-complete
/// threshold DvP package. The package already proves non-negative consumed and
/// refund amounts; re-proving the same values with an opening-based
/// Bulletproof would force an MPC coordinator to reconstruct their blindings.
pub fn bind_threshold_dvp_relation(
    transition: &mut CreditFacilityTransition,
    role: ReservationRole,
    dvp_proof_digest: [u8; 32],
) -> Result<(), String> {
    verify_credit_relation_equations(transition)?;
    transition.relation_proof_digest =
        threshold_dvp_relation_digest(transition, role, dvp_proof_digest)?;
    Ok(())
}

/// Construct the compare-and-swap facility consumption directly from public
/// commitments proved by a threshold DvP package. No amount or Pedersen
/// blinding is accepted by this API.
#[allow(clippy::too_many_arguments)]
pub fn build_threshold_dvp_consumption(
    operation_id: [u8; 32],
    hold: &CreditFacilityTransition,
    before: &CreditFacilitySnapshot,
    role: ReservationRole,
    consumed: RistrettoPoint,
    refund: RistrettoPoint,
    settlement_digest: [u8; 32],
    dvp_proof_digest: [u8; 32],
) -> Result<CreditFacilityTransition, String> {
    if hold.kind != CreditTransitionKind::Hold {
        return Err("threshold DvP consumption lacks a live hold or settlement".into());
    }
    build_threshold_dvp_consumption_from_snapshot(
        operation_id,
        &CreditHoldSnapshot::from(hold),
        before,
        role,
        consumed,
        refund,
        settlement_digest,
        dvp_proof_digest,
    )
}

/// Restart-safe form of [`build_threshold_dvp_consumption`].  The caller reads
/// both snapshots from the same canonical DeFMI root and verifies that the
/// hold is active before calling this function.
#[allow(clippy::too_many_arguments)]
pub fn build_threshold_dvp_consumption_from_snapshot(
    operation_id: [u8; 32],
    hold: &CreditHoldSnapshot,
    before: &CreditFacilitySnapshot,
    role: ReservationRole,
    consumed: RistrettoPoint,
    refund: RistrettoPoint,
    settlement_digest: [u8; 32],
    dvp_proof_digest: [u8; 32],
) -> Result<CreditFacilityTransition, String> {
    if operation_id == ZERO
        || settlement_digest == ZERO
        || hold.facility_id != before.facility_id
        || hold.hold_id == ZERO
        || hold.query_commitment == ZERO
        || hold.amount_commitment == ZERO
        || hold.expires_at == 0
    {
        return Err("threshold DvP consumption lacks a live hold or settlement".into());
    }
    let point = |encoded: [u8; 32], name: &str| {
        CompressedRistretto(encoded)
            .decompress()
            .ok_or_else(|| format!("{name} is not a canonical Ristretto commitment"))
    };
    let amount = point(hold.amount_commitment, "hold amount")?;
    if amount != consumed + refund {
        return Err("threshold DvP consumed and refund commitments do not fill the hold".into());
    }
    let before_available = point(before.available_commitment, "available facility balance")?;
    let before_held = point(before.held_commitment, "held facility balance")?;
    let before_outstanding = point(
        before.outstanding_commitment,
        "outstanding facility balance",
    )?;
    let mut transition = CreditFacilityTransition {
        operation_id,
        facility_id: hold.facility_id,
        hold_id: hold.hold_id,
        kind: CreditTransitionKind::Consume,
        query_commitment: hold.query_commitment,
        amount_commitment: hold.amount_commitment,
        consumed_commitment: consumed.compress().to_bytes(),
        refund_commitment: refund.compress().to_bytes(),
        before_available_commitment: before.available_commitment,
        after_available_commitment: (before_available + refund).compress().to_bytes(),
        before_held_commitment: before.held_commitment,
        after_held_commitment: (before_held - amount).compress().to_bytes(),
        before_outstanding_commitment: before.outstanding_commitment,
        after_outstanding_commitment: (before_outstanding + consumed).compress().to_bytes(),
        before_sequence: before.sequence,
        expires_at: hold.expires_at,
        settlement_digest,
        relation_proof_digest: ZERO,
    };
    bind_threshold_dvp_relation(&mut transition, role, dvp_proof_digest)?;
    Ok(transition)
}

pub(super) fn verify_threshold_dvp_relation(
    transition: &CreditFacilityTransition,
    role: ReservationRole,
    dvp_proof_digest: [u8; 32],
) -> Result<(), String> {
    verify_credit_relation_equations(transition)?;
    if transition.relation_proof_digest
        != threshold_dvp_relation_digest(transition, role, dvp_proof_digest)?
    {
        return Err("credit transition is not bound to this threshold DvP proof".into());
    }
    Ok(())
}

/// Product meaning attached to one hidden-amount facility hold.  A Maker hold
/// is created before its policy is made eligible; a Taker hold is created
/// before that RFQ is evaluated.  The statement is the deterministic reserve
/// receipt named by their later signed mandate, avoiding any post-quote
/// signature or circular hash.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReservationAuthorization {
    pub role: ReservationRole,
    pub entity_commitment: [u8; 32],
    pub asset_id: [u8; 32],
    pub direction: u8,
    pub authorization_digest: [u8; 32],
    pub mandate_digest: [u8; 32],
    pub typed_reserve_digest: [u8; 32],
    pub reserve_nullifier: [u8; 32],
    pub asset_link_proof_digest: [u8; 32],
    /// Hidden Taker limit committed in the pre-RFQ mandate. A Maker record
    /// carries zero because the quote policy, not a Taker limit, governs it.
    pub limit_price_commitment: [u8; 32],
    pub escrow_digest: [u8; 32],
    pub rfq_nullifier: [u8; 32],
    pub policy_version: u64,
    pub admission_ticket_id: [u8; 32],
    pub admission_slot: u64,
    pub admission_receipt_digest: [u8; 32],
    pub admission_epoch: u64,
    pub admission_sequence: u64,
    pub admission_batch_id: [u8; 32],
}

impl ReservationAuthorization {
    pub fn body(&self, transition: &CreditFacilityTransition) -> Result<Value, String> {
        if transition.kind != CreditTransitionKind::Hold {
            return Err("a bound reservation must create a hold".into());
        }
        if self.direction != 1 && self.direction != 2 {
            return Err("reservation direction must be Taker-buy or Taker-sell".into());
        }
        if transition.query_commitment != self.authorization_digest {
            return Err("facility hold is bound to another policy or RFQ authorization".into());
        }
        match self.role {
            ReservationRole::Maker => {
                if self.policy_version == 0
                    || self.rfq_nullifier != ZERO
                    || self.admission_ticket_id != ZERO
                    || self.admission_slot != 0
                    || self.admission_receipt_digest != ZERO
                    || self.admission_epoch != 0
                    || self.admission_sequence != 0
                    || self.admission_batch_id != ZERO
                    || self.limit_price_commitment != ZERO
                {
                    return Err("Maker reservation must name a policy version, not an RFQ".into());
                }
            }
            ReservationRole::Taker => {
                if self.policy_version != 0
                    || self.rfq_nullifier == ZERO
                    || self.admission_ticket_id == ZERO
                    || self.admission_receipt_digest == ZERO
                    || self.admission_epoch == 0
                    || self.admission_sequence == 0
                    || self.admission_batch_id == ZERO
                    || self.limit_price_commitment == ZERO
                    || CompressedRistretto(self.limit_price_commitment)
                        .decompress()
                        .is_none()
                {
                    return Err("Taker reservation must name an admitted one-use RFQ".into());
                }
            }
        }
        Ok(json!({
            "role": self.role.as_str(),
            "entity_commitment": nonzero(&self.entity_commitment, "entity_commitment")?,
            "asset_id": nonzero(&self.asset_id, "asset_id")?,
            "direction": self.direction,
            "authorization_digest": nonzero(&self.authorization_digest, "authorization_digest")?,
            "mandate_digest": nonzero(&self.mandate_digest, "mandate_digest")?,
            "typed_reserve_digest": nonzero(&self.typed_reserve_digest, "typed_reserve_digest")?,
            "reserve_nullifier": nonzero(&self.reserve_nullifier, "reserve_nullifier")?,
            "asset_link_proof_digest": nonzero(&self.asset_link_proof_digest, "asset_link_proof_digest")?,
            "limit_price_commitment": hex::encode(self.limit_price_commitment),
            "escrow_digest": nonzero(&self.escrow_digest, "escrow_digest")?,
            "rfq_nullifier": hex::encode(self.rfq_nullifier),
            "policy_version": self.policy_version,
            "admission_ticket_id": hex::encode(self.admission_ticket_id),
            "admission_slot": self.admission_slot,
            "admission_receipt_digest": hex::encode(self.admission_receipt_digest),
            "admission_epoch": self.admission_epoch,
            "admission_sequence": self.admission_sequence,
            "admission_batch_id": hex::encode(self.admission_batch_id),
            "hold_statement": hex::encode(transition.statement()?),
        }))
    }

    pub fn statement(&self, transition: &CreditFacilityTransition) -> Result<[u8; 32], String> {
        digest(RESERVATION_DOMAIN, &self.body(transition)?)
    }
}

pub(crate) struct ReservationExecution<'a> {
    pub transition: &'a CreditFacilityTransition,
    pub relation_proof: &'a CreditFacilityRelationProof,
    pub authorization: &'a ReservationAuthorization,
    pub escrow: &'a ReservationEscrow,
    pub typed_instruction: &'a zkpi::typed::TypedInstruction,
    pub typed_venue: &'a zkpi::Venue,
    pub asset_link: &'a crate::asset_link::AssetLinkProof,
    pub ordered_admission: Option<&'a zkpi_committee::order::OrderedAdmission>,
    pub approval: &'a QuorumApproval,
    pub now: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReservationConsumption {
    pub role: ReservationRole,
    pub reserve_receipt_digest: [u8; 32],
    pub transition: CreditFacilityTransition,
}

/// Atomic expiry release of one product reservation.  The credit hold and the
/// actual asset removed from the owner's spendable account must move together;
/// applying only the credit transition would strand the asset escrow.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProductReleaseOrder {
    pub transition: CreditFacilityTransition,
    pub role: ReservationRole,
    pub reserve_receipt_digest: [u8; 32],
    pub typed_instruction_digest: [u8; 32],
    pub release_nullifier: [u8; 32],
    pub release_deadline: u64,
    pub asset_id: [u8; 32],
    pub asset_link_proof_digest: [u8; 32],
    pub refund_leg: StateLeg,
}

impl ProductReleaseOrder {
    pub fn body(&self) -> Result<Value, String> {
        if self.transition.kind != CreditTransitionKind::Release
            || self.transition.operation_id == ZERO
            || self.release_deadline <= self.transition.expires_at
            || self.release_deadline > MAX_UNIX_TIME
            || self.refund_leg.asset_id != self.asset_id
        {
            return Err("product release has an invalid transition, deadline, or asset leg".into());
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
            "refund_leg": self.refund_leg.body()?,
        }))
    }

    pub fn statement(&self) -> Result<[u8; 32], String> {
        digest(PRODUCT_RELEASE_DOMAIN, &self.body()?)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProductSettlementOrder {
    pub settlement: SettlementOrder,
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

/// One governance-approved, admission-ordered group of product settlements.
///
/// Every member is separately proved and signed by the MPC proof committee,
/// but all members name the same DeFMI pre-state.  The batch statement is what
/// permits DeFMI to apply those disjoint state changes in one crash-atomic SQL
/// transaction instead of making the second member stale after the first one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProductSettlementBatch {
    pub batch_id: [u8; 32],
    pub venue_id: [u8; 32],
    pub defmi_id: [u8; 32],
    pub admission_epoch: u64,
    pub members: Vec<ProductSettlementBatchMember>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProductSettlementBatchMember {
    pub admission_sequence: u64,
    pub settlement_statement: [u8; 32],
}

impl ProductSettlementBatch {
    pub fn from_orders(
        batch_id: [u8; 32],
        orders: &[ProductSettlementOrder],
    ) -> Result<Self, String> {
        let first = orders
            .first()
            .ok_or_else(|| "product settlement batch cannot be empty".to_string())?;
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

    pub fn validate_orders(&self, orders: &[ProductSettlementOrder]) -> Result<(), String> {
        if self.batch_id == ZERO
            || self.venue_id == ZERO
            || self.defmi_id == ZERO
            || self.admission_epoch == 0
            || self.members.is_empty()
            || self.members.len() > 4096
            || self.members.len() != orders.len()
        {
            return Err("product settlement batch is incomplete or outside its bound".into());
        }
        let mut previous = 0u64;
        let mut statements = BTreeSet::new();
        let mut operations = BTreeSet::from([self.batch_id]);
        let mut nullifiers = BTreeSet::new();
        let mut rfq_nullifiers = BTreeSet::new();
        let mut facilities = BTreeSet::new();
        let mut holds = BTreeSet::new();
        let mut handles = BTreeSet::new();
        for (member, order) in self.members.iter().zip(orders) {
            if order.venue_id != self.venue_id
                || order.defmi_id != self.defmi_id
                || order.admission_epoch != self.admission_epoch
                || order.admission_sequence != member.admission_sequence
                || member.admission_sequence <= previous
                || member.settlement_statement != order.statement()?
                || !statements.insert(member.settlement_statement)
            {
                return Err(
                    "product settlement batch is not a unique certified admission sequence".into(),
                );
            }
            if !operations.insert(order.settlement.operation_id) {
                return Err("product settlement batch reuses an operation".into());
            }
            if !nullifiers.insert(order.settlement.nullifier) {
                return Err("product settlement batch reuses a payment nullifier".into());
            }
            if !rfq_nullifiers.insert(order.rfq_nullifier) {
                return Err("product settlement batch reuses an RFQ nullifier".into());
            }
            for reservation in &order.reservations {
                if !operations.insert(reservation.transition.operation_id) {
                    return Err("product settlement batch reuses a reservation operation".into());
                }
                if !facilities.insert(reservation.transition.facility_id) {
                    return Err("product settlement batch reuses a credit facility".into());
                }
                if !holds.insert(reservation.transition.hold_id) {
                    return Err("product settlement batch reuses a reservation hold".into());
                }
            }
            for leg in &order.settlement.legs {
                if !handles.insert(leg.handle) {
                    return Err("product settlement batch reuses an account".into());
                }
            }
            previous = member.admission_sequence;
        }
        Ok(())
    }

    pub fn body(&self) -> Result<Value, String> {
        if self.batch_id == ZERO
            || self.venue_id == ZERO
            || self.defmi_id == ZERO
            || self.admission_epoch == 0
            || self.members.is_empty()
            || self.members.len() > 4096
        {
            return Err("product settlement batch is incomplete or outside its bound".into());
        }
        let mut previous = 0u64;
        let mut statements = BTreeSet::new();
        for member in &self.members {
            if member.admission_sequence <= previous
                || member.settlement_statement == ZERO
                || !statements.insert(member.settlement_statement)
            {
                return Err(
                    "product settlement batch members must be unique and admission ordered".into(),
                );
            }
            previous = member.admission_sequence;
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

impl ProductSettlementOrder {
    pub fn body(&self) -> Result<Value, String> {
        self.settlement.body()?;
        if self.reservations.len() != 2 || self.admission_epoch == 0 || self.admission_sequence == 0
        {
            return Err("product settlement needs one ordered Maker and Taker reservation".into());
        }
        if !nonzero(&self.venue_id, "venue_id").is_ok()
            || !nonzero(&self.defmi_id, "defmi_id").is_ok()
            || !nonzero(&self.maker_entity_commitment, "maker_entity_commitment").is_ok()
            || !nonzero(&self.taker_entity_commitment, "taker_entity_commitment").is_ok()
            || !nonzero(&self.rfq_nullifier, "rfq_nullifier").is_ok()
            || !nonzero(
                &self.taker_authorization_digest,
                "taker_authorization_digest",
            )
            .is_ok()
            || !nonzero(&self.maker_policy_digest, "maker_policy_digest").is_ok()
            || !nonzero(&self.maker_mandate_digest, "maker_mandate_digest").is_ok()
            || !nonzero(&self.taker_mandate_digest, "taker_mandate_digest").is_ok()
            || !nonzero(&self.typed_instruction_digest, "typed_instruction_digest").is_ok()
            || !nonzero(&self.quote_proof_digest, "quote_proof_digest").is_ok()
            || !nonzero(&self.price_limit_proof_digest, "price_limit_proof_digest").is_ok()
            || !nonzero(&self.dvp_proof_digest, "dvp_proof_digest").is_ok()
            || !nonzero(&self.quantity_commitment, "quantity_commitment").is_ok()
            || !nonzero(&self.cash_commitment, "cash_commitment").is_ok()
            || !nonzero(&self.traded_asset_id, "traded_asset_id").is_ok()
            || !nonzero(&self.asset_link_proof_digest, "asset_link_proof_digest").is_ok()
            || !nonzero(&self.admission_receipt_digest, "admission_receipt_digest").is_ok()
        {
            return Err("product settlement has an all-zero binding".into());
        }
        if self.settlement.payment_instruction_digest != self.typed_instruction_digest
            || self.settlement.proof_digest != self.quote_proof_digest
        {
            return Err("settlement summary is not for the typed zkPI and quote proof".into());
        }
        let mut assets = BTreeMap::<[u8; 32], usize>::new();
        for leg in &self.settlement.legs {
            *assets.entry(leg.asset_id).or_default() += 1;
        }
        if self.settlement.legs.len() != 4
            || assets.len() != 2
            || assets.get(&self.traded_asset_id) != Some(&2)
            || assets.values().any(|count| *count != 2)
        {
            return Err("product DvP must have two traded-asset and two payment-asset legs".into());
        }
        let base_statement = self.settlement.statement()?;
        let mut roles = BTreeSet::new();
        let mut holds = BTreeSet::new();
        let mut facilities = BTreeSet::new();
        for reservation in &self.reservations {
            if !roles.insert(reservation.role.as_str())
                || !holds.insert(reservation.transition.hold_id)
                || !facilities.insert(reservation.transition.facility_id)
            {
                return Err("product settlement repeats a role, hold, or facility".into());
            }
            if reservation.transition.kind != CreditTransitionKind::Consume
                || reservation.transition.settlement_digest != base_statement
            {
                return Err("product settlement reservation is not consumed by this DvP".into());
            }
        }
        if !roles.contains(ReservationRole::Maker.as_str())
            || !roles.contains(ReservationRole::Taker.as_str())
        {
            return Err("product settlement lacks Maker or Taker reservation".into());
        }
        let reservations = self
            .reservations
            .iter()
            .map(|item| {
                Ok(json!({
                    "role": item.role.as_str(),
                    "reserve_receipt_digest": hex::encode(item.reserve_receipt_digest),
                    "transition": item.transition.body()?,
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
        digest(PRODUCT_SETTLEMENT_DOMAIN, &self.body()?)
    }
}

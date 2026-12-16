use super::*;

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BojLiquidityBook {
    pub participants: BTreeMap<String, BojParticipant>,
    pub collateral_lots: BTreeMap<String, JgbCollateralLot>,
    pub reservations: BTreeMap<String, IntradayReservation>,
    pub completed_settlements: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub applied_funds_receipts: BTreeSet<String>,
    pub applied_operations: BTreeSet<String>,
}

impl BojLiquidityBook {
    pub fn is_empty(&self) -> bool {
        self.participants.is_empty()
            && self.collateral_lots.is_empty()
            && self.reservations.is_empty()
            && self.completed_settlements.is_empty()
            && self.applied_funds_receipts.is_empty()
            && self.applied_operations.is_empty()
    }

    pub fn validate(&self) -> Result<(), BojLiquidityError> {
        for (participant_key, participant) in &self.participants {
            if participant_key != &key(&participant.legal_entity_id)
                || has_zero(&[
                    participant.legal_entity_id,
                    participant.funds_account_id,
                    participant.jgb_account_id,
                ])
                || participant.business_day == 0
                || participant.repayment_deadline == 0
                || (participant.status == ParticipantStatus::Overdue
                    && !participant.business_day_closed)
                || (participant.current_account_balance_yen != 0
                    && participant.intraday_overdraft_yen != 0)
            {
                return Err(BojLiquidityError::InvalidParticipant);
            }
        }
        for (lot_key, lot) in &self.collateral_lots {
            if lot_key != &key(&lot.lot_id)
                || has_zero(&[lot.lot_id, lot.asset_id, lot.owner_legal_entity_id])
                || !self
                    .participants
                    .contains_key(&key(&lot.owner_legal_entity_id))
            {
                return Err(BojLiquidityError::InvalidCollateral);
            }
            lot.collateral_value_yen()?;
        }
        for (reservation_key, reservation) in &self.reservations {
            if reservation_key != &key(&reservation.reservation_id)
                || has_zero(&[
                    reservation.reservation_id,
                    reservation.legal_entity_id,
                    reservation.instruction_commitment,
                ])
                || reservation.amount_yen == 0
                || reservation.expires_at == 0
                || !self
                    .participants
                    .contains_key(&key(&reservation.legal_entity_id))
                || (reservation.status != ReservationStatus::Consumed
                    && reservation.consumed_yen != 0)
                || reservation.consumed_yen > reservation.amount_yen
            {
                return Err(BojLiquidityError::InvalidReservation);
            }
        }
        if self
            .completed_settlements
            .iter()
            .chain(self.applied_funds_receipts.iter())
            .chain(self.applied_operations.iter())
            .any(|value| value.len() != 64 || hex::decode(value).is_err())
        {
            return Err(BojLiquidityError::InvalidStoredState);
        }
        Ok(())
    }

    pub fn register_participant(
        &mut self,
        request: RegisterParticipant,
        now: u64,
    ) -> Result<(), BojLiquidityError> {
        self.atomic(|book| book.register_participant_inner(request, now))
    }

    fn register_participant_inner(
        &mut self,
        request: RegisterParticipant,
        now: u64,
    ) -> Result<(), BojLiquidityError> {
        self.ensure_new_operation(request.operation_id)?;
        let participant = request.participant;
        if has_zero(&[
            participant.legal_entity_id,
            participant.funds_account_id,
            participant.jgb_account_id,
        ]) || participant.business_day == 0
            || participant.repayment_deadline <= now
            || participant.sequence != 0
            || participant.intraday_overdraft_yen != 0
            || participant.business_day_closed
            || participant.status != ParticipantStatus::Active
        {
            return Err(BojLiquidityError::InvalidParticipant);
        }
        let participant_key = key(&participant.legal_entity_id);
        if self.participants.contains_key(&participant_key)
            || self.participants.values().any(|existing| {
                existing.funds_account_id == participant.funds_account_id
                    || existing.jgb_account_id == participant.jgb_account_id
            })
        {
            return Err(BojLiquidityError::DuplicateParticipant);
        }
        self.participants.insert(participant_key, participant);
        self.applied_operations.insert(key(&request.operation_id));
        Ok(())
    }

    pub fn pledge_collateral(
        &mut self,
        request: PledgeCollateral,
        now: u64,
    ) -> Result<u64, BojLiquidityError> {
        self.atomic(|book| book.pledge_collateral_inner(request, now))
    }

    fn pledge_collateral_inner(
        &mut self,
        request: PledgeCollateral,
        now: u64,
    ) -> Result<u64, BojLiquidityError> {
        self.ensure_new_operation(request.operation_id)?;
        let mut lot = request.lot;
        if has_zero(&[lot.lot_id, lot.asset_id, lot.owner_legal_entity_id])
            || !lot.pledged
            || lot.sequence != 0
            || self.collateral_lots.contains_key(&key(&lot.lot_id))
        {
            return Err(BojLiquidityError::InvalidCollateral);
        }
        let value = lot.collateral_value_yen()?;
        let entity_key = key(&lot.owner_legal_entity_id);
        {
            let participant = self
                .participants
                .get_mut(&entity_key)
                .ok_or(BojLiquidityError::UnknownParticipant)?;
            check_sequence(participant.sequence, request.expected_participant_sequence)?;
            if participant.status == ParticipantStatus::Suspended
                || participant.status == ParticipantStatus::Overdue
                || participant.business_day_closed
                || now >= participant.repayment_deadline
            {
                return Err(BojLiquidityError::ParticipantUnavailable);
            }
            participant.sequence = participant
                .sequence
                .checked_add(1)
                .ok_or(BojLiquidityError::ArithmeticOverflow)?;
        }
        lot.sequence = 1;
        self.collateral_lots.insert(key(&lot.lot_id), lot);
        self.refresh_status_by_key(&entity_key, now)?;
        self.applied_operations.insert(key(&request.operation_id));
        Ok(value)
    }

    pub fn revalue_collateral(
        &mut self,
        request: RevalueCollateral,
        now: u64,
    ) -> Result<u64, BojLiquidityError> {
        self.atomic(|book| book.revalue_collateral_inner(request, now))
    }

    fn revalue_collateral_inner(
        &mut self,
        request: RevalueCollateral,
        now: u64,
    ) -> Result<u64, BojLiquidityError> {
        self.ensure_new_operation(request.operation_id)?;
        let lot_key = key(&request.lot_id);
        let entity_id = {
            let lot = self
                .collateral_lots
                .get_mut(&lot_key)
                .ok_or(BojLiquidityError::UnknownCollateral)?;
            check_sequence(lot.sequence, request.expected_lot_sequence)?;
            if request.valuation_epoch <= lot.valuation_epoch {
                return Err(BojLiquidityError::StaleValuation);
            }
            lot.market_price_per_100_micros = request.market_price_per_100_micros;
            lot.index_ratio_ppm = request.index_ratio_ppm;
            lot.valuation_rate_bps = request.valuation_rate_bps;
            lot.valuation_epoch = request.valuation_epoch;
            lot.sequence = lot
                .sequence
                .checked_add(1)
                .ok_or(BojLiquidityError::ArithmeticOverflow)?;
            lot.collateral_value_yen()?;
            lot.owner_legal_entity_id
        };
        let entity_key = key(&entity_id);
        let participant = self
            .participants
            .get_mut(&entity_key)
            .ok_or(BojLiquidityError::UnknownParticipant)?;
        check_sequence(participant.sequence, request.expected_participant_sequence)?;
        participant.sequence = participant
            .sequence
            .checked_add(1)
            .ok_or(BojLiquidityError::ArithmeticOverflow)?;
        let total = self.collateral_value(&entity_id)?;
        self.refresh_status_by_key(&entity_key, now)?;
        self.applied_operations.insert(key(&request.operation_id));
        Ok(total)
    }

    pub fn reserve_intraday_liquidity(
        &mut self,
        request: ReserveIntradayLiquidity,
        now: u64,
    ) -> Result<u64, BojLiquidityError> {
        self.atomic(|book| book.reserve_intraday_liquidity_inner(request, now))
    }

    fn reserve_intraday_liquidity_inner(
        &mut self,
        request: ReserveIntradayLiquidity,
        now: u64,
    ) -> Result<u64, BojLiquidityError> {
        self.ensure_new_operation(request.operation_id)?;
        if has_zero(&[
            request.reservation_id,
            request.legal_entity_id,
            request.instruction_commitment,
        ]) || request.amount_yen == 0
            || request.expires_at <= now
            || self
                .reservations
                .contains_key(&key(&request.reservation_id))
        {
            return Err(BojLiquidityError::InvalidReservation);
        }
        let entity_key = key(&request.legal_entity_id);
        self.refresh_status_by_key(&entity_key, now)?;
        let participant = self
            .participants
            .get(&entity_key)
            .ok_or(BojLiquidityError::UnknownParticipant)?;
        check_sequence(participant.sequence, request.expected_participant_sequence)?;
        if participant.status != ParticipantStatus::Active
            || participant.business_day_closed
            || request.expires_at > participant.repayment_deadline
            || now >= participant.repayment_deadline
        {
            return Err(BojLiquidityError::ParticipantUnavailable);
        }
        let headroom = self.available_headroom(&request.legal_entity_id, now)?;
        if request.amount_yen > headroom {
            return Err(BojLiquidityError::InsufficientCollateral);
        }
        self.reservations.insert(
            key(&request.reservation_id),
            IntradayReservation {
                reservation_id: request.reservation_id,
                legal_entity_id: request.legal_entity_id,
                instruction_commitment: request.instruction_commitment,
                amount_yen: request.amount_yen,
                expires_at: request.expires_at,
                status: ReservationStatus::Active,
                consumed_yen: 0,
            },
        );
        let participant = self
            .participants
            .get_mut(&entity_key)
            .expect("participant was checked");
        participant.sequence = participant
            .sequence
            .checked_add(1)
            .ok_or(BojLiquidityError::ArithmeticOverflow)?;
        self.applied_operations.insert(key(&request.operation_id));
        Ok(headroom - request.amount_yen)
    }

    pub fn release_intraday_liquidity(
        &mut self,
        request: ReleaseIntradayLiquidity,
        now: u64,
    ) -> Result<u64, BojLiquidityError> {
        self.atomic(|book| book.release_intraday_liquidity_inner(request, now))
    }

    fn release_intraday_liquidity_inner(
        &mut self,
        request: ReleaseIntradayLiquidity,
        now: u64,
    ) -> Result<u64, BojLiquidityError> {
        self.ensure_new_operation(request.operation_id)?;
        let entity_key = key(&request.legal_entity_id);
        let participant = self
            .participants
            .get_mut(&entity_key)
            .ok_or(BojLiquidityError::UnknownParticipant)?;
        check_sequence(participant.sequence, request.expected_participant_sequence)?;
        let reservation = self
            .reservations
            .get_mut(&key(&request.reservation_id))
            .ok_or(BojLiquidityError::UnknownReservation)?;
        if reservation.legal_entity_id != request.legal_entity_id
            || reservation.status != ReservationStatus::Active
        {
            return Err(BojLiquidityError::InvalidReservation);
        }
        reservation.status = ReservationStatus::Released;
        participant.sequence = participant
            .sequence
            .checked_add(1)
            .ok_or(BojLiquidityError::ArithmeticOverflow)?;
        self.refresh_status_by_key(&entity_key, now)?;
        self.applied_operations.insert(key(&request.operation_id));
        self.available_headroom(&request.legal_entity_id, now)
    }

    pub fn return_collateral(
        &mut self,
        request: ReturnCollateral,
        now: u64,
    ) -> Result<u64, BojLiquidityError> {
        self.atomic(|book| book.return_collateral_inner(request, now))
    }

    fn return_collateral_inner(
        &mut self,
        request: ReturnCollateral,
        now: u64,
    ) -> Result<u64, BojLiquidityError> {
        self.ensure_new_operation(request.operation_id)?;
        let lot_key = key(&request.lot_id);
        let lot = self
            .collateral_lots
            .get(&lot_key)
            .ok_or(BojLiquidityError::UnknownCollateral)?
            .clone();
        check_sequence(lot.sequence, request.expected_lot_sequence)?;
        if !lot.pledged {
            return Err(BojLiquidityError::InvalidCollateral);
        }
        let entity_key = key(&lot.owner_legal_entity_id);
        self.refresh_status_by_key(&entity_key, now)?;
        let participant = self
            .participants
            .get(&entity_key)
            .ok_or(BojLiquidityError::UnknownParticipant)?;
        check_sequence(participant.sequence, request.expected_participant_sequence)?;
        if participant.status != ParticipantStatus::Active
            || participant.business_day_closed
            || now >= participant.repayment_deadline
        {
            return Err(BojLiquidityError::ParticipantUnavailable);
        }
        let value = lot.collateral_value_yen()?;
        let collateral_after = self
            .collateral_value(&lot.owner_legal_entity_id)?
            .checked_sub(value)
            .ok_or(BojLiquidityError::InvalidStoredState)?;
        let required = participant
            .other_secured_exposure_yen
            .checked_add(participant.intraday_overdraft_yen)
            .and_then(|amount| {
                amount.checked_add(self.live_reserved(&lot.owner_legal_entity_id, now).ok()?)
            })
            .ok_or(BojLiquidityError::ArithmeticOverflow)?;
        if collateral_after < required {
            return Err(BojLiquidityError::InsufficientCollateral);
        }
        let lot = self
            .collateral_lots
            .get_mut(&lot_key)
            .expect("collateral lot was checked");
        lot.pledged = false;
        lot.sequence = lot
            .sequence
            .checked_add(1)
            .ok_or(BojLiquidityError::ArithmeticOverflow)?;
        let participant = self
            .participants
            .get_mut(&entity_key)
            .expect("participant was checked");
        participant.sequence = participant
            .sequence
            .checked_add(1)
            .ok_or(BojLiquidityError::ArithmeticOverflow)?;
        self.applied_operations.insert(key(&request.operation_id));
        Ok(collateral_after - required)
    }

    pub fn apply_funds_receipt(
        &mut self,
        request: ApplyFundsReceipt,
        now: u64,
    ) -> Result<FundsReceiptOutcome, BojLiquidityError> {
        self.atomic(|book| book.apply_funds_receipt_inner(request, now))
    }

    fn apply_funds_receipt_inner(
        &mut self,
        request: ApplyFundsReceipt,
        now: u64,
    ) -> Result<FundsReceiptOutcome, BojLiquidityError> {
        self.ensure_new_operation(request.operation_id)?;
        if has_zero(&[request.receipt_id, request.legal_entity_id]) || request.amount_yen == 0 {
            return Err(BojLiquidityError::InvalidFundsReceipt);
        }
        let receipt_key = key(&request.receipt_id);
        if self.applied_funds_receipts.contains(&receipt_key) {
            return Err(BojLiquidityError::DuplicateFundsReceipt);
        }
        let entity_key = key(&request.legal_entity_id);
        let participant = self
            .participants
            .get_mut(&entity_key)
            .ok_or(BojLiquidityError::UnknownParticipant)?;
        check_sequence(participant.sequence, request.expected_participant_sequence)?;
        let repayment = participant.intraday_overdraft_yen.min(request.amount_yen);
        participant.intraday_overdraft_yen -= repayment;
        participant.current_account_balance_yen = participant
            .current_account_balance_yen
            .checked_add(request.amount_yen - repayment)
            .ok_or(BojLiquidityError::ArithmeticOverflow)?;
        participant.sequence = participant
            .sequence
            .checked_add(1)
            .ok_or(BojLiquidityError::ArithmeticOverflow)?;
        let outcome = FundsReceiptOutcome {
            overdraft_repayment_yen: repayment,
            current_account_balance_after_yen: participant.current_account_balance_yen,
            intraday_overdraft_after_yen: participant.intraday_overdraft_yen,
        };
        self.refresh_status_by_key(&entity_key, now)?;
        self.applied_funds_receipts.insert(receipt_key);
        self.applied_operations.insert(key(&request.operation_id));
        Ok(outcome)
    }

    pub fn update_other_secured_exposure(
        &mut self,
        request: UpdateOtherSecuredExposure,
        now: u64,
    ) -> Result<u64, BojLiquidityError> {
        self.atomic(|book| book.update_other_secured_exposure_inner(request, now))
    }

    fn update_other_secured_exposure_inner(
        &mut self,
        request: UpdateOtherSecuredExposure,
        now: u64,
    ) -> Result<u64, BojLiquidityError> {
        self.ensure_new_operation(request.operation_id)?;
        if request.legal_entity_id == ZERO {
            return Err(BojLiquidityError::InvalidParticipant);
        }
        let entity_key = key(&request.legal_entity_id);
        let participant = self
            .participants
            .get(&entity_key)
            .ok_or(BojLiquidityError::UnknownParticipant)?;
        check_sequence(participant.sequence, request.expected_participant_sequence)?;
        let required_after = request
            .new_exposure_yen
            .checked_add(participant.intraday_overdraft_yen)
            .and_then(|amount| {
                amount.checked_add(self.live_reserved(&request.legal_entity_id, now).ok()?)
            })
            .ok_or(BojLiquidityError::ArithmeticOverflow)?;
        if request.new_exposure_yen > participant.other_secured_exposure_yen
            && self.collateral_value(&request.legal_entity_id)? < required_after
        {
            return Err(BojLiquidityError::InsufficientCollateral);
        }
        let participant = self
            .participants
            .get_mut(&entity_key)
            .expect("participant was checked");
        participant.other_secured_exposure_yen = request.new_exposure_yen;
        participant.sequence = participant
            .sequence
            .checked_add(1)
            .ok_or(BojLiquidityError::ArithmeticOverflow)?;
        self.refresh_status_by_key(&entity_key, now)?;
        self.applied_operations.insert(key(&request.operation_id));
        self.available_headroom(&request.legal_entity_id, now)
    }

    pub fn open_business_day(
        &mut self,
        request: OpenBusinessDay,
        now: u64,
    ) -> Result<ParticipantStatus, BojLiquidityError> {
        self.atomic(|book| book.open_business_day_inner(request, now))
    }

    fn open_business_day_inner(
        &mut self,
        request: OpenBusinessDay,
        now: u64,
    ) -> Result<ParticipantStatus, BojLiquidityError> {
        self.ensure_new_operation(request.operation_id)?;
        let entity_key = key(&request.legal_entity_id);
        let participant = self
            .participants
            .get(&entity_key)
            .ok_or(BojLiquidityError::UnknownParticipant)?;
        check_sequence(participant.sequence, request.expected_participant_sequence)?;
        if participant.status == ParticipantStatus::Suspended
            || participant.intraday_overdraft_yen != 0
            || !participant.business_day_closed
            || request.business_day <= participant.business_day
            || now < participant.repayment_deadline
            || request.repayment_deadline <= now
        {
            return Err(BojLiquidityError::InvalidBusinessDay);
        }
        for reservation in self.reservations.values_mut().filter(|reservation| {
            reservation.legal_entity_id == request.legal_entity_id
                && reservation.status == ReservationStatus::Active
        }) {
            reservation.status = ReservationStatus::Released;
        }
        let participant = self
            .participants
            .get_mut(&entity_key)
            .expect("participant was checked");
        participant.business_day = request.business_day;
        participant.repayment_deadline = request.repayment_deadline;
        participant.business_day_closed = false;
        participant.status = ParticipantStatus::Active;
        participant.sequence = participant
            .sequence
            .checked_add(1)
            .ok_or(BojLiquidityError::ArithmeticOverflow)?;
        self.refresh_status_by_key(&entity_key, now)?;
        let status = self.participants[&entity_key].status;
        self.applied_operations.insert(key(&request.operation_id));
        Ok(status)
    }

    pub fn settle_simultaneous_collateral_dvp(
        &mut self,
        request: SimultaneousCollateralDvp,
        now: u64,
    ) -> Result<DvpOutcome, BojLiquidityError> {
        self.atomic(|book| book.settle_simultaneous_collateral_dvp_inner(request, now))
    }

    fn settle_simultaneous_collateral_dvp_inner(
        &mut self,
        request: SimultaneousCollateralDvp,
        now: u64,
    ) -> Result<DvpOutcome, BojLiquidityError> {
        self.ensure_new_operation(request.operation_id)?;
        if has_zero(&[
            request.settlement_id,
            request.instruction_commitment,
            request.buyer_legal_entity_id,
            request.seller_legal_entity_id,
            request.lot_id,
        ]) || request.payment_yen == 0
            || request.buyer_legal_entity_id == request.seller_legal_entity_id
            || self
                .completed_settlements
                .contains(&key(&request.settlement_id))
        {
            return Err(BojLiquidityError::InvalidSettlement);
        }
        let buyer_key = key(&request.buyer_legal_entity_id);
        let seller_key = key(&request.seller_legal_entity_id);
        let lot_key = key(&request.lot_id);
        self.refresh_status_by_key(&buyer_key, now)?;
        self.refresh_status_by_key(&seller_key, now)?;
        let buyer = self
            .participants
            .get(&buyer_key)
            .ok_or(BojLiquidityError::UnknownParticipant)?
            .clone();
        let seller = self
            .participants
            .get(&seller_key)
            .ok_or(BojLiquidityError::UnknownParticipant)?
            .clone();
        let lot = self
            .collateral_lots
            .get(&lot_key)
            .ok_or(BojLiquidityError::UnknownCollateral)?
            .clone();
        check_sequence(buyer.sequence, request.expected_buyer_sequence)?;
        check_sequence(seller.sequence, request.expected_seller_sequence)?;
        check_sequence(lot.sequence, request.expected_lot_sequence)?;
        if lot.owner_legal_entity_id != request.seller_legal_entity_id
            || buyer.business_day != seller.business_day
            || now >= buyer.repayment_deadline
            || now >= seller.repayment_deadline
            || buyer.business_day_closed
            || seller.business_day_closed
            || matches!(
                buyer.status,
                ParticipantStatus::Suspended | ParticipantStatus::Overdue
            )
            || matches!(
                seller.status,
                ParticipantStatus::Suspended | ParticipantStatus::Overdue
            )
        {
            return Err(BojLiquidityError::ParticipantUnavailable);
        }

        let draw = request
            .payment_yen
            .saturating_sub(buyer.current_account_balance_yen);
        let seller_repayment = seller.intraday_overdraft_yen.min(request.payment_yen);
        let lot_value = lot.collateral_value_yen()?;

        let mut reserved_by_this = 0;
        if request.overdraft_reservation_id != ZERO {
            let reservation = self
                .reservations
                .get(&key(&request.overdraft_reservation_id))
                .ok_or(BojLiquidityError::UnknownReservation)?;
            if reservation.legal_entity_id != request.buyer_legal_entity_id
                || reservation.instruction_commitment != request.instruction_commitment
                || !reservation.is_live(now)
                || draw > reservation.amount_yen
            {
                return Err(BojLiquidityError::InvalidReservation);
            }
            reserved_by_this = reservation.amount_yen;
        }

        let buyer_collateral_after = self
            .collateral_value(&request.buyer_legal_entity_id)?
            .checked_add(if request.buyer_pledges_on_receipt {
                lot_value
            } else {
                0
            })
            .ok_or(BojLiquidityError::ArithmeticOverflow)?;
        let buyer_other_live_reservations = self
            .live_reserved(&request.buyer_legal_entity_id, now)?
            .checked_sub(reserved_by_this)
            .ok_or(BojLiquidityError::InvalidStoredState)?;
        let buyer_required_after = buyer
            .other_secured_exposure_yen
            .checked_add(buyer.intraday_overdraft_yen)
            .and_then(|value| value.checked_add(draw))
            .and_then(|value| value.checked_add(buyer_other_live_reservations))
            .ok_or(BojLiquidityError::ArithmeticOverflow)?;
        if draw != 0 && buyer.status != ParticipantStatus::Active {
            return Err(BojLiquidityError::ParticipantUnavailable);
        }
        if buyer_collateral_after < buyer_required_after {
            return Err(BojLiquidityError::InsufficientCollateral);
        }

        let seller_collateral_after = self
            .collateral_value(&request.seller_legal_entity_id)?
            .checked_sub(if lot.pledged { lot_value } else { 0 })
            .ok_or(BojLiquidityError::InvalidStoredState)?;
        let seller_required_after = seller
            .other_secured_exposure_yen
            .checked_add(seller.intraday_overdraft_yen - seller_repayment)
            .and_then(|value| {
                value.checked_add(
                    self.live_reserved(&request.seller_legal_entity_id, now)
                        .ok()?,
                )
            })
            .ok_or(BojLiquidityError::ArithmeticOverflow)?;
        if seller_collateral_after < seller_required_after {
            return Err(BojLiquidityError::InsufficientCollateral);
        }

        let buyer_cash_after = buyer
            .current_account_balance_yen
            .checked_add(draw)
            .and_then(|value| value.checked_sub(request.payment_yen))
            .ok_or(BojLiquidityError::ArithmeticOverflow)?;
        let seller_cash_after = seller
            .current_account_balance_yen
            .checked_add(request.payment_yen - seller_repayment)
            .ok_or(BojLiquidityError::ArithmeticOverflow)?;

        {
            let buyer = self
                .participants
                .get_mut(&buyer_key)
                .expect("buyer was checked");
            buyer.current_account_balance_yen = buyer_cash_after;
            buyer.intraday_overdraft_yen = buyer
                .intraday_overdraft_yen
                .checked_add(draw)
                .ok_or(BojLiquidityError::ArithmeticOverflow)?;
            buyer.sequence = buyer
                .sequence
                .checked_add(1)
                .ok_or(BojLiquidityError::ArithmeticOverflow)?;
        }
        {
            let seller = self
                .participants
                .get_mut(&seller_key)
                .expect("seller was checked");
            seller.current_account_balance_yen = seller_cash_after;
            seller.intraday_overdraft_yen -= seller_repayment;
            seller.sequence = seller
                .sequence
                .checked_add(1)
                .ok_or(BojLiquidityError::ArithmeticOverflow)?;
        }
        {
            let lot = self
                .collateral_lots
                .get_mut(&lot_key)
                .expect("lot was checked");
            lot.owner_legal_entity_id = request.buyer_legal_entity_id;
            lot.pledged = request.buyer_pledges_on_receipt;
            lot.sequence = lot
                .sequence
                .checked_add(1)
                .ok_or(BojLiquidityError::ArithmeticOverflow)?;
        }
        if request.overdraft_reservation_id != ZERO {
            let reservation = self
                .reservations
                .get_mut(&key(&request.overdraft_reservation_id))
                .expect("reservation was checked");
            reservation.status = ReservationStatus::Consumed;
            reservation.consumed_yen = draw;
        }
        self.refresh_status_by_key(&buyer_key, now)?;
        self.refresh_status_by_key(&seller_key, now)?;
        self.completed_settlements
            .insert(key(&request.settlement_id));
        self.applied_operations.insert(key(&request.operation_id));
        Ok(DvpOutcome {
            overdraft_draw_yen: draw,
            seller_overdraft_repayment_yen: seller_repayment,
            buyer_cash_after_yen: buyer_cash_after,
            seller_cash_after_yen: seller_cash_after,
        })
    }

    pub fn end_business_day(
        &mut self,
        request: EndBusinessDay,
        now: u64,
    ) -> Result<ParticipantStatus, BojLiquidityError> {
        self.atomic(|book| book.end_business_day_inner(request, now))
    }

    fn end_business_day_inner(
        &mut self,
        request: EndBusinessDay,
        now: u64,
    ) -> Result<ParticipantStatus, BojLiquidityError> {
        self.ensure_new_operation(request.operation_id)?;
        let entity_key = key(&request.legal_entity_id);
        let participant = self
            .participants
            .get_mut(&entity_key)
            .ok_or(BojLiquidityError::UnknownParticipant)?;
        check_sequence(participant.sequence, request.expected_participant_sequence)?;
        if now < participant.repayment_deadline {
            return Err(BojLiquidityError::TooEarlyForEndOfDay);
        }
        if participant.business_day_closed {
            return Err(BojLiquidityError::BusinessDayAlreadyClosed);
        }
        for reservation in self.reservations.values_mut().filter(|reservation| {
            reservation.legal_entity_id == request.legal_entity_id
                && reservation.status == ReservationStatus::Active
        }) {
            reservation.status = ReservationStatus::Released;
        }
        participant.status = if participant.intraday_overdraft_yen == 0 {
            ParticipantStatus::Active
        } else {
            ParticipantStatus::Overdue
        };
        participant.business_day_closed = true;
        participant.sequence = participant
            .sequence
            .checked_add(1)
            .ok_or(BojLiquidityError::ArithmeticOverflow)?;
        let status = participant.status;
        self.applied_operations.insert(key(&request.operation_id));
        Ok(status)
    }

    pub fn collateral_value(&self, entity_id: &[u8; 32]) -> Result<u64, BojLiquidityError> {
        self.collateral_lots
            .values()
            .filter(|lot| lot.owner_legal_entity_id == *entity_id && lot.pledged)
            .try_fold(0u64, |total, lot| {
                total
                    .checked_add(lot.collateral_value_yen()?)
                    .ok_or(BojLiquidityError::ArithmeticOverflow)
            })
    }

    pub fn live_reserved(&self, entity_id: &[u8; 32], now: u64) -> Result<u64, BojLiquidityError> {
        self.reservations
            .values()
            .filter(|reservation| {
                reservation.legal_entity_id == *entity_id && reservation.is_live(now)
            })
            .try_fold(0u64, |total, reservation| {
                total
                    .checked_add(reservation.amount_yen)
                    .ok_or(BojLiquidityError::ArithmeticOverflow)
            })
    }

    pub fn available_headroom(
        &self,
        entity_id: &[u8; 32],
        now: u64,
    ) -> Result<u64, BojLiquidityError> {
        let participant = self
            .participants
            .get(&key(entity_id))
            .ok_or(BojLiquidityError::UnknownParticipant)?;
        let required = participant
            .other_secured_exposure_yen
            .checked_add(participant.intraday_overdraft_yen)
            .and_then(|value| value.checked_add(self.live_reserved(entity_id, now).ok()?))
            .ok_or(BojLiquidityError::ArithmeticOverflow)?;
        Ok(self.collateral_value(entity_id)?.saturating_sub(required))
    }

    fn refresh_status_by_key(
        &mut self,
        entity_key: &str,
        now: u64,
    ) -> Result<(), BojLiquidityError> {
        let entity_id = self
            .participants
            .get(entity_key)
            .ok_or(BojLiquidityError::UnknownParticipant)?
            .legal_entity_id;
        let collateral = self.collateral_value(&entity_id)?;
        let participant = self
            .participants
            .get(entity_key)
            .expect("participant was checked");
        let required = participant
            .other_secured_exposure_yen
            .checked_add(participant.intraday_overdraft_yen)
            .and_then(|value| value.checked_add(self.live_reserved(&entity_id, now).ok()?))
            .ok_or(BojLiquidityError::ArithmeticOverflow)?;
        let participant = self
            .participants
            .get_mut(entity_key)
            .expect("participant was checked");
        if participant.status != ParticipantStatus::Suspended
            && participant.status != ParticipantStatus::Overdue
        {
            participant.status = if collateral < required {
                ParticipantStatus::CollateralShortfall
            } else {
                ParticipantStatus::Active
            };
        }
        Ok(())
    }

    fn ensure_new_operation(&self, operation_id: [u8; 32]) -> Result<(), BojLiquidityError> {
        if operation_id == ZERO {
            return Err(BojLiquidityError::InvalidOperation);
        }
        if self.applied_operations.contains(&key(&operation_id)) {
            return Err(BojLiquidityError::DuplicateOperation);
        }
        Ok(())
    }

    fn atomic<T>(
        &mut self,
        operation: impl FnOnce(&mut Self) -> Result<T, BojLiquidityError>,
    ) -> Result<T, BojLiquidityError> {
        let mut next = self.clone();
        let result = operation(&mut next)?;
        next.validate()?;
        *self = next;
        Ok(result)
    }
}

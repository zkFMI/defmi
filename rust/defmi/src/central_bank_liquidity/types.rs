use super::*;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ParticipantStatus {
    Active,
    CollateralShortfall,
    Overdue,
    Suspended,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReservationStatus {
    Active,
    Consumed,
    Released,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BojParticipant {
    /// Opaque commitment to the legal entity.  Branches do not receive
    /// independent collateral pools.
    pub legal_entity_id: [u8; 32],
    pub funds_account_id: [u8; 32],
    pub jgb_account_id: [u8; 32],
    pub current_account_balance_yen: u64,
    pub other_secured_exposure_yen: u64,
    pub intraday_overdraft_yen: u64,
    pub business_day: u32,
    pub repayment_deadline: u64,
    pub business_day_closed: bool,
    pub sequence: u64,
    pub status: ParticipantStatus,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JgbCollateralLot {
    pub lot_id: [u8; 32],
    pub asset_id: [u8; 32],
    pub owner_legal_entity_id: [u8; 32],
    pub face_value_yen: u64,
    /// Market price per JPY 100, with six decimal places.
    pub market_price_per_100_micros: u64,
    /// Inflation-linked coefficient.  1_000_000 means 1.0.
    pub index_ratio_ppm: u64,
    /// BOJ valuation percentage after its haircut.  9_700 means 97%.
    pub valuation_rate_bps: u16,
    pub valuation_epoch: u64,
    pub pledged: bool,
    pub sequence: u64,
}

impl JgbCollateralLot {
    pub fn collateral_value_yen(&self) -> Result<u64, BojLiquidityError> {
        if self.face_value_yen == 0
            || self.market_price_per_100_micros == 0
            || self.index_ratio_ppm == 0
            || self.valuation_rate_bps == 0
            || u128::from(self.valuation_rate_bps) > BPS
        {
            return Err(BojLiquidityError::InvalidCollateral);
        }
        let numerator = u128::from(self.face_value_yen)
            .checked_mul(u128::from(self.market_price_per_100_micros))
            .and_then(|value| value.checked_mul(u128::from(self.index_ratio_ppm)))
            .and_then(|value| value.checked_mul(u128::from(self.valuation_rate_bps)))
            .ok_or(BojLiquidityError::ArithmeticOverflow)?;
        let denominator = PAR
            .checked_mul(PRICE_SCALE)
            .and_then(|value| value.checked_mul(INDEX_SCALE))
            .and_then(|value| value.checked_mul(BPS))
            .ok_or(BojLiquidityError::ArithmeticOverflow)?;
        u64::try_from(numerator / denominator).map_err(|_| BojLiquidityError::ArithmeticOverflow)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IntradayReservation {
    pub reservation_id: [u8; 32],
    pub legal_entity_id: [u8; 32],
    pub instruction_commitment: [u8; 32],
    pub amount_yen: u64,
    pub expires_at: u64,
    pub status: ReservationStatus,
    pub consumed_yen: u64,
}

impl IntradayReservation {
    pub(super) fn is_live(&self, now: u64) -> bool {
        self.status == ReservationStatus::Active && now < self.expires_at
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegisterParticipant {
    pub operation_id: [u8; 32],
    pub participant: BojParticipant,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PledgeCollateral {
    pub operation_id: [u8; 32],
    pub expected_participant_sequence: u64,
    pub lot: JgbCollateralLot,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RevalueCollateral {
    pub operation_id: [u8; 32],
    pub lot_id: [u8; 32],
    pub expected_lot_sequence: u64,
    pub expected_participant_sequence: u64,
    pub market_price_per_100_micros: u64,
    pub index_ratio_ppm: u64,
    pub valuation_rate_bps: u16,
    pub valuation_epoch: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReserveIntradayLiquidity {
    pub operation_id: [u8; 32],
    pub reservation_id: [u8; 32],
    pub legal_entity_id: [u8; 32],
    pub instruction_commitment: [u8; 32],
    pub expected_participant_sequence: u64,
    pub amount_yen: u64,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReleaseIntradayLiquidity {
    pub operation_id: [u8; 32],
    pub reservation_id: [u8; 32],
    pub legal_entity_id: [u8; 32],
    pub expected_participant_sequence: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReturnCollateral {
    pub operation_id: [u8; 32],
    pub lot_id: [u8; 32],
    pub expected_lot_sequence: u64,
    pub expected_participant_sequence: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApplyFundsReceipt {
    pub operation_id: [u8; 32],
    /// Unique identifier of the accepted BOJ current-account credit.  Keeping
    /// this separate from the operation identifier prevents the same external
    /// receipt from being wrapped in two otherwise-valid operations.
    pub receipt_id: [u8; 32],
    pub legal_entity_id: [u8; 32],
    pub expected_participant_sequence: u64,
    pub amount_yen: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FundsReceiptOutcome {
    pub overdraft_repayment_yen: u64,
    pub current_account_balance_after_yen: u64,
    pub intraday_overdraft_after_yen: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateOtherSecuredExposure {
    pub operation_id: [u8; 32],
    pub legal_entity_id: [u8; 32],
    pub expected_participant_sequence: u64,
    pub new_exposure_yen: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpenBusinessDay {
    pub operation_id: [u8; 32],
    pub legal_entity_id: [u8; 32],
    pub expected_participant_sequence: u64,
    pub business_day: u32,
    pub repayment_deadline: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SimultaneousCollateralDvp {
    pub operation_id: [u8; 32],
    pub settlement_id: [u8; 32],
    pub instruction_commitment: [u8; 32],
    pub buyer_legal_entity_id: [u8; 32],
    pub seller_legal_entity_id: [u8; 32],
    pub lot_id: [u8; 32],
    pub payment_yen: u64,
    pub buyer_pledges_on_receipt: bool,
    /// ZERO means that the received JGB itself may provide the required
    /// headroom.  Otherwise the named pre-reservation is consumed atomically.
    pub overdraft_reservation_id: [u8; 32],
    pub expected_buyer_sequence: u64,
    pub expected_seller_sequence: u64,
    pub expected_lot_sequence: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EndBusinessDay {
    pub operation_id: [u8; 32],
    pub legal_entity_id: [u8; 32],
    pub expected_participant_sequence: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DvpOutcome {
    pub overdraft_draw_yen: u64,
    pub seller_overdraft_repayment_yen: u64,
    pub buyer_cash_after_yen: u64,
    pub seller_cash_after_yen: u64,
}

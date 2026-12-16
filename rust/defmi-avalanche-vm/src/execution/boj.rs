use super::*;

pub(super) fn register_asset(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
) -> Result<[u8; 32], String> {
    require_keys(params, &["asset", "approval", "expectedBeforeRoot"])?;
    let dto: AssetDto = field(params, "asset")?;
    let definition = AssetDefinition {
        asset_id: hex_array(&dto.asset_id, "asset.assetID")?,
        code: dto.code,
        kind: match dto.kind.as_str() {
            "cash" => AssetKind::Cash,
            "security" => AssetKind::Security,
            "fund" => AssetKind::Fund,
            "commodity" => AssetKind::Commodity,
            "carbon" => AssetKind::Carbon,
            "other" => AssetKind::Other,
            _ => return Err("asset.kind is not supported".into()),
        },
        decimals: dto.decimals,
        terms_digest: hex_array(&dto.terms_digest, "asset.termsDigest")?,
    };
    definition.body()?;
    let statement = definition.statement()?;
    authorize(state, params, statement, authorizer)?;
    let key = id_key(&definition.asset_id);
    if state.assets.contains_key(&key) || state.confidential.identities.contains_key(&key) {
        return Err("asset identifier is already registered".into());
    }
    state.assets.insert(
        key,
        AssetRecord {
            code: definition.code,
            kind: definition.kind.as_str().into(),
            decimals: definition.decimals,
            terms_digest: definition.terms_digest,
            active: true,
        },
    );
    Ok(statement)
}

pub(super) fn open_account(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
) -> Result<[u8; 32], String> {
    require_keys(params, &["opening", "approval", "expectedBeforeRoot"])?;
    let dto: AccountOpeningDto = field(params, "opening")?;
    let opening = AccountOpening {
        handle: hex_array(&dto.handle, "opening.handle")?,
        asset_id: hex_array(&dto.asset_id, "opening.assetID")?,
        commitment: hex_array(&dto.commitment, "opening.commitment")?,
        issuance_nonce: hex_array(&dto.issuance_nonce, "opening.issuanceNonce")?,
    };
    opening.body()?;
    let statement = opening.statement()?;
    authorize(state, params, statement, authorizer)?;
    let asset = state
        .assets
        .get(&id_key(&opening.asset_id))
        .ok_or_else(|| "account asset is unknown".to_string())?;
    if !asset.active {
        return Err("account asset is inactive".into());
    }
    let key = id_key(&opening.handle);
    if state.accounts.contains_key(&key) {
        return Err("account handle is already registered".into());
    }
    state.accounts.insert(
        key,
        AccountRecord {
            asset_id: opening.asset_id,
            commitment: opening.commitment,
            sequence: 0,
        },
    );
    Ok(statement)
}

pub(super) fn register_boj_participant(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["request", "approval", "expectedBeforeRoot"])?;
    let dto: BojParticipantDto = field(params, "request")?;
    let request = RegisterParticipant {
        operation_id: hex_array(&dto.operation_id, "request.operationID")?,
        participant: BojParticipant {
            legal_entity_id: hex_array(&dto.legal_entity_id, "request.legalEntityID")?,
            funds_account_id: hex_array(&dto.funds_account_id, "request.fundsAccountID")?,
            jgb_account_id: hex_array(&dto.jgb_account_id, "request.jgbAccountID")?,
            current_account_balance_yen: dto.current_account_balance_yen,
            other_secured_exposure_yen: dto.other_secured_exposure_yen,
            intraday_overdraft_yen: 0,
            business_day: dto.business_day,
            repayment_deadline: dto.repayment_deadline,
            business_day_closed: false,
            sequence: 0,
            status: ParticipantStatus::Active,
        },
    };
    let statement = boj_operation_statement(b"register-participant", &request)?;
    authorize(state, params, statement, authorizer)?;
    state
        .boj_liquidity
        .register_participant(request, timestamp)
        .map_err(|error| error.to_string())?;
    Ok(statement)
}

pub(super) fn pledge_boj_collateral(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["request", "approval", "expectedBeforeRoot"])?;
    let dto: BojCollateralPledgeDto = field(params, "request")?;
    let request = PledgeCollateral {
        operation_id: hex_array(&dto.operation_id, "request.operationID")?,
        expected_participant_sequence: dto.expected_participant_sequence,
        lot: JgbCollateralLot {
            lot_id: hex_array(&dto.lot_id, "request.lotID")?,
            asset_id: hex_array(&dto.asset_id, "request.assetID")?,
            owner_legal_entity_id: hex_array(
                &dto.owner_legal_entity_id,
                "request.ownerLegalEntityID",
            )?,
            face_value_yen: dto.face_value_yen,
            market_price_per_100_micros: dto.market_price_per_100_micros,
            index_ratio_ppm: dto.index_ratio_ppm,
            valuation_rate_bps: dto.valuation_rate_bps,
            valuation_epoch: dto.valuation_epoch,
            pledged: true,
            sequence: 0,
        },
    };
    let statement = boj_operation_statement(b"pledge-collateral", &request)?;
    authorize(state, params, statement, authorizer)?;
    state
        .boj_liquidity
        .pledge_collateral(request, timestamp)
        .map_err(|error| error.to_string())?;
    Ok(statement)
}

pub(super) fn revalue_boj_collateral(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["request", "approval", "expectedBeforeRoot"])?;
    let dto: BojCollateralRevalueDto = field(params, "request")?;
    let request = RevalueCollateral {
        operation_id: hex_array(&dto.operation_id, "request.operationID")?,
        lot_id: hex_array(&dto.lot_id, "request.lotID")?,
        expected_lot_sequence: dto.expected_lot_sequence,
        expected_participant_sequence: dto.expected_participant_sequence,
        market_price_per_100_micros: dto.market_price_per_100_micros,
        index_ratio_ppm: dto.index_ratio_ppm,
        valuation_rate_bps: dto.valuation_rate_bps,
        valuation_epoch: dto.valuation_epoch,
    };
    let statement = boj_operation_statement(b"revalue-collateral", &request)?;
    authorize(state, params, statement, authorizer)?;
    state
        .boj_liquidity
        .revalue_collateral(request, timestamp)
        .map_err(|error| error.to_string())?;
    Ok(statement)
}

pub(super) fn reserve_boj_intraday_liquidity(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["request", "approval", "expectedBeforeRoot"])?;
    let dto: BojIntradayReserveDto = field(params, "request")?;
    let request = ReserveIntradayLiquidity {
        operation_id: hex_array(&dto.operation_id, "request.operationID")?,
        reservation_id: hex_array(&dto.reservation_id, "request.reservationID")?,
        legal_entity_id: hex_array(&dto.legal_entity_id, "request.legalEntityID")?,
        instruction_commitment: hex_array(
            &dto.instruction_commitment,
            "request.instructionCommitment",
        )?,
        expected_participant_sequence: dto.expected_participant_sequence,
        amount_yen: dto.amount_yen,
        expires_at: dto.expires_at,
    };
    let statement = boj_operation_statement(b"reserve-intraday-liquidity", &request)?;
    authorize(state, params, statement, authorizer)?;
    state
        .boj_liquidity
        .reserve_intraday_liquidity(request, timestamp)
        .map_err(|error| error.to_string())?;
    Ok(statement)
}

pub(super) fn release_boj_intraday_liquidity(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["request", "approval", "expectedBeforeRoot"])?;
    let dto: BojIntradayReleaseDto = field(params, "request")?;
    let request = ReleaseIntradayLiquidity {
        operation_id: hex_array(&dto.operation_id, "request.operationID")?,
        reservation_id: hex_array(&dto.reservation_id, "request.reservationID")?,
        legal_entity_id: hex_array(&dto.legal_entity_id, "request.legalEntityID")?,
        expected_participant_sequence: dto.expected_participant_sequence,
    };
    let statement = boj_operation_statement(b"release-intraday-liquidity", &request)?;
    authorize(state, params, statement, authorizer)?;
    state
        .boj_liquidity
        .release_intraday_liquidity(request, timestamp)
        .map_err(|error| error.to_string())?;
    Ok(statement)
}

pub(super) fn return_boj_collateral(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["request", "approval", "expectedBeforeRoot"])?;
    let dto: BojCollateralReturnDto = field(params, "request")?;
    let request = ReturnCollateral {
        operation_id: hex_array(&dto.operation_id, "request.operationID")?,
        lot_id: hex_array(&dto.lot_id, "request.lotID")?,
        expected_lot_sequence: dto.expected_lot_sequence,
        expected_participant_sequence: dto.expected_participant_sequence,
    };
    let statement = boj_operation_statement(b"return-collateral", &request)?;
    authorize(state, params, statement, authorizer)?;
    state
        .boj_liquidity
        .return_collateral(request, timestamp)
        .map_err(|error| error.to_string())?;
    Ok(statement)
}

pub(super) fn apply_boj_funds_receipt(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["request", "approval", "expectedBeforeRoot"])?;
    let dto: BojFundsReceiptDto = field(params, "request")?;
    let request = ApplyFundsReceipt {
        operation_id: hex_array(&dto.operation_id, "request.operationID")?,
        receipt_id: hex_array(&dto.receipt_id, "request.receiptID")?,
        legal_entity_id: hex_array(&dto.legal_entity_id, "request.legalEntityID")?,
        expected_participant_sequence: dto.expected_participant_sequence,
        amount_yen: dto.amount_yen,
    };
    let statement = boj_operation_statement(b"apply-funds-receipt", &request)?;
    authorize(state, params, statement, authorizer)?;
    state
        .boj_liquidity
        .apply_funds_receipt(request, timestamp)
        .map_err(|error| error.to_string())?;
    Ok(statement)
}

pub(super) fn update_boj_other_exposure(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["request", "approval", "expectedBeforeRoot"])?;
    let dto: BojOtherExposureDto = field(params, "request")?;
    let request = UpdateOtherSecuredExposure {
        operation_id: hex_array(&dto.operation_id, "request.operationID")?,
        legal_entity_id: hex_array(&dto.legal_entity_id, "request.legalEntityID")?,
        expected_participant_sequence: dto.expected_participant_sequence,
        new_exposure_yen: dto.new_exposure_yen,
    };
    let statement = boj_operation_statement(b"update-other-secured-exposure", &request)?;
    authorize(state, params, statement, authorizer)?;
    state
        .boj_liquidity
        .update_other_secured_exposure(request, timestamp)
        .map_err(|error| error.to_string())?;
    Ok(statement)
}

pub(super) fn settle_boj_simultaneous_dvp(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["request", "approval", "expectedBeforeRoot"])?;
    let dto: BojSimultaneousDvpDto = field(params, "request")?;
    let request = SimultaneousCollateralDvp {
        operation_id: hex_array(&dto.operation_id, "request.operationID")?,
        settlement_id: hex_array(&dto.settlement_id, "request.settlementID")?,
        instruction_commitment: hex_array(
            &dto.instruction_commitment,
            "request.instructionCommitment",
        )?,
        buyer_legal_entity_id: hex_array(&dto.buyer_legal_entity_id, "request.buyerLegalEntityID")?,
        seller_legal_entity_id: hex_array(
            &dto.seller_legal_entity_id,
            "request.sellerLegalEntityID",
        )?,
        lot_id: hex_array(&dto.lot_id, "request.lotID")?,
        payment_yen: dto.payment_yen,
        buyer_pledges_on_receipt: dto.buyer_pledges_on_receipt,
        overdraft_reservation_id: hex_array(
            &dto.overdraft_reservation_id,
            "request.overdraftReservationID",
        )?,
        expected_buyer_sequence: dto.expected_buyer_sequence,
        expected_seller_sequence: dto.expected_seller_sequence,
        expected_lot_sequence: dto.expected_lot_sequence,
    };
    let statement = boj_operation_statement(b"simultaneous-collateral-dvp", &request)?;
    authorize(state, params, statement, authorizer)?;
    state
        .boj_liquidity
        .settle_simultaneous_collateral_dvp(request, timestamp)
        .map_err(|error| error.to_string())?;
    Ok(statement)
}

pub(super) fn close_boj_business_day(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["request", "approval", "expectedBeforeRoot"])?;
    let dto: BojEndOfDayDto = field(params, "request")?;
    let request = EndBusinessDay {
        operation_id: hex_array(&dto.operation_id, "request.operationID")?,
        legal_entity_id: hex_array(&dto.legal_entity_id, "request.legalEntityID")?,
        expected_participant_sequence: dto.expected_participant_sequence,
    };
    let statement = boj_operation_statement(b"end-business-day", &request)?;
    authorize(state, params, statement, authorizer)?;
    state
        .boj_liquidity
        .end_business_day(request, timestamp)
        .map_err(|error| error.to_string())?;
    Ok(statement)
}

pub(super) fn open_boj_business_day(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["request", "approval", "expectedBeforeRoot"])?;
    let dto: BojOpenBusinessDayDto = field(params, "request")?;
    let request = OpenBusinessDay {
        operation_id: hex_array(&dto.operation_id, "request.operationID")?,
        legal_entity_id: hex_array(&dto.legal_entity_id, "request.legalEntityID")?,
        expected_participant_sequence: dto.expected_participant_sequence,
        business_day: dto.business_day,
        repayment_deadline: dto.repayment_deadline,
    };
    let statement = boj_operation_statement(b"open-business-day", &request)?;
    authorize(state, params, statement, authorizer)?;
    state
        .boj_liquidity
        .open_business_day(request, timestamp)
        .map_err(|error| error.to_string())?;
    Ok(statement)
}

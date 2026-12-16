
use super::*;

fn id(byte: u8) -> [u8; 32] {
    [byte; 32]
}

fn participant(entity: u8, cash: u64, deadline: u64) -> BojParticipant {
    BojParticipant {
        legal_entity_id: id(entity),
        funds_account_id: id(entity + 10),
        jgb_account_id: id(entity + 20),
        current_account_balance_yen: cash,
        other_secured_exposure_yen: 0,
        intraday_overdraft_yen: 0,
        business_day: 20260831,
        repayment_deadline: deadline,
        business_day_closed: false,
        sequence: 0,
        status: ParticipantStatus::Active,
    }
}

fn lot(owner: u8, lot: u8, face: u64, pledged: bool) -> JgbCollateralLot {
    JgbCollateralLot {
        lot_id: id(lot),
        asset_id: id(90),
        owner_legal_entity_id: id(owner),
        face_value_yen: face,
        market_price_per_100_micros: 100_000_000,
        index_ratio_ppm: 1_000_000,
        valuation_rate_bps: 9_700,
        valuation_epoch: 1,
        pledged,
        sequence: 0,
    }
}

fn register(book: &mut BojLiquidityBook, entity: u8, cash: u64) {
    book.register_participant(
        RegisterParticipant {
            operation_id: id(entity + 100),
            participant: participant(entity, cash, 10_000),
        },
        100,
    )
    .expect("register participant");
}

#[test]
fn values_jgb_using_price_index_and_boj_valuation_rate() {
    let mut indexed = lot(1, 3, 1_000_000, true);
    indexed.market_price_per_100_micros = 102_500_000;
    indexed.index_ratio_ppm = 1_020_000;
    indexed.valuation_rate_bps = 9_600;
    assert_eq!(indexed.collateral_value_yen().unwrap(), 1_003_680);
}

#[test]
fn concurrent_reservations_cannot_exceed_entity_wide_surplus() {
    let mut book = BojLiquidityBook::default();
    register(&mut book, 1, 0);
    book.pledge_collateral(
        PledgeCollateral {
            operation_id: id(40),
            expected_participant_sequence: 0,
            lot: lot(1, 30, 1_000_000, true),
        },
        100,
    )
    .unwrap();
    assert_eq!(book.available_headroom(&id(1), 100).unwrap(), 970_000);
    book.reserve_intraday_liquidity(
        ReserveIntradayLiquidity {
            operation_id: id(41),
            reservation_id: id(50),
            legal_entity_id: id(1),
            instruction_commitment: id(60),
            expected_participant_sequence: 1,
            amount_yen: 700_000,
            expires_at: 1_000,
        },
        100,
    )
    .unwrap();
    let stale = book.reserve_intraday_liquidity(
        ReserveIntradayLiquidity {
            operation_id: id(42),
            reservation_id: id(51),
            legal_entity_id: id(1),
            instruction_commitment: id(61),
            expected_participant_sequence: 1,
            amount_yen: 100_000,
            expires_at: 1_000,
        },
        100,
    );
    assert_eq!(stale.unwrap_err(), BojLiquidityError::StaleSequence);
    let over = book.reserve_intraday_liquidity(
        ReserveIntradayLiquidity {
            operation_id: id(43),
            reservation_id: id(52),
            legal_entity_id: id(1),
            instruction_commitment: id(62),
            expected_participant_sequence: 2,
            amount_yen: 300_000,
            expires_at: 1_000,
        },
        100,
    );
    assert_eq!(over.unwrap_err(), BojLiquidityError::InsufficientCollateral);
}

#[test]
fn receipt_pledge_draw_payment_and_seller_repayment_are_atomic() {
    let mut book = BojLiquidityBook::default();
    register(&mut book, 1, 100_000);
    register(&mut book, 2, 0);
    let mut seller_lot = lot(2, 30, 1_000_000, true);
    seller_lot.sequence = 1;
    book.collateral_lots
        .insert(key(&seller_lot.lot_id), seller_lot);
    book.participants
        .get_mut(&key(&id(2)))
        .unwrap()
        .intraday_overdraft_yen = 400_000;

    let outcome = book
        .settle_simultaneous_collateral_dvp(
            SimultaneousCollateralDvp {
                operation_id: id(70),
                settlement_id: id(71),
                instruction_commitment: id(72),
                buyer_legal_entity_id: id(1),
                seller_legal_entity_id: id(2),
                lot_id: id(30),
                payment_yen: 800_000,
                buyer_pledges_on_receipt: true,
                overdraft_reservation_id: ZERO,
                expected_buyer_sequence: 0,
                expected_seller_sequence: 0,
                expected_lot_sequence: 1,
            },
            100,
        )
        .unwrap();
    assert_eq!(outcome.overdraft_draw_yen, 700_000);
    assert_eq!(outcome.seller_overdraft_repayment_yen, 400_000);
    assert_eq!(outcome.buyer_cash_after_yen, 0);
    assert_eq!(outcome.seller_cash_after_yen, 400_000);
    assert_eq!(book.collateral_value(&id(1)).unwrap(), 970_000);
    assert_eq!(book.collateral_value(&id(2)).unwrap(), 0);
    assert_eq!(
        book.participants[&key(&id(1))].intraday_overdraft_yen,
        700_000
    );
    assert_eq!(book.participants[&key(&id(2))].intraday_overdraft_yen, 0);
    assert_eq!(
        book.collateral_lots[&key(&id(30))].owner_legal_entity_id,
        id(1)
    );
    book.validate().unwrap();
}

#[test]
fn failed_atomic_dvp_leaves_every_record_unchanged() {
    let mut book = BojLiquidityBook::default();
    register(&mut book, 1, 0);
    register(&mut book, 2, 0);
    let mut seller_lot = lot(2, 30, 100_000, true);
    seller_lot.sequence = 1;
    book.collateral_lots
        .insert(key(&seller_lot.lot_id), seller_lot);
    let before = book.clone();
    let error = book
        .settle_simultaneous_collateral_dvp(
            SimultaneousCollateralDvp {
                operation_id: id(80),
                settlement_id: id(81),
                instruction_commitment: id(82),
                buyer_legal_entity_id: id(1),
                seller_legal_entity_id: id(2),
                lot_id: id(30),
                payment_yen: 200_000,
                buyer_pledges_on_receipt: true,
                overdraft_reservation_id: ZERO,
                expected_buyer_sequence: 0,
                expected_seller_sequence: 0,
                expected_lot_sequence: 1,
            },
            100,
        )
        .unwrap_err();
    assert_eq!(error, BojLiquidityError::InsufficientCollateral);
    assert_eq!(book, before);
}

#[test]
fn revaluation_shortfall_blocks_new_credit_and_eod_marks_overdue() {
    let mut book = BojLiquidityBook::default();
    register(&mut book, 1, 0);
    book.pledge_collateral(
        PledgeCollateral {
            operation_id: id(90),
            expected_participant_sequence: 0,
            lot: lot(1, 30, 1_000_000, true),
        },
        100,
    )
    .unwrap();
    {
        let participant = book.participants.get_mut(&key(&id(1))).unwrap();
        participant.intraday_overdraft_yen = 900_000;
    }
    book.revalue_collateral(
        RevalueCollateral {
            operation_id: id(91),
            lot_id: id(30),
            expected_lot_sequence: 1,
            expected_participant_sequence: 1,
            market_price_per_100_micros: 80_000_000,
            index_ratio_ppm: 1_000_000,
            valuation_rate_bps: 9_000,
            valuation_epoch: 2,
        },
        200,
    )
    .unwrap();
    assert_eq!(
        book.participants[&key(&id(1))].status,
        ParticipantStatus::CollateralShortfall
    );
    let result = book.reserve_intraday_liquidity(
        ReserveIntradayLiquidity {
            operation_id: id(92),
            reservation_id: id(93),
            legal_entity_id: id(1),
            instruction_commitment: id(94),
            expected_participant_sequence: 2,
            amount_yen: 1,
            expires_at: 1_000,
        },
        200,
    );
    assert_eq!(
        result.unwrap_err(),
        BojLiquidityError::ParticipantUnavailable
    );
    assert_eq!(
        book.end_business_day(
            EndBusinessDay {
                operation_id: id(95),
                legal_entity_id: id(1),
                expected_participant_sequence: 2,
            },
            10_000,
        )
        .unwrap(),
        ParticipantStatus::Overdue
    );
}

#[test]
fn expired_reservation_can_cure_a_temporary_shortfall() {
    let mut book = BojLiquidityBook::default();
    register(&mut book, 1, 0);
    book.pledge_collateral(
        PledgeCollateral {
            operation_id: id(110),
            expected_participant_sequence: 0,
            lot: lot(1, 30, 1_000_000, true),
        },
        100,
    )
    .unwrap();
    book.reserve_intraday_liquidity(
        ReserveIntradayLiquidity {
            operation_id: id(111),
            reservation_id: id(50),
            legal_entity_id: id(1),
            instruction_commitment: id(60),
            expected_participant_sequence: 1,
            amount_yen: 900_000,
            expires_at: 150,
        },
        100,
    )
    .unwrap();
    book.revalue_collateral(
        RevalueCollateral {
            operation_id: id(112),
            lot_id: id(30),
            expected_lot_sequence: 1,
            expected_participant_sequence: 2,
            market_price_per_100_micros: 80_000_000,
            index_ratio_ppm: 1_000_000,
            valuation_rate_bps: 9_000,
            valuation_epoch: 2,
        },
        120,
    )
    .unwrap();
    assert_eq!(
        book.participants[&key(&id(1))].status,
        ParticipantStatus::CollateralShortfall
    );
    assert_eq!(
        book.reserve_intraday_liquidity(
            ReserveIntradayLiquidity {
                operation_id: id(113),
                reservation_id: id(51),
                legal_entity_id: id(1),
                instruction_commitment: id(61),
                expected_participant_sequence: 3,
                amount_yen: 100_000,
                expires_at: 300,
            },
            200,
        )
        .unwrap(),
        620_000
    );
    assert_eq!(
        book.participants[&key(&id(1))].status,
        ParticipantStatus::Active
    );
}

#[test]
fn collateral_return_respects_all_other_common_collateral_uses() {
    let mut book = BojLiquidityBook::default();
    register(&mut book, 1, 0);
    book.pledge_collateral(
        PledgeCollateral {
            operation_id: id(120),
            expected_participant_sequence: 0,
            lot: lot(1, 30, 1_000_000, true),
        },
        100,
    )
    .unwrap();
    book.update_other_secured_exposure(
        UpdateOtherSecuredExposure {
            operation_id: id(121),
            legal_entity_id: id(1),
            expected_participant_sequence: 1,
            new_exposure_yen: 600_000,
        },
        100,
    )
    .unwrap();
    let before = book.clone();
    assert_eq!(
        book.return_collateral(
            ReturnCollateral {
                operation_id: id(122),
                lot_id: id(30),
                expected_lot_sequence: 1,
                expected_participant_sequence: 2,
            },
            100,
        )
        .unwrap_err(),
        BojLiquidityError::InsufficientCollateral
    );
    assert_eq!(book, before);
    book.update_other_secured_exposure(
        UpdateOtherSecuredExposure {
            operation_id: id(123),
            legal_entity_id: id(1),
            expected_participant_sequence: 2,
            new_exposure_yen: 0,
        },
        100,
    )
    .unwrap();
    assert_eq!(
        book.return_collateral(
            ReturnCollateral {
                operation_id: id(124),
                lot_id: id(30),
                expected_lot_sequence: 1,
                expected_participant_sequence: 3,
            },
            100,
        )
        .unwrap(),
        0
    );
    assert!(!book.collateral_lots[&key(&id(30))].pledged);
}

#[test]
fn accepted_funds_repay_overdraft_once_and_enable_the_next_business_day() {
    let mut book = BojLiquidityBook::default();
    register(&mut book, 1, 0);
    book.participants
        .get_mut(&key(&id(1)))
        .unwrap()
        .intraday_overdraft_yen = 500_000;
    let first = book
        .apply_funds_receipt(
            ApplyFundsReceipt {
                operation_id: id(125),
                receipt_id: id(126),
                legal_entity_id: id(1),
                expected_participant_sequence: 0,
                amount_yen: 400_000,
            },
            9_000,
        )
        .unwrap();
    assert_eq!(first.overdraft_repayment_yen, 400_000);
    assert_eq!(first.intraday_overdraft_after_yen, 100_000);
    let before_replay = book.clone();
    assert_eq!(
        book.apply_funds_receipt(
            ApplyFundsReceipt {
                operation_id: id(127),
                receipt_id: id(126),
                legal_entity_id: id(1),
                expected_participant_sequence: 1,
                amount_yen: 400_000,
            },
            9_000,
        )
        .unwrap_err(),
        BojLiquidityError::DuplicateFundsReceipt
    );
    assert_eq!(book, before_replay);
    assert_eq!(
        book.end_business_day(
            EndBusinessDay {
                operation_id: id(128),
                legal_entity_id: id(1),
                expected_participant_sequence: 1,
            },
            10_000,
        )
        .unwrap(),
        ParticipantStatus::Overdue
    );
    let after_close = book.clone();
    assert_eq!(
        book.end_business_day(
            EndBusinessDay {
                operation_id: id(132),
                legal_entity_id: id(1),
                expected_participant_sequence: 2,
            },
            10_001,
        )
        .unwrap_err(),
        BojLiquidityError::BusinessDayAlreadyClosed
    );
    assert_eq!(book, after_close);
    let final_receipt = book
        .apply_funds_receipt(
            ApplyFundsReceipt {
                operation_id: id(129),
                receipt_id: id(130),
                legal_entity_id: id(1),
                expected_participant_sequence: 2,
                amount_yen: 200_000,
            },
            10_001,
        )
        .unwrap();
    assert_eq!(final_receipt.overdraft_repayment_yen, 100_000);
    assert_eq!(final_receipt.current_account_balance_after_yen, 100_000);
    assert_eq!(
        book.open_business_day(
            OpenBusinessDay {
                operation_id: id(131),
                legal_entity_id: id(1),
                expected_participant_sequence: 3,
                business_day: 20260901,
                repayment_deadline: 20_000,
            },
            10_001,
        )
        .unwrap(),
        ParticipantStatus::Active
    );
}

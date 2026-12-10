//! Native, prefunded cash collateral for an application-owned credit hold.
//! The host proves the source balance, payout limits and authorization before
//! calling these operations on its candidate ledger. Only a successful outer
//! application transaction publishes the cash, facility and application books.
use crate::state::{id_key, AccountRecord, CreditHoldRecord, State};
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

type Id = [u8; 32];
const ZERO: Id = [0; 32];

fn point(c: Id) -> Result<RistrettoPoint, String> {
    CompressedRistretto(c)
        .decompress()
        .ok_or_else(|| "invalid native cash commitment".into())
}

pub fn difference(a: Id, b: Id) -> Result<Id, String> {
    Ok((point(a)? - point(b)?).compress().to_bytes())
}

fn sum(a: Id, b: Id) -> Result<Id, String> {
    Ok((point(a)? + point(b)?).compress().to_bytes())
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CashDraw {
    pub statement: Id,
    pub recipient: Id,
    pub paid: Id,
    pub returned: Id,
}

/// The application persists this binding in consensus storage. Its host calls
/// validate on every native transition, including standalone account spends.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FundedHold {
    pub facility: Id,
    pub hold: Id,
    pub asset: Id,
    pub source: Id,
    pub coverage: Id,
    pub funding_statement: Id,
    pub draw: Option<CashDraw>,
}

impl FundedHold {
    pub fn escrow(&self) -> Id {
        Sha256::new()
            .chain_update(b"DeFMI:application-credit-escrow:v1")
            .chain_update(self.facility)
            .chain_update(self.hold)
            .chain_update(self.funding_statement)
            .finalize()
            .into()
    }

    fn backing<'a>(&self, state: &'a State) -> Result<&'a CreditHoldRecord, String> {
        let hold = state
            .credit_holds
            .get(&id_key(&self.hold))
            .ok_or("missing native credit hold")?;
        let facility = state
            .credit_facilities
            .get(&id_key(&self.facility))
            .ok_or("missing native credit facility")?;
        if state
            .confidential
            .identities
            .contains_key(&id_key(&self.asset))
            || self.source == ZERO
            || self.source == self.escrow()
            || self.funding_statement == ZERO
            || hold.facility_id != self.facility
            || hold.amount_commitment != self.coverage
            || facility.rail_asset_id != self.asset
            || state
                .assets
                .get(&id_key(&self.asset))
                .is_none_or(|asset| asset.kind != "cash")
            || state
                .accounts
                .get(&id_key(&self.source))
                .is_none_or(|account| account.asset_id != self.asset)
        {
            return Err("cash backing differs from its native hold, source or rail".into());
        }
        Ok(hold)
    }

    pub fn fund(
        &self,
        state: &mut State,
        before: Id,
        sequence: u64,
        now: u64,
    ) -> Result<(), String> {
        let hold = self.backing(state)?;
        let facility = &state.credit_facilities[&id_key(&self.facility)];
        if self.draw.is_some()
            || hold.status != "active"
            || hold.settlement_digest != ZERO
            || facility.status != "active"
            || !(facility.valid_from..=facility.valid_until).contains(&now)
            || now > hold.expires_at
            || !state.assets[&id_key(&self.asset)].active
            || state.accounts.contains_key(&id_key(&self.escrow()))
            || state.note_reservations.contains_key(&id_key(&self.hold))
            || state
                .application_reservations
                .contains_key(&id_key(&self.hold))
            || state.reservation_bindings.contains_key(&id_key(&self.hold))
            || state.reservation_escrows.contains_key(&id_key(&self.hold))
        {
            return Err("credit hold cannot accept this cash backing".into());
        }
        let source = state
            .accounts
            .get_mut(&id_key(&self.source))
            .ok_or("missing funding account")?;
        if source.commitment != before || source.sequence != sequence {
            return Err("funding account changed".into());
        }
        let next_sequence = sequence
            .checked_add(1)
            .ok_or("funding account sequence overflow")?;
        source.commitment = difference(before, self.coverage)?;
        source.sequence = next_sequence;
        state.accounts.insert(
            id_key(&self.escrow()),
            AccountRecord {
                asset_id: self.asset,
                commitment: self.coverage,
                sequence: 0,
            },
        );
        Ok(())
    }

    pub fn validate(&self, state: &State) -> Result<(), String> {
        let hold = self.backing(state)?;
        let escrow = state
            .accounts
            .get(&id_key(&self.escrow()))
            .ok_or("native cash escrow is absent")?;
        if escrow.asset_id != self.asset {
            return Err("cash escrow asset changed".into());
        }
        let Some(draw) = &self.draw else {
            if hold.status != "active" || escrow.commitment != self.coverage || escrow.sequence != 0
            {
                return Err("funded credit hold can move only with its application".into());
            }
            return Ok(());
        };
        let (status, recipient) = if draw.recipient == ZERO {
            ("released", self.source)
        } else {
            ("consumed", draw.recipient)
        };
        if hold.status != status
            || hold.settlement_digest != draw.statement
            || draw.statement == ZERO
            || escrow.commitment != ZERO
            || escrow.sequence != 1
            || draw.recipient == self.escrow()
            || state
                .accounts
                .get(&id_key(&recipient))
                .is_none_or(|account| account.asset_id != self.asset)
            || sum(draw.paid, draw.returned)? != self.coverage
            || (draw.recipient == ZERO && draw.paid != ZERO)
        {
            return Err("cash draw differs from the settled native escrow".into());
        }
        Ok(())
    }

    /// A zero recipient returns an expired hold to the original funding account.
    /// On collection the caller proves paid > 0 and 0 <= paid <= coverage.
    pub fn settle(
        &mut self,
        state: &mut State,
        recipient: Id,
        paid: Id,
        statement: Id,
        now: u64,
    ) -> Result<(), String> {
        self.validate(state)?;
        let held = self.backing(state)?;
        let refund_only = recipient == ZERO;
        if self.draw.is_some()
            || statement == ZERO
            || recipient == self.escrow()
            || (refund_only && (paid != ZERO || now <= held.expires_at))
            || (!refund_only
                && (now > held.expires_at || !state.assets[&id_key(&self.asset)].active))
        {
            return Err("cash draw or expiry does not match the active hold".into());
        }
        let facility = &state.credit_facilities[&id_key(&self.facility)];
        // Freezes and defaults stop new credit. They cannot withdraw cash
        // already segregated for an unexpired hold. The native facility
        // cannot close while it carries an outstanding hold.
        if !refund_only && facility.status == "closed" {
            return Err("a closed facility cannot carry a live credit hold".into());
        }
        let returned = difference(self.coverage, paid)?;
        // Prepare every update before changing a native account or facility.
        let mut accounts = Vec::new();
        for (handle, amount) in if refund_only || recipient == self.source {
            vec![(self.source, self.coverage)]
        } else {
            vec![(self.source, returned), (recipient, paid)]
        } {
            let mut account = state
                .accounts
                .get(&id_key(&handle))
                .ok_or("cash destination is absent")?
                .clone();
            if account.asset_id != self.asset {
                return Err("cash destination is on another asset".into());
            }
            account.commitment = sum(account.commitment, amount)?;
            account.sequence = account
                .sequence
                .checked_add(1)
                .ok_or("cash destination sequence overflow")?;
            accounts.push((id_key(&handle), account));
        }
        let mut facility = facility.clone();
        facility.available_commitment = sum(facility.available_commitment, returned)?;
        facility.held_commitment = difference(facility.held_commitment, self.coverage)?;
        facility.outstanding_commitment = sum(facility.outstanding_commitment, paid)?;
        facility.sequence = facility
            .sequence
            .checked_add(1)
            .ok_or("native facility sequence overflow")?;
        let mut hold = held.clone();
        hold.status = if refund_only { "released" } else { "consumed" }.into();
        hold.settlement_digest = statement;
        hold.updated_sequence = facility.sequence;
        state.accounts.extend(accounts);
        state.accounts.insert(
            id_key(&self.escrow()),
            AccountRecord {
                asset_id: self.asset,
                commitment: ZERO,
                sequence: 1,
            },
        );
        state
            .credit_facilities
            .insert(id_key(&self.facility), facility);
        state.credit_holds.insert(id_key(&self.hold), hold);
        self.draw = Some(CashDraw {
            statement,
            recipient,
            paid,
            returned,
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{AssetRecord, CreditFacilityRecord};
    use curve25519_dalek::{constants::RISTRETTO_BASEPOINT_POINT, scalar::Scalar};

    fn value(v: u64) -> Id {
        (RISTRETTO_BASEPOINT_POINT * Scalar::from(v))
            .compress()
            .to_bytes()
    }

    fn provision() -> (State, FundedHold, Id) {
        let (source, recipient, asset, facility, hold) =
            ([1; 32], [2; 32], [3; 32], [4; 32], [5; 32]);
        let mut state = State::default();
        state.assets.insert(
            id_key(&asset),
            AssetRecord {
                code: "TST".into(),
                kind: "cash".into(),
                decimals: 0,
                terms_digest: [6; 32],
                active: true,
            },
        );
        for (handle, v) in [(source, 130), (recipient, 10)] {
            state.accounts.insert(
                id_key(&handle),
                AccountRecord {
                    asset_id: asset,
                    commitment: value(v),
                    sequence: 0,
                },
            );
        }
        state.credit_facilities.insert(
            id_key(&facility),
            CreditFacilityRecord {
                guarantor_id: [7; 32],
                beneficiary_commitment: [8; 32],
                rail_asset_id: asset,
                cap_commitment: value(150),
                available_commitment: value(50),
                held_commitment: value(100),
                outstanding_commitment: ZERO,
                overlimit_commitment: ZERO,
                collateral_commitment: value(150),
                risk_policy_digest: [9; 32],
                valid_from: 1,
                valid_until: 12,
                status: "active".into(),
                sequence: 1,
            },
        );
        state.credit_holds.insert(
            id_key(&hold),
            CreditHoldRecord {
                facility_id: facility,
                query_commitment: [10; 32],
                amount_commitment: value(100),
                expires_at: 10,
                status: "active".into(),
                settlement_digest: ZERO,
                created_sequence: 1,
                updated_sequence: 1,
            },
        );
        (
            state,
            FundedHold {
                facility,
                hold,
                asset,
                source,
                coverage: value(100),
                funding_statement: [11; 32],
                draw: None,
            },
            recipient,
        )
    }

    #[test]
    fn draw_conserves_cash_and_credit_through_a_partial_payment() {
        let (mut state, mut cash, recipient) = provision();
        cash.fund(&mut state, value(130), 0, 5).unwrap();
        assert_eq!(state.accounts[&id_key(&cash.source)].commitment, value(30));
        cash.settle(&mut state, recipient, value(40), [12; 32], 7)
            .unwrap();
        assert_eq!(state.accounts[&id_key(&recipient)].commitment, value(50));
        assert_eq!(state.accounts[&id_key(&cash.source)].commitment, value(90));
        assert_eq!(state.accounts[&id_key(&cash.escrow())].commitment, ZERO);
        let facility = &state.credit_facilities[&id_key(&cash.facility)];
        assert_eq!(
            (
                facility.available_commitment,
                facility.held_commitment,
                facility.outstanding_commitment
            ),
            (value(110), ZERO, value(40))
        );
        cash.validate(&state).unwrap();
        let settled = state.clone();
        assert!(cash
            .settle(&mut state, recipient, value(40), [12; 32], 7)
            .is_err());
        assert_eq!(settled, state);
    }

    #[test]
    fn guarantor_default_cannot_revoke_prefunded_cash() {
        let (mut state, mut cash, recipient) = provision();
        cash.fund(&mut state, value(130), 0, 5).unwrap();
        state
            .credit_facilities
            .get_mut(&id_key(&cash.facility))
            .unwrap()
            .status = "defaulted".into();
        cash.settle(&mut state, recipient, value(40), [12; 32], 7)
            .unwrap();
        assert_eq!(state.accounts[&id_key(&recipient)].commitment, value(50));
        assert_eq!(state.accounts[&id_key(&cash.source)].commitment, value(90));
        cash.validate(&state).unwrap();
    }

    #[test]
    fn active_escrow_cannot_be_released_early_or_spent_independently() {
        let (mut state, mut cash, recipient) = provision();
        cash.fund(&mut state, value(130), 0, 5).unwrap();
        let funded = state.clone();
        assert!(cash.settle(&mut state, ZERO, ZERO, [12; 32], 10).is_err());
        assert!(cash
            .settle(&mut state, [13; 32], value(40), [12; 32], 6)
            .is_err());
        assert_eq!(state, funded);
        state
            .accounts
            .get_mut(&id_key(&cash.escrow()))
            .unwrap()
            .sequence += 1;
        assert!(cash.validate(&state).is_err());
        let mut state = funded;
        assert!(cash
            .settle(&mut state, recipient, value(40), [12; 32], 11)
            .is_err());
        cash.settle(&mut state, ZERO, ZERO, [12; 32], 11).unwrap();
        assert_eq!(state.accounts[&id_key(&cash.source)].commitment, value(130));
        assert_eq!(
            state.credit_facilities[&id_key(&cash.facility)].outstanding_commitment,
            ZERO
        );
        cash.validate(&state).unwrap();
    }
}

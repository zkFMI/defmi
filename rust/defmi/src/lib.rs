//! DeFMI: settlement that cannot read what it settles.
// SQLite stores consensus timestamps as signed INTEGER values. Keep every
// cross-runtime statement inside the same representable Unix-second domain.
pub(crate) const MAX_UNIX_TIME: u64 = i64::MAX as u64;

/// The one rule for a time someone signed: it is set, and consensus time is a
/// storable time that has reached it. On a command the signed time is the
/// earliest permitted effect; on an issuance, receipt or checkpoint it is when
/// the signer acted, which consensus does not take from its own future. How
/// old a signed time may be, and until when it stays valid, are separate
/// rules that each caller states next to this one.
pub fn signed_time_has_arrived(signed_at: u64, consensus_now: u64) -> bool {
    signed_at > 0 && signed_at <= consensus_now && consensus_now <= MAX_UNIX_TIME
}

#[cfg(feature = "avalanche")]
pub mod application_reservation;
#[cfg(feature = "avalanche")]
pub mod application_settlement;
pub mod asset_link;
pub mod assets;
pub mod confidential_assets;
#[cfg(feature = "avalanche")]
pub mod confidential_notes;
#[cfg(feature = "avalanche")]
pub mod avalanche;
pub mod ccp;
pub mod central_bank_liquidity;
pub mod chain;
#[cfg(feature = "avalanche")]
pub mod claim_redemption;
pub mod credit;
pub mod cross_domain;
#[cfg(feature = "avalanche")]
pub mod cross_domain_finality;
#[cfg(feature = "avalanche")]
pub mod facility;
pub mod governance;
pub mod ledger;
pub mod netting;
#[cfg(feature = "avalanche")]
pub mod note_chain;
mod note_membership;
pub mod note_settlement;
pub mod notes;
#[cfg(feature = "pqc-notes-research")]
pub mod pqc_notes;
pub mod participant;
#[cfg(feature = "avalanche")]
pub mod product;
pub mod product_evidence;
pub mod pvp;
pub mod reconcile;
pub mod register;
pub mod settlement;
pub mod settlement_verifier;
pub mod vetting;
pub mod viewing;

#[cfg(test)]
mod signed_time_tests {
    use super::{signed_time_has_arrived, MAX_UNIX_TIME};

    #[test]
    fn a_signed_time_arrives_only_when_set_and_reached_by_a_storable_consensus_time() {
        assert!(signed_time_has_arrived(1, 1));
        assert!(signed_time_has_arrived(1, MAX_UNIX_TIME));
        assert!(signed_time_has_arrived(MAX_UNIX_TIME, MAX_UNIX_TIME));
        // Unset.
        assert!(!signed_time_has_arrived(0, 0));
        assert!(!signed_time_has_arrived(0, 1));
        // Signed for a time consensus has not reached.
        assert!(!signed_time_has_arrived(2, 1));
        // A consensus time the ledger cannot store.
        assert!(!signed_time_has_arrived(1, MAX_UNIX_TIME + 1));
        assert!(!signed_time_has_arrived(
            MAX_UNIX_TIME + 1,
            MAX_UNIX_TIME + 1
        ));
    }
}

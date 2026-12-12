//! The salts of a reservation's commitments, and what its owner opens with them.

use sha2::{Digest, Sha512};
use zeroize::Zeroizing;
use zkfmi_crypto::mode::DeploymentCryptoPolicy;

use crate::pqc_notes::{
    identity_prefix, policy_encoding, NoteOpening, OPENING_ASSET, OPENING_SALT, OPENING_VALUE,
};

const SALT_DOMAIN: &[u8] = b"DEFMI:PQC-NOTE-RESERVATION-SALT:v1";

/// What a commitment of a reservation is for.
#[derive(Clone, Copy)]
pub(super) enum Salted {
    /// What the reservation holds.
    Remaining = 0,
    /// What a fill pays the reservation's owner.
    Proceeds = 1,
}

/// The public pattern laid over the salt a reservation was made with, for a commitment of
/// this use at this sequence number of the reservation. What was reserved, at sequence
/// zero, has the salt as it is.
pub(super) fn salt_pattern(policy: &[u8], of: Salted, sequence: u64) -> [u8; 64] {
    if matches!(of, Salted::Remaining) && sequence == 0 {
        return [0; 64];
    }
    let mut body = [0u8; 9];
    body[0] = of as u8;
    body[1..].copy_from_slice(&sequence.to_be_bytes());
    let mut hash = Sha512::new();
    hash.update(identity_prefix(SALT_DOMAIN, policy, body.len()));
    hash.update(body);
    hash.finalize().into()
}

impl NoteOpening {
    /// For the opening a reservation was made with: the opening of what the reservation
    /// holds at `sequence`, if that is `value`. Once the reservation is released, this
    /// opens the note that is listed for it.
    pub fn remaining(
        &self,
        policy: &DeploymentCryptoPolicy,
        sequence: u64,
        value: u64,
    ) -> Result<NoteOpening, String> {
        self.salted(
            policy,
            (Salted::Remaining, sequence),
            self.asset_id(),
            value,
        )
    }

    /// For the opening a reservation was made with: the opening of the note that the fill
    /// which moved the reservation to `sequence` paid its owner, `value` of `asset_id`.
    pub fn proceeds(
        &self,
        policy: &DeploymentCryptoPolicy,
        sequence: u64,
        asset_id: [u8; 32],
        value: u64,
    ) -> Result<NoteOpening, String> {
        if sequence == 0 {
            return Err("a PQC reservation is paid by a fill, which moves it on".into());
        }
        self.salted(policy, (Salted::Proceeds, sequence), asset_id, value)
    }

    fn salted(
        &self,
        policy: &DeploymentCryptoPolicy,
        (of, sequence): (Salted, u64),
        asset_id: [u8; 32],
        value: u64,
    ) -> Result<NoteOpening, String> {
        let pattern = salt_pattern(&policy_encoding(policy)?, of, sequence);
        let mut bytes = Zeroizing::new(*self.bytes);
        bytes[OPENING_ASSET].copy_from_slice(&asset_id);
        bytes[OPENING_VALUE].copy_from_slice(&value.to_be_bytes());
        for (byte, pattern) in bytes[OPENING_SALT].iter_mut().zip(pattern) {
            *byte ^= pattern;
        }
        NoteOpening::from_private_bytes(bytes)
    }
}

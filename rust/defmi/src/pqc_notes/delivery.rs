//! Verifiable opening delivery for PQC notes (v2).
//!
//! Combines:
//! 1. **In-circuit verifiable opening encryption (`VerifiableOpening`)**: the 232-byte
//!    `NoteOpening` is XORed with 4 SHA-512 keystream blocks derived from
//!    `delivery_secret = H(DELIVERY_SECRET_DOMAIN, policy, salt || nullifier_secret || context || delivery_key_digest)`,
//!    and bound by `delivery_tag = H(DELIVERY_TAG_DOMAIN, policy, delivery_secret || context || owner || delivery_key_digest || commitment)`.
//!    Both `masked_opening` and `delivery_tag` are proven bit-for-bit inside the
//!    VOLEitH `NoteRelation` (v2) alongside `note.commitment`.
//! 2. **Hybrid KEM delivery envelope (`SealedMessage`)**: encrypts the 128-byte
//!    `(delivery_secret || delivery_key_digest)` payload to the recipient's
//!    `X25519 + ML-KEM-768` delivery key. On opening (`PqcNote::open`), the recipient
//!    decapsulates, checks `delivery_key_digest == H(DELIVERY_KEY_DOMAIN, policy, own_pk)`,
//!    unmasks `masked_opening`, verifies `delivery_secret`, `delivery_tag`, `commitment`,
//!    and `spending_key`.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;
use zkfmi_crypto::{
    mode::DeploymentCryptoPolicy,
    sealed::{SealedMessage, SealingPurpose, RECIPIENT_PUBLIC_BYTES},
    traits::KemDecapsulator,
};

use super::{
    identity, Digest512, NOTE_OPENING_BYTES, OPENING_NULLIFIER_SECRET, OPENING_OWNER, OPENING_SALT,
};

pub const DELIVERY_SEALED_PAYLOAD_BYTES: usize = 128;
pub(crate) const DELIVERY_KEY_DOMAIN: &[u8] = b"DEFMI:PQC-NOTE-DELIVERY-KEY:v1";
pub(crate) const DELIVERY_SECRET_DOMAIN: &[u8] = b"DEFMI:PQC-NOTE-DELIVERY-SECRET:v1";
pub(crate) const DELIVERY_STREAM_DOMAIN: &[u8] = b"DEFMI:PQC-STR:v1";
pub(crate) const DELIVERY_TAG_DOMAIN: &[u8] = b"DEFMI:PQC-NOTE-DELIVERY-TAG:v1";

/// Public verifiable opening ciphertext and delivery binding tag proven inside VOLEitH.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiableOpening {
    /// 232-byte `NoteOpening` XORed with SHA-512-CTR(`delivery_secret`, `delivery_context`).
    pub masked_opening: Vec<u8>,
    /// `H(DELIVERY_TAG_DOMAIN, policy, delivery_secret || delivery_context || owner || delivery_key_digest || commitment)`.
    pub delivery_tag: Digest512,
}

impl VerifiableOpening {
    pub fn validate_syntax(&self) -> Result<(), String> {
        if self.masked_opening.len() != NOTE_OPENING_BYTES {
            return Err("invalid PQC verifiable opening length".into());
        }
        self.delivery_tag.require_nonzero()
    }
}

/// Canonical 64-byte digest of a recipient's 1,216-byte hybrid KEM delivery public key.
pub fn delivery_key_digest(
    policy: &DeploymentCryptoPolicy,
    recipient_delivery_key: &[u8],
) -> Result<Digest512, String> {
    if recipient_delivery_key.len() != RECIPIENT_PUBLIC_BYTES {
        return Err("invalid PQC recipient delivery key length".into());
    }
    identity(DELIVERY_KEY_DOMAIN, policy, recipient_delivery_key)
}

pub(crate) fn derive_delivery_secret(
    policy: &DeploymentCryptoPolicy,
    opening_bytes: &[u8; NOTE_OPENING_BYTES],
    delivery_context: &[u8; 32],
    dk_digest: &Digest512,
) -> Result<Zeroizing<[u8; 64]>, String> {
    let mut body = Zeroizing::new([0u8; 64 + 64 + 32 + 64]);
    body[..64].copy_from_slice(&opening_bytes[OPENING_SALT]);
    body[64..128].copy_from_slice(&opening_bytes[OPENING_NULLIFIER_SECRET]);
    body[128..160].copy_from_slice(delivery_context);
    body[160..224].copy_from_slice(dk_digest.as_bytes());
    let digest = identity(DELIVERY_SECRET_DOMAIN, policy, body.as_ref())?;
    Ok(Zeroizing::new(*digest.as_bytes()))
}

pub(crate) fn apply_opening_stream(
    input: &[u8; NOTE_OPENING_BYTES],
    delivery_secret: &[u8; 64],
) -> Zeroizing<[u8; NOTE_OPENING_BYTES]> {
    use sha2::{Digest, Sha512};

    let mut out = Zeroizing::new([0u8; NOTE_OPENING_BYTES]);
    for block_idx in 0u32..4 {
        let mut hasher = Sha512::new();
        hasher.update(DELIVERY_STREAM_DOMAIN);
        hasher.update(delivery_secret);
        hasher.update(block_idx.to_be_bytes());
        let pad: [u8; 64] = hasher.finalize().into();
        let start = (block_idx as usize) * 64;
        let end = (start + 64).min(NOTE_OPENING_BYTES);
        for (dst, (&src, &mask)) in out[start..end]
            .iter_mut()
            .zip(input[start..end].iter().zip(pad.iter()))
        {
            *dst = src ^ mask;
        }
    }
    out
}

pub(crate) fn compute_delivery_tag(
    policy: &DeploymentCryptoPolicy,
    delivery_secret: &[u8; 64],
    delivery_context: &[u8; 32],
    owner: &[u8],
    dk_digest: &Digest512,
    commitment: &Digest512,
) -> Result<Digest512, String> {
    if owner.len() != 64 {
        return Err("invalid PQC owner width".into());
    }
    let mut body = Zeroizing::new([0u8; 64 + 32 + 64 + 64 + 64]);
    body[..64].copy_from_slice(delivery_secret);
    body[64..96].copy_from_slice(delivery_context);
    body[96..160].copy_from_slice(owner);
    body[160..224].copy_from_slice(dk_digest.as_bytes());
    body[224..288].copy_from_slice(commitment.as_bytes());
    identity(DELIVERY_TAG_DOMAIN, policy, body.as_ref())
}

pub(crate) fn seal_verifiable_opening(
    policy: &DeploymentCryptoPolicy,
    opening_bytes: &[u8; NOTE_OPENING_BYTES],
    commitment: &Digest512,
    recipient_delivery_key: &[u8],
    delivery_context: &[u8; 32],
) -> Result<(SealedMessage, VerifiableOpening, Digest512), String> {
    let dk_digest = delivery_key_digest(policy, recipient_delivery_key)?;
    let delivery_secret =
        derive_delivery_secret(policy, opening_bytes, delivery_context, &dk_digest)?;
    let masked = apply_opening_stream(opening_bytes, &delivery_secret);
    let delivery_tag = compute_delivery_tag(
        policy,
        &delivery_secret,
        delivery_context,
        &opening_bytes[OPENING_OWNER],
        &dk_digest,
        commitment,
    )?;

    let mut payload = Zeroizing::new([0u8; DELIVERY_SEALED_PAYLOAD_BYTES]);
    payload[..64].copy_from_slice(delivery_secret.as_ref());
    payload[64..128].copy_from_slice(dk_digest.as_bytes());

    let sealed = SealedMessage::seal(
        recipient_delivery_key,
        SealingPurpose::NoteOpening,
        delivery_context,
        payload.as_ref(),
    )
    .map_err(|_| "PQC opening encryption failed")?;

    Ok((
        sealed,
        VerifiableOpening {
            masked_opening: masked.to_vec(),
            delivery_tag,
        },
        dk_digest,
    ))
}

pub(crate) fn open_verifiable_opening(
    policy: &DeploymentCryptoPolicy,
    commitment: &Digest512,
    sealed: &SealedMessage,
    verifiable: &VerifiableOpening,
    recipient: &dyn KemDecapsulator,
    delivery_context: &[u8; 32],
) -> Result<(Zeroizing<[u8; NOTE_OPENING_BYTES]>, Digest512), String> {
    verifiable.validate_syntax()?;
    let payload = sealed
        .open(
            recipient,
            SealingPurpose::NoteOpening,
            delivery_context,
            DELIVERY_SEALED_PAYLOAD_BYTES,
        )
        .map_err(|_| "PQC opening authentication failed")?;

    let mut delivery_secret = Zeroizing::new([0u8; 64]);
    delivery_secret.copy_from_slice(&payload[..64]);
    let sealed_dk = Digest512::from_bytes(
        payload[64..128]
            .try_into()
            .map_err(|_| "PQC delivery key digest width")?,
    );
    let actual_dk = delivery_key_digest(policy, &recipient.public_key())?;
    if sealed_dk != actual_dk {
        return Err("PQC delivery key binding mismatch".into());
    }

    let masked_arr: [u8; NOTE_OPENING_BYTES] = verifiable
        .masked_opening
        .as_slice()
        .try_into()
        .map_err(|_| "invalid PQC verifiable opening length")?;
    let opening_bytes = apply_opening_stream(&masked_arr, &delivery_secret);

    let expected_secret =
        derive_delivery_secret(policy, &opening_bytes, delivery_context, &actual_dk)?;
    if *expected_secret != *delivery_secret {
        return Err("PQC delivery secret does not match opening".into());
    }
    let expected_tag = compute_delivery_tag(
        policy,
        &delivery_secret,
        delivery_context,
        &opening_bytes[OPENING_OWNER],
        &actual_dk,
        commitment,
    )?;
    if expected_tag != verifiable.delivery_tag {
        return Err("PQC delivery tag mismatch".into());
    }
    Ok((opening_bytes, actual_dk))
}

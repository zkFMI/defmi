//! Handing an auditor one slice of a wallet, and being honest about what that is.
//!
//! `notes.rs` splits a wallet into a view key and a spend key and says the view
//! key could be handed to an auditor. It could, and that is all it could: the
//! key is one key, so handing it over gives the whole history of that wallet,
//! in every instrument, for every period, permanently. There is no scope and no
//! way back.
//!
//! **The scoping does not go in the key. It goes in the address.** A wallet is
//! a pair of seeds; a scope --- an instrument, a quarter, a mandate --- derives
//! a fresh pair of scalars by hashing, and therefore a fresh address. Notes sent
//! there are found by that scope's view key and by nothing else, and the
//! derivation is one way, so a scope's key says nothing about the seed or about
//! a sibling scope.
//!
//! ```text
//! view_s  = H("view"  || seed_v || scope)      the auditor gets this
//! spend_s = H("spend" || seed_s || scope)      it does not
//! address = (G * view_s, G * spend_s)          both halves are public
//! ```
//!
//! Each scope also derives a hybrid KEM key from the secret master seed with
//! independent domain separation. That key is not derived from the curve view
//! scalar. The complete viewing capability is required to open v3 note payloads;
//! classical-only addresses and grants are incompatible.
//!
//! # What signs a grant
//!
//! A grant and a disclosure are signed by the wallet, and the signature is the
//! stack's hybrid one: Ed25519 and ML-DSA-65 over the same body, accepted only
//! when **both** verify. The reason is what these documents are for. A grant is
//! an attribution record --- a key found where it should not be traces back to
//! the grant that produced it --- and attribution has to hold for as long as
//! anyone might ask, which is longer than Ed25519 is expected to resist a
//! quantum adversary. A signature that verified on the Ed25519 half alone would
//! be exactly the one such an adversary can forge, so a grant with one half, or
//! with the halves swapped, is refused as unsigned.
//!
//! The wallet's identity is still one Ed25519 seed. The ML-DSA-65 signing seed
//! is derived from it under its own label, so the wallet stores nothing new,
//! and a wallet rebuilt from the same seeds signs with the same two keys. The
//! derivation hashes the *seed*, not the curve scalar: recovering the scalar
//! from the public key, which is what a quantum break of Ed25519 yields, is
//! still one preimage short of the ML-DSA-65 seed.
//!
//! # Three things it does not do
//!
//! **A grant cannot be taken back.** Whoever holds a scope's key can read every
//! note ever sent to that address and every one that ever will be. An expiry
//! stops a party that chooses to be stopped and nothing else. What actually
//! revokes is moving to the next scope, because the next scope is a different
//! address --- revocation is address management, not a message.
//!
//! **A view key is incoming only, and closing that is not a matter of effort.**
//! It finds what arrived and cannot see what the wallet spent. The obvious fix
//! --- hand the auditor the serials too --- does not work, and the reason is
//! worth following because it is a property of the construction rather than an
//! omission.
//!
//! Spending a note needs the serial `S` **and** the note's blinding `r`, and a
//! view key recovers `r` by scanning. So a party holding both the view key and
//! the serials can spend, and giving an auditor outflows on top of inflows is
//! giving it the wallet. Verifying an outflow list without the view key is no
//! better: a serial belongs to an address exactly when `S - H(E^a) = b`, and
//! the hash puts that outside what a sigma protocol can prove --- establishing
//! it needs a general-purpose proof system, which this stack deliberately does
//! not use.
//!
//! What is left is [`SpendDisclosure`]: the wallet **signs** what it spent, and
//! anyone can check the signature and check that each serial is in the ledger's
//! spent set. That is attribution, not verification --- a wallet can leave a
//! spend out and nothing here catches it --- and it confers no ability to
//! spend, which is why it is the disclosure that can exist. An auditor holding
//! one of these plus a view key has the wallet, so the two are not meant to go
//! to the same party and `SpendDisclosure` says so where it is built.
//!
//! **Scoping is only as fine as the payers cooperate.** A scope exists because
//! counterparties were told to pay to that address; one who uses last quarter's
//! address puts the note in last quarter's scope and nothing in the protocol
//! stops them. That is an operational control wearing a cryptographic coat, and
//! it is worth knowing which it is.

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use ed25519_dalek::{SigningKey, VerifyingKey};
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha512};
use zkfmi_crypto::backend::{Ed25519Signer, MlDsa65Signer};
use zkfmi_crypto::hybrid::signature::{HybridSigner, HybridVerifier};
use zkfmi_crypto::key::KeyPurpose;
use zkfmi_crypto::suite::{ML_DSA_65_PK_BYTES, ML_DSA_65_SIG_BYTES};
use zkfmi_crypto::traits::Signer as _;
use zkfmi_zk::pedersen::Pedersen;

use crate::notes::{Address, NoteLedger, ViewKey, Wallet};

/// The signature a grant or a disclosure carries: an Ed25519 half and an
/// ML-DSA-65 half over one body. Re-exported so a caller that holds a grant
/// can name its signature without reaching into the crypto crate.
pub use zkfmi_crypto::hybrid::signature::HybridSignature;

/// v3: grants and disclosures are signed by the hybrid identity. A v2 grant is
/// a different body and does not verify, which is what the bump is for.
pub const VIEW_DOMAIN: &[u8] = b"qomm:defmi:view:v3";

/// The label under which a wallet's ML-DSA-65 signing seed is derived from its
/// Ed25519 seed. Its own label, like the scoped KEM halves below, so that no
/// two keys in this module are ever hashed from the same preimage.
const IDENTITY_ML_DSA_65_DOMAIN: &[u8] = b"DEFMI:IDENTITY:ML-DSA-65:v1";

/// What the hybrid suite is told it is signing. A grant attests that a key was
/// handed out and a disclosure attests to a list; `participant.rs` and
/// `note_chain.rs` sign their attestations under the same purpose.
const SIGNING_PURPOSE: KeyPurpose = KeyPurpose::Attestation;

/// Bytes in a [`WalletIdentity`] once encoded: 32 of Ed25519 and 1,952 of
/// ML-DSA-65.
pub const IDENTITY_BYTES: usize = 32 + ML_DSA_65_PK_BYTES;

/// Bytes in a hybrid signature once encoded: 64 of Ed25519 and 3,309 of
/// ML-DSA-65. A grant is small and its signature is not; that is the price of
/// an attribution that outlives the curve.
pub const SIGNATURE_BYTES: usize = 64 + ML_DSA_65_SIG_BYTES;

fn opening_key(seed: &[u8; 32], scope: &str) -> zkfmi_crypto::hybrid::kem::HybridKemKey {
    use sha2::Sha256;
    let mut material = zeroize::Zeroizing::new([0; 96]);
    let x: zeroize::Zeroizing<[u8; 32]> = zeroize::Zeroizing::new(
        Sha256::new()
            .chain_update(b"DEFMI:SCOPED:X25519:v1")
            .chain_update(seed)
            .chain_update(scope.as_bytes())
            .finalize()
            .into(),
    );
    let pq: zeroize::Zeroizing<[u8; 64]> = zeroize::Zeroizing::new(
        Sha512::new()
            .chain_update(b"DEFMI:SCOPED:ML-KEM-768:v1")
            .chain_update(seed)
            .chain_update(scope.as_bytes())
            .finalize()
            .into(),
    );
    material[..32].copy_from_slice(&x[..]);
    material[32..].copy_from_slice(&pq[..]);
    zkfmi_crypto::hybrid::kem::HybridKemKey::from_seed(&material)
}

/// The ML-DSA-65 half of a wallet's identity, derived from the Ed25519 seed.
///
/// One way, like everything else derived here: the ML-DSA-65 key says nothing
/// about the Ed25519 seed, and the Ed25519 *public* key --- or the scalar
/// behind it, which is all a discrete-log break recovers --- says nothing
/// about the ML-DSA-65 seed, because the hash is over the seed and the scalar
/// is itself a hash of it.
fn ml_dsa_identity(classical: &SigningKey) -> MlDsa65Signer {
    let seed: zeroize::Zeroizing<[u8; 32]> = zeroize::Zeroizing::new(
        sha2::Sha256::new()
            .chain_update(IDENTITY_ML_DSA_65_DOMAIN)
            .chain_update(classical.as_bytes())
            .finalize()
            .into(),
    );
    MlDsa65Signer::from_seed(&seed)
}

/// One scope's scalar. One way, so a scope reveals neither seed nor sibling.
pub fn derive(seed: &[u8], role: &[u8], scope: &str) -> Scalar {
    let mut hasher = Sha512::new();
    hasher.update(b"qomm:defmi:view:v1");
    hasher.update(b":");
    hasher.update(role);
    hasher.update(b":");
    for part in [seed, scope.as_bytes()] {
        hasher.update((part.len() as u32).to_be_bytes());
        hasher.update(part);
    }
    Scalar::from_bytes_mod_order_wide(&hasher.finalize().into())
}

/// Who a grant or a disclosure is checked against: the wallet's Ed25519
/// verifying key and its ML-DSA-65 public key, together.
///
/// One identity, two keys, because a signature here is two signatures over one
/// body and a verifier needs both keys to insist on both. The Ed25519 key is
/// still what the rest of the stack calls the wallet; the ML-DSA-65 key rides
/// alongside it so that a grant checked today is still attributable once the
/// Ed25519 half is forgeable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletIdentity {
    pub classical: VerifyingKey,
    /// [`ML_DSA_65_PK_BYTES`] long, as the signer produced it.
    pub pq: Vec<u8>,
}

impl WalletIdentity {
    /// The two keys as the hybrid suite lays them out: Ed25519 first, then
    /// ML-DSA-65, [`IDENTITY_BYTES`] in all.
    pub fn encoded(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(IDENTITY_BYTES);
        out.extend_from_slice(&self.classical.to_bytes());
        out.extend_from_slice(&self.pq);
        out
    }
}

/// One scope handed to one named party, signed by the wallet that owns it.
///
/// The grantee is named and the grant is signed so that a key found somewhere
/// it should not be can be traced to the grant that produced it. That is
/// attribution, not prevention, and it is the same trade the dealt shares make.
pub struct ViewingGrant {
    pub scope: String,
    pub grantee: String,
    pub address: Address,
    pub view_key: ViewKey,
    pub issued_at: u64,
    pub expires_at: u64,
    /// Both halves, or the grant is a key somebody wrote down.
    pub signature: Option<HybridSignature>,
}

impl ViewingGrant {
    pub fn body(&self) -> [u8; 32] {
        let mut hasher = sha2::Sha256::new();
        hasher.update(VIEW_DOMAIN);
        hasher.update(b":grant:");
        for part in [self.scope.as_bytes(), self.grantee.as_bytes()] {
            hasher.update((part.len() as u32).to_be_bytes());
            hasher.update(part);
        }
        hasher.update(self.address.view.compress().as_bytes());
        hasher.update(self.address.spend.compress().as_bytes());
        hasher.update(self.address.opening_public);
        hasher.update(self.issued_at.to_be_bytes());
        hasher.update(self.expires_at.to_be_bytes());
        hasher.finalize().into()
    }
}

/// A wallet that can hand out one slice of itself at a time.
///
/// The seeds never leave. A scope is derived from them, so the wallet can
/// reproduce any scope it has ever granted --- which is what lets it keep
/// spending notes it has given an auditor the ability to read.
pub struct ScopedWallet {
    view_seed: [u8; 32],
    spend_seed: [u8; 32],
    identity: HybridSigner,
    public_identity: WalletIdentity,
}

impl ScopedWallet {
    pub fn new<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut view_seed = [0u8; 32];
        let mut spend_seed = [0u8; 32];
        rng.fill_bytes(&mut view_seed);
        rng.fill_bytes(&mut spend_seed);
        Self::from_seeds(view_seed, spend_seed, SigningKey::generate(rng))
    }

    /// Rebuild a wallet from its three secrets.
    ///
    /// The identity is one Ed25519 seed and stays one. Its ML-DSA-65 half is
    /// derived from it here, so a wallet stored before v3 comes back with the
    /// same Ed25519 key and a well-defined ML-DSA-65 key, and whoever holds the
    /// seed holds the whole hybrid identity --- no second secret to lose.
    pub fn from_seeds(view_seed: [u8; 32], spend_seed: [u8; 32], identity: SigningKey) -> Self {
        let pq = ml_dsa_identity(&identity);
        let public_identity = WalletIdentity {
            classical: identity.verifying_key(),
            pq: pq.public_key(),
        };
        ScopedWallet {
            view_seed,
            spend_seed,
            identity: HybridSigner::new(Ed25519Signer::from_key(identity), pq),
            public_identity,
        }
    }

    /// Both public keys, which is what a verifier of this wallet's grants needs.
    pub fn public_identity(&self) -> WalletIdentity {
        self.public_identity.clone()
    }

    /// Both halves of the hybrid signature over one body.
    ///
    /// ML-DSA-65 signing draws randomness from the OS. The module already
    /// treats the OS refusing randomness as fatal --- `new` does, through its
    /// `RngCore` --- so this does the same rather than teaching every grant to
    /// return an error nobody can act on.
    fn sign(&self, body: &[u8; 32]) -> HybridSignature {
        self.identity
            .sign_hybrid(SIGNING_PURPOSE, body)
            .expect("the OS refused randomness for an ML-DSA-65 signature")
    }

    /// The full wallet for one scope. This is what spends.
    pub fn wallet(&self, scope: &str) -> Wallet {
        Wallet::from_parts(
            derive(&self.view_seed, b"view", scope),
            derive(&self.spend_seed, b"spend", scope),
            opening_key(&self.view_seed, scope),
        )
    }

    pub fn address(&self, scope: &str) -> Address {
        self.wallet(scope).address
    }

    /// Hand out the ability to read one scope, and sign that it was handed out.
    pub fn grant(&self, scope: &str, grantee: &str, issued_at: u64, days: u64) -> ViewingGrant {
        self.grant_until(
            scope,
            grantee,
            issued_at,
            issued_at + days.saturating_mul(86_400),
        )
    }

    /// The same, to an exact second rather than to a whole day.
    ///
    /// `grant_current` used to convert the remaining time to days, rounding
    /// *up*, and then multiply back --- so a grant meant to expire with its
    /// period outlived it by up to 86,399 seconds. That is exactly the state
    /// the doc above calls "current for a scope nothing is being paid into,
    /// which looks like access and is not".
    pub fn grant_until(
        &self,
        scope: &str,
        grantee: &str,
        issued_at: u64,
        expires_at: u64,
    ) -> ViewingGrant {
        let wallet = self.wallet(scope);
        let mut grant = ViewingGrant {
            scope: scope.to_string(),
            grantee: grantee.to_string(),
            address: wallet.address,
            view_key: wallet.view_key(),
            issued_at,
            expires_at,
            signature: None,
        };
        grant.signature = Some(self.sign(&grant.body()));
        grant
    }

    /// Sign a grant somebody assembled by hand. Only the tests need this, and
    /// they need it to say what a grant with one honest half looks like.
    pub fn sign_grant(&self, grant: &ViewingGrant) -> HybridSignature {
        self.sign(&grant.body())
    }
}

/// Both halves against both keys, or nothing.
///
/// The hybrid verifier evaluates the Ed25519 half and the ML-DSA-65 half and
/// accepts only when both hold; a signature with a half missing or the halves
/// swapped fails its length check before either is looked at. Nothing here
/// turns a failure of one half into acceptance on the other, because a
/// signature that passes on one half is precisely the forgery the other half
/// is there to stop.
fn check_signature(
    owner: &WalletIdentity,
    body: &[u8; 32],
    signature: &HybridSignature,
) -> Result<(), &'static str> {
    HybridVerifier
        .verify_hybrid(SIGNING_PURPOSE, &owner.encoded(), body, signature)
        .map_err(|_| "not signed by that wallet --- a hybrid signature is both halves or nothing")
}

/// Whether this grant is what it says, and still current.
///
/// Current is a statement about policy and not about capability. A party
/// holding the key can read whatever the key reads whether or not this returns
/// `Ok`; what refusing buys is that a party which *wants* to stay inside its
/// mandate has something to check against, and that a party which does not can
/// be shown to have gone outside it.
pub fn check_grant(
    grant: &ViewingGrant,
    owner: &WalletIdentity,
    now: u64,
) -> Result<(), &'static str> {
    let signature = grant
        .signature
        .as_ref()
        .ok_or("an unsigned grant is a key somebody wrote down")?;
    check_signature(owner, &grant.body(), signature)?;
    if grant.view_key.address_view() != grant.address.view
        || grant.view_key.opening_public() != grant.address.opening_public
    {
        return Err("the key does not open the address it names");
    }
    if !crate::signed_time_has_arrived(grant.issued_at, now) {
        return Err("the grant has not begun");
    }
    if now >= grant.expires_at {
        return Err(
            "the grant has expired --- which stops a party that chooses \
                    to be stopped, and nothing else",
        );
    }
    Ok(())
}

/// Every note in the pool addressed to this scope, and their amounts.
pub fn scan_scope(
    ledger: &NoteLedger,
    grant: &ViewingGrant,
    asset_key: &Pedersen,
) -> Vec<(usize, u64, Scalar)> {
    ledger.scan_view(&grant.view_key, &grant.address, asset_key)
}

/// Total amount ever received at this scope. A view key cannot tell which
/// notes were spent, so this is not the current or closing balance.
/// Panics on `u64` overflow; use [`try_total_seen`] to report an error.
pub fn total_seen(found: &[(usize, u64, Scalar)]) -> u64 {
    try_total_seen(found).expect("total received exceeds u64")
}

/// Checked form of [`total_seen`] for callers that must report an error.
pub fn try_total_seen(found: &[(usize, u64, Scalar)]) -> Result<u64, &'static str> {
    found.iter().try_fold(0u64, |total, (_, value, _)| {
        total
            .checked_add(*value)
            .ok_or("total received exceeds u64")
    })
}

/// The commitments for one scope, so an auditor can reconcile it against a
/// figure it was given without opening any single note.
///
/// This is the join between the two modules: a scope is a set of positions, and
/// `reconcile` is what turns a set of positions into agreement with a number.
/// Its total is gross receipts, not a closing balance. Panics on `u64`
/// overflow; use [`try_scope_commitments`] to report an error.
pub fn scope_commitments(
    ledger: &NoteLedger,
    grant: &ViewingGrant,
    asset_key: &Pedersen,
) -> (Vec<RistrettoPoint>, Vec<Scalar>, u64) {
    try_scope_commitments(ledger, grant, asset_key).expect("total received exceeds u64")
}

/// Checked form of [`scope_commitments`]. Its total is gross receipts, not a
/// closing balance: the viewing grant does not reveal spent notes.
pub fn try_scope_commitments(
    ledger: &NoteLedger,
    grant: &ViewingGrant,
    asset_key: &Pedersen,
) -> Result<(Vec<RistrettoPoint>, Vec<Scalar>, u64), &'static str> {
    let found = scan_scope(ledger, grant, asset_key);
    let total = try_total_seen(&found)?;
    let mut commitments = Vec::with_capacity(found.len());
    let mut blindings = Vec::with_capacity(found.len());
    for (_, value, blinding) in &found {
        commitments.push(asset_key.commit_u64(*value, blinding));
        blindings.push(*blinding);
    }
    Ok((commitments, blindings, total))
}

// --- outflows, which are a different disclosure and a weaker one -----------

/// What a wallet says it spent in one scope, signed rather than proved.
///
/// **This does not go to the holder of the scope's view key.** Spending a note
/// needs the serial and the note's blinding, and a view key recovers the
/// blinding by scanning --- so a party with both can spend. The two disclosures
/// are for different parties on purpose, and [`conflicts_with`] is the check
/// that says when they are not.
///
/// What a holder can establish: that this wallet signed this list, and that
/// every serial on it is in the ledger's spent set. What nobody can establish
/// is that the list is complete. A wallet can leave a spend out and the
/// construction cannot tell --- which is the same shape as a clearing house
/// omitting a trade, and is stated in the same place rather than left to be
/// discovered.
pub struct SpendDisclosure {
    pub scope: String,
    pub grantee: String,
    pub serials: Vec<Scalar>,
    pub issued_at: u64,
    /// Both halves, or the disclosure is a list somebody typed.
    pub signature: Option<HybridSignature>,
}

impl SpendDisclosure {
    pub fn body(&self) -> [u8; 32] {
        let mut hasher = sha2::Sha256::new();
        hasher.update(VIEW_DOMAIN);
        hasher.update(b":spent:");
        for part in [self.scope.as_bytes(), self.grantee.as_bytes()] {
            hasher.update((part.len() as u32).to_be_bytes());
            hasher.update(part);
        }
        hasher.update((self.serials.len() as u32).to_be_bytes());
        for serial in &self.serials {
            hasher.update(serial.to_bytes());
        }
        hasher.update(self.issued_at.to_be_bytes());
        hasher.finalize().into()
    }
}

impl ScopedWallet {
    /// Say what one scope spent, and sign it.
    ///
    /// The serials come from the wallet's own scan, so producing this needs the
    /// spend key --- which is the point: nobody else can produce it, and the
    /// signature is what makes it worth anything.
    pub fn disclose_spends(
        &self,
        ledger: &NoteLedger,
        scope: &str,
        grantee: &str,
        asset_key: &Pedersen,
        issued_at: u64,
    ) -> SpendDisclosure {
        let wallet = self.wallet(scope);
        let serials = ledger
            .scan(&wallet, asset_key)
            .into_iter()
            .map(|(_, opening)| opening.serial)
            .filter(|serial| ledger.is_spent(serial))
            .collect();
        let mut disclosure = SpendDisclosure {
            scope: scope.to_string(),
            grantee: grantee.to_string(),
            serials,
            issued_at,
            signature: None,
        };
        disclosure.signature = Some(self.sign(&disclosure.body()));
        disclosure
    }

    /// Sign a disclosure somebody assembled by hand. Only the tests need this,
    /// and they need it to say what a *dishonest* disclosure looks like.
    pub fn sign_disclosure(&self, disclosure: &SpendDisclosure) -> HybridSignature {
        self.sign(&disclosure.body())
    }
}

/// That this wallet signed this list, and that the ledger agrees each was spent.
///
/// Completeness is not established and cannot be. The return value says how
/// many serials the ledger has no record of, because a list naming a spend that
/// never happened is a different failure from one that leaves a spend out, and
/// only the first is visible here.
pub fn check_spend_disclosure(
    disclosure: &SpendDisclosure,
    owner: &WalletIdentity,
    ledger: &NoteLedger,
) -> Result<usize, &'static str> {
    let signature = disclosure
        .signature
        .as_ref()
        .ok_or("an unsigned disclosure is a list somebody typed")?;
    check_signature(owner, &disclosure.body(), signature)?;
    let unknown = disclosure
        .serials
        .iter()
        .filter(|serial| !ledger.is_spent(serial))
        .count();
    if unknown > 0 {
        return Err("the list names a spend the ledger has no record of");
    }
    Ok(disclosure.serials.len())
}

/// Whether handing both of these to one party would hand it the wallet.
///
/// It would, whenever they are for the same scope: the view key recovers each
/// note's blinding and the disclosure supplies the serials, and a spend needs
/// exactly those two. Written as a function rather than a warning in a comment
/// because it is the kind of thing an integration does by accident.
pub fn conflicts_with(grant: &ViewingGrant, disclosure: &SpendDisclosure) -> bool {
    grant.scope == disclosure.scope
}

// --- rolling a scope, which is what revocation actually is ------------------

/// A scope that moves on a schedule, so that revoking is an act somebody takes
/// rather than a discipline they keep.
///
/// The module says revocation is the next scope, and leaves it there. That is
/// true and it is not enough: a wallet that never rolls has granted forever
/// without deciding to, and a payer that is never told a new address keeps
/// paying into the old scope whatever the wallet intended. So the schedule is
/// an object --- what the current scope is, what address to publish, and when
/// it stops being current.
///
/// **It does not make an old key stop working.** Nothing can. What it does is
/// make the thing that *does* work --- moving --- something a caller can do on
/// a clock instead of remembering to.
#[derive(Clone)]
pub struct Rolling {
    pub name: String,
    /// Seconds a period lasts. A quarter is the usual unit for a mandate.
    ///
    /// Private because zero is not a period. Every instant would fall in the
    /// same scope --- the permanent scope this module exists to avoid --- and
    /// the division that finds the period would trap. The constructor refuses
    /// it, so `period_of` never has to decide what a scope means when there is
    /// no schedule.
    period: u64,
    pub epoch: u64,
}

impl Rolling {
    /// A schedule of `period` seconds counted from `epoch`.
    pub fn new(name: &str, period: u64, epoch: u64) -> Result<Self, &'static str> {
        if period == 0 {
            return Err("a rolling schedule needs a period; zero never rolls");
        }
        Ok(Rolling {
            name: name.to_string(),
            period,
            epoch,
        })
    }

    pub fn quarterly(name: &str, epoch: u64) -> Self {
        Rolling {
            name: name.to_string(),
            period: 90 * 86_400,
            epoch,
        }
    }

    /// Seconds a period lasts. Never zero.
    pub fn period(&self) -> u64 {
        self.period
    }

    pub fn period_of(&self, now: u64) -> u64 {
        now.saturating_sub(self.epoch) / self.period
    }

    /// The scope in force at `now`. Deterministic, so a payer and a payee
    /// derive the same one from the same clock.
    pub fn scope(&self, now: u64) -> String {
        format!("{}:{}", self.name, self.period_of(now))
    }

    /// When the current period stops being current.
    ///
    /// Saturating: a schedule whose end does not fit a `u64` ends at the end of
    /// the clock, which is the honest answer --- reporting a wrapped, earlier
    /// instant would expire a live grant.
    pub fn ends_at(&self, now: u64) -> u64 {
        self.period_of(now)
            .checked_add(1)
            .and_then(|n| n.checked_mul(self.period))
            .and_then(|d| self.epoch.checked_add(d))
            .unwrap_or(u64::MAX)
    }
}

/// What a payee publishes: the address to pay to, and when it stops being it.
///
/// A payer that uses a stale one puts the note in a stale scope, and nothing in
/// the protocol stops them --- which is why `valid_until` is published rather
/// than assumed, and why a payee that cares checks what came in against the
/// scope it expected.
pub struct Published {
    pub scope: String,
    pub address: Address,
    pub valid_until: u64,
}

impl ScopedWallet {
    /// The address to hand out at `now`.
    pub fn publish(&self, rolling: &Rolling, now: u64) -> Published {
        let scope = rolling.scope(now);
        Published {
            address: self.address(&scope),
            scope,
            valid_until: rolling.ends_at(now),
        }
    }

    /// Grant the period in force, expiring when the period does.
    ///
    /// The expiry and the roll line up on purpose: a grant that outlived its
    /// period would be current for a scope nothing is being paid into, which
    /// looks like access and is not, and a grant that ended early would look
    /// like revocation and would not be.
    pub fn grant_current(&self, rolling: &Rolling, grantee: &str, now: u64) -> ViewingGrant {
        let scope = rolling.scope(now);
        self.grant_until(&scope, grantee, now, rolling.ends_at(now))
    }
}

/// Whether this grant is for the period in force.
///
/// Separate from `check_grant`, which asks whether a grant is well formed and
/// current *by its own dates*. This asks the operational question: is it for
/// the scope money is going into now. A grant can pass one and fail the other,
/// and the two failures call for different things --- one is a bad grant and
/// the other is a wallet that has not rolled.
pub fn is_current_scope(grant: &ViewingGrant, rolling: &Rolling, now: u64) -> bool {
    grant.scope == rolling.scope(now)
}

/// What a payee should check about what arrived: that it came into the scope
/// it published, and not an older one it has since granted away.
pub fn arrived_off_schedule(
    ledger: &NoteLedger,
    owner: &ScopedWallet,
    rolling: &Rolling,
    now: u64,
    asset_key: &Pedersen,
) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    let current = rolling.period_of(now);
    for period in 0..current {
        let scope = format!("{}:{}", rolling.name, period);
        let wallet = owner.wallet(&scope);
        for (_, opening) in ledger.scan(&wallet, asset_key) {
            out.push((opening.value, scope.clone()));
        }
    }
    out
}

// --- zero-knowledge combined inflow/outflow audit package (A01/A02/A03/A06) -

/// Domain label for the Chaum-Pedersen DLEQ proof linking a note's public
/// one-time key `P = s * G` to its unique Triptych nullifier `J = s^{-1} * U`
/// (equivalently `s * J = U`) without revealing the spending scalar `s`.
const AUDIT_DLEQ_DOMAIN: &[u8] = b"qomm:defmi:audit-dleq:v1";

/// Domain label for the hybrid-signed self-contained audit package.
const AUDIT_PACKAGE_DOMAIN: &[u8] = b"qomm:defmi:audit-package:v1";

/// Consensus anchor binding an [`AuditPackage`] to one exact deployment,
/// chain, finalized block height, and state root (addresses A06).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditAnchor {
    pub deployment_id: String,
    pub chain_id: String,
    pub block_height: u64,
    pub state_root: [u8; 32],
}

impl AuditAnchor {
    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = sha2::Sha256::new();
        hasher.update(AUDIT_PACKAGE_DOMAIN);
        hasher.update(b":anchor:");
        for part in [self.deployment_id.as_bytes(), self.chain_id.as_bytes()] {
            hasher.update((part.len() as u32).to_be_bytes());
            hasher.update(part);
        }
        hasher.update(self.block_height.to_be_bytes());
        hasher.update(self.state_root);
        hasher.finalize().into()
    }
}

/// Zero-knowledge Chaum-Pedersen DLEQ proof that `P = s * G` and `U = s * J`
/// for a nonzero secret scalar `s`, where `P = note.one_time` and `J = U / s`
/// is the unique Triptych linking tag (nullifier) for that note.
///
/// Security properties:
/// - **Zero-knowledge (A01)**: reveals `J`, never `s` or `spend_s`. Handing
///   this proof to the holder of the scope's [`ViewingGrant`] never allows the
///   auditor to compute `spend_s = s - shared` or spend any unspent note.
/// - **Deterministic uniqueness (A02)**: because `P != identity` in prime-order
///   Ristretto255, `s = dlog_G(P)` is unique and therefore `J = s^{-1} * U` is
///   unique. A wallet cannot substitute a different unspent `J'` to hide a
///   spent note.
/// - **Privacy caveat**: revealing `J` for an unspent note lets this auditor
///   observe when that specific note is later spent in the same scope; rolling
///   to a fresh scope prevents linking future receipts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NullifierLinkProof {
    pub nullifier: RistrettoPoint,
    pub challenge: Scalar,
    pub response: Scalar,
}

impl NullifierLinkProof {
    fn challenge_for(
        anchor_digest: &[u8; 32],
        scope: &str,
        note_index: usize,
        one_time: &RistrettoPoint,
        nullifier: &RistrettoPoint,
        r1: &RistrettoPoint,
        r2: &RistrettoPoint,
    ) -> Scalar {
        use merlin::Transcript;
        let mut t = Transcript::new(AUDIT_DLEQ_DOMAIN);
        t.append_message(b"anchor", anchor_digest);
        t.append_message(b"scope", scope.as_bytes());
        t.append_u64(b"note_index", note_index as u64);
        t.append_message(b"P", one_time.compress().as_bytes());
        t.append_message(b"J", nullifier.compress().as_bytes());
        t.append_message(
            b"U",
            crate::note_membership::linking_generator()
                .compress()
                .as_bytes(),
        );
        t.append_message(b"R1", r1.compress().as_bytes());
        t.append_message(b"R2", r2.compress().as_bytes());
        let mut wide = [0u8; 64];
        t.challenge_bytes(b"c", &mut wide);
        Scalar::from_bytes_mod_order_wide(&wide)
    }

    pub fn prove<R: RngCore + CryptoRng>(
        serial: &Scalar,
        one_time: &RistrettoPoint,
        anchor_digest: &[u8; 32],
        scope: &str,
        note_index: usize,
        rng: &mut R,
    ) -> Result<Self, &'static str> {
        use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT as G;
        use curve25519_dalek::traits::IsIdentity;
        if serial == &Scalar::ZERO || one_time.is_identity() || G * serial != *one_time {
            return Err("note serial does not match one-time public key");
        }
        let nullifier = crate::notes::note_nullifier(serial);
        if nullifier.is_identity() {
            return Err("degenerate nullifier");
        }
        let k = zeroize::Zeroizing::new(Scalar::random(rng));
        let r1 = G * *k;
        let r2 = nullifier * *k;
        let challenge = Self::challenge_for(
            anchor_digest,
            scope,
            note_index,
            one_time,
            &nullifier,
            &r1,
            &r2,
        );
        let response = *k + challenge * serial;
        Ok(Self {
            nullifier,
            challenge,
            response,
        })
    }

    pub fn verify(
        &self,
        one_time: &RistrettoPoint,
        anchor_digest: &[u8; 32],
        scope: &str,
        note_index: usize,
    ) -> Result<(), &'static str> {
        use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT as G;
        use curve25519_dalek::traits::IsIdentity;
        use subtle::ConstantTimeEq as _;
        if one_time.is_identity() || self.nullifier.is_identity() {
            return Err("audit DLEQ rejects identity points");
        }
        let u = crate::note_membership::linking_generator();
        let r1 = G * self.response - one_time * self.challenge;
        let r2 = self.nullifier * self.response - u * self.challenge;
        let expected = Self::challenge_for(
            anchor_digest,
            scope,
            note_index,
            one_time,
            &self.nullifier,
            &r1,
            &r2,
        );
        if bool::from(expected.to_bytes().ct_eq(&self.challenge.to_bytes())) {
            Ok(())
        } else {
            Err("nullifier DLEQ proof failed verification")
        }
    }
}

/// Verified status of one incoming note within an audited scope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditedNoteEntry {
    pub note_index: usize,
    pub amount: u64,
    pub link_proof: NullifierLinkProof,
    pub spent: bool,
}

/// Checked closing-balance partition returned by [`verify_audit_package`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditSummary {
    pub gross_received: u64,
    pub total_spent: u64,
    pub closing_unspent_balance: u64,
    pub note_count: usize,
    pub spent_count: usize,
    pub unspent_count: usize,
}

/// Self-contained, hybrid-signed regulatory audit package for one scope at one
/// consensus anchor. Safe to deliver alongside [`ViewingGrant`] to the SAME
/// auditor: proves complete inflow/outflow partitioning and exact closing
/// balance without disclosing any spending scalar.
#[derive(Clone, Debug)]
pub struct AuditPackage {
    pub anchor: AuditAnchor,
    pub scope: String,
    pub grantee: String,
    pub issued_at: u64,
    pub entries: Vec<AuditedNoteEntry>,
    pub gross_received: u64,
    pub total_spent: u64,
    pub closing_unspent_balance: u64,
    pub signature: Option<HybridSignature>,
}

impl AuditPackage {
    pub fn body(&self) -> [u8; 32] {
        let mut hasher = sha2::Sha256::new();
        hasher.update(AUDIT_PACKAGE_DOMAIN);
        hasher.update(self.anchor.digest());
        for part in [self.scope.as_bytes(), self.grantee.as_bytes()] {
            hasher.update((part.len() as u32).to_be_bytes());
            hasher.update(part);
        }
        hasher.update(self.issued_at.to_be_bytes());
        hasher.update(self.gross_received.to_be_bytes());
        hasher.update(self.total_spent.to_be_bytes());
        hasher.update(self.closing_unspent_balance.to_be_bytes());
        hasher.update((self.entries.len() as u32).to_be_bytes());
        for entry in &self.entries {
            hasher.update((entry.note_index as u64).to_be_bytes());
            hasher.update(entry.amount.to_be_bytes());
            hasher.update(entry.link_proof.nullifier.compress().as_bytes());
            hasher.update(entry.link_proof.challenge.to_bytes());
            hasher.update(entry.link_proof.response.to_bytes());
            hasher.update([u8::from(entry.spent)]);
        }
        hasher.finalize().into()
    }
}

impl ScopedWallet {
    /// Build a zero-knowledge, completeness-checked [`AuditPackage`] for one
    /// scope at `anchor`. Safe to share alongside a [`ViewingGrant`] for the
    /// same scope because no spending scalar is ever emitted.
    #[allow(clippy::too_many_arguments)]
    pub fn build_audit_package<R: RngCore + CryptoRng>(
        &self,
        ledger: &NoteLedger,
        anchor: AuditAnchor,
        scope: &str,
        grantee: &str,
        asset_key: &Pedersen,
        issued_at: u64,
        rng: &mut R,
    ) -> Result<AuditPackage, &'static str> {
        let wallet = self.wallet(scope);
        let anchor_digest = anchor.digest();
        let scanned = ledger.scan(&wallet, asset_key);
        let mut entries = Vec::with_capacity(scanned.len());
        let mut gross_received = 0u64;
        let mut total_spent = 0u64;
        let mut closing_unspent_balance = 0u64;

        for (index, opening) in scanned {
            let note = ledger
                .note(index)
                .ok_or("scanned note missing from ledger")?;
            let link_proof = NullifierLinkProof::prove(
                &opening.serial,
                &note.one_time,
                &anchor_digest,
                scope,
                index,
                rng,
            )?;
            let spent = ledger.is_spent_nullifier(&link_proof.nullifier);
            gross_received = gross_received
                .checked_add(opening.value)
                .ok_or("audit gross received exceeds u64")?;
            if spent {
                total_spent = total_spent
                    .checked_add(opening.value)
                    .ok_or("audit total spent exceeds u64")?;
            } else {
                closing_unspent_balance = closing_unspent_balance
                    .checked_add(opening.value)
                    .ok_or("audit closing balance exceeds u64")?;
            }
            entries.push(AuditedNoteEntry {
                note_index: index,
                amount: opening.value,
                link_proof,
                spent,
            });
        }

        let mut package = AuditPackage {
            anchor,
            scope: scope.to_string(),
            grantee: grantee.to_string(),
            issued_at,
            entries,
            gross_received,
            total_spent,
            closing_unspent_balance,
            signature: None,
        };
        package.signature = Some(self.sign(&package.body()));
        Ok(package)
    }

    /// Sign an audit package assembled by a caller (used by negative tests).
    pub fn sign_audit_package(&self, package: &AuditPackage) -> HybridSignature {
        self.sign(&package.body())
    }
}

/// Independently verify an [`AuditPackage`] against the scope's [`ViewingGrant`],
/// the owner's hybrid identity, and the ledger snapshot at `expected_anchor`.
///
/// Enforces:
/// 1. Valid hybrid signature on both `grant` and `package` for the same scope/grantee.
/// 2. Exact consensus anchor match (`deployment_id`, `chain_id`, `block_height`, `state_root`).
/// 3. 1-to-1 completeness: `package.entries` covers every incoming note found by
///    `scan_scope(ledger, grant, asset_key)` in exact ascending order, with no
///    omissions, duplicates, or amount mismatches.
/// 4. Cryptographic nullifier binding: every entry's DLEQ proof verifies against
///    `ledger.note(index).one_time`, and `entry.spent == ledger.is_spent_nullifier(...)`.
/// 5. Exact checked conservation: `gross_received == total_spent + closing_unspent_balance`.
pub fn verify_audit_package(
    package: &AuditPackage,
    grant: &ViewingGrant,
    owner: &WalletIdentity,
    ledger: &NoteLedger,
    expected_anchor: &AuditAnchor,
    asset_key: &Pedersen,
    now: u64,
) -> Result<AuditSummary, &'static str> {
    check_grant(grant, owner, now)?;
    if package.scope != grant.scope || package.grantee != grant.grantee {
        return Err("audit package scope or grantee does not match viewing grant");
    }
    if &package.anchor != expected_anchor {
        return Err("audit package anchor does not match expected ledger snapshot");
    }
    let signature = package
        .signature
        .as_ref()
        .ok_or("audit package is missing hybrid signature")?;
    check_signature(owner, &package.body(), signature)?;

    let incoming = scan_scope(ledger, grant, asset_key);
    if package.entries.len() != incoming.len() {
        return Err("audit package omits or adds notes relative to scoped inflows");
    }

    let anchor_digest = expected_anchor.digest();
    let mut gross_received = 0u64;
    let mut total_spent = 0u64;
    let mut closing_unspent_balance = 0u64;
    let mut spent_count = 0usize;
    let mut unspent_count = 0usize;

    for (entry, (expected_index, expected_amount, _)) in package.entries.iter().zip(incoming.iter())
    {
        if entry.note_index != *expected_index || entry.amount != *expected_amount {
            return Err("audit package note index or amount disagrees with viewed inflow");
        }
        let note = ledger
            .note(entry.note_index)
            .ok_or("audit package references missing ledger note")?;
        entry.link_proof.verify(
            &note.one_time,
            &anchor_digest,
            &package.scope,
            entry.note_index,
        )?;
        let actual_spent = ledger.is_spent_nullifier(&entry.link_proof.nullifier);
        if entry.spent != actual_spent {
            return Err("audit package spent status disagrees with ledger spent set");
        }
        gross_received = gross_received
            .checked_add(entry.amount)
            .ok_or("audit gross received exceeds u64")?;
        if actual_spent {
            total_spent = total_spent
                .checked_add(entry.amount)
                .ok_or("audit total spent exceeds u64")?;
            spent_count += 1;
        } else {
            closing_unspent_balance = closing_unspent_balance
                .checked_add(entry.amount)
                .ok_or("audit closing balance exceeds u64")?;
            unspent_count += 1;
        }
    }

    if gross_received != package.gross_received
        || total_spent != package.total_spent
        || closing_unspent_balance != package.closing_unspent_balance
        || total_spent.checked_add(closing_unspent_balance) != Some(gross_received)
    {
        return Err("audit package totals disagree with verified note partition");
    }

    Ok(AuditSummary {
        gross_received,
        total_spent,
        closing_unspent_balance,
        note_count: package.entries.len(),
        spent_count,
        unspent_count,
    })
}

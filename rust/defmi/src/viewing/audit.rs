use super::*;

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

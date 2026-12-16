use super::*;

impl NoteLedger {
    pub fn new(key: Pedersen, bits: usize) -> Self {
        let mut rolling = sha2::Sha256::new();
        rolling.update(b"QOMM:DEFMI:NOTES:v1");
        NoteLedger {
            gens: BulletproofGens::new(bits, MAX_NOTE_SPEND_OUTPUTS),
            key,
            bits,
            notes: Vec::new(),
            spent: HashSet::new(),
            rolling,
            issuer: None,
            issued: std::collections::BTreeSet::new(),
        }
    }

    pub(super) fn one_time_point(&self, address: &Address, shared: &Scalar) -> RistrettoPoint {
        G * shared + address.spend
    }

    /// Run by the sender. `value_commitment` lets a spend hand in a commitment
    /// already made under a blinded tag; the note still has to be openable
    /// under the bare asset generator, so `effective_blinding` is the exponent
    /// of h in that form.
    pub fn build_note<R: RngCore + CryptoRng>(
        &self,
        address: &Address,
        value: u64,
        value_commitment: RistrettoPoint,
        effective_blinding: &Scalar,
        rng: &mut R,
    ) -> Result<Note, &'static str> {
        self.build_note_inner(
            address,
            value,
            value_commitment,
            effective_blinding,
            None,
            rng,
        )
    }

    /// Encrypt the actual asset ID and tag opening to the one-time recipient.
    /// Neither secret is added to the public note or its consensus projection.
    #[allow(clippy::too_many_arguments)]
    pub fn build_confidential_note<R: RngCore + CryptoRng>(
        &self,
        address: &Address,
        value: u64,
        value_commitment: RistrettoPoint,
        effective_blinding: &Scalar,
        asset_id: &[u8; 32],
        tag_blinding: &Scalar,
        rng: &mut R,
    ) -> Result<Note, &'static str> {
        if *asset_id == [0; 32]
            || self
                .key
                .with_value_generator(crate::confidential_assets::generator(asset_id))
                .commit_u64(value, effective_blinding)
                != value_commitment
        {
            return Err("confidential note opening names another asset or value");
        }
        self.build_note_inner(
            address,
            value,
            value_commitment,
            effective_blinding,
            Some((asset_id, tag_blinding)),
            rng,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn build_note_inner<R: RngCore + CryptoRng>(
        &self,
        address: &Address,
        value: u64,
        value_commitment: RistrettoPoint,
        effective_blinding: &Scalar,
        asset: Option<(&[u8; 32], &Scalar)>,
        rng: &mut R,
    ) -> Result<Note, &'static str> {
        let slot = RecoverySlot::new(address, rng);
        Self::note_to_slot(&slot, value, value_commitment, effective_blinding, asset)
    }

    pub(super) fn note_to_slot(
        slot: &RecoverySlot,
        value: u64,
        value_commitment: RistrettoPoint,
        effective_blinding: &Scalar,
        asset: Option<(&[u8; 32], &Scalar)>,
    ) -> Result<Note, &'static str> {
        let one_time = CompressedRistretto(slot.one_time)
            .decompress()
            .ok_or("invalid destination key")?;
        let ephemeral = CompressedRistretto(slot.ephemeral)
            .decompress()
            .ok_or("invalid destination ephemeral")?;
        let context = opening_context(&one_time, &value_commitment, &ephemeral);
        let mut payload = zeroize::Zeroizing::new(Vec::with_capacity(CONFIDENTIAL_OPENING_BYTES));
        if let Some((id, gamma)) = asset {
            payload.extend_from_slice(CONFIDENTIAL_OPENING_MAGIC);
            payload.extend_from_slice(id);
            payload.extend_from_slice(gamma.as_bytes());
        }
        payload.extend_from_slice(&value.to_be_bytes());
        payload.extend_from_slice(effective_blinding.as_bytes());
        let encrypted_opening = SealedMessage::seal(
            &slot.opening_public,
            SealingPurpose::NoteOpening,
            &context,
            payload.as_ref(),
        )
        .map_err(|_| "note recipient encryption failed")?;
        Ok(Note {
            one_time,
            value_commitment,
            ephemeral,
            encrypted_opening: NoteOpening::Recipient(encrypted_opening),
        })
    }

    pub fn commitment_of(&self, note: &Note) -> RistrettoPoint {
        // Issuance signatures bind both components and the complete payload,
        // not a sum whose decomposition a malicious recipient can change.
        RistrettoPoint::hash_from_bytes::<Sha512>(&note_binding(note))
    }

    /// Append a note without asking where it came from.
    ///
    /// `apply_spend` uses this for the outputs of a spend, which are balanced
    /// against the note that funded them and therefore create nothing. Calling
    /// it directly is issuance, and a ledger under an issuer refuses it --- see
    /// `add_issued`.
    pub fn add(&mut self, note: Note) -> usize {
        assert!(
            self.issuer.is_none(),
            "this ledger has an issuer; use add_issued"
        );
        self.append(note)
    }

    pub(super) fn append(&mut self, note: Note) -> usize {
        self.rolling
            .update(self.commitment_of(&note).compress().as_bytes());
        self.notes.push(note);
        self.notes.len() - 1
    }

    /// Append a note an issuer put its name to.
    ///
    /// The account rail got this first; the note rail had nothing, so any
    /// caller could mint a note and the pool's conservation was conservation
    /// after admission there too. Same shape: a signature over the note's
    /// commitment and a nonce, and a nonce is spent once.
    pub fn add_issued(
        &mut self,
        note: Note,
        nonce: &[u8],
        authorisation: &[u8],
    ) -> Result<usize, &'static str> {
        let issuer = self.issuer.as_ref().ok_or("this ledger has no issuer")?;
        let body = note_issuance_body(&self.commitment_of(&note), nonce);
        if self.issued.contains(&body) {
            return Err("that issuance authorisation was already used");
        }
        HybridVerifier
            .verify(KeyPurpose::Attestation, issuer, &body, authorisation)
            .map_err(|_| "the note is not signed by the issuer")?;
        self.issued.insert(body);
        Ok(self.append(note))
    }

    /// A ledger where notes can only come from one place.
    pub fn under_issuer(mut self, issuer: Vec<u8>) -> Self {
        self.issuer = Some(issuer);
        self
    }

    /// Check the one-time destination before attempting authenticated decryption.
    pub fn scan(&self, wallet: &Wallet, asset_key: &Pedersen) -> Vec<(usize, Opening)> {
        self.scan_view(&wallet.view_key(), &wallet.address, asset_key)
            .into_iter()
            .map(|(index, value, blinding)| {
                (
                    index,
                    Opening {
                        value,
                        blinding,
                        serial: wallet.serial(&self.notes[index].ephemeral),
                    },
                )
            })
            .collect()
    }

    /// Incoming amounts and blindings only. The independent KEM key is part of
    /// the scoped viewing capability; a recovered curve secret alone cannot open it.
    pub fn scan_view(
        &self,
        view: &ViewKey,
        address: &Address,
        asset_key: &Pedersen,
    ) -> Vec<(usize, u64, Scalar)> {
        if view.address_view() != address.view || view.opening_public() != address.opening_public {
            return Vec::new();
        }
        self.notes
            .iter()
            .enumerate()
            .filter_map(|(index, note)| {
                let shared = view.shared(&note.ephemeral);
                if self.one_time_point(address, &shared) != note.one_time {
                    return None;
                }
                let context =
                    opening_context(&note.one_time, &note.value_commitment, &note.ephemeral);
                let NoteOpening::Recipient(envelope) = &note.encrypted_opening else {
                    return None;
                };
                let payload_bytes = envelope.ciphertext.len();
                if payload_bytes != 40 && payload_bytes != CONFIDENTIAL_OPENING_BYTES {
                    return None;
                }
                let payload = envelope
                    .open(
                        view.opening_key.as_ref(),
                        SealingPurpose::NoteOpening,
                        &context,
                        payload_bytes,
                    )
                    .ok()?;
                let body = if payload.len() == CONFIDENTIAL_OPENING_BYTES
                    && &payload[..4] == CONFIDENTIAL_OPENING_MAGIC
                {
                    let asset: [u8; 32] = payload[4..36].try_into().ok()?;
                    if asset_key.g != crate::confidential_assets::generator(&asset) {
                        return None;
                    }
                    &payload[68..]
                } else if payload.len() == 40 {
                    payload.as_slice()
                } else {
                    return None;
                };
                let value = u64::from_be_bytes(body[..8].try_into().ok()?);
                if self.bits < 64 && value >= (1_u64 << self.bits) {
                    return None;
                }
                let blinding = Option::<Scalar>::from(Scalar::from_canonical_bytes(
                    body[8..].try_into().ok()?,
                ))?;
                (asset_key.commit_u64(value, &blinding) == note.value_commitment)
                    .then_some((index, value, blinding))
            })
            .collect()
    }

    /// `tags` comes from the canonical asset identities attached to each note,
    /// in exactly ledger order. Authenticated decryption plus the tag opening
    /// identifies the asset even at value zero and rejects mismatched metadata.
    pub fn scan_confidential(
        &self,
        wallet: &Wallet,
        tags: &[[u8; 32]],
    ) -> Vec<(usize, ConfidentialOpening)> {
        if tags.len() != self.notes.len() {
            return Vec::new();
        }
        self.notes
            .iter()
            .zip(tags)
            .enumerate()
            .filter_map(|(index, (note, tag))| {
                if self.one_time_point(&wallet.address, &wallet.shared(&note.ephemeral))
                    != note.one_time
                {
                    return None;
                }
                let NoteOpening::Recipient(envelope) = &note.encrypted_opening else {
                    return None;
                };
                let context =
                    opening_context(&note.one_time, &note.value_commitment, &note.ephemeral);
                let payload = envelope
                    .open(
                        wallet.opening_key.as_ref(),
                        SealingPurpose::NoteOpening,
                        &context,
                        CONFIDENTIAL_OPENING_BYTES,
                    )
                    .ok()?;
                if payload.len() != CONFIDENTIAL_OPENING_BYTES
                    || &payload[..4] != CONFIDENTIAL_OPENING_MAGIC
                {
                    return None;
                }
                let asset_id: [u8; 32] = payload[4..36].try_into().ok()?;
                let tag_blinding = Option::<Scalar>::from(Scalar::from_canonical_bytes(
                    payload[36..68].try_into().ok()?,
                ))?;
                let value = u64::from_be_bytes(payload[68..76].try_into().ok()?);
                let blinding = Option::<Scalar>::from(Scalar::from_canonical_bytes(
                    payload[76..108].try_into().ok()?,
                ))?;
                if asset_id == [0; 32] || (self.bits < 64 && value >= (1u64 << self.bits)) {
                    return None;
                }
                let generator = crate::confidential_assets::generator(&asset_id);
                if (generator + self.key.h * tag_blinding)
                    .compress()
                    .to_bytes()
                    != *tag
                    || self
                        .key
                        .with_value_generator(generator)
                        .commit_u64(value, &blinding)
                        != note.value_commitment
                {
                    return None;
                }
                Some((
                    index,
                    ConfidentialOpening {
                        asset_id,
                        tag_blinding,
                        opening: Opening {
                            value,
                            blinding,
                            serial: wallet.serial(&note.ephemeral),
                        },
                    },
                ))
            })
            .collect()
    }

    pub(super) fn membership_context(
        context: &[u8],
        outputs: &[RistrettoPoint],
        notes: &[[u8; 32]],
    ) -> Vec<u8> {
        let mut hash = sha2::Sha256::new();
        hash.update(b"DEFMI:NOTE:DESTINATIONS:v2");
        hash.update((context.len() as u64).to_be_bytes());
        hash.update(context);
        hash.update((outputs.len() as u64).to_be_bytes());
        for output in outputs {
            hash.update(output.compress().as_bytes());
        }
        hash.update((notes.len() as u64).to_be_bytes());
        for note in notes {
            hash.update(note);
        }
        hash.finalize().to_vec()
    }
    pub(super) fn range_transcript(context: &[u8]) -> Transcript {
        let mut t = Transcript::new(b"qomm:note:range");
        t.append_message(b"ctx", context);
        t
    }
    pub(super) fn balance_transcript(context: &[u8]) -> Transcript {
        let mut t = Transcript::new(b"qomm:note:balance");
        t.append_message(b"ctx", context);
        t
    }

    pub(super) fn tagged_context(context: &[u8], tag: &RistrettoPoint) -> Vec<u8> {
        let mut out = context.to_vec();
        out.extend_from_slice(b":tag:");
        out.extend_from_slice(tag.compress().as_bytes());
        out
    }
}

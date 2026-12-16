use super::*;

impl NoteLedger {
    #[allow(clippy::too_many_arguments)]
    pub fn build_spend<R: RngCore + CryptoRng>(
        &self,
        ring: &[usize],
        index: usize,
        opening: &Opening,
        tag: &RistrettoPoint,
        gamma: &Scalar,
        outputs: &[(Address, u64)],
        context: &[u8],
        rng: &mut R,
    ) -> Result<Spend, &'static str> {
        let eligibility = vec![true; ring.len()];
        self.build_spend_constrained(
            ring,
            index,
            opening,
            tag,
            gamma,
            outputs,
            &eligibility,
            context,
            rng,
        )
    }

    /// Build a spend whose hidden input must also satisfy a public predicate.
    ///
    /// An ineligible ring member is shifted by a deterministic non-zero multiple
    /// of the base generator.  Its ordinary opening therefore no longer opens
    /// the transformed member purely against `h`; manufacturing such an opening
    /// would require the unknown discrete-log relation between `g` and `h`.
    /// This is used by reservation settlement to prove that the hidden input is
    /// the locked escrow note without publishing its position in a mixed ring.
    #[allow(clippy::too_many_arguments)]
    pub fn build_spend_constrained<R: RngCore + CryptoRng>(
        &self,
        ring: &[usize],
        index: usize,
        opening: &Opening,
        tag: &RistrettoPoint,
        gamma: &Scalar,
        outputs: &[(Address, u64)],
        eligibility: &[bool],
        context: &[u8],
        rng: &mut R,
    ) -> Result<Spend, &'static str> {
        self.build_spend_constrained_inner(
            ring,
            index,
            opening,
            tag,
            gamma,
            outputs,
            &[],
            eligibility,
            context,
            None,
            None,
            rng,
        )
    }

    /// Build a spend with caller-selected output blindings. Reservation
    /// covenants use this to make the locked note carry the exact amount
    /// commitment already signed in the zkPI and credit-facility transition.
    /// Ordinary wallet transfers should continue using `build_spend`, which
    /// samples fresh blindings internally.
    #[allow(clippy::too_many_arguments)]
    pub fn build_spend_constrained_with_blindings<R: RngCore + CryptoRng>(
        &self,
        ring: &[usize],
        index: usize,
        opening: &Opening,
        tag: &RistrettoPoint,
        gamma: &Scalar,
        outputs: &[(Address, u64)],
        output_blindings: &[Scalar],
        eligibility: &[bool],
        context: &[u8],
        rng: &mut R,
    ) -> Result<Spend, &'static str> {
        if output_blindings.len() != outputs.len() {
            return Err("output blindings do not match the requested outputs");
        }
        self.build_spend_constrained_inner(
            ring,
            index,
            opening,
            tag,
            gamma,
            outputs,
            output_blindings,
            eligibility,
            context,
            None,
            None,
            rng,
        )
    }

    /// The standard spend core with recipient-encrypted asset metadata.
    #[allow(clippy::too_many_arguments)]
    pub fn build_confidential_spend<R: RngCore + CryptoRng>(
        &self,
        ring: &[usize],
        index: usize,
        opening: &Opening,
        asset_id: &[u8; 32],
        tag: &RistrettoPoint,
        gamma: &Scalar,
        outputs: &[(Address, u64)],
        eligibility: &[bool],
        context: &[u8],
        rng: &mut R,
    ) -> Result<Spend, &'static str> {
        if *tag != crate::confidential_assets::generator(asset_id) + self.key.h * gamma {
            return Err("confidential spend asset and tag differ");
        }
        self.build_spend_constrained_inner(
            ring,
            index,
            opening,
            tag,
            gamma,
            outputs,
            &[],
            eligibility,
            context,
            Some(asset_id),
            None,
            rng,
        )
    }

    /// The first output carries the approved commitment to the destination
    /// fixed by the provider. Every other output uses a fresh native note key.
    #[allow(clippy::too_many_arguments)]
    pub fn build_recovery_spend<R: RngCore + CryptoRng>(
        &self,
        ring: &[usize],
        index: usize,
        opening: &Opening,
        outputs: &[(Address, u64)],
        recovery: &RecoverySlot,
        paid_blinding: Scalar,
        eligibility: &[bool],
        context: &[u8],
        rng: &mut R,
    ) -> Result<Spend, &'static str> {
        recovery.validate()?;
        if outputs.is_empty() {
            return Err("missing recovery output");
        }
        let mut blindings = vec![paid_blinding];
        blindings.extend((1..outputs.len()).map(|_| Scalar::random(&mut *rng)));
        self.build_spend_constrained_inner(
            ring,
            index,
            opening,
            &self.key.g,
            &Scalar::ZERO,
            outputs,
            &blindings,
            eligibility,
            context,
            None,
            Some(recovery),
            rng,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_spend_constrained_inner<R: RngCore + CryptoRng>(
        &self,
        ring: &[usize],
        index: usize,
        opening: &Opening,
        tag: &RistrettoPoint,
        gamma: &Scalar,
        outputs: &[(Address, u64)],
        output_blindings: &[Scalar],
        eligibility: &[bool],
        context: &[u8],
        asset_id: Option<&[u8; 32]>,
        recovery: Option<&RecoverySlot>,
        rng: &mut R,
    ) -> Result<Spend, &'static str> {
        if ring.len() != eligibility.len() || ring.iter().any(|i| *i >= self.notes.len()) {
            return Err("the constrained ring or eligibility vector is invalid");
        }
        let position = ring
            .iter()
            .position(|i| *i == index)
            .ok_or("the ring omits the note")?;
        if !eligibility[position] {
            return Err("the selected note does not satisfy the spend constraint");
        }
        if !note_spend_output_count_is_provable(outputs.len()) {
            return Err(UNPROVABLE_OUTPUT_COUNT);
        }
        let total = outputs
            .iter()
            .try_fold(0u64, |sum, (_, v)| sum.checked_add(*v))
            .ok_or("output value sum overflows")?;
        if total != opening.value {
            return Err("outputs do not sum to the note being spent");
        }
        let ctx = Self::tagged_context(context, tag);
        let tagged = self.key.with_value_generator(*tag);
        let pc = PedersenGens {
            B: *tag,
            B_blinding: self.key.h,
        };

        let serial_point = note_nullifier(&opening.serial);

        let pseudo_blinding = Scalar::random(rng);
        let pseudo = tagged.commit_u64(opening.value, &pseudo_blinding);
        let pseudo_effective = gamma * Scalar::from(opening.value) + pseudo_blinding;

        let values: Vec<u64> = outputs.iter().map(|(_, v)| *v).collect();
        let blindings: Vec<Scalar> = if output_blindings.is_empty() {
            outputs.iter().map(|_| Scalar::random(&mut *rng)).collect()
        } else {
            output_blindings.to_vec()
        };
        let (output_range, output_range_commitments) = RangeProof::prove_multiple(
            &self.gens,
            &pc,
            &mut Self::range_transcript(&ctx),
            &values,
            &blindings,
            self.bits,
        )
        .map_err(|_| "an output is not in range")?;

        let mut notes = Vec::with_capacity(outputs.len());
        let mut commitments = Vec::with_capacity(outputs.len());
        for (position, ((address, value), blinding)) in outputs.iter().zip(&blindings).enumerate() {
            let commitment = tagged.commit_u64(*value, blinding);
            let effective = gamma * Scalar::from(*value) + blinding;
            let asset = asset_id.map(|id| (id, gamma));
            let note = if let Some(slot) = recovery.filter(|_| position == 0) {
                Self::note_to_slot(slot, *value, commitment, &effective, asset)?
            } else {
                self.build_note_inner(address, *value, commitment, &effective, asset, rng)?
            };
            notes.push(note);
            commitments.push(commitment);
        }
        let residual = pseudo - commitments.iter().sum::<RistrettoPoint>();
        let tagged_sum: Scalar = blindings.iter().sum();
        let balance = prove_zero_opening(
            &self.key,
            &mut Self::balance_transcript(&ctx),
            &residual,
            &(pseudo_blinding - tagged_sum),
            rng,
        );
        let output_notes = notes.iter().map(note_binding).collect::<Vec<_>>();
        let membership_context = Self::membership_context(&ctx, &commitments, &output_notes);
        let ring_proof = note_membership::prove(
            &self.key,
            &self.notes,
            ring,
            eligibility,
            position,
            &opening.serial,
            &(opening.blinding - pseudo_effective),
            &pseudo,
            &membership_context,
            rng,
        )?;
        Ok(Spend {
            proof: SpendProof {
                serial_point,
                pseudo,
                ring: ring_proof,
                outputs: commitments,
                output_notes,
                output_range,
                output_range_commitments,
                balance,
                tag: *tag,
            },
            notes,
            // Against the tag, not against the bare generator: a settlement
            // that links an output to an instruction needs the blinding the
            // output's own commitment was made with, and taking the bare one
            // is how a tagged leg silently stops verifying.
            tagged_blindings: blindings,
        })
    }

    pub fn check_spend<R: RngCore + CryptoRng>(
        &self,
        ring: &[usize],
        proof: &SpendProof,
        context: &[u8],
        rng: &mut R,
    ) -> Result<(), &'static str> {
        let eligibility = vec![true; ring.len()];
        self.check_spend_constrained(ring, proof, &eligibility, context, rng)
    }

    pub fn check_spend_constrained<R: RngCore + CryptoRng>(
        &self,
        ring: &[usize],
        proof: &SpendProof,
        eligibility: &[bool],
        context: &[u8],
        _rng: &mut R,
    ) -> Result<(), &'static str> {
        let key = proof.serial_point.compress().to_bytes();
        if self.spent.contains(&key) {
            return Err("serial already spent");
        }
        let ctx = Self::tagged_context(context, &proof.tag);
        if proof.outputs.len() != proof.output_notes.len() {
            return Err("output note binding count mismatch");
        }
        if !note_spend_output_count_is_provable(proof.outputs.len()) {
            return Err(UNPROVABLE_OUTPUT_COUNT);
        }
        if ring.len() != eligibility.len() || ring.iter().any(|i| *i >= self.notes.len()) {
            return Err("the ring names an absent note");
        }
        let unique: HashSet<_> = ring.iter().collect();
        if unique.len() != ring.len() {
            return Err("the ring repeats a note");
        }

        let membership_context =
            Self::membership_context(&ctx, &proof.outputs, &proof.output_notes);
        if !note_membership::verify(
            &self.key,
            &self.notes,
            ring,
            eligibility,
            &proof.pseudo,
            &proof.serial_point,
            &membership_context,
            &proof.ring,
        ) {
            return Err("no note in the ring carries this serial");
        }

        let pc = PedersenGens {
            B: proof.tag,
            B_blinding: self.key.h,
        };
        if proof.output_range_commitments.len() != proof.outputs.len()
            || proof
                .output_range_commitments
                .iter()
                .zip(proof.outputs.iter())
                .any(|(c, o)| *c != o.compress())
        {
            return Err("the range proof is about other outputs");
        }
        proof
            .output_range
            .verify_multiple(
                &self.gens,
                &pc,
                &mut Self::range_transcript(&ctx),
                &proof.output_range_commitments,
                self.bits,
            )
            .map_err(|_| "an output is not shown to be in range")?;

        let residual = proof.pseudo - proof.outputs.iter().sum::<RistrettoPoint>();
        if !verify_zero_opening(
            &self.key,
            &mut Self::balance_transcript(&ctx),
            &residual,
            &proof.balance,
        ) {
            return Err("outputs do not add up to the note being spent");
        }
        Ok(())
    }

    pub fn apply_spend(
        &mut self,
        proof: &SpendProof,
        notes: Vec<Note>,
    ) -> Result<(), &'static str> {
        if !proof.matches_output_notes(&notes) {
            return Err("delivered notes differ from signed destinations");
        }
        let key = proof.serial_point.compress().to_bytes();
        if !self.spent.insert(key) {
            return Err("serial already spent");
        }
        self.rolling.update(b"s");
        self.rolling.update(key);
        // spent notes stay in the pool: removing them would say which one went
        // balanced against the note that funded them, so not issuance
        for note in notes {
            self.append(note);
        }
        Ok(())
    }

    /// Compute the exact post-spend root without changing either rail, so a
    /// fallible receipt signer runs before irreversible in-memory admission.
    pub(crate) fn spend_snapshot(
        &self,
        proof: &SpendProof,
        notes: &[Note],
    ) -> Result<[u8; 32], &'static str> {
        if !proof.matches_output_notes(notes) {
            return Err("delivered notes differ from signed destinations");
        }
        let serial = proof.serial_point.compress().to_bytes();
        if self.spent.contains(&serial) {
            return Err("serial already spent");
        }
        let mut rolling = self.rolling.clone();
        rolling.update(b"s");
        rolling.update(serial);
        for note in notes {
            rolling.update(self.commitment_of(note).compress().as_bytes());
        }
        Ok(rolling.finalize().into())
    }

    /// The state root, in constant time.
    ///
    /// This used to walk the whole ledger --- compressing every note that had
    /// ever existed and re-sorting every spent serial --- and a settlement
    /// takes four of them, two rails before and after. `benches/rings.rs`
    /// measured what that costs: 4.3 us a note, so 17.7 ms of root against
    /// 8 ms of cryptography at a thousand notes, and 93.5 ms against the same
    /// 8 ms at four thousand. A settlement cost proportional to total history
    /// is the one thing the account rail was careful not to have.
    ///
    /// Nothing about the ledger required it. Notes are only ever appended ---
    /// spent ones stay in the pool, because removing one would say which it
    /// was --- and serials are only ever inserted, so the hash of the whole
    /// history is a running hash extended once per change. The sort was buying
    /// order-independence for a sequence that already has an order: the one
    /// the chain applied.
    /// Whether this serial has already been published.
    ///
    /// Exposed so an outflow disclosure can be checked against the ledger by
    /// somebody who is not the wallet. Knowing that a serial was spent reveals
    /// nothing on its own --- it appears in public exactly once.
    ///
    /// Version 2 stores the Triptych linking tag `U/S`, never the scalar or the
    /// note's publicly searchable one-time key `g^S`.
    pub fn is_spent(&self, serial: &Scalar) -> bool {
        self.spent
            .contains(&note_nullifier(serial).compress().to_bytes())
    }

    /// Whether this public Triptych linking tag `U/S` has already been published.
    pub fn is_spent_nullifier(&self, nullifier: &RistrettoPoint) -> bool {
        self.spent.contains(&nullifier.compress().to_bytes())
    }

    /// Read a note by pool index for verifier-complete audit verification.
    pub fn note(&self, index: usize) -> Option<&Note> {
        self.notes.get(index)
    }

    pub fn snapshot(&self) -> [u8; 32] {
        self.rolling.clone().finalize().into()
    }
}

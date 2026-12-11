use super::*;
use crate::state::{AssetRecord, NoteRecord};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;
use defmi::notes::Wallet;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

fn note_record(output: &NoteOutput) -> NoteRecord {
    NoteRecord {
        asset_id: output.asset_id,
        one_time: output.one_time,
        value_commitment: output.value_commitment,
        ephemeral: output.ephemeral,
        encrypted_opening: output.encrypted_opening.clone(),
        lock_id: output.lock_id,
    }
}

#[test]
fn native_receivable_spend_applies_and_replay_or_mutation_fails_closed() {
    let mut rng = ChaCha20Rng::from_seed([91; 32]);
    let key = Pedersen::new(b"qomm:defmi:v1");
    let asset_id = [11; 32];
    let context = [12; 32];
    let statement = [13; 32];
    let input_lock = [0; 32];
    let output_lock = [0; 32];
    let holder = Wallet::new(&mut rng);
    let decoy = Wallet::new(&mut rng);
    let recipient = Wallet::new(&mut rng);
    let input_blinding = Scalar::from(27_u64);
    let decoy_blinding = Scalar::from(28_u64);
    let mut wallet_ledger = NoteLedger::new(key.clone(), 32);
    let input_note = wallet_ledger
        .build_note(
            &holder.address,
            40,
            key.commit_u64(40, &input_blinding),
            &input_blinding,
            &mut rng,
        )
        .unwrap();
    let input_id = NoteOutput::from_note(&input_note, asset_id, input_lock)
        .unwrap()
        .note_id;
    let input_opening = Opening {
        value: 40,
        blinding: input_blinding,
        serial: holder.serial(&input_note.ephemeral),
    };
    let decoy_note = wallet_ledger
        .build_note(
            &decoy.address,
            75,
            key.commit_u64(75, &decoy_blinding),
            &decoy_blinding,
            &mut rng,
        )
        .unwrap();
    let input_index = wallet_ledger.add(input_note);
    let decoy_index = wallet_ledger.add(decoy_note);
    let ring = vec![
        NoteOutput::from_note(&wallet_ledger.notes[input_index], asset_id, input_lock).unwrap(),
        NoteOutput::from_note(&wallet_ledger.notes[decoy_index], asset_id, input_lock).unwrap(),
    ];
    let recovery = defmi::notes::RecoverySlot::new(&recipient.address, &mut rng);
    let claim_blind = Scalar::from(43u64);
    let assigned = ReceivableSpend::build_recovery(
        &wallet_ledger,
        input_id,
        &ring,
        asset_id,
        input_lock,
        output_lock,
        &input_opening,
        &[(recipient.address, 25), (holder.address, 15)],
        &recovery,
        claim_blind,
        context,
        &mut rng,
    )
    .unwrap();
    assert_eq!(assigned.outputs[0].one_time, recovery.one_time);
    assert_eq!(assigned.outputs[0].ephemeral, recovery.ephemeral);
    assert_eq!(
        assigned.outputs[0].value_commitment,
        key.commit_u64(25, &claim_blind).compress().to_bytes()
    );
    let mut delivered = NoteLedger::new(key.clone(), 32);
    for n in &assigned.outputs {
        delivered.add(n.to_note().unwrap());
    }
    let recovered = delivered.scan(&recipient, &key);
    let change = delivered.scan(&holder, &key);
    assert_eq!((recovered.len(), recovered[0].1.value), (1, 25));
    assert_eq!((change.len(), change[0].1.value), (1, 15));
    let spend = ReceivableSpend::build(
        &wallet_ledger,
        input_id,
        &ring,
        asset_id,
        input_lock,
        output_lock,
        &input_opening,
        &[(recipient.address.clone(), 40)],
        context,
        &mut rng,
    )
    .unwrap();

    let mut state = State::default();
    state.assets.insert(
        id_key(&asset_id),
        AssetRecord {
            code: "REC".into(),
            kind: "security".into(),
            decimals: 0,
            terms_digest: [14; 32],
            active: true,
        },
    );
    for output in &ring {
        state
            .notes
            .insert(id_key(&output.note_id), note_record(output));
    }
    let initial_root = state.root();
    let before_spend = state.clone();
    let applied = spend.verify_and_apply(
        &mut state,
        input_id,
        asset_id,
        input_lock,
        output_lock,
        context,
        100,
        statement,
    );
    assert!(applied.is_ok());
    assert_eq!(state.note_serials.len(), 1);
    assert_eq!(state.notes.len(), ring.len() + 1);
    assert_ne!(state.root(), initial_root);
    state.validate().unwrap();

    let settled_root = state.root();
    assert!(spend
        .verify_and_apply(
            &mut state,
            input_id,
            asset_id,
            input_lock,
            output_lock,
            context,
            100,
            [15; 32],
        )
        .unwrap_err()
        .contains("serial was already used"));
    assert_eq!(state.root(), settled_root);

    let mut wrong_note = spend.clone();
    let encoded = BASE64.decode(&wrong_note.proof).unwrap();
    let mut proof = decode_spend_proof(&encoded).unwrap();
    proof.tag = curve25519_dalek::ristretto::RistrettoPoint::identity();
    wrong_note.proof = BASE64.encode(encode_spend_proof(&proof).unwrap());
    let mut wrong_generator_state = before_spend.clone();
    let root_before_bad_generator = wrong_generator_state.root();
    assert!(wrong_note
        .verify_and_apply(
            &mut wrong_generator_state,
            input_id,
            asset_id,
            input_lock,
            output_lock,
            context,
            100,
            [16; 32],
        )
        .unwrap_err()
        .contains("non-canonical amount generator"));
    assert_eq!(wrong_generator_state.root(), root_before_bad_generator);

    let wrong_target = spend;
    let mut unchanged = before_spend;
    let root_before_wrong_target = unchanged.root();
    assert!(wrong_target
        .verify_and_apply(
            &mut unchanged,
            ring[1].note_id,
            asset_id,
            input_lock,
            output_lock,
            context,
            100,
            statement,
        )
        .unwrap_err()
        .contains("every supported amount range"));
    assert_eq!(unchanged.root(), root_before_wrong_target);
}

/// A holder's wallet with `size` receivable notes of one asset, the first
/// of which the holder owns and can open, and a ledger that already
/// carries the same notes.
struct Receivables {
    wallet_ledger: NoteLedger,
    ring: Vec<NoteOutput>,
    opening: Opening,
    holder: Wallet,
    state: State,
}

const DIMENSION_ASSET: [u8; 32] = [21; 32];
const DIMENSION_CONTEXT: [u8; 32] = [22; 32];
const DIMENSION_STATEMENT: [u8; 32] = [23; 32];
const DIMENSION_VALUE: u64 = 100;
const UNLOCKED: [u8; 32] = [0; 32];

fn receivables(size: usize, rng: &mut ChaCha20Rng) -> Receivables {
    let key = Pedersen::new(b"qomm:defmi:v1");
    let holder = Wallet::new(rng);
    let mut wallet_ledger = NoteLedger::new(key.clone(), 32);
    let mut opening = None;
    for position in 0..size {
        let owner = if position == 0 {
            holder.address.clone()
        } else {
            Wallet::new(rng).address
        };
        let blinding = Scalar::from(700 + position as u64);
        let note = wallet_ledger
            .build_note(
                &owner,
                DIMENSION_VALUE,
                key.commit_u64(DIMENSION_VALUE, &blinding),
                &blinding,
                rng,
            )
            .unwrap();
        if position == 0 {
            opening = Some(Opening {
                value: DIMENSION_VALUE,
                blinding,
                serial: holder.serial(&note.ephemeral),
            });
        }
        wallet_ledger.add(note);
    }
    let ring = wallet_ledger
        .notes
        .iter()
        .map(|note| NoteOutput::from_note(note, DIMENSION_ASSET, UNLOCKED).unwrap())
        .collect::<Vec<_>>();
    let mut state = State::default();
    state.assets.insert(
        id_key(&DIMENSION_ASSET),
        AssetRecord {
            code: "REC".into(),
            kind: "security".into(),
            decimals: 0,
            terms_digest: [24; 32],
            active: true,
        },
    );
    for output in &ring {
        state
            .notes
            .insert(id_key(&output.note_id), note_record(output));
    }
    Receivables {
        wallet_ledger,
        ring,
        opening: opening.expect("a receivable ring has at least the holder's note"),
        holder,
        state,
    }
}

/// The ring that reached a live ledger with three notes was refused there
/// and nowhere earlier. For each ring size around that case, the builder
/// and the ledger must give the same answer for the same reason, and the
/// answer must be the one the membership proof alone does not give.
#[test]
fn builder_and_ledger_agree_on_which_ring_sizes_a_spend_may_name() {
    const REFUSAL: &str = "receivable spend ring or output dimensions are invalid";
    let mut rng = ChaCha20Rng::from_seed([92; 32]);
    let key = Pedersen::new(b"qomm:defmi:v1");
    for (size, canonical) in [(2, true), (3, false), (4, true), (5, false), (8, true)] {
        let mut fixture = receivables(size, &mut rng);
        let input = fixture.ring[0].note_id;
        let recipient = Wallet::new(&mut rng);
        let destinations = [
            (recipient.address.clone(), 40),
            (fixture.holder.address.clone(), 60),
        ];

        // The membership proof itself is indifferent to the rule: built
        // and packaged by hand, it exists for every one of these sizes.
        let indexes = (0..size).collect::<Vec<_>>();
        let eligibility = (0..size).map(|position| position == 0).collect::<Vec<_>>();
        let proven = fixture
            .wallet_ledger
            .build_spend_constrained(
                &indexes,
                0,
                &fixture.opening,
                &key.g,
                &Scalar::ZERO,
                &destinations,
                &eligibility,
                &DIMENSION_CONTEXT,
                &mut rng,
            )
            .unwrap();
        let by_hand = ReceivableSpend {
            ring: fixture.ring.iter().map(|note| note.note_id).collect(),
            outputs: proven
                .notes
                .iter()
                .map(|note| NoteOutput::from_note(note, DIMENSION_ASSET, UNLOCKED).unwrap())
                .collect(),
            proof: BASE64.encode(encode_spend_proof(&proven.proof).unwrap()),
        };
        let built = ReceivableSpend::from_spend(
            input,
            &fixture.ring,
            &proven,
            DIMENSION_ASSET,
            UNLOCKED,
            UNLOCKED,
            DIMENSION_CONTEXT,
            &mut rng,
        );
        let before = fixture.state.root();
        let applied = by_hand.verify_and_apply(
            &mut fixture.state,
            input,
            DIMENSION_ASSET,
            UNLOCKED,
            UNLOCKED,
            DIMENSION_CONTEXT,
            100,
            DIMENSION_STATEMENT,
        );
        if canonical {
            assert_eq!(built.as_ref(), Ok(&by_hand), "ring of {size}");
            assert_eq!(applied, Ok(()), "ring of {size}");
            assert_eq!(fixture.state.note_serials.len(), 1);
            assert_eq!(fixture.state.notes.len(), size + destinations.len());
            fixture.state.validate().unwrap();
        } else {
            assert_eq!(built.unwrap_err(), REFUSAL, "ring of {size}");
            assert_eq!(applied.unwrap_err(), REFUSAL, "ring of {size}");
            assert_eq!(fixture.state.root(), before, "ring of {size}");
            assert!(fixture.state.note_serials.is_empty());
        }

        // The wallet-facing entry point reaches the same exit.
        let from_wallet = ReceivableSpend::build(
            &fixture.wallet_ledger,
            input,
            &fixture.ring,
            DIMENSION_ASSET,
            UNLOCKED,
            UNLOCKED,
            &fixture.opening,
            &destinations,
            DIMENSION_CONTEXT,
            &mut rng,
        );
        assert_eq!(from_wallet.is_ok(), canonical, "ring of {size}");
        if !canonical {
            assert_eq!(from_wallet.unwrap_err(), REFUSAL, "ring of {size}");
        }
    }
}

/// A package the builder accepted stops being acceptable to the ledger
/// the moment its ring loses or repeats a note, before any ring note is
/// read and without touching the ledger.
#[test]
fn ledger_refuses_a_built_package_whose_ring_was_resized_afterwards() {
    let mut rng = ChaCha20Rng::from_seed([93; 32]);
    let fixture = receivables(4, &mut rng);
    let input = fixture.ring[0].note_id;
    let recipient = Wallet::new(&mut rng);
    let package = ReceivableSpend::build(
        &fixture.wallet_ledger,
        input,
        &fixture.ring,
        DIMENSION_ASSET,
        UNLOCKED,
        UNLOCKED,
        &fixture.opening,
        &[
            (recipient.address, 40),
            (fixture.holder.address.clone(), 60),
        ],
        DIMENSION_CONTEXT,
        &mut rng,
    )
    .unwrap();

    let mut shortened = package.clone();
    shortened.ring.pop();
    let mut repeated = package.clone();
    repeated.ring[3] = repeated.ring[1];
    let mut emptied = package.clone();
    emptied.outputs.clear();
    for tampered in [shortened, repeated, emptied] {
        let mut state = fixture.state.clone();
        let before = state.root();
        assert_eq!(
            tampered
                .verify_and_apply(
                    &mut state,
                    input,
                    DIMENSION_ASSET,
                    UNLOCKED,
                    UNLOCKED,
                    DIMENSION_CONTEXT,
                    100,
                    DIMENSION_STATEMENT,
                )
                .unwrap_err(),
            "receivable spend ring or output dimensions are invalid"
        );
        assert_eq!(state.root(), before);
    }

    let mut state = fixture.state.clone();
    package
        .verify_and_apply(
            &mut state,
            input,
            DIMENSION_ASSET,
            UNLOCKED,
            UNLOCKED,
            DIMENSION_CONTEXT,
            100,
            DIMENSION_STATEMENT,
        )
        .unwrap();
    state.validate().unwrap();
}

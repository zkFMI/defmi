//! Handing an auditor one slice of a wallet.
//!
//! The scoping is in the address rather than in the key, so what these tests
//! are about is what a scope's key reaches --- and, at least as much, what it
//! does not, because three of the limits are permanent.

use curve25519_dalek::scalar::Scalar;
use defmi::notes::NoteLedger;
use defmi::reconcile::{check, prove, Attestation};
use defmi::viewing::*;
use rand::rngs::OsRng;
use rand::Rng;
use zkfmi_zk::pedersen::{asset_tag, Pedersen};

const NOW: u64 = 1_780_000_000;
/// Bulletproofs wants a power of two, and 40 is not one --- a ledger built at
/// 40 bits proves nothing and fails at the first spend rather than at
/// construction, which is worth knowing before choosing a rail width.
const BITS: usize = 32;

fn asset_key() -> Pedersen {
    Pedersen::new(b"qomm:defmi:note:v1").with_value_generator(asset_tag(3))
}

fn fill(ledger: &mut NoteLedger, owner: &ScopedWallet, scopes: &[&str], per: usize) -> Vec<u64> {
    let mut rng = OsRng;
    let key = asset_key();
    let mut planted = vec![0u64; scopes.len()];
    for (i, scope) in scopes.iter().enumerate() {
        for _ in 0..per {
            let value = rng.gen_range(1..500);
            let blinding = Scalar::random(&mut rng);
            let note = ledger
                .build_note(
                    &owner.address(scope),
                    value,
                    key.commit_u64(value, &blinding),
                    &blinding,
                    &mut rng,
                )
                .expect("valid fixture note encryption");
            ledger.add(note);
            planted[i] += value;
        }
    }
    planted
}

#[test]
fn a_scope_sees_its_own_notes_and_no_others() {
    let mut rng = OsRng;
    let mut ledger = NoteLedger::new(Pedersen::new(b"qomm:defmi:note:v1"), BITS);
    let owner = ScopedWallet::new(&mut rng);
    let scopes = ["2026Q2:JPY", "2026Q3:JPY", "2026Q3:USD"];
    let planted = fill(&mut ledger, &owner, &scopes, 5);
    let stranger = ScopedWallet::new(&mut rng);
    fill(&mut ledger, &stranger, &["theirs"], 4);

    let grant = owner.grant("2026Q3:JPY", "an auditor", NOW, 90);
    let seen = scan_scope(&ledger, &grant, &asset_key());
    assert_eq!(seen.len(), 5);
    assert_eq!(total_seen(&seen), planted[1]);
}

#[test]
fn gross_receipts_reject_u64_overflow() {
    let found = [(0, u64::MAX, Scalar::ZERO), (1, 1, Scalar::ZERO)];
    assert_eq!(try_total_seen(&found), Err("total received exceeds u64"));
}

#[test]
fn scope_commitments_reject_u64_overflow() {
    let mut rng = OsRng;
    let key = asset_key();
    let mut ledger = NoteLedger::new(Pedersen::new(b"qomm:defmi:note:v1"), 64);
    let owner = ScopedWallet::new(&mut rng);
    for value in [u64::MAX, 1] {
        let blinding = Scalar::random(&mut rng);
        let note = ledger
            .build_note(
                &owner.address("s"),
                value,
                key.commit_u64(value, &blinding),
                &blinding,
                &mut rng,
            )
            .expect("valid note encryption");
        ledger.add(note);
    }
    let grant = owner.grant("s", "an auditor", NOW, 90);
    assert!(matches!(
        try_scope_commitments(&ledger, &grant, &key),
        Err("total received exceeds u64")
    ));
}

#[test]
fn a_scope_key_says_nothing_about_a_sibling_or_the_seed() {
    let first = derive(b"a-seed", b"view", "2026Q3:JPY");
    let second = derive(b"a-seed", b"view", "2026Q4:JPY");
    let spend = derive(b"a-seed", b"spend", "2026Q3:JPY");
    assert_ne!(first, second);
    assert_ne!(first, spend);
    assert_ne!(derive(b"another-seed", b"view", "2026Q3:JPY"), first);
}

#[test]
fn a_view_key_recovers_no_serial_so_it_cannot_spend() {
    // Not withheld by policy: the tuple that comes back has nowhere to put one,
    // and the scalar a serial needs is not in a ViewKey at all.
    let mut rng = OsRng;
    let mut ledger = NoteLedger::new(Pedersen::new(b"qomm:defmi:note:v1"), BITS);
    let owner = ScopedWallet::new(&mut rng);
    fill(&mut ledger, &owner, &["s"], 3);
    let grant = owner.grant("s", "an auditor", NOW, 90);
    let seen = scan_scope(&ledger, &grant, &asset_key());
    assert_eq!(seen.len(), 3);
    // the owner's own scan does get serials --- that is the difference
    let spender = owner.wallet("s");
    for (_, opening) in ledger.scan(&spender, &asset_key()) {
        assert_ne!(opening.serial, Scalar::ZERO);
    }
}

#[test]
fn the_wallet_can_still_spend_what_it_let_an_auditor_read() {
    let mut rng = OsRng;
    let mut ledger = NoteLedger::new(Pedersen::new(b"qomm:defmi:note:v1"), BITS);
    let owner = ScopedWallet::new(&mut rng);
    fill(&mut ledger, &owner, &["s"], 4);
    let _grant = owner.grant("s", "an auditor", NOW, 90);
    let spender = owner.wallet("s");
    let found = ledger.scan(&spender, &asset_key());
    assert_eq!(
        found.len(),
        4,
        "a grant is a copy of a reading ability, not a transfer"
    );
}

#[test]
fn a_grant_is_signed_current_and_about_the_address_it_names() {
    let mut rng = OsRng;
    let owner = ScopedWallet::new(&mut rng);
    let grant = owner.grant("s", "an auditor", NOW, 90);
    assert_eq!(
        check_grant(&grant, &owner.public_identity(), NOW + 10),
        Ok(())
    );
    assert!(check_grant(&grant, &owner.public_identity(), NOW - 10).is_err());
    assert!(
        check_grant(&grant, &owner.public_identity(), NOW + 91 * 86_400)
            .unwrap_err()
            .contains("expired")
    );
    let other = ScopedWallet::new(&mut rng);
    assert!(check_grant(&grant, &other.public_identity(), NOW + 10).is_err());
}

#[test]
fn an_unsigned_grant_is_a_key_somebody_wrote_down() {
    let mut rng = OsRng;
    let owner = ScopedWallet::new(&mut rng);
    let mut grant = owner.grant("s", "an auditor", NOW, 90);
    grant.signature = None;
    assert!(check_grant(&grant, &owner.public_identity(), NOW + 10)
        .unwrap_err()
        .contains("wrote down"));
}

#[test]
fn a_grant_is_signed_twice_and_neither_half_alone_is_enough() {
    // Ed25519 and ML-DSA-65 over one body, and the verifier insists on both.
    // A signature that passed on the Ed25519 half alone is the one a quantum
    // adversary can forge; one that passed on the ML-DSA-65 half alone leans
    // the whole attribution on a standard younger than the mandate it covers.
    let mut rng = OsRng;
    let owner = ScopedWallet::new(&mut rng);
    let identity = owner.public_identity();
    let mut grant = owner.grant("s", "an auditor", NOW, 90);
    let honest = grant.signature.clone().expect("a grant is signed");
    assert_eq!(honest.classical.len(), 64);
    assert_eq!(honest.pq.len(), SIGNATURE_BYTES - 64);

    // the Ed25519 half only
    grant.signature = Some(HybridSignature {
        classical: honest.classical.clone(),
        pq: Vec::new(),
    });
    assert!(check_grant(&grant, &identity, NOW + 10)
        .unwrap_err()
        .contains("both halves"));
    // the ML-DSA-65 half only
    grant.signature = Some(HybridSignature {
        classical: Vec::new(),
        pq: honest.pq.clone(),
    });
    assert!(check_grant(&grant, &identity, NOW + 10).is_err());
    // the two halves swapped
    grant.signature = Some(HybridSignature {
        classical: honest.pq.clone(),
        pq: honest.classical.clone(),
    });
    assert!(check_grant(&grant, &identity, NOW + 10).is_err());
    // and put back, it verifies again --- the body was never the problem
    grant.signature = Some(honest);
    assert_eq!(check_grant(&grant, &identity, NOW + 10), Ok(()));
}

#[test]
fn a_grant_with_one_honest_half_is_refused() {
    // The stronger case: both halves well formed, both over the right body,
    // and one of them by somebody else. A length check does not catch this;
    // only verifying each half against its own key does.
    let mut rng = OsRng;
    let owner = ScopedWallet::new(&mut rng);
    let other = ScopedWallet::new(&mut rng);
    let identity = owner.public_identity();
    let mut grant = owner.grant("s", "an auditor", NOW, 90);
    let honest = grant.signature.clone().expect("a grant is signed");
    let forged = other.sign_grant(&grant);

    grant.signature = Some(HybridSignature {
        classical: honest.classical.clone(),
        pq: forged.pq.clone(),
    });
    assert!(
        check_grant(&grant, &identity, NOW + 10).is_err(),
        "an honest Ed25519 half does not carry a foreign ML-DSA-65 half"
    );
    grant.signature = Some(HybridSignature {
        classical: forged.classical.clone(),
        pq: honest.pq.clone(),
    });
    assert!(
        check_grant(&grant, &identity, NOW + 10).is_err(),
        "nor the other way round"
    );
    grant.signature = Some(forged);
    assert!(
        check_grant(&grant, &identity, NOW + 10).is_err(),
        "and the forger's own pair is not the owner's"
    );
}

#[test]
fn the_identity_is_two_keys_and_the_signature_is_two_signatures() {
    // The wire facts, pinned: an identity is 32 + 1,952 bytes and a signature
    // 64 + 3,309. A grant is small and its signature is not, and anything that
    // stores one should know that before it does.
    let mut rng = OsRng;
    let owner = ScopedWallet::new(&mut rng);
    let identity = owner.public_identity();
    assert_eq!(IDENTITY_BYTES, 32 + 1_952);
    assert_eq!(identity.pq.len(), IDENTITY_BYTES - 32);
    assert_eq!(identity.encoded().len(), IDENTITY_BYTES);
    assert_eq!(
        &identity.encoded()[..32],
        &identity.classical.as_bytes()[..]
    );
    let grant = owner.grant("s", "an auditor", NOW, 90);
    let signature = grant.signature.as_ref().expect("a grant is signed");
    assert_eq!(SIGNATURE_BYTES, 64 + 3_309);
    assert_eq!(
        signature.encode().expect("well formed").len(),
        SIGNATURE_BYTES
    );
}

#[test]
fn a_wallet_rebuilt_from_its_seeds_has_the_same_hybrid_identity() {
    // The ML-DSA-65 half is derived from the Ed25519 seed under its own label,
    // so a wallet stored before v3 comes back with both keys and there is no
    // second secret to keep --- and no second secret to lose.
    let mut rng = OsRng;
    let identity = ed25519_dalek::SigningKey::generate(&mut rng);
    let a = ScopedWallet::from_seeds([1u8; 32], [2u8; 32], identity.clone());
    let b = ScopedWallet::from_seeds([1u8; 32], [2u8; 32], identity.clone());
    assert_eq!(a.public_identity(), b.public_identity());
    assert_eq!(a.public_identity().classical, identity.verifying_key());
    let grant = a.grant("s", "an auditor", NOW, 90);
    assert_eq!(check_grant(&grant, &b.public_identity(), NOW + 10), Ok(()));

    // a different Ed25519 seed is a different ML-DSA-65 key as well
    let c = ScopedWallet::from_seeds(
        [1u8; 32],
        [2u8; 32],
        ed25519_dalek::SigningKey::generate(&mut rng),
    );
    assert_ne!(c.public_identity().pq, a.public_identity().pq);
    assert!(check_grant(&grant, &c.public_identity(), NOW + 10).is_err());
}

#[test]
fn revocation_is_the_next_scope_and_not_a_message() {
    // The limit most likely to be assumed away: what stops an auditor seeing
    // next quarter is that next quarter has its own address, not a withdrawal.
    let mut rng = OsRng;
    let mut ledger = NoteLedger::new(Pedersen::new(b"qomm:defmi:note:v1"), BITS);
    let owner = ScopedWallet::new(&mut rng);
    fill(&mut ledger, &owner, &["s"], 2);
    let grant = owner.grant("s", "an auditor", NOW, 1);
    assert!(check_grant(&grant, &owner.public_identity(), NOW + 2 * 86_400).is_err());

    let key = asset_key();
    let b1 = Scalar::random(&mut rng);
    let note = ledger
        .build_note(
            &owner.address("s"),
            4242,
            key.commit_u64(4242, &b1),
            &b1,
            &mut rng,
        )
        .expect("valid fixture note encryption");
    ledger.add(note);
    let seen = scan_scope(&ledger, &grant, &key);
    assert!(
        seen.iter().any(|(_, v, _)| *v == 4242),
        "an expired grant still reads its address"
    );

    let b2 = Scalar::random(&mut rng);
    let later = ledger
        .build_note(
            &owner.address("s+1"),
            777,
            key.commit_u64(777, &b2),
            &b2,
            &mut rng,
        )
        .expect("valid fixture note encryption");
    ledger.add(later);
    let seen = scan_scope(&ledger, &grant, &key);
    assert!(
        !seen.iter().any(|(_, v, _)| *v == 777),
        "and reads nothing sent to the next one"
    );
}

#[test]
fn a_scope_reconciles_against_a_figure_without_opening_a_note() {
    // The join between the two modules: a scope is a set of positions, and
    // reconciliation turns a set of positions into agreement with a number.
    let mut rng = OsRng;
    let mut ledger = NoteLedger::new(Pedersen::new(b"qomm:defmi:note:v1"), BITS);
    let owner = ScopedWallet::new(&mut rng);
    fill(&mut ledger, &owner, &["2026Q3"], 8);
    let grant = owner.grant("2026Q3", "an auditor", NOW, 90);
    let key = asset_key();
    let (commitments, blindings, total) = scope_commitments(&ledger, &grant, &key);
    assert_eq!(commitments.len(), 8);

    let attestation = Attestation {
        register: "the auditor's own record".into(),
        account: "2026Q3".into(),
        asset: "an instrument".into(),
        total,
        as_of: "2026-09-30".into(),
        signature: None,
    };
    let r = prove(&key, &commitments, &blindings, &attestation, &mut rng).unwrap();
    assert_eq!(check(&key, &commitments, &r, None), Ok(()));

    let mut wrong = attestation.clone();
    wrong.total = total + 1;
    let r = prove(&key, &commitments, &blindings, &wrong, &mut rng).unwrap();
    assert!(check(&key, &commitments, &r, None).is_err());
}

// --- outflows, and the boundary that makes them a different disclosure ----

fn spend_one(
    ledger: &mut NoteLedger,
    owner: &ScopedWallet,
    scope: &str,
    registry: &defmi::assets::AssetRegistry,
    rng: &mut OsRng,
) -> Scalar {
    use defmi::notes::{ring_for, Wallet};
    let key = asset_key();
    let wallet = owner.wallet(scope);
    let (index, opening) = ledger
        .scan(&wallet, &key)
        .into_iter()
        .next()
        .expect("something to spend");
    let serial = opening.serial;
    let (tag, gamma) = registry.blind(3, false, rng).expect("tag");
    let ring = ring_for(ledger.notes.len(), index, 2, 7).expect("ring");
    let payee = Wallet::new(rng);
    let spend = ledger
        .build_spend(
            &ring,
            index,
            &opening,
            &tag.point,
            &gamma,
            // two outputs, because the ledger's range gens are sized for a payee
            // and a change note and that is the shape a spend has
            &[(payee.address, opening.value), (owner.address(scope), 0)],
            b"ctx",
            rng,
        )
        .expect("spend");
    ledger
        .check_spend(&ring, &spend.proof, b"ctx", rng)
        .expect("it verifies");
    ledger
        .apply_spend(&spend.proof, spend.notes)
        .expect("applied");
    serial
}

#[test]
fn a_wallet_can_say_what_it_spent_and_sign_it() {
    let mut rng = OsRng;
    let mut ledger = NoteLedger::new(Pedersen::new(b"qomm:defmi:note:v1"), BITS);
    let owner = ScopedWallet::new(&mut rng);
    fill(&mut ledger, &owner, &["s"], 4);
    let registry = defmi::assets::AssetRegistry::new(Pedersen::new(b"qomm:defmi:note:v1"), 16);
    let spent = spend_one(&mut ledger, &owner, "s", &registry, &mut rng);

    let disclosure = owner.disclose_spends(&ledger, "s", "an auditor", &asset_key(), NOW);
    assert!(disclosure.serials.contains(&spent));
    assert_eq!(
        check_spend_disclosure(&disclosure, &owner.public_identity(), &ledger),
        Ok(disclosure.serials.len())
    );
}

#[test]
fn an_unsigned_or_misattributed_disclosure_is_refused() {
    let mut rng = OsRng;
    let mut ledger = NoteLedger::new(Pedersen::new(b"qomm:defmi:note:v1"), BITS);
    let owner = ScopedWallet::new(&mut rng);
    fill(&mut ledger, &owner, &["s"], 2);
    let mut disclosure = owner.disclose_spends(&ledger, "s", "an auditor", &asset_key(), NOW);
    let other = ScopedWallet::new(&mut rng);
    assert!(check_spend_disclosure(&disclosure, &other.public_identity(), &ledger).is_err());
    disclosure.signature = None;
    assert!(check_spend_disclosure(&disclosure, &owner.public_identity(), &ledger).is_err());
}

#[test]
fn a_disclosure_with_one_half_or_one_honest_half_is_refused() {
    // The same five shapes a grant refuses, because a disclosure is the same
    // signature over a different body: a half missing, the halves swapped, and
    // one honest half beside a foreign one.
    let mut rng = OsRng;
    let mut ledger = NoteLedger::new(Pedersen::new(b"qomm:defmi:note:v1"), BITS);
    let owner = ScopedWallet::new(&mut rng);
    let other = ScopedWallet::new(&mut rng);
    fill(&mut ledger, &owner, &["s"], 2);
    let identity = owner.public_identity();
    let mut disclosure = owner.disclose_spends(&ledger, "s", "an auditor", &asset_key(), NOW);
    let honest = disclosure
        .signature
        .clone()
        .expect("a disclosure is signed");
    let forged = other.sign_disclosure(&disclosure);
    for signature in [
        HybridSignature {
            classical: honest.classical.clone(),
            pq: Vec::new(),
        },
        HybridSignature {
            classical: Vec::new(),
            pq: honest.pq.clone(),
        },
        HybridSignature {
            classical: honest.pq.clone(),
            pq: honest.classical.clone(),
        },
        HybridSignature {
            classical: honest.classical.clone(),
            pq: forged.pq.clone(),
        },
        HybridSignature {
            classical: forged.classical.clone(),
            pq: honest.pq.clone(),
        },
    ] {
        disclosure.signature = Some(signature);
        assert!(check_spend_disclosure(&disclosure, &identity, &ledger).is_err());
    }
    disclosure.signature = Some(honest);
    assert_eq!(
        check_spend_disclosure(&disclosure, &identity, &ledger),
        Ok(0)
    );
}

#[test]
fn a_disclosure_naming_a_spend_the_ledger_never_saw_is_refused() {
    let mut rng = OsRng;
    let mut ledger = NoteLedger::new(Pedersen::new(b"qomm:defmi:note:v1"), BITS);
    let owner = ScopedWallet::new(&mut rng);
    fill(&mut ledger, &owner, &["s"], 2);
    let mut disclosure = owner.disclose_spends(&ledger, "s", "an auditor", &asset_key(), NOW);
    disclosure.serials.push(Scalar::random(&mut rng));
    disclosure.signature = Some(owner.sign_disclosure(&disclosure));
    assert!(check_spend_disclosure(&disclosure, &owner.public_identity(), &ledger).is_err());
}

#[test]
fn giving_one_party_both_disclosures_gives_it_the_wallet() {
    // Not a warning in a comment: spending needs the serial and the note's
    // blinding, and a view key recovers the blinding. So the two disclosures
    // are for different parties, and this is the check that says when they
    // are not.
    let mut rng = OsRng;
    let mut ledger = NoteLedger::new(Pedersen::new(b"qomm:defmi:note:v1"), BITS);
    let owner = ScopedWallet::new(&mut rng);
    fill(&mut ledger, &owner, &["s"], 2);
    let grant = owner.grant("s", "an auditor", NOW, 90);
    let outflows = owner.disclose_spends(&ledger, "s", "an auditor", &asset_key(), NOW);
    assert!(conflicts_with(&grant, &outflows));

    let elsewhere = owner.disclose_spends(&ledger, "t", "an auditor", &asset_key(), NOW);
    assert!(!conflicts_with(&grant, &elsewhere));
}

#[test]
fn what_a_disclosure_cannot_do_is_be_complete() {
    // A wallet can leave a spend out and nothing here catches it, which is the
    // same shape as a clearing house omitting a trade. Written down where the
    // mechanism is rather than left to be discovered.
    let mut rng = OsRng;
    let mut ledger = NoteLedger::new(Pedersen::new(b"qomm:defmi:note:v1"), BITS);
    let owner = ScopedWallet::new(&mut rng);
    fill(&mut ledger, &owner, &["s"], 4);
    let registry = defmi::assets::AssetRegistry::new(Pedersen::new(b"qomm:defmi:note:v1"), 16);
    spend_one(&mut ledger, &owner, "s", &registry, &mut rng);

    let mut disclosure = owner.disclose_spends(&ledger, "s", "an auditor", &asset_key(), NOW);
    disclosure.serials.clear();
    disclosure.signature = Some(owner.sign_disclosure(&disclosure));
    assert_eq!(
        check_spend_disclosure(&disclosure, &owner.public_identity(), &ledger),
        Ok(0),
        "an empty list checks out, and that is the limit"
    );
}

// --- rolling, which is what revocation actually is -------------------------

#[test]
fn a_scope_that_rolls_gives_a_different_address_each_period() {
    let mut rng = OsRng;
    let owner = ScopedWallet::new(&mut rng);
    let rolling = Rolling::quarterly("mandate", NOW);
    let first = owner.publish(&rolling, NOW);
    let later = owner.publish(&rolling, NOW + 91 * 86_400);
    assert_ne!(first.scope, later.scope);
    assert_ne!(first.address.view.compress(), later.address.view.compress());
    assert_eq!(first.valid_until, NOW + 90 * 86_400);
}

#[test]
fn a_grant_ends_when_its_period_does() {
    // Lining the two up is deliberate: a grant outliving its period is current
    // for a scope nothing is paid into, which looks like access and is not.
    let mut rng = OsRng;
    let owner = ScopedWallet::new(&mut rng);
    let rolling = Rolling::quarterly("mandate", NOW);
    let grant = owner.grant_current(&rolling, "an auditor", NOW);
    assert_eq!(grant.scope, rolling.scope(NOW));
    assert_eq!(
        check_grant(&grant, &owner.public_identity(), NOW + 86_400),
        Ok(())
    );
    assert!(check_grant(
        &grant,
        &owner.public_identity(),
        rolling.ends_at(NOW) + 86_400
    )
    .is_err());
}

#[test]
fn a_grant_can_be_well_formed_and_no_longer_the_scope_money_goes_into() {
    // Two different questions, two different failures. One is a bad grant; the
    // other is a wallet that has not rolled, and they call for different things.
    let mut rng = OsRng;
    let owner = ScopedWallet::new(&mut rng);
    let rolling = Rolling::quarterly("mandate", NOW);
    let grant = owner.grant("mandate:0", "an auditor", NOW, 3650);
    assert_eq!(
        check_grant(&grant, &owner.public_identity(), NOW + 200 * 86_400),
        Ok(()),
        "well formed and current by its own dates"
    );
    assert!(
        !is_current_scope(&grant, &rolling, NOW + 200 * 86_400),
        "and for a scope nothing is being paid into"
    );
    assert!(is_current_scope(&grant, &rolling, NOW + 10));
}

#[test]
fn a_payer_using_a_stale_address_puts_the_note_in_a_stale_scope() {
    // Nothing in the protocol stops them, so a payee that cares checks --- and
    // this is the check.
    let mut rng = OsRng;
    let mut ledger = NoteLedger::new(Pedersen::new(b"qomm:defmi:note:v1"), BITS);
    let owner = ScopedWallet::new(&mut rng);
    let rolling = Rolling::quarterly("mandate", NOW);
    let key = asset_key();

    // one payment into the first period, one into the second
    for (scope, value) in [
        (rolling.scope(NOW), 100u64),
        (rolling.scope(NOW + 91 * 86_400), 200),
    ] {
        let blinding = Scalar::random(&mut rng);
        let note = ledger
            .build_note(
                &owner.address(&scope),
                value,
                key.commit_u64(value, &blinding),
                &blinding,
                &mut rng,
            )
            .expect("valid fixture note encryption");
        ledger.add(note);
    }
    let late = arrived_off_schedule(&ledger, &owner, &rolling, NOW + 91 * 86_400, &key);
    assert_eq!(late.len(), 1);
    assert_eq!(late[0].0, 100);
    assert_eq!(late[0].1, rolling.scope(NOW));
}

#[test]
fn rolling_does_not_make_an_old_key_stop_working() {
    // Nothing can, and saying so where the schedule is defined is the point of
    // having the schedule at all.
    let mut rng = OsRng;
    let mut ledger = NoteLedger::new(Pedersen::new(b"qomm:defmi:note:v1"), BITS);
    let owner = ScopedWallet::new(&mut rng);
    let rolling = Rolling::quarterly("mandate", NOW);
    let grant = owner.grant_current(&rolling, "an auditor", NOW);
    let key = asset_key();

    // somebody pays into the old address long after the roll
    let blinding = Scalar::random(&mut rng);
    let note = ledger
        .build_note(
            &owner.address(&grant.scope),
            42,
            key.commit_u64(42, &blinding),
            &blinding,
            &mut rng,
        )
        .expect("valid fixture note encryption");
    ledger.add(note);
    let seen = scan_scope(&ledger, &grant, &key);
    assert!(
        seen.iter().any(|(_, v, _)| *v == 42),
        "the expired grant still reads its own address, and always will"
    );
}

#[test]
fn a_rolling_grant_expires_exactly_when_its_period_does() {
    // It used to convert the remaining time to whole days, rounding *up*, and
    // multiply back --- so a grant meant to end with its period outlived it by
    // up to 86,399 seconds. That is the state the module calls "current for a
    // scope nothing is being paid into, which looks like access and is not".
    let mut rng = OsRng;
    let owner = ScopedWallet::new(&mut rng);
    let rolling = Rolling::quarterly("mandate", NOW);
    for offset in [1u64, 60, 3_601, 86_399, rolling.period() - 1] {
        let now = NOW + offset;
        let grant = owner.grant_current(&rolling, "an auditor", now);
        assert_eq!(
            grant.expires_at,
            rolling.ends_at(now),
            "a grant issued at +{offset}s outlives its period"
        );
        // and it is refused one second past the period, not a day past it
        assert!(check_grant(&grant, &owner.public_identity(), rolling.ends_at(now) + 1).is_err());
    }
}

/// A schedule that never rolls is not a schedule.
///
/// `period` used to be a public field, so `Rolling { period: 0, .. }` was
/// constructible and `period_of` divided by it. The interesting part is not the
/// panic --- it is that zero has no honest answer: every instant would fall in
/// one scope, which is the permanent scope this module exists to replace. So
/// the constructor refuses it and the field is private.
#[test]
fn a_schedule_with_no_period_cannot_be_built() {
    assert!(Rolling::new("mandate", 0, NOW).is_err());
    let rolling = Rolling::new("mandate", 86_400, NOW).expect("a day is a period");
    assert_eq!(rolling.period(), 86_400);
    assert_eq!(rolling.period_of(NOW + 86_400 * 3), 3);
}

/// A period whose end does not fit the clock ends at the end of the clock.
///
/// `ends_at` multiplied and added without checking. A grant that wrapped would
/// report an expiry in the past and be refused the moment it was issued.
#[test]
fn a_period_past_the_end_of_the_clock_saturates_rather_than_wrapping() {
    let rolling = Rolling::new("mandate", u64::MAX / 2, 0).unwrap();
    assert_eq!(rolling.ends_at(u64::MAX), u64::MAX);
    let far = Rolling::new("mandate", 86_400, u64::MAX - 10).unwrap();
    assert_eq!(far.ends_at(u64::MAX), u64::MAX);
}

#[test]
fn audit_package_proves_complete_inflow_outflow_partition_without_revealing_spend_key() {
    use defmi::viewing::{verify_audit_package, AuditAnchor, NullifierLinkProof};

    let mut rng = OsRng;
    let key = asset_key();
    let mut ledger = NoteLedger::new(Pedersen::new(b"qomm:defmi:note:v1"), BITS);
    let owner = ScopedWallet::new(&mut rng);
    let receiver = ScopedWallet::new(&mut rng);
    // Seed pool with decoys and two real notes in scope "q1-jgb"
    fill(&mut ledger, &receiver, &["other"], 4);
    let mut add_note = |val: u64| {
        let b = Scalar::random(&mut rng);
        let note = ledger
            .build_note(
                &owner.address("q1-jgb"),
                val,
                key.commit_u64(val, &b),
                &b,
                &mut rng,
            )
            .unwrap();
        ledger.add(note)
    };
    let idx1 = add_note(1_000);
    let _idx2 = add_note(2_500);
    // Spend the first note (1,000) to receiver
    let wallet = owner.wallet("q1-jgb");
    let (_, opening1) = ledger
        .scan(&wallet, &key)
        .into_iter()
        .find(|(i, _)| *i == idx1)
        .unwrap();
    let ring = defmi::notes::ring_for(ledger.notes.len(), idx1, 4, 77).unwrap();
    let spend = ledger
        .build_spend(
            &ring,
            idx1,
            &opening1,
            &key.g,
            &Scalar::ZERO,
            &[(receiver.address("recv"), 1_000)],
            b"audit-spend-ctx",
            &mut rng,
        )
        .unwrap();
    ledger.apply_spend(&spend.proof, spend.notes).unwrap();

    let grant = owner.grant("q1-jgb", "regulator-a", NOW, 90);
    let anchor = AuditAnchor {
        deployment_id: "dep-1".into(),
        chain_id: "chain-1".into(),
        block_height: 42,
        state_root: ledger.snapshot(),
    };
    let package = owner
        .build_audit_package(
            &ledger,
            anchor.clone(),
            "q1-jgb",
            "regulator-a",
            &key,
            NOW + 5,
            &mut rng,
        )
        .unwrap();

    let summary = verify_audit_package(
        &package,
        &grant,
        &owner.public_identity(),
        &ledger,
        &anchor,
        &key,
        NOW + 10,
    )
    .unwrap();
    assert_eq!(summary.gross_received, 3_500);
    assert_eq!(summary.total_spent, 1_000);
    assert_eq!(summary.closing_unspent_balance, 2_500);
    assert_eq!(summary.note_count, 2);
    assert_eq!(summary.spent_count, 1);
    assert_eq!(summary.unspent_count, 1);

    // Negative 1 (A02 completeness): omitting the spent note fails even if re-signed
    let mut omitted = package.clone();
    omitted.entries.retain(|e| !e.spent);
    omitted.total_spent = 0;
    omitted.gross_received = 2_500;
    omitted.signature = Some(owner.sign_audit_package(&omitted));
    assert!(verify_audit_package(
        &omitted,
        &grant,
        &owner.public_identity(),
        &ledger,
        &anchor,
        &key,
        NOW + 10,
    )
    .is_err());

    // Negative 2 (A02 soundness): flipping a spent note's status or substituting a fake nullifier fails
    let mut flipped = package.clone();
    flipped.entries[0].spent = false;
    flipped.total_spent = 0;
    flipped.closing_unspent_balance = 3_500;
    flipped.signature = Some(owner.sign_audit_package(&flipped));
    assert!(verify_audit_package(
        &flipped,
        &grant,
        &owner.public_identity(),
        &ledger,
        &anchor,
        &key,
        NOW + 10,
    )
    .is_err());

    let mut forged = package.clone();
    let fake_serial = Scalar::random(&mut rng);
    forged.entries[0].link_proof = NullifierLinkProof {
        nullifier: defmi::notes::note_nullifier(&fake_serial),
        challenge: forged.entries[0].link_proof.challenge,
        response: forged.entries[0].link_proof.response,
    };
    forged.entries[0].spent = false;
    forged.signature = Some(owner.sign_audit_package(&forged));
    assert!(verify_audit_package(
        &forged,
        &grant,
        &owner.public_identity(),
        &ledger,
        &anchor,
        &key,
        NOW + 10,
    )
    .is_err());

    // Negative 3 (A06 anchor binding): wrong block height or state root fails
    let mut wrong_anchor = anchor.clone();
    wrong_anchor.block_height = 43;
    assert!(verify_audit_package(
        &package,
        &grant,
        &owner.public_identity(),
        &ledger,
        &wrong_anchor,
        &key,
        NOW + 10,
    )
    .is_err());
}

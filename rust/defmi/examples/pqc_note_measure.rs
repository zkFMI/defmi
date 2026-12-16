//! Size and time of the note proofs: one issuance, then transfers of the given shapes.
//!
//!   cargo run --release -p defmi --features pqc-notes-research --example pqc_note_measure \
//!       -- [--deployment <identifier>] <inputs>x<outputs>@<window notes>...
//!
//! Prints one JSON object per line. Times are wall-clock on whatever else the machine is
//! doing; they are indicative, not a benchmark.
//!
//! The deployment's identifier is hashed in front of every secret, and public bytes that
//! share a hash block with secret ones cost fewer gates than secret bytes do. The size of
//! a proof therefore moves by a fraction of a percent with the length of the identifier:
//! give the identifier of the deployment whose proofs are to be reproduced.

use std::time::Instant;

use defmi::pqc_notes::proof::{self, Basis, IssuanceTerms, SpentNote, Window};
use defmi::pqc_notes::{
    delivery_context, Digest512, NoteOpening, Operation, SpendingKey, TransitionStatement, VERSION,
};
use rand_core::{OsRng, RngCore};
use zkfmi_crypto::{
    hybrid::kem::HybridKemKey,
    mode::{DeploymentCryptoPolicy, PqcMode},
    suite::Version,
    traits::KemDecapsulator,
};

const ASSET: [u8; 32] = [0x11; 32];

fn random_digest() -> Digest512 {
    let mut bytes = [0u8; 64];
    OsRng.fill_bytes(&mut bytes);
    Digest512::from_bytes(bytes)
}

fn measure(
    label: &str,
    window_notes: usize,
    statement: &TransitionStatement,
    basis: Basis<'_>,
    inputs: &[SpentNote<'_>],
    outputs: &[&NoteOpening],
) {
    let size = proof::shape(statement, basis).expect("shape");
    let started = Instant::now();
    let bytes = proof::prove(statement, basis, inputs, outputs).expect("proof");
    let prove_ms = started.elapsed().as_millis();
    let started = Instant::now();
    proof::verify(statement, basis, &bytes).expect("the proof verifies");
    let verify_ms = started.elapsed().as_millis();
    assert_eq!(
        bytes.len(),
        proof::proof_len(statement, basis).expect("length")
    );
    println!(
        "{{\"operation\":\"{label}\",\"inputs\":{},\"outputs\":{},\"window\":{window_notes},\
         \"secrets\":{},\"ands\":{},\"committed\":{},\"proof_bytes\":{},\"prove_ms\":{prove_ms},\
         \"verify_ms\":{verify_ms},\"threads\":{}}}",
        inputs.len(),
        outputs.len(),
        size.secrets,
        size.ands,
        size.committed(),
        bytes.len(),
        std::thread::available_parallelism().map_or(1, |n| n.get()),
    );
}

fn main() {
    let mut shapes: Vec<String> = std::env::args().skip(1).collect();
    let deployment_id = if shapes.first().is_some_and(|flag| flag == "--deployment") {
        assert!(shapes.len() >= 2, "--deployment <identifier>");
        shapes.drain(..2).nth(1).unwrap()
    } else {
        "pqc-notes-measure".into()
    };
    println!("{{\"deployment\":{deployment_id:?}}}");
    let policy = DeploymentCryptoPolicy {
        version: Version::V1,
        deployment_id,
        mode: PqcMode::On,
    };
    let delivery = HybridKemKey::generate().expect("delivery key");
    let key = SpendingKey::generate(&mut OsRng).expect("spending key");
    let owner = key.commitment(&policy).expect("owner");
    let note = |value| {
        let mut opening = NoteOpening::generate(ASSET, value, owner, &mut OsRng).expect("opening");
        opening
            .bind_delivery_key(&policy, &delivery.public_key())
            .expect("bind delivery key");
        opening
    };
    let operation_id = random_digest();
    let seal = |outputs: &[&NoteOpening]| {
        outputs
            .iter()
            .enumerate()
            .map(|(index, opening)| {
                let context = delivery_context(&policy, &operation_id, index as u32).unwrap();
                opening
                    .seal(&policy, &delivery.public_key(), &context)
                    .expect("sealed output")
            })
            .collect::<Vec<_>>()
    };
    let statement =
        |membership_root, operation, nullifiers, outputs: &[&NoteOpening]| TransitionStatement {
            version: VERSION,
            policy: policy.clone(),
            canonical_parent: [1; 32],
            membership_root,
            operation_id,
            operation,
            nullifiers,
            outputs: seal(outputs),
            reservation_heads: vec![],
        };

    let terms = IssuanceTerms {
        asset_id: ASSET,
        amount: 100,
    };
    let issued = note(100);
    let issue = statement(
        Window::empty().root(&policy).unwrap(),
        Operation::Issue {
            issuance_authority: terms.authority(&policy).unwrap(),
        },
        vec![],
        &[&issued],
    );
    measure("issue", 0, &issue, Basis::Issue(&terms), &[], &[&issued]);

    for shape in shapes {
        let (counts, window_notes) = shape.split_once('@').expect("<inputs>x<outputs>@<window>");
        let (spent, created) = counts.split_once('x').expect("<inputs>x<outputs>");
        let (spent, created): (usize, usize) = (spent.parse().unwrap(), created.parse().unwrap());
        let window_notes: usize = window_notes.parse().unwrap();
        assert!(spent >= 1 && created >= 1 && window_notes >= spent);

        let owned: Vec<_> = (0..spent).map(|_| note(1000)).collect();
        // The spent notes sit at the end of the window, behind commitments of other notes.
        let mut commitments: Vec<_> = (spent..window_notes).map(|_| random_digest()).collect();
        commitments.extend(owned.iter().map(|o| o.commitment(&policy).unwrap()));
        let window = Window {
            start: 7,
            commitments,
        };
        let inputs: Vec<_> = owned
            .iter()
            .enumerate()
            .map(|(index, opening)| SpentNote {
                opening,
                spending_key: &key,
                position: 7 + (window_notes - spent + index) as u64,
            })
            .collect();
        let total = 1000 * spent as u64;
        let made: Vec<_> = (0..created)
            .map(|index| {
                note(if index == 0 {
                    total - (created as u64 - 1)
                } else {
                    1
                })
            })
            .collect();
        let made: Vec<_> = made.iter().collect();
        let transfer = statement(
            window.root(&policy).unwrap(),
            Operation::Transfer,
            inputs
                .iter()
                .map(|i| i.opening.nullifier(&policy, i.spending_key).unwrap())
                .collect(),
            &made,
        );
        measure(
            "transfer",
            window_notes,
            &transfer,
            Basis::Transfer(&window),
            &inputs,
            &made,
        );
    }
}

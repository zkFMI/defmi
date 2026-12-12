//! Size and time of a proof of knowledge of a SHA-512 preimage of a given number of blocks,
//! by one prover or by parties that share the preimage.
//!
//!   cargo run --release -p zkfmi-voleith --example measure -- <128|192|256> <blocks>...
//!   cargo run --release -p zkfmi-voleith --example measure -- <128|192|256> shared <parties> <threshold> <blocks>...
//!
//! Prints one JSON object per line. Times are wall-clock on whatever else the machine is
//! doing; they are indicative, not a benchmark. The shared parties all run in this process,
//! one after the other, so `prove_ms` is the sum of their work, and it includes the
//! verification they finish with.

use std::time::Instant;

use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha512};
use zkfmi_voleith::gadgets::{bytes, sha512::sha512};
use zkfmi_voleith::shared::{self, Access, Party};
use zkfmi_voleith::{joint_proof_len, prove, shape, verify_joint, Circuit, Core, Level, Relation};

struct Preimage {
    len: usize,
    digest: [u8; 64],
}

impl Relation for Preimage {
    type Witness = Vec<u8>;
    fn statement(&self) -> Vec<u8> {
        [&(self.len as u64).to_le_bytes()[..], &self.digest].concat()
    }
    fn synthesize<C: Core>(&self, circuit: &mut Circuit<C>, witness: Option<&Vec<u8>>) {
        let message = bytes::secret(circuit, self.len, witness.map(Vec::as_slice));
        let digest = sha512(circuit, &message);
        bytes::assert_equal(circuit, &digest, &bytes::constant(&self.digest));
    }
}

/// Shares the message as a dealer would and runs the parties.
fn prove_shared(
    level: Level,
    access: Access,
    relation: &Preimage,
    message: &Vec<u8>,
) -> (Vec<u8>, String) {
    let bits = shared::inputs(relation, message).expect("input bits");
    let shares = shared::share(access, &bits, &mut OsRng).expect("shares");
    let keys = shared::keys(access, &mut OsRng).expect("keys");
    let parties: Vec<Party> = shares
        .into_iter()
        .zip(keys)
        .map(|(inputs, keys)| {
            let mut entropy = [0u8; 64];
            OsRng.fill_bytes(&mut entropy);
            Party {
                keys,
                inputs,
                entropy,
            }
        })
        .collect();
    let (proof, traffic) = shared::prove(level, access, relation, &parties).expect("proof");
    let traffic = format!(
        ",\"parties\":{},\"threshold\":{},\"rounds\":{},\"private_bytes\":{},\"public_bytes\":{}",
        access.parties,
        access.threshold,
        traffic.rounds,
        traffic.private_bytes,
        traffic.public_bytes
    );
    (proof, traffic)
}

fn main() {
    let mut arguments = std::env::args().skip(1).peekable();
    let level = match arguments.next().as_deref() {
        Some("128") => Level::L128,
        Some("192") => Level::L192,
        Some("256") => Level::L256,
        other => panic!("first argument must be 128, 192 or 256, not {other:?}"),
    };
    let access = (arguments.peek().map(String::as_str) == Some("shared")).then(|| {
        arguments.next();
        let mut number = |what: &str| -> usize {
            let value = arguments.next().unwrap_or_else(|| panic!("missing {what}"));
            value
                .parse()
                .unwrap_or_else(|_| panic!("{what}, not {value:?}"))
        };
        Access {
            parties: number("number of parties"),
            threshold: number("threshold"),
        }
    });
    let provers = access.map_or(1, |access| access.provers());
    for blocks in arguments {
        let blocks: usize = blocks.parse().expect("number of SHA-512 blocks");
        let len = 128 * blocks - 17;
        let message: Vec<u8> = (0..len).map(|i| (i * 131 + 17) as u8).collect();
        let relation = Preimage {
            len,
            digest: Sha512::digest(&message).into(),
        };
        let size = shape(&relation).expect("satisfiable relation");
        let started = Instant::now();
        let (proof, traffic) = match access {
            Some(access) => prove_shared(level, access, &relation, &message),
            None => (
                prove(level, &relation, &message).expect("proof"),
                String::new(),
            ),
        };
        let prove_ms = started.elapsed().as_millis();
        let started = Instant::now();
        verify_joint(level, provers, &relation, &proof).expect("the proof verifies");
        let verify_ms = started.elapsed().as_millis();
        assert_eq!(
            proof.len(),
            joint_proof_len(level, provers, &relation).expect("length")
        );
        println!(
            "{{\"level\":{},\"blocks\":{blocks},\"secrets\":{},\"ands\":{},\"committed\":{},\"provers\":{provers},\"proof_bytes\":{},\"prove_ms\":{prove_ms},\"verify_ms\":{verify_ms},\"threads\":{}{traffic}}}",
            level.bits(),
            size.secrets,
            size.ands,
            size.committed(),
            proof.len(),
            std::thread::available_parallelism().map_or(1, |n| n.get()),
        );
    }
}

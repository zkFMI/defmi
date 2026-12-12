//! Size and time of a proof of knowledge of a SHA-512 preimage of a given number of blocks.
//!
//!   cargo run --release -p zkfmi-voleith --example measure -- <128|192|256> <blocks>...
//!
//! Prints one JSON object per line. Times are wall-clock on whatever else the machine is
//! doing; they are indicative, not a benchmark.

use std::time::Instant;

use sha2::{Digest, Sha512};
use zkfmi_voleith::gadgets::{bytes, sha512::sha512};
use zkfmi_voleith::{proof_len, prove, shape, verify, Circuit, Core, Level, Relation};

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

fn main() {
    let mut arguments = std::env::args().skip(1);
    let level = match arguments.next().as_deref() {
        Some("128") => Level::L128,
        Some("192") => Level::L192,
        Some("256") => Level::L256,
        other => panic!("first argument must be 128, 192 or 256, not {other:?}"),
    };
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
        let proof = prove(level, &relation, &message).expect("proof");
        let prove_ms = started.elapsed().as_millis();
        let started = Instant::now();
        verify(level, &relation, &proof).expect("the proof verifies");
        let verify_ms = started.elapsed().as_millis();
        assert_eq!(proof.len(), proof_len(level, &relation).expect("length"));
        println!(
            "{{\"level\":{},\"blocks\":{blocks},\"secrets\":{},\"ands\":{},\"committed\":{},\"proof_bytes\":{},\"prove_ms\":{prove_ms},\"verify_ms\":{verify_ms},\"threads\":{}}}",
            level.bits(),
            size.secrets,
            size.ands,
            size.committed(),
            proof.len(),
            std::thread::available_parallelism().map_or(1, |n| n.get()),
        );
    }
}

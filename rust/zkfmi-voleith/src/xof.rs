//! SHAKE256 with one domain byte per use. Every input is either fixed-length for its domain
//! or length-prefixed by the caller, so two different uses never absorb the same bytes.

use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Shake256, Shake256Reader};

const LABEL: &[u8] = b"ZKFMI:VOLEITH:BOOLEAN:v1";

#[derive(Clone, Copy)]
pub(crate) enum Domain {
    Seeds = 1,
    Node = 2,
    LeafCommitment = 3,
    LeafStream = 4,
    Repetition = 5,
    Commitment = 6,
    Statement = 7,
    Challenge1 = 8,
    Matrix = 9,
    Rows = 10,
    Challenge2 = 11,
    Combination = 12,
    Challenge3 = 13,
    PartySeeds = 14,
    JointSalt = 15,
    Resharing = 16,
    Agreement = 17,
    Polynomial = 18,
    DegreeTest = 19,
    ZeroShare = 20,
}

pub(crate) struct Xof(Shake256);

impl Xof {
    pub fn new(domain: Domain) -> Self {
        let mut hasher = Shake256::default();
        hasher.update(LABEL);
        hasher.update(&[domain as u8]);
        Self(hasher)
    }

    pub fn absorb(mut self, bytes: &[u8]) -> Self {
        self.0.update(bytes);
        self
    }

    pub fn absorb_u64(self, value: u64) -> Self {
        self.absorb(&value.to_le_bytes())
    }

    pub fn reader(self) -> Shake256Reader {
        self.0.finalize_xof()
    }

    pub fn fill(self, out: &mut [u8]) {
        self.reader().read(out);
    }

    pub fn digest(self) -> [u8; 64] {
        let mut out = [0u8; 64];
        self.fill(&mut out);
        out
    }
}

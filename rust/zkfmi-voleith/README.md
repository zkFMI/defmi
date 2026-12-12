# zkfmi-voleith

Zero-knowledge proofs for Boolean circuits whose only assumption is a hash function.
Research code: read "What has not been checked" before relying on it.

## What it is

A prover who knows secret bits that satisfy a public Boolean circuit convinces a verifier
of that without revealing the bits. The construction is VOLE-in-the-head (Baum, Braun,
Delpech de Saint Guilhem, Klooß, Orsini, Roy, Scholl; CRYPTO 2023, ePrint 2023/996) with the
QuickSilver check for multiplication gates (Yang, Sarkar, Weng, Wang; CCS 2021), which is
the skeleton of the FAEST signature scheme. Everything is over GF(2) with tags in
GF(2^lambda), lambda = 128, 192 or 256.

- Seed trees, leaf commitments, pseudorandom expansion and all three Fiat-Shamir challenges
  are SHAKE256. No elliptic curve, no lattice, no trusted setup.
- A proof costs `lambda / 64` bytes per committed bit (one per secret input bit and one per
  multiplication gate) plus a constant: `2l + 3248`, `3l + 7176`, `4l + 12640` bytes for the
  three levels, with `l` rounded up to a multiple of 64.
- Proving and verifying cost about the same: `lambda / 8` repetitions of 256 leaves, each
  expanded to one bit per committed bit, and three field multiplications per gate.

A relation is ordinary Rust that calls `secret`, `xor`, `and`, `assert_zero` on a `Circuit`.
The same code is replayed to count, to evaluate on the witness, to prove and to verify.
Public values are constants and are folded away, so a hash block made only of public bytes
costs nothing.

`gadgets` has SHA-512, exact integer sums, and reading a public table at a secret position.
The last one costs about one gate per table entry and no hashing, which is what makes
membership in a public list cheap here.

## Differences from FAEST

| | FAEST | here |
| --- | --- | --- |
| statement | one AES evaluation | any Boolean circuit given as code |
| tree depth per repetition | mixed, tuned per parameter set | 8 everywhere, `lambda / 8` repetitions |
| leaf expansion | AES in counter mode | SHAKE256 |
| consistency hash | polynomial hash over two fields | uniformly random linear map `[R | I]` drawn from the transcript, `lambda + 64` output bits |
| gate-check combination | polynomial hash | one independent random coefficient per constraint |
| extras of later versions (grinding, batched tree openings) | yes | no |

Both hashes are GF(2)-linear and hide their input behind positions used for nothing else,
which is what the published analysis asks of them; their collision probabilities are
`2^-(lambda+64)` and `2^-lambda`.

## What has been checked

`cargo test -p zkfmi-voleith` (optimized through the workspace profile; about 3 seconds):

- field multiplication against shift-and-reduce, carry-less multiplication against the
  definition, and irreducibility of the three moduli by Rabin's test;
- the correlation itself: for every position `Q = V + u * delta`, with the verifier never
  seeing the hidden leaf, at all three levels;
- the consistency hash against its matrix definition;
- the SHA-512 circuit against the `sha2` crate at every padding boundary, and its size:
  57,947 gates for a block whose state and message are both secret, which is the number of
  AND gates of the Bristol-fashion SHA-512 circuit
  (<https://nigelsmart.github.io/MPC-Circuits/>);
- round trips at all three levels; one flipped bit in every region of a proof is refused;
  a proof does not verify for another statement; a proof of another level is refused for
  its length, and the level and the size of the circuit are part of the first value the
  transcript absorbs;
- proofs produced from committed bits that do not satisfy the relation are refused: failed
  assertions, and every single committed bit flipped in turn. `prove_unchecked` runs the
  prover without its own witness check, so that a relation built on this crate can show
  the same of its own false statements.

## What has not been checked

- No external review. The security argument is the one published for FAEST (its
  specification, and the follow-up analysis "Shorter, Tighter, FAESTer", which covers the
  quantum random-oracle model); the changes in the table above have not been reviewed by
  anyone else, and no theorem has been re-derived for them here.
- The prover avoids secret-dependent branches and table indices in the proof core, but
  constant-time behaviour has not been measured, and circuit synthesis works on plain
  booleans.
- Zero-knowledge is argued, not tested: tests can show that proofs differ, not that they
  leak nothing.
- Each party's witness must be whole. A witness that is secret-shared between parties
  needs a different prover.

## Measuring

    cargo run --release -p zkfmi-voleith --example measure -- 192 1 3 11 14 22

prints size and time for a preimage proof over that many SHA-512 blocks.

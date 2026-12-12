# Fresh-network PQC notes: incomplete research implementation

The opt-in `pqc-notes-research` feature introduces a separate note family. On a
fresh network whose deployment policy is `mode: "on"`, and only in a VM built
with `research-pqc-notes`, notes of this family can be issued and transferred
under proofs that rest on a hash function alone and that every validator
verifies. Reservation, fill, claim and release are wire syntax only. Existing
notes are unchanged and no ledger is migrated. The user's approval to implement
this format is not security or deployment approval.

| Part | State on 2026-12-12 |
| --- | --- |
| Wire syntax, identities, wallet-local openings, hybrid delivery | implemented and tested (this document, "Implemented boundary") |
| Proof of issuance and of transfer by the holder of the notes | implemented; accepted by five validators ("Proved transitions", "Acceptance") |
| Ledger of these notes in the VM | implemented behind a feature, bounded at 4,096 notes ("The ledger in the VM") |
| Proof that an output's ciphertext decrypts to its opening | not implemented |
| Reservation, fill, claim, release; any witness held in shares | not implemented; the distributed route is unresolved ("Distributed-prover route") |
| Independent review, constant-time analysis, production parameters | none |

## Implemented boundary

`rust/defmi/src/pqc_notes.rs` implements public wire syntax, canonical identities
and wallet-local opening generation, authenticated delivery and recovery.
`NoteOpening` and the separate recipient-local `SpendingKey` deliberately have no
`Debug`, `Clone` or `Serialize` implementation; their owned private buffers use
`zeroize::Zeroizing`. Asset and value accessors
are wallet-local. There is no public source-note ID or membership index in an
anonymous spend, no caller-supplied `verified` flag and no state-application API
in this crate: the ledger that applies a proved transition is in the VM (below).

The exact 232-byte private opening is:

| Byte offsets, end exclusive | Field |
| --- | --- |
| 0..32 | Asset identifier |
| 32..40 | Unsigned value, big endian |
| 40..104 | Commitment salt |
| 104..168 | Nullifier secret |
| 168..232 | Recipient spending-key commitment |

The sender samples the salt and nullifier secret (128 bytes) from a cryptographic
random generator. The recipient independently samples a 64-byte spending key and
shares only its domain-separated commitment with the sender. The spending key
itself is never included in an opening or recipient envelope. Knowing all bytes
of the sender-created opening must not grant the sender authority to spend it.
Zero asset identifiers and all-zero individual secret fields are rejected.
Zero-valued notes are representable; operation validity is a separate relation.

For domain `D`, policy encoding `P` and body `B`, the identity function is:

```text
SHA-512(u64be(len(D)) || D || u64be(len(P)) || P || u64be(len(B)) || B)
```

The policy must be exactly version 1, mode On, with its deployment identifier.
Opening commitments use domain `DEFMI:PQC-NOTE-OPENING:v1` and all 232 private
bytes. Nullifiers use `DEFMI:PQC-NOTE-NULLIFIER:v1`, the full 64-byte opening
commitment, the 64-byte nullifier secret and the separate 64-byte spending secret.
The wallet first checks that the spending key hashes to the recipient commitment
inside the opening. Spending-key commitments use domain
`DEFMI:PQC-NOTE-SPENDING-KEY:v1` and the 64-byte secret. The proof must compute
these exact preimages and the ownership equality privately, not merely accept
their public digests as metadata. Receiver key storage/recovery and the
authenticated off-chain delivery of receiving commitments remain integration
work; these in-memory types do not implement a durable wallet or key directory.

Recipient delivery uses the existing X25519 + ML-KEM-768 envelope and AES-256-GCM
implementation with `NoteOpening` purpose. The caller independently pins the
recipient key and existing 32-byte delivery context; the opening commitment is
not truncated to manufacture that context. On recovery, authenticated decryption
is followed by full opening-commitment verification under the expected policy
and a match against the recipient's separate spending-key commitment. An
authentically encrypted note that remains owned by its sender is rejected.
This wallet check is not a public proof of correct output encryption.

The opt-in proof feature also provides `NoteOpening::seal_for_private_proof`.
It returns the ordinary interoperable envelope and a separate sender-local
`SealingWitness` retaining the two independently sampled 32-byte KEM seeds.
This witness is zeroizing and has no `Debug`, `Clone` or `Serialize`
implementation. It is not included in the note or delivered to a verifier.
Retaining entropy makes the exact encryption computation reproducible inside a
future private relation; it does not itself prove that computation.

Public note IDs bind the full commitment and complete serialized ciphertext.
Transition digests bind the canonical parent, separate note-membership root,
operation, nullifiers, outputs and reservation heads. Syntax checks reject
duplicate nullifiers, duplicate output IDs, duplicate reservation IDs, unbound
digests and oversized collections. Fill syntax additionally checks distinct cash
and securities reservations, round/output bindings and the existing eight-slot
bound. These checks do not prove those bindings are authoritative.

## Proved transitions: issue and transfer

`rust/zkfmi-voleith` is the proof system and `rust/defmi/src/pqc_notes/proof.rs`
holds the two relations.

The proof system is VOLE-in-the-head with the QuickSilver gate check over GF(2),
the skeleton of the FAEST signature scheme, with SHAKE256 as its only primitive.
It has no trusted setup and no assumption beyond the hash. Notes use the 192-bit
level, where a proof is 3 bytes for every committed bit (a secret input bit or
an AND gate, the count rounded up to a multiple of 64) plus 7,176 bytes. One
prover holds the whole witness. This is a proof by the holder of the notes; it
is not a distributed proof and does not replace one.
Its security argument is the one published for FAEST. Where this crate departs
from FAEST (the tree shape, the leaf expansion and the two universal hashes) no
theorem has been derived again. `rust/zkfmi-voleith/README.md` lists what has
and has not been checked. Nobody other than its author has reviewed the code.

**Issue.** Public: the statement (policy, parent state root, operation, output
notes) and the issuance terms (asset and amount). Shown: every output commitment
opens to a note of the terms' asset, and the output values add up to the amount
as integers, without reduction modulo 2^64.

**Transfer.** Public: the statement with its nullifiers and output notes, and a
window, which is a run of consecutive commitments of the ledger's list. Shown for
each nullifier: some entry of the window, which one staying hidden, is the
commitment of a note whose owner field is the commitment of a spending key the
prover knows and whose nullifier is the published one. Shown for the whole
transfer: the spent notes and the outputs are of one asset, and the values spent
and created are equal as integers.

Membership is read from the public window at a secret position. That costs one
AND gate per window entry for each spent note and no hashing, so a window of
65,536 notes adds 65,534 gates (about 0.2 MB and a quarter of a second) per
spent note. There is no accumulator and no trusted list other than the ledger's
own.

The relations are written once and replayed to count gates, to evaluate a
witness, to prove and to verify. For every false statement in the tests (another
owner's key, an unlisted note, another position, any changed byte of an opening,
more or less value, another asset, a sum that wraps), the prover refuses, and the
proof that the same prover computes when its refusal is skipped
(`prove_unchecked`) has the right length and is refused by the verifier.

Not shown by these proofs:

- that an output's ciphertext decrypts to its opening. A sender can publish an
  output its recipient cannot open. That creates no value and takes none from
  anyone else, but the recipient has then not been paid;
- reservation, fill, claim and release. Those statements are still syntax only;
- anything about a witness that several parties hold in shares.

Sizes and times at the 192-bit level, from
`rust/defmi/examples/pqc_note_measure.rs` on an Apple M4 Max laptop with 16
threads while other work was loading it (reference values, not a timing host;
two runs gave the same sizes and times within 6% of each other):

| Transition | Window | Committed bits | Proof | Prove | Verify |
| --- | ---: | ---: | ---: | ---: | ---: |
| issue, 1 output | none | 115,330 | 353,352 B | 0.07 s | 0.07 s |
| transfer 1 to 1 | 256 | 599,071 | 1,804,488 B | 0.38 s | 0.35 s |
| transfer 1 to 1 | 65,536 | 664,359 | 2,000,328 B | 0.63 s | 0.56 s |
| transfer 1 to 2 | 65,536 | 829,952 | 2,497,032 B | 0.74 s | 0.66 s |
| transfer 2 to 2 | 65,536 | 1,328,590 | 3,993,096 B | 1.26 s | 1.12 s |
| transfer 8 to 8 | 65,536 | 5,314,018 | 15,949,320 B | 5.06 s | 4.46 s |

These are for a deployment identifier of 17 bytes. The identifier is hashed in
front of every secret, and public bytes that share a hash block with secret ones
cost fewer gates, so the size moves by a fraction of a percent with its length:
a transfer of one note into one, hidden among three, was 1,803,720 bytes under
17 bytes of identifier, 1,797,000 under 29 and 1,793,352 under 30. The example
takes the identifier as an argument and then reproduces the sizes of the
acceptance networks below to the byte.

## The ledger in the VM

`rust/defmi-avalanche-vm/src/research_pqc_notes.rs` and its submodules, behind
the VM feature `research-pqc-notes`. The ledger exists only in a state whose
deployment policy is `mode: "on"`.

A transition is four kinds of transaction. Each needs the k-of-n governance
approval, which under `mode: "on"` is an Ed25519 and an ML-DSA-65 signature per
approver.

| Transaction | What it does |
| --- | --- |
| `defmivm.issueResearchPqcNoteBegin` | Carries the statement, its basis (the issuance terms, or where the window starts and how long it is) and the length and digest of the proof. Refused unless the statement is well formed for this deployment, is stated against the present state root, names a window that is a run of the ledger's notes, and spends nothing that is spent or held by another pending transition. Holds its nullifiers. |
| `defmivm.issueResearchPqcNoteProofChunk` | The next 512 KiB of the proof, in order. |
| `defmivm.issueResearchPqcNoteCommit` | Verifies the whole proof against the statement and against the window as the ledger holds it. On success the outputs are appended to the list, the nullifiers are spent, an issuance adds to the supply and a receipt is stored. On failure nothing changes and the transition stays pending. |
| `defmivm.issueResearchPqcNoteAbort` | Drops a pending transition and releases its nullifiers. |

Read-only queries: `defmivm.researchPqcNoteLedger` (counts, supply, pending
uploads), `defmivm.listResearchPqcNotes`, `defmivm.researchPqcNullifiers` and
`defmivm.researchPqcNoteReceipt`. The functions `prove_issue` and
`prove_transfer` of `research_pqc_notes` build the request and the proof from
what those queries return, and `ListedNote::open` opens a listed note with its
recipient's keys.

Limits: a proof of at most 8 MiB, 16 MiB of pending proofs, four pending
transitions and 4,096 notes. The last one is there because the VM stores its
state as one document; it is a bound for this research ledger and not a design
for scale.

Every transaction of the ledger advances a sequence number that the state root
covers. No state root of the ledger therefore occurs twice, and an approval,
which is bound to the root it was given at, admits one transaction. This matters
because the order of the signatures in an approval is free and hexadecimal
fields are read in either case, so one approval has many encodings with
different transaction identifiers. The state root also covers the SHA-512 and
length of every uploaded chunk, so a validator that receives a pending upload
inside a state snapshot holds the same bytes as one that received the chunks.

## Acceptance on five validators (2026-12-12)

`pqc-notes-acceptance` (`rust/defmi-avalanche-vm/src/bin/pqc-notes-acceptance/`)
drives a fresh five-validator `mode: "on"` network through its JSON-RPC
endpoints. It applies every transaction to a local copy of the state first and
requires the validators' receipts and state roots to equal the local ones. A
second script that shares no code with it then reads everything back from each
validator and from each validator's own logs. That script fails on each of 59
deliberately wrong copies of a record, for the reason the copy was made for.
This was checked on a trial's record before the run of record, and again on the
run of record's own.

The run of record used commit `8119e26`, AvalancheGo 1.14.2, five validators on
one macOS/arm64 host, deployment `pqc-full-trial-20261212-run-c` and the
three-of-seven public development committee.

| What | Result |
| --- | --- |
| Accepted | 40 transactions: 7 begins, 26 proof chunks, 5 commits, 2 aborts. All five validators end at state root `4164b187b26cf4b8b80c0bd3cdada9b57b9aaeab07381c015c8c014dd89c6f2a`, height 40. |
| Committed | Issue 100 as 70 and 30; issue 9; a transfer of two notes into two (64 paid, 36 change) hidden among three; two transfers of one note into one. Proofs of 352,776 to 3,586,440 bytes, in one to seven chunks. |
| Ledger at the end | 7 notes, 4 spent nullifiers, supply 109, nothing pending. Each note opens with its owner's pair of keys and with none of the other eight pairings of the three parties' keys. |
| Refused by all five, each for the same stated reason | 13 transactions: a spend of a note that a pending transition holds; a begin that spends a spent note and is valid in everything else; a commit with one bit of the proof changed; a commit of 37 for a note of 36 with a whole proof made by `prove_unchecked`; a window beyond the list; a statement against an older state; a proof length off by one; approval by two of the three needed; one damaged Ed25519 signature; one damaged ML-DSA-65 signature; an accepted transaction re-encoded under a new identifier; a commit of nothing; `defmivm.issueNoteSettlement`. |
| Abandoned | The two fully uploaded transitions that could not commit were aborted. The stored ledger afterwards equals the one before except for its sequence. |
| Resubmitted | An accepted transaction sent again, unchanged, to all five changed nothing. |
| One validator stopped during an upload | The other four accepted the next chunk, in 4.5 s where five take 0.2 s: the stopped validator held the first proposer slot of that height and the block waited for the second. Started again, it installed its peers' state and stood at their root, and all five accepted the rest of the upload and the commit. For the chunk it missed it holds no receipt and answers `accepted` without block details. |

A commit takes 0.4 to 2.2 s to be accepted, growing with the proof, because
every validator verifies it. A refusal took 33 s and 119 s to be reported by all
five: a validator records a refusal only when its own proposer slot comes up.

Not covered by this run: Linux validators, independent operators, protected
keys, more than seven notes, a window wider than three notes, more than one
outage, and a validator that lies.

The record (the program's report, every validator's answers and logs, the
read-back, the 59 wrong copies and their outcomes, and the predictions written
before the run) is kept with the project's evidence and not in this repository.
SHA-256 of the report `evidence.json`:
`b5ca75c4d213bb41bacbd7f7441b87b0363ca784ba632cb683416400f1118b40`; of the saved
validator answers `live-readback-after-harness.json`:
`59ab17642882ba6ebf52b8f2e485114101bcad6c1aaf88f9b3770f9ef9bc2801`; of the VM
binary `cfb603750b6fcf433bdc8e1ab9e8b64b97754d1bb19991319fa14d720accd5bd`; of
the acceptance program
`fd304505faf7d3dab6ff557581ad982cb871de57d140c0a8c0045ee9f3d402e6`.

## What is still open

- The proofs are single-prover. Statements whose witness is held in shares by
  several owners (the venue flows: reservation, fill, claim, release) have no
  practical proof. The measurements of the earlier distributed attempt, in the
  next section, stand.
- Recipient-encryption correctness is not proved.
- The note family is not connected to QOMM, OCLOB or Aethel. Existing notes are
  untouched and there is no migration.
- The ledger holds at most 4,096 notes, and the set of applied transaction
  identifiers that the VM keeps grows without bound, as it does for every other
  transaction of this VM.
- The proof system and the relations are research code without independent
  review. Constant-time behaviour was not examined. Zero salts and zero
  nullifier secrets are rejected when an opening is created, not by the proof.
- AvalancheGo's own consensus, peer transport and BLS signatures are classical.
  `mode: "on"` covers what DeFMI itself signs, encrypts and proves.

## Distributed-prover route (unresolved)

For a witness that is held in shares there is still no verifier-complete note
relation. Required work would include hidden accumulator membership and
ownership; range and asset conservation; issuance, reservation and claim
authority; exact matching and settlement economics; expiry and stale-head
checks; publicly proved recipient-encryption correctness; and canonical
application and recovery through the actual QOMM/OCLOB/DeFMI path.

The legacy CoCode integration circuit is a fixed four-account circuit with
1,024 witnesses and 1,024 constraints. It cannot be re-labelled as a note proof.
The separate dynamic Boolean/R1CS adapter imports the SHA-512 circuit from
[mkskeller/bristol-fashion](https://github.com/mkskeller/bristol-fashion), commit
`1603ed6aa12348c2ef15ed8395b9b96e4c558b7f`, together with the Swanky reader at
`ad4a93b412ca8f0d2a5ca033acbe43b30e940af4`
([reader](https://github.com/GaloisInc/swanky/blob/ad4a93b412ca8f0d2a5ca033acbe43b30e940af4/edge/simple-arith-circuit/src/reader.rs)).
The adapter, hash padding and variable-sized private relation live in
`zkfmi-crypto/research/cosnark-trial`; they are not yet an accepted DeFMI note
proof. A deterministic one-byte relation ran through seven actual owner-local
native proof workers and independent proof verification in 871.55 seconds.
Its public proof was 85,528,922 bytes. That plumbing test did not execute the
full SHA-512 note relation or any operational note lifecycle.

Private encryption-circuit integration uses pinned, unmodified algorithm cores:
mlkem-native for ML-KEM-768 and BearSSL for X25519, HKDF-SHA256 and AES-256-GCM.
Native C public known answers match the existing Rust implementations exactly.
The envelope known answer tests the arithmetic boundary; its fixed KEM bytes
are not a valid encapsulation and are not whole-envelope proof evidence.
No generated encryption circuit is accepted: direct compilation has exhausted
memory (including a 128-GiB ML-KEM attempt), and modular compilation has failed
compiler validation or terminated abnormally. Compilation, complete unrolling,
actual circuit evaluation and cross-implementation agreement are required
before connecting any generated circuit to the private proof relation.

A complete encryption relation and a practical distributed proof
representation remain implementation dependencies of this route. Nothing in
this section has produced a note proof or a new-note ledger lifecycle; the
proofs and the acceptance described above come from the single-prover system.

## Verification

Build and test only on the authorized remote Linux host. As of 2026-12-12 that
is `omenx_ubuntu_zerotier`: the SoftBank host that the `Makefile` still names
as its default no longer exists. The focused deterministic gate is:

```sh
cargo test --locked --release -j8 -p zkfmi-voleith
cargo test --locked --release -j8 -p defmi --features pqc-notes-research --lib pqc_notes
cargo test --locked --release -j8 -p defmi-avalanche-vm --features research-pqc-notes --lib research_pqc_notes
cargo test --locked --release -j8 -p defmi --test notes --test recipient_delivery
cargo clippy --locked --release -j8 -p defmi --features pqc-notes-research --lib --tests -- -D warnings
```

The code of December 2026 (`zkfmi-voleith`, `pqc_notes::proof`,
`research_pqc_notes`, `pqc-notes-acceptance`) did not follow that rule while it
was written. The remote host could not be reached on the morning of
2026-12-12, so it was built and tested on a macOS/arm64 laptop, and the
five-validator acceptance above ran there. Later that day the gate ran through
`make remote-test` on `omenx_ubuntu_zerotier`, at commit `8119e26` for the
first six rows and at the commit after it, which changed documents only, for
the last two:

| Command | Result on the remote Linux host |
| --- | --- |
| `cargo test -p zkfmi-voleith` | 18 passed |
| `cargo test -p defmi --features pqc-notes-research --lib pqc_notes` | 15 passed |
| `cargo test -p defmi-avalanche-vm --features research-pqc-notes --lib research_pqc_notes` | 5 passed |
| `cargo test -p defmi --test notes --test recipient_delivery` | 21 and 1 passed |
| `cargo clippy -p defmi --features pqc-notes-research --lib --tests -- -D warnings` | no warnings |
| `cargo clippy -p zkfmi-voleith --lib --tests -- -D warnings` | no warnings |
| `cargo test --workspace`, default features | 400 passed, none failed or ignored |
| `cargo test -p defmi-avalanche-vm --features research-cocode,research-pqc-notes --lib`, the note ledger and the allowlist test | builds with both research features; 5 and 1 passed |

Each `cargo` there was run as `env -u MP_SPDZ_ROOT cargo …`. With the
container's configured engine root, the build script of the `qomm-mpc`
dependency refuses the MP-SPDZ build in that image because it carries no hybrid
TLS build receipt, and the `defmi` crate does not build. Without the variable
the dependency builds without the native engine, which none of these tests use.
Not run on Linux: clippy for `defmi-avalanche-vm`, which has ten findings in
files this work did not touch, and the five-validator acceptance.

The tests use actual generated hybrid recipient keys and authenticated
envelopes. They exercise recovery and wrong recipient/context/policy,
ciphertext/commitment tampering, sender-retained ownership, canonical digest
encoding, hidden-source wire shape and bounds. The default-feature regression
uses the existing integration test targets, not the empty `notes::tests` unit
filter. The old-note envelope caller explicitly dereferences its `Arc` key for
the existing `KemDecapsulator` trait API; no old-note wire or economics change.
Passing these checks does not establish a public proof,
venue integration, independent operator custody or production PQ security.

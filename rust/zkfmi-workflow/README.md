# zkFMI workflow host and operating tools

This source profile runs agreed business transitions on the DeFMI application VM,
without requiring a stablecoin or security token. The first reference is
intercompany obligations, all-party netting, net payment instructions and external
result reconciliation. It is a development source package, not a published crate
or a production bank integration.

## Build and run

This development checkout uses the sibling `zkpi/rust/zkfmi-dsl` and
`zkfmi-crypto` sources. The workspace override makes every consumer use the
same cryptography implementation, including the authenticated key snapshot
API used during key rotation. Keep these sources together with the VM and
record their revisions and local changes when distributing a development
build. Cargo.lock pins the remaining dependency graph.

From the `defmi` directory:

```sh
cargo build --locked --manifest-path rust/Cargo.toml -p zkfmi-workflow -p defmi-avalanche-vm --bin zkfmi-workflow --bin qomm-avalanche-vm
```

The group-netting definition is in `examples/group-netting/workflow.json`.
A deployment also supplies the actors, verifying keys, entity quorums,
crypto policy and any token rails. Check the assembled public deployment
with `zkfmi-workflow check DEPLOYMENT.json`.

## Inspect and operate an existing evaluation network

On a network already running the workflow VM, set `RPC` to its actual chain RPC
endpoint and `DEPLOYMENT` to the reviewed public deployment file. Set `DOMAIN` to the domain in that deployment and keep each prepared and signed request.

```sh
zkfmi-workflow check "$DEPLOYMENT"
zkfmi-workflow query "$RPC" "$DOMAIN" summary
zkfmi-workflow prepare "$RPC" "$DEPLOYMENT" invoice-operation.json invoice.request.json
zkfmi-workflow sign "$DEPLOYMENT" invoice.request.json a /secure/company-a.key.json invoice.a.json
zkfmi-workflow sign "$DEPLOYMENT" invoice.a.json b /secure/company-b.key.json invoice.signed.json
zkfmi-workflow submit "$RPC" "$DEPLOYMENT" invoice.signed.json
zkfmi-workflow query "$RPC" "$DOMAIN" obligation invoice-ab
zkfmi-workflow query "$RPC" "$DOMAIN" receipt invoice-ab
```

`invoice-operation.json`, for a deployment that defines the example's parties
and `record` transition, has this shape. Replace the document digest with the
digest of the approved source record; no invoice eligibility is inferred:

```json
{
  "request_id": "invoice-ab",
  "case_id": "invoice-ab",
  "transition": "record",
  "inputs": {},
  "command": {
    "kind": "record",
    "obligation_id": "invoice-ab",
    "debtor": "company-a",
    "creditor": "company-b",
    "unit": "jpy",
    "amount": 100000,
    "document_digest": "REPLACE_WITH_64_HEX_CHARACTERS"
  }
}
```

`prepare` reads the accepted workflow revision and binds the deployment digest.
Signers approve exactly those bytes; signing on separate company-controlled
machines is supported by passing the accumulated signed file. Outputs use
create-new semantics and are not silently overwritten. Business signing keys must match the cryptographic policy and the actor enrolled in the deployment.

`submit` waits for the canonical request receipt. A timeout is an unknown outcome:
query the receipt, then resend the identical signed request if needed. Do not
change a request ID's contents. A stale revision requires a newly prepared
request with a new ID and fresh approvals. This version serializes mutations
against one workflow-wide revision.

## VM installation boundary

Install `qomm-avalanche-vm` as the AvalancheGo plugin on each validator.
AvalancheGo starts the plugin without command-line arguments. The standard
VM serves workflow requests under `zkfmi.workflow.v1`. Submit a
quorum-approved configuration through `zkfmi-workflow configure RPC
APPROVED_CONFIGURATION.json`. Verify the configured deployment by querying
`zkfmi-workflow query RPC DOMAIN configuration`.

The VM uses `defmivm.issueApplication` for mutations and
`defmivm.application` for accepted-state queries. The deployment crypto
policy must equal the canonical chain policy. Configuration updates bind the
previous deployment digest and check key rotation or revocation.

## Evidence and external connectors

Retain signed requests, their canonical receipts and the accepted state root.
For a token payment, retain the payer-bound transaction hash, chain ID,
accepted block hash and event position. Keep private signing material under
the corresponding participant's custody.

An external result binds payment ID, debtor, creditor, unit, amount, configured
channel, stable external reference, evidence digest and success/failure. The VM
checks these against its instruction and requires the configured adapter-role
quorum. It preserves failed attempts, rejects cross-payment reference reuse and
does not overwrite a success. Closing requires every net payment to be confirmed.
A signed bank-adapter report is trusted external evidence, not a cryptographic
proof of a bank transfer.

For an ERC-20 payment, retain the signed transaction hash. An RPC timeout or an
absent receipt leaves that attempt open. Use `observe-failure` and
`reconcile-failure` only for a finalized, reverted transaction. The workflow
keeps the old attempt and requires fresh debtor approval before binding another
transaction. If its instruction has expired, use `renew-instruction` with the
same debtor's fresh approval, then sign and bind the replacement transaction.
A successful transaction is reconciled with `observe-transfer`
and `reconcile-transfer`. A successful receipt cannot authorize a retry.

When the vendored OpenSSL on macOS cannot locate trusted roots, run the CLI
with `SSL_CERT_FILE=/etc/ssl/cert.pem` to use the operating system's CA bundle.

## Current limits

- This profile is `validator_visible`. Validators and readers of an exposed RPC
  can read parties and amounts; deploy RPC access controls at the network boundary.
- Business approvals use the signing suite selected by the canonical deployment policy. These validator-visible transitions do not provide a confidential invoice computation.
- Netting accepts one explicitly identified unit, up to 1,000 obligations per
  batch, with integer amounts and net positions bounded by 9,007,199,254,740,991.
  It does not convert currencies, infer maturity/disputes or establish the legal
  effect of multilateral netting.
- Active cases, obligations and batches each have a 10,000-entry cap. Each
  payment stores at most 32 results. Closed batches can be archived against
  their snapshot digest. Request receipts and replay identifiers are retained.
- Resource changes require an explicit approved migration. The VM enforces
  unit and supply conservation. Pending or assigned obligations constrain
  cancellation, and completed payments cannot be reversed by replacing their
  result.
- Token observations use the configured Avalanche C-Chain RPC and an approved
  adapter quorum. ERP/bank APIs, an independent cross-chain consensus
  verifier, hidden-invoice MPC/ZK netting and jurisdiction-policy federation
  each need a separate integration and acceptance record.

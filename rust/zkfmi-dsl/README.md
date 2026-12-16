# zkfmi-dsl

A small, checked JSON workflow definition for zkFMI applications. It defines
states, approval roles, bounded resources and intercompany clearing actions.
This package is separate from the existing QOMM pricing DSL.

In the supported repository build environment:

```sh
cargo run --manifest-path rust/Cargo.toml -p zkfmi-dsl -- check ../defmi/examples/group-netting/workflow.json
cargo run --manifest-path rust/Cargo.toml -p zkfmi-dsl -- compile ../defmi/examples/group-netting/workflow.json
cargo run --manifest-path rust/Cargo.toml -p zkfmi-dsl -- graph ../defmi/examples/group-netting/workflow.json
```

Run these from the `zkpi` checkout with its sibling `defmi` checkout. `check`
returns the application identity, normalized definition digest and visibility;
`compile` emits the checked canonical JSON; `graph` emits Mermaid for the same
definition. Invalid/duplicate JSON keys, unknown fields, unreachable states,
unit mismatches, unreachable role quorums within the definition, and unsupported
privacy backends fail with a nonzero exit code. Deployment validation separately
checks whether the configured actors can satisfy each quorum.

The wire format is `zkfmi-workflow/v1`. Only `validator_visible` is implemented by
the accompanying workflow host. A declaration does not install a private circuit
or prove an external invoice/payment. The SDK binds a validated program, public
actors and entity quorums into a deployment digest; its VM host applies the
definition to the canonical state. See the sibling DeFMI workflow README for the
actual five-node launcher, signed requests and external result boundary.

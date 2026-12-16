//! Deterministic business workflow definitions. Amounts are unsigned integers
//! in an explicit unit. No floating point, arbitrary code, network IO or clock.
//! This compiler supports validator-visible state; secret expressions require
//! a separately installed proof/MPC backend and are rejected here.
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub type Result<T> = std::result::Result<T, String>;
pub const MAX_SOURCE_BYTES: usize = 1 << 20;
pub const MAX_AMOUNT: u64 = 9_007_199_254_740_991;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Program {
    pub format: String,
    pub application: String,
    pub version: u32,
    pub visibility: String,
    pub initial_phase: String,
    pub phases: BTreeSet<String>,
    pub resources: BTreeMap<String, Resource>,
    pub roles: BTreeMap<String, usize>,
    pub transitions: BTreeMap<String, Transition>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Resource {
    pub unit: String,
    pub scope: Scope,
    pub initial: u64,
    pub maximum: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    Shared,
    Case,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub unit: String,
    pub minimum: u64,
    pub maximum: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Transition {
    pub from: String,
    pub to: String,
    pub roles: BTreeSet<String>,
    pub inputs: BTreeMap<String, Input>,
    pub moves: Vec<Move>,
    #[serde(default)]
    pub external: Option<External>,
    #[serde(default)]
    pub clearing: Option<Clearing>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Clearing {
    RecordObligation { unit: String },
    NetObligations { unit: String },
    DispatchPayments { channel: String },
    RecordPaymentResult { channel: String },
    BindTokenTransaction { channel: String },
    CloseBatch,
    ArchiveBatch,
    ControlObligation,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Move {
    pub from: String,
    pub to: String,
    pub amount: Amount,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Amount {
    Input { name: String },
    Remaining,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum External {
    Request { channel: String, resource: String },
    Confirm { channel: String },
    Reject { channel: String },
}

pub fn identifier(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 64
        || !value.as_bytes()[0].is_ascii_lowercase()
        || !value
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(&c))
    {
        return Err(format!("invalid identifier: {value}"));
    }
    Ok(())
}

pub fn compile(source: &[u8]) -> Result<Program> {
    if source.is_empty() || source.len() > MAX_SOURCE_BYTES {
        return Err("definition must contain 1..=1 MiB".into());
    }
    // Reject duplicate JSON members rather than silently letting the last value
    // decide which rule was signed. Recursion remains serde_json's bounded default.
    let mut decoder = serde_json::Deserializer::from_slice(source);
    let _: UniqueJson = Deserialize::deserialize(&mut decoder).map_err(|e| e.to_string())?;
    decoder.end().map_err(|e| e.to_string())?;
    let program: Program = serde_json::from_slice(source).map_err(|e| e.to_string())?;
    program.validate()?;
    Ok(program)
}

impl Program {
    pub fn validate(&self) -> Result<()> {
        identifier(&self.application)?;
        if self.format != "zkfmi-workflow/v1" || self.version == 0 {
            return Err("unsupported format or zero application version".into());
        }
        if self.visibility != "validator_visible" {
            return Err("this backend only implements validator_visible; private workflows need an installed proof/MPC backend".into());
        }
        if self.phases.is_empty()
            || self.phases.len() > 64
            || !self.phases.contains(&self.initial_phase)
            || self.resources.len() > 64
            || self.roles.is_empty()
            || self.roles.len() > 32
            || self.transitions.is_empty()
            || self.transitions.len() > 128
        {
            return Err("invalid collection bounds or missing initial phase".into());
        }
        for name in &self.phases {
            identifier(name)?;
        }
        for (name, resource) in &self.resources {
            identifier(name)?;
            identifier(&resource.unit)?;
            if resource.initial > resource.maximum
                || resource.maximum > MAX_AMOUNT
                || (resource.scope == Scope::Case && resource.initial != 0)
            {
                return Err(format!(
                    "resource {name}: invalid bounds; case resources start at zero"
                ));
            }
        }
        for (role, quorum) in &self.roles {
            identifier(role)?;
            if !(1..=64).contains(quorum) {
                return Err(format!("role {role}: quorum outside 1..=64"));
            }
        }
        let mut reachable = BTreeSet::from([self.initial_phase.clone()]);
        for (name, transition) in &self.transitions {
            identifier(name)?;
            if !self.phases.contains(&transition.from)
                || !self.phases.contains(&transition.to)
                || transition.to == self.initial_phase
                || transition.roles.is_empty()
                || transition.moves.len() > 64
                || transition.inputs.len() > 32
            {
                return Err(format!(
                    "transition {name}: invalid phases, roles or collection bounds"
                ));
            }
            for role in &transition.roles {
                if !self.roles.contains_key(role) {
                    return Err(format!("transition {name}: unknown role {role}"));
                }
            }
            for (input, bounds) in &transition.inputs {
                identifier(input)?;
                identifier(&bounds.unit)?;
                if bounds.minimum > bounds.maximum || bounds.maximum > MAX_AMOUNT {
                    return Err(format!("transition {name}: invalid input bounds"));
                }
            }
            let mut used = BTreeSet::new();
            for movement in &transition.moves {
                let from = self
                    .resources
                    .get(&movement.from)
                    .ok_or("move source is undeclared")?;
                let to = self
                    .resources
                    .get(&movement.to)
                    .ok_or("move destination is undeclared")?;
                if movement.from == movement.to || from.unit != to.unit {
                    return Err(format!(
                        "transition {name}: moves require different resources of the same unit"
                    ));
                }
                if let Amount::Input { name: input } = &movement.amount {
                    let bounds = transition
                        .inputs
                        .get(input)
                        .ok_or("move input is undeclared")?;
                    if bounds.unit != from.unit {
                        return Err("move input unit does not match resource".into());
                    }
                    used.insert(input.clone());
                }
            }
            if used != transition.inputs.keys().cloned().collect() {
                return Err(format!("transition {name}: unused input"));
            }
            if let Some(clearing) = &transition.clearing {
                if transition.external.is_some()
                    || !transition.moves.is_empty()
                    || !transition.inputs.is_empty()
                {
                    return Err("clearing transitions cannot mix resource moves, inputs or external actions".into());
                }
                match clearing {
                    Clearing::RecordObligation { unit } | Clearing::NetObligations { unit } => {
                        identifier(unit)?
                    }
                    Clearing::DispatchPayments { channel }
                    | Clearing::RecordPaymentResult { channel }
                    | Clearing::BindTokenTransaction { channel } => identifier(channel)?,
                    Clearing::CloseBatch | Clearing::ArchiveBatch | Clearing::ControlObligation => {
                        ()
                    }
                }
            }
            if let Some(external) = &transition.external {
                let channel = match external {
                    External::Request { channel, resource } => {
                        let spec = self
                            .resources
                            .get(resource)
                            .ok_or("external resource is undeclared")?;
                        if spec.scope != Scope::Case || !transition.moves.is_empty() {
                            return Err(
                                "external request reads a case resource without moving it".into()
                            );
                        }
                        channel
                    }
                    External::Confirm { channel } | External::Reject { channel } => channel,
                };
                identifier(channel)?;
            }
        }
        loop {
            let before = reachable.len();
            for transition in self.transitions.values() {
                if reachable.contains(&transition.from) {
                    reachable.insert(transition.to.clone());
                }
            }
            if before == reachable.len() {
                break;
            }
        }
        if reachable != self.phases {
            return Err("definition contains unreachable phases".into());
        }
        Ok(())
    }

    /// Hash normalized, checked bytes, with an explicit versioned domain.
    pub fn digest(&self) -> Result<String> {
        self.validate()?;
        hash("zkfmi:workflow:program:v1", self)
    }

    pub fn mermaid(&self) -> Result<String> {
        self.validate()?;
        let ids: BTreeMap<_, _> = self
            .phases
            .iter()
            .enumerate()
            .map(|(i, p)| (p, i))
            .collect();
        let mut out = String::from("stateDiagram-v2\n");
        for (phase, id) in &ids {
            out.push_str(&format!("  state \"{phase}\" as s{id}\n"));
        }
        out.push_str(&format!("  [*] --> s{}\n", ids[&self.initial_phase]));
        for (name, t) in &self.transitions {
            out.push_str(&format!(
                "  s{} --> s{}: {name} / {}\n",
                ids[&t.from],
                ids[&t.to],
                t.roles.iter().cloned().collect::<Vec<_>>().join(" + ")
            ));
        }
        Ok(out)
    }
}

pub fn hash(domain: &str, value: &impl Serialize) -> Result<String> {
    let bytes = serde_json::to_vec(value).map_err(|e| e.to_string())?;
    let mut hash = Sha256::new();
    hash.update((domain.len() as u64).to_be_bytes());
    hash.update(domain.as_bytes());
    hash.update((bytes.len() as u64).to_be_bytes());
    hash.update(bytes);
    Ok(hex::encode(hash.finalize()))
}

struct UniqueJson;
impl<'de> Deserialize<'de> for UniqueJson {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = UniqueJson;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("JSON without duplicate members")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<UniqueJson, A::Error> {
                let mut keys = BTreeSet::new();
                while let Some(key) = map.next_key::<String>()? {
                    if !keys.insert(key) {
                        return Err(serde::de::Error::custom("duplicate JSON member"));
                    }
                    let _: UniqueJson = map.next_value()?;
                }
                Ok(UniqueJson)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<UniqueJson, A::Error> {
                while seq.next_element::<UniqueJson>()?.is_some() {}
                Ok(UniqueJson)
            }
            fn visit_bool<E: serde::de::Error>(
                self,
                _: bool,
            ) -> std::result::Result<UniqueJson, E> {
                Ok(UniqueJson)
            }
            fn visit_i64<E: serde::de::Error>(self, _: i64) -> std::result::Result<UniqueJson, E> {
                Ok(UniqueJson)
            }
            fn visit_u64<E: serde::de::Error>(self, _: u64) -> std::result::Result<UniqueJson, E> {
                Ok(UniqueJson)
            }
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> std::result::Result<UniqueJson, E> {
                Ok(UniqueJson)
            }
            fn visit_str<E: serde::de::Error>(self, _: &str) -> std::result::Result<UniqueJson, E> {
                Ok(UniqueJson)
            }
            fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<UniqueJson, E> {
                Ok(UniqueJson)
            }
        }
        d.deserialize_any(Visitor)
    }
}

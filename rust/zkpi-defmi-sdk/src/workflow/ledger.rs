use super::*;

impl Ledger {
    pub fn migrate(
        &mut self,
        old: &Deployment,
        new: &Deployment,
        migration: &ResourceMigration,
    ) -> Result<()> {
        self.validate(old)?;
        if old.domain != new.domain
            || old.crypto_policy != new.crypto_policy
            || new.program.version <= old.program.version
        {
            return Err(
                "migration requires the same domain/crypto policy and a higher program version"
                    .into(),
            );
        }
        if migration.resources.keys().collect::<BTreeSet<_>>()
            != old.program.resources.keys().collect()
            || migration.resources.values().collect::<BTreeSet<_>>().len()
                != migration.resources.len()
            || migration.phases.keys().cloned().collect::<BTreeSet<_>>() != old.program.phases
        {
            return Err(
                "migration must exhaustively map old resources and phases without merging balances"
                    .into(),
            );
        }
        for (source, destination) in &migration.resources {
            let before = &old.program.resources[source];
            let after = new
                .program
                .resources
                .get(destination)
                .ok_or("migration destination resource is absent")?;
            if before.unit != after.unit
                || before.scope != after.scope
                || before.initial != after.initial
            {
                return Err(
                    "migration cannot change resource units, scope or initial supply".into(),
                );
            }
        }
        for (name, spec) in &new.program.resources {
            if !migration.resources.values().any(|n| n == name) && spec.initial != 0 {
                return Err("new migration resources must start at zero".into());
            }
        }
        if migration
            .phases
            .values()
            .any(|p| !new.program.phases.contains(p))
        {
            return Err("migration destination phase is absent".into());
        }
        let mut next = self.clone();
        next.shared = new
            .program
            .resources
            .iter()
            .filter(|(_, r)| r.scope == Scope::Shared)
            .map(|(n, _)| (n.clone(), 0))
            .collect();
        for (name, amount) in &self.shared {
            next.shared
                .insert(migration.resources[name].clone(), *amount);
        }
        for (id, case) in &mut next.cases {
            case.phase = migration.phases[&self.cases[id].phase].clone();
            case.balances = new
                .program
                .resources
                .iter()
                .filter(|(_, r)| r.scope == Scope::Case)
                .map(|(n, _)| (n.clone(), 0))
                .collect();
            for (name, amount) in &self.cases[id].balances {
                case.balances
                    .insert(migration.resources[name].clone(), *amount);
            }
        }
        next.deployment_digest = new.digest()?;
        next.validate(new)?;
        *self = next;
        Ok(())
    }
    pub fn new(deployment: &Deployment) -> Result<Self> {
        Ok(Self {
            deployment_digest: deployment.digest()?,
            revision: 0,
            shared: deployment
                .program
                .resources
                .iter()
                .filter(|(_, r)| r.scope == Scope::Shared)
                .map(|(n, r)| (n.clone(), r.initial))
                .collect(),
            cases: BTreeMap::new(),
            obligations: BTreeMap::new(),
            batches: BTreeMap::new(),
            receipts: BTreeMap::new(),
            archived_batches: BTreeMap::new(),
        })
    }

    pub fn validate(&self, deployment: &Deployment) -> Result<()> {
        if self.deployment_digest != deployment.digest()?
            || self.cases.len() > LIMIT
            || self.obligations.len() > LIMIT
            || self.batches.len() > LIMIT
        {
            return Err("wrong deployment or workflow capacity exceeded".into());
        }
        if self.revision != self.receipts.len() as u64 {
            return Err("revision/receipt count mismatch".into());
        }
        let shared: BTreeSet<_> = deployment
            .program
            .resources
            .iter()
            .filter(|(_, r)| r.scope == Scope::Shared)
            .map(|(n, _)| n)
            .collect();
        let local: BTreeSet<_> = deployment
            .program
            .resources
            .iter()
            .filter(|(_, r)| r.scope == Scope::Case)
            .map(|(n, _)| n)
            .collect();
        if self.shared.keys().collect::<BTreeSet<_>>() != shared {
            return Err("invalid shared resource set".into());
        }
        for case in self.cases.values() {
            if !deployment.program.phases.contains(&case.phase)
                || case.balances.keys().collect::<BTreeSet<_>>() != local
            {
                return Err("invalid case phase or resource set".into());
            }
        }
        let mut totals: BTreeMap<String, u128> = BTreeMap::new();
        let mut initial: BTreeMap<String, u128> = BTreeMap::new();
        for (name, spec) in &deployment.program.resources {
            *initial.entry(spec.unit.clone()).or_default() += spec.initial as u128;
            let values: Vec<_> = if spec.scope == Scope::Shared {
                vec![self.shared[name]]
            } else {
                self.cases.values().map(|c| c.balances[name]).collect()
            };
            for value in values {
                if value > spec.maximum {
                    return Err("resource maximum exceeded".into());
                }
                *totals.entry(spec.unit.clone()).or_default() += value as u128;
            }
            totals.entry(spec.unit.clone()).or_default();
        }
        if totals != initial {
            return Err("resource conservation failed".into());
        }
        let mut documents = BTreeSet::new();
        let mut archived_cases = BTreeSet::new();
        for (id, archive) in &self.archived_batches {
            identifier(id)?;
            digest(&archive.snapshot_digest)?;
            if self.cases.contains_key(id) || self.batches.contains_key(id) {
                return Err("archived case recreated".into());
            }
            for case in &archive.case_ids {
                identifier(case)?;
                if self.cases.contains_key(case) || !archived_cases.insert(case) {
                    return Err("archived source case recreated".into());
                }
            }
            for (obligation, (debtor, document)) in &archive.obligation_documents {
                identifier(obligation)?;
                identifier(debtor)?;
                digest(document)?;
                if self.obligations.contains_key(obligation)
                    || !documents.insert((debtor, document))
                {
                    return Err("archived obligation or invoice document reused".into());
                }
            }
        }
        for (id, obligation) in &self.obligations {
            identifier(id)?;
            validate_obligation(obligation, deployment)?;
            if !self.cases.contains_key(&obligation.case_id) {
                return Err("obligation has no source case".into());
            }
            if !documents.insert((&obligation.debtor, &obligation.document_digest)) {
                return Err("duplicate debtor invoice document".into());
            }
            if let Some(batch) = &obligation.batch {
                if !self
                    .batches
                    .get(batch)
                    .is_some_and(|b| b.obligation_ids.contains(id))
                {
                    return Err("orphaned obligation assignment".into());
                }
            }
        }
        let mut external_references = BTreeMap::new();
        let mut token_transaction_hashes = BTreeSet::new();
        for (id, archive) in &self.archived_batches {
            for (chain, tx, _) in &archive.token_transfers {
                token_transaction_hashes.insert((*chain, tx.clone()));
            }
            for (channel, reference) in &archive.external_references {
                if external_references
                    .insert(
                        (Some(channel.clone()), reference.clone()),
                        format!("archived:{id}"),
                    )
                    .is_some()
                {
                    return Err("archived payment reference reused".into());
                }
            }
        }
        for batch in self.batches.values() {
            for payment in &batch.payments {
                if payment.attempts.is_empty() {
                    if let (Some(instruction), Some(tx)) =
                        (&payment.transfer, &payment.transaction_hash)
                    {
                        token_transaction_hashes.insert((instruction.asset.chain_id, tx.clone()));
                    }
                }
            }
        }
        for (id, batch) in &self.batches {
            if !self.cases.contains_key(id) {
                return Err("batch has no case".into());
            }
            let expected = net(id, &batch.obligation_ids, &batch.unit, &self.obligations)?;
            if batch.positions != expected.positions
                || batch.payments.len() != expected.payments.len()
            {
                return Err("netting positions or payment count mismatch".into());
            }
            for (payment, expected) in batch.payments.iter().zip(&expected.payments) {
                if payment.id != expected.id
                    || payment.debtor != expected.debtor
                    || payment.creditor != expected.creditor
                    || payment.unit != expected.unit
                    || payment.amount != expected.amount
                {
                    return Err("payment differs from netting result".into());
                }
                if payment.results.len() > 32 {
                    return Err("payment result history capacity exceeded".into());
                }
                if let Some(transfer) = &payment.transfer {
                    transfer.validate()?;
                    if payment.channel.is_none() {
                        return Err("undispatched token instruction".into());
                    }
                }
                if let Some(tx) = &payment.transaction_hash {
                    digest(
                        tx.strip_prefix("0x")
                            .ok_or("transaction hash requires 0x prefix")?,
                    )?;
                    if payment.transfer.is_none() {
                        return Err("transaction binding requires a token instruction".into());
                    }
                }
                if payment.attempts.len() > 32 {
                    return Err("token attempt history capacity exceeded".into());
                }
                if !payment.attempts.is_empty()
                    && payment.transaction_hash.as_ref()
                        != payment.attempts.last().map(|a| &a.transaction_hash)
                    && !(payment.transaction_hash.is_none()
                        && payment.attempts.last().is_some_and(|a| a.failure.is_some()))
                {
                    return Err("current token transaction differs from latest attempt".into());
                }
                for (i, attempt) in payment.attempts.iter().enumerate() {
                    let rail = deployment
                        .token_rails
                        .get(
                            payment
                                .channel
                                .as_ref()
                                .ok_or("token attempt has no channel")?,
                        )
                        .ok_or("token attempt has no approved rail")?;
                    if attempt.instruction
                        != rail.instruction(
                            &deployment.domain,
                            payment,
                            attempt.instruction.valid_after,
                            attempt.instruction.valid_until,
                        )?
                    {
                        return Err(
                            "token attempt instruction differs from approved payment".into()
                        );
                    }
                    digest(
                        attempt
                            .transaction_hash
                            .strip_prefix("0x")
                            .ok_or("transaction hash requires 0x prefix")?,
                    )?;
                    if !token_transaction_hashes.insert((
                        attempt.instruction.asset.chain_id,
                        attempt.transaction_hash.clone(),
                    )) {
                        return Err("token transaction hash reused".into());
                    }
                    if let Some(failure) = &attempt.failure {
                        validate_token_failure(&attempt.instruction, failure, u64::MAX)?;
                        if failure.transaction_hash != attempt.transaction_hash {
                            return Err("failed receipt differs from bound attempt".into());
                        }
                    } else if i + 1 != payment.attempts.len() {
                        return Err("unknown token attempt was replaced".into());
                    }
                }
                if let Some(last) = payment.attempts.last() {
                    if last.failure.is_none()
                        && payment.transfer.as_ref() != Some(&last.instruction)
                    {
                        return Err("pending token attempt instruction was replaced".into());
                    }
                }
                for (index, result) in payment.results.iter().enumerate() {
                    if payment.channel.is_none() {
                        return Err("undispatched payment has result".into());
                    }
                    digest(&result.evidence_digest)?;
                    external_reference(&result.external_reference)?;
                    match (&payment.transfer, &result.token_observation) {
                        (Some(instruction), Some(observation)) => {
                            if payment.transaction_hash.as_ref()
                                != Some(&observation.transaction_hash)
                            {
                                return Err("result transaction was not bound by the payer".into());
                            }
                            validate_token_observation(instruction, observation, u64::MAX)?;
                            if payment.attempts.last().is_some_and(|a| a.failure.is_some()) {
                                return Err("failed attempt cannot settle".into());
                            }
                            if !result.succeeded
                                || result.evidence_digest != observation.receipt_digest
                                || result.external_reference != token_reference(observation)
                            {
                                return Err(
                                    "token result differs from its accepted observation".into()
                                );
                            }
                        }
                        (None, None) => (),
                        _ => {
                            return Err("token payments require typed finality observations".into())
                        }
                    }
                    if result.succeeded && index + 1 != payment.results.len() {
                        return Err("successful payment result was replaced".into());
                    }
                    if external_references
                        .insert(
                            (payment.channel.clone(), result.external_reference.clone()),
                            payment.id.clone(),
                        )
                        .is_some_and(|old| old != payment.id)
                    {
                        return Err("external reference reused for another payment".into());
                    }
                }
                if batch.closed && !payment.results.last().is_some_and(|r| r.succeeded) {
                    return Err("unpaid closed batch".into());
                }
            }
            if batch
                .obligation_ids
                .iter()
                .any(|o| self.obligations[o].batch.as_ref() != Some(id))
            {
                return Err("batch does not own every obligation".into());
            }
        }
        Ok(())
    }

    /// Transactional: authentication, stale revision, limits or a later action
    /// failing leaves the caller's state unchanged. Same request ID+bytes returns
    /// the original receipt; changed bytes never reuse that identity.
    pub fn apply(
        &mut self,
        deployment: &Deployment,
        signed: &SignedRequest,
        now: u64,
    ) -> Result<Receipt> {
        self.validate(deployment)?;
        let request = &signed.request;
        identifier(&request.request_id)?;
        identifier(&request.case_id)?;
        if request.deployment_digest != self.deployment_digest {
            return Err("request targets a different deployment".into());
        }
        let transition = deployment
            .program
            .transitions
            .get(&request.transition)
            .ok_or("unknown transition")?;
        let actors = authenticate(deployment, signed, now)?;
        for role in &transition.roles {
            if actors.iter().filter(|a| a.roles.contains(role)).count()
                < deployment.program.roles[role]
            {
                return Err(format!("missing approval quorum for {role}"));
            }
        }
        let request_digest = request.digest()?;
        if let Some(receipt) = self.receipts.get(&request.request_id) {
            if receipt.request_digest == request_digest {
                return Ok(receipt.clone());
            }
            return Err("request ID was reused with different bytes".into());
        }
        if request.expected_revision != self.revision {
            return Err("stale workflow revision; read back and obtain fresh approvals".into());
        }
        if self.archived_batches.contains_key(&request.case_id)
            || self
                .archived_batches
                .values()
                .any(|a| a.case_ids.contains(&request.case_id))
        {
            return Err("archived case cannot be reopened".into());
        }
        let mut next = self.clone();
        let case = next
            .cases
            .entry(request.case_id.clone())
            .or_insert_with(|| Case {
                phase: deployment.program.initial_phase.clone(),
                balances: deployment
                    .program
                    .resources
                    .iter()
                    .filter(|(_, r)| r.scope == Scope::Case)
                    .map(|(n, r)| (n.clone(), r.initial))
                    .collect(),
            });
        if case.phase != transition.from {
            return Err("transition is not allowed in this phase".into());
        }
        if request.inputs.keys().collect::<BTreeSet<_>>()
            != transition.inputs.keys().collect::<BTreeSet<_>>()
        {
            return Err("wrong input fields".into());
        }
        for (name, spec) in &transition.inputs {
            if !(spec.minimum..=spec.maximum).contains(&request.inputs[name]) {
                return Err(format!("input {name} outside declared bounds"));
            }
        }
        if transition.external.is_some() {
            return Err(
                "resource external adapter is not installed; use clearing payment actions".into(),
            );
        }
        for movement in &transition.moves {
            let from_spec = &deployment.program.resources[&movement.from];
            let to_spec = &deployment.program.resources[&movement.to];
            let source = if from_spec.scope == Scope::Shared {
                next.shared[&movement.from]
            } else {
                case.balances[&movement.from]
            };
            let destination = if to_spec.scope == Scope::Shared {
                next.shared[&movement.to]
            } else {
                case.balances[&movement.to]
            };
            let amount = match &movement.amount {
                Amount::Input { name } => request.inputs[name],
                Amount::Remaining => source,
            };
            let source = source
                .checked_sub(amount)
                .ok_or("insufficient resource balance")?;
            let destination = destination
                .checked_add(amount)
                .filter(|v| *v <= to_spec.maximum)
                .ok_or("resource overflow or maximum exceeded")?;
            if from_spec.scope == Scope::Shared {
                next.shared.insert(movement.from.clone(), source);
            } else {
                case.balances.insert(movement.from.clone(), source);
            }
            if to_spec.scope == Scope::Shared {
                next.shared.insert(movement.to.clone(), destination);
            } else {
                case.balances.insert(movement.to.clone(), destination);
            }
        }
        case.phase = transition.to.clone();
        next.clearing(
            deployment,
            request,
            transition.clearing.as_ref(),
            &actors,
            now,
        )?;
        next.revision = next.revision.checked_add(1).ok_or("revision overflow")?;
        let state_digest = hash(
            "zkfmi:workflow:result:v1",
            &(
                &next.deployment_digest,
                next.revision,
                &next.shared,
                &next.cases,
                &next.obligations,
                &next.batches,
                &next.archived_batches,
            ),
        )?;
        let receipt = Receipt {
            request_digest,
            revision: next.revision,
            case_id: request.case_id.clone(),
            phase: transition.to.clone(),
            state_digest,
        };
        next.receipts
            .insert(request.request_id.clone(), receipt.clone());
        next.validate(deployment)?;
        *self = next;
        Ok(receipt)
    }
}

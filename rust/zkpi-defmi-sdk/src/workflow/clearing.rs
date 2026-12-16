use super::*;

impl Ledger {
    pub(super) fn clearing(
        &mut self,
        deployment: &Deployment,
        request: &Request,
        action: Option<&Clearing>,
        actors: &[&Actor],
        now: u64,
    ) -> Result<()> {
        match (action, request.command.as_ref()) {
            (None, None) => Ok(()),
            (
                Some(Clearing::RecordObligation { unit: expected }),
                Some(Command::Record {
                    obligation_id,
                    debtor,
                    creditor,
                    unit,
                    amount,
                    document_digest,
                }),
            ) => {
                identifier(obligation_id)?;
                let obligation = Obligation {
                    case_id: request.case_id.clone(),
                    debtor: debtor.clone(),
                    creditor: creditor.clone(),
                    unit: unit.clone(),
                    amount: *amount,
                    document_digest: document_digest.clone(),
                    batch: None,
                    status: ObligationStatus::Active,
                    status_history: Vec::new(),
                };
                validate_obligation(&obligation, deployment)?;
                if unit != expected
                    || self.obligations.contains_key(obligation_id)
                    || self
                        .obligations
                        .values()
                        .any(|o| o.case_id == request.case_id)
                {
                    return Err("unit mismatch or duplicate obligation ID".into());
                }
                consent(deployment, actors, [debtor, creditor])?;
                self.obligations.insert(obligation_id.clone(), obligation);
                Ok(())
            }
            (Some(Clearing::NetObligations { unit }), Some(Command::Net { obligation_ids })) => {
                if self.batches.contains_key(&request.case_id) {
                    return Err("batch already exists".into());
                }
                let batch = net(&request.case_id, obligation_ids, unit, &self.obligations)?;
                for id in obligation_ids {
                    let obligation = &self.obligations[id];
                    if obligation.batch.is_some() {
                        return Err("obligation is already assigned to a batch".into());
                    }
                    consent(
                        deployment,
                        actors,
                        [&obligation.debtor, &obligation.creditor],
                    )?;
                }
                for id in obligation_ids {
                    self.obligations.get_mut(id).unwrap().batch = Some(request.case_id.clone());
                }
                self.batches.insert(request.case_id.clone(), batch);
                Ok(())
            }
            (Some(Clearing::DispatchPayments { channel }), Some(Command::Dispatch)) => {
                if deployment.token_rails.contains_key(channel) {
                    return Err("token rail requires a bounded token dispatch".into());
                }
                let batch = self
                    .batches
                    .get_mut(&request.case_id)
                    .ok_or("batch not found")?;
                if batch.closed || batch.payments.iter().any(|p| p.channel.is_some()) {
                    return Err("batch closed or already dispatched".into());
                }
                // Every payer authorizes its actual net payment, not just the
                // company operating the clearing service.
                for payment in &mut batch.payments {
                    consent(deployment, actors, [&payment.debtor])?;
                    payment.channel = Some(channel.clone());
                }
                Ok(())
            }
            (
                Some(Clearing::DispatchPayments { channel }),
                Some(Command::DispatchTokens { valid_until }),
            ) => {
                let rail = deployment
                    .token_rails
                    .get(channel)
                    .ok_or("token channel is not configured")?;
                let batch = self
                    .batches
                    .get_mut(&request.case_id)
                    .ok_or("batch not found")?;
                if batch.closed || batch.payments.iter().any(|p| p.channel.is_some()) {
                    return Err("batch closed or already dispatched".into());
                }
                for payment in &mut batch.payments {
                    consent(deployment, actors, [&payment.debtor])?;
                    payment.transfer =
                        Some(rail.instruction(&deployment.domain, payment, now, *valid_until)?);
                    payment.channel = Some(channel.clone());
                }
                Ok(())
            }
            (
                Some(Clearing::RecordPaymentResult { channel }),
                Some(Command::TokenResult {
                    payment_id,
                    observation,
                }),
            ) => {
                let batch = self
                    .batches
                    .get_mut(&request.case_id)
                    .ok_or("batch not found")?;
                let payment = batch
                    .payments
                    .iter_mut()
                    .find(|p| &p.id == payment_id)
                    .ok_or("payment not found")?;
                if batch.closed
                    || payment.channel.as_ref() != Some(channel)
                    || payment.results.last().is_some_and(|r| r.succeeded)
                {
                    return Err(
                        "wrong token channel, closed batch or already successful payment".into(),
                    );
                }
                validate_token_observation(
                    payment
                        .transfer
                        .as_ref()
                        .ok_or("payment has no token instruction")?,
                    observation,
                    now,
                )?;
                if payment.transaction_hash.as_ref() != Some(&observation.transaction_hash) {
                    return Err("token receipt does not match the payer-bound transaction".into());
                }
                if payment.attempts.last().is_some_and(|a| a.failure.is_some()) {
                    return Err("failed token attempt cannot settle".into());
                }
                // The configured adapter quorum signs a typed RPC observation.
                // This trust model is explicit; it is not a light-client proof.
                payment.results.push(PaymentResult {
                    external_reference: token_reference(observation),
                    evidence_digest: observation.receipt_digest.clone(),
                    succeeded: true,
                    token_observation: Some(observation.clone()),
                });
                Ok(())
            }
            (
                Some(Clearing::RecordPaymentResult { channel }),
                Some(Command::TokenFailure {
                    payment_id,
                    observation,
                }),
            ) => {
                let batch = self
                    .batches
                    .get_mut(&request.case_id)
                    .ok_or("batch not found")?;
                let payment = batch
                    .payments
                    .iter_mut()
                    .find(|p| &p.id == payment_id)
                    .ok_or("payment not found")?;
                if batch.closed
                    || payment.channel.as_ref() != Some(channel)
                    || payment.results.last().is_some_and(|r| r.succeeded)
                {
                    return Err(
                        "wrong token channel, closed batch or already successful payment".into(),
                    );
                }
                let instruction = payment
                    .transfer
                    .as_ref()
                    .ok_or("payment has no token instruction")?;
                validate_token_failure(instruction, observation, now)?;
                if payment.transaction_hash.as_ref() != Some(&observation.transaction_hash) {
                    return Err("failed receipt differs from payer-bound transaction".into());
                }
                if payment.attempts.is_empty() {
                    payment.attempts.push(TokenAttempt {
                        instruction: instruction.clone(),
                        transaction_hash: observation.transaction_hash.clone(),
                        failure: None,
                    });
                }
                let attempt = payment.attempts.last_mut().ok_or("missing token attempt")?;
                if attempt.failure.is_some()
                    || attempt.instruction != *instruction
                    || attempt.transaction_hash != observation.transaction_hash
                {
                    return Err("failed receipt differs from pending token attempt".into());
                }
                attempt.failure = Some(observation.clone());
                Ok(())
            }
            (
                Some(Clearing::BindTokenTransaction { channel }),
                Some(Command::RenewTokenInstruction {
                    payment_id,
                    valid_until,
                }),
            ) => {
                let rail = deployment
                    .token_rails
                    .get(channel)
                    .ok_or("token channel is not configured")?;
                let batch = self
                    .batches
                    .get_mut(&request.case_id)
                    .ok_or("batch not found")?;
                let payment = batch
                    .payments
                    .iter_mut()
                    .find(|p| &p.id == payment_id)
                    .ok_or("payment not found")?;
                if batch.closed
                    || payment.channel.as_ref() != Some(channel)
                    || payment.results.last().is_some_and(|r| r.succeeded)
                    || !payment.attempts.last().is_some_and(|a| a.failure.is_some())
                {
                    return Err("renewal requires an affirmatively failed token attempt".into());
                }
                consent(deployment, actors, [&payment.debtor])?;
                payment.transfer =
                    Some(rail.instruction(&deployment.domain, payment, now, *valid_until)?);
                payment.transaction_hash = None;
                Ok(())
            }
            (
                Some(Clearing::BindTokenTransaction { channel }),
                Some(Command::BindTokenTransaction {
                    payment_id,
                    transaction_hash,
                }),
            ) => {
                digest(
                    transaction_hash
                        .strip_prefix("0x")
                        .ok_or("transaction hash requires 0x prefix")?,
                )?;
                let batch = self
                    .batches
                    .get_mut(&request.case_id)
                    .ok_or("batch not found")?;
                let payment = batch
                    .payments
                    .iter_mut()
                    .find(|p| &p.id == payment_id)
                    .ok_or("payment not found")?;
                if batch.closed
                    || payment.channel.as_ref() != Some(channel)
                    || payment.transfer.is_none()
                    || payment.results.last().is_some_and(|r| r.succeeded)
                    || (payment.transaction_hash.is_some()
                        && !payment.attempts.last().is_some_and(|a| a.failure.is_some()))
                    || payment
                        .transfer
                        .as_ref()
                        .is_some_and(|i| now < i.valid_after || now >= i.valid_until)
                {
                    return Err(
                        "token transaction can only be bound once to an open dispatched payment"
                            .into(),
                    );
                }
                consent(deployment, actors, [&payment.debtor])?;
                if payment
                    .attempts
                    .iter()
                    .any(|a| a.transaction_hash == *transaction_hash)
                {
                    return Err("token transaction hash already attempted".into());
                }
                payment.attempts.push(TokenAttempt {
                    instruction: payment
                        .transfer
                        .as_ref()
                        .ok_or("missing token instruction")?
                        .clone(),
                    transaction_hash: transaction_hash.clone(),
                    failure: None,
                });
                payment.transaction_hash = Some(transaction_hash.clone());
                Ok(())
            }
            (
                Some(Clearing::RecordPaymentResult { channel: expected }),
                Some(Command::PaymentResult {
                    payment_id,
                    debtor,
                    creditor,
                    unit,
                    amount,
                    channel,
                    external_reference,
                    evidence_digest,
                    succeeded,
                }),
            ) => {
                self::external_reference(external_reference)?;
                digest(evidence_digest)?;
                let batch = self
                    .batches
                    .get_mut(&request.case_id)
                    .ok_or("batch not found")?;
                let payment = batch
                    .payments
                    .iter_mut()
                    .find(|p| &p.id == payment_id)
                    .ok_or("payment not found")?;
                if payment.transfer.is_some() || deployment.token_rails.contains_key(channel) {
                    return Err("token payments require a typed accepted-chain observation".into());
                }
                if batch.closed || channel != expected || payment.channel.as_ref() != Some(channel)
                {
                    return Err("wrong external channel or closed batch".into());
                }
                if &payment.debtor != debtor
                    || &payment.creditor != creditor
                    || &payment.unit != unit
                    || &payment.amount != amount
                {
                    return Err("external result parties, amount or unit differ from the payment instruction".into());
                }
                if payment.results.last().is_some_and(|r| r.succeeded) {
                    return Err("successful payment cannot be replaced".into());
                }
                // The transition's configured adapter role attests the result.
                // This is a trust boundary; the host never claims to inspect a bank.
                payment.results.push(PaymentResult {
                    external_reference: external_reference.clone(),
                    evidence_digest: evidence_digest.clone(),
                    succeeded: *succeeded,
                    token_observation: None,
                });
                Ok(())
            }
            (Some(Clearing::CloseBatch), Some(Command::Close)) => {
                let batch = self
                    .batches
                    .get_mut(&request.case_id)
                    .ok_or("batch not found")?;
                if batch.closed
                    || batch
                        .payments
                        .iter()
                        .any(|p| !p.results.last().is_some_and(|r| r.succeeded))
                {
                    return Err("batch has unconfirmed payments or is already closed".into());
                }
                batch.closed = true;
                Ok(())
            }
            (
                Some(Clearing::ControlObligation),
                Some(Command::Control {
                    obligation_id,
                    status,
                    reason_digest,
                }),
            ) => {
                digest(reason_digest)?;
                let obligation = self
                    .obligations
                    .get_mut(obligation_id)
                    .ok_or("obligation not found")?;
                if obligation.case_id != request.case_id {
                    return Err("obligation control must use its original case".into());
                }
                if obligation.batch.is_some()
                    || obligation.status == ObligationStatus::Cancelled
                    || obligation.status == *status
                {
                    return Err(
                        "assigned, cancelled or unchanged obligation cannot be controlled".into(),
                    );
                }
                consent(
                    deployment,
                    actors,
                    [&obligation.debtor, &obligation.creditor],
                )?;
                obligation.status = *status;
                obligation.status_history.push(ObligationControl {
                    status: *status,
                    reason_digest: reason_digest.clone(),
                    request_id: request.request_id.clone(),
                });
                Ok(())
            }
            (Some(Clearing::ArchiveBatch), Some(Command::Archive { snapshot_digest })) => {
                digest(snapshot_digest)?;
                let payload = self.archive_payload(&request.case_id)?;
                if hash("zkfmi:workflow:archive:v1", &payload)? != *snapshot_digest {
                    return Err("archive does not match the exact closed batch snapshot".into());
                }
                let batch = &self.batches[&request.case_id];
                for id in &batch.obligation_ids {
                    let obligation = &self.obligations[id];
                    consent(
                        deployment,
                        actors,
                        [&obligation.debtor, &obligation.creditor],
                    )?;
                }
                let archive = ArchivedBatch {
                    snapshot_digest: snapshot_digest.clone(),
                    obligation_documents: batch
                        .obligation_ids
                        .iter()
                        .map(|id| {
                            let o = &self.obligations[id];
                            (id.clone(), (o.debtor.clone(), o.document_digest.clone()))
                        })
                        .collect(),
                    external_references: batch
                        .payments
                        .iter()
                        .flat_map(|p| {
                            p.results
                                .iter()
                                .map(|r| (p.channel.clone().unwrap(), r.external_reference.clone()))
                        })
                        .collect(),
                    token_transfers: batch
                        .payments
                        .iter()
                        .flat_map(|p| {
                            if p.attempts.is_empty() {
                                p.results
                                    .iter()
                                    .filter_map(|r| {
                                        r.token_observation.as_ref().map(|o| {
                                            (o.chain_id, o.transaction_hash.clone(), o.log_index)
                                        })
                                    })
                                    .collect::<Vec<_>>()
                            } else {
                                p.attempts
                                    .iter()
                                    .map(|a| {
                                        (
                                            a.instruction.asset.chain_id,
                                            a.transaction_hash.clone(),
                                            u64::MAX,
                                        )
                                    })
                                    .collect::<Vec<_>>()
                            }
                        })
                        .collect(),
                    phase: self.cases[&request.case_id].phase.clone(),
                    case_ids: batch
                        .obligation_ids
                        .iter()
                        .map(|id| self.obligations[id].case_id.clone())
                        .collect(),
                };
                for case in &archive.case_ids {
                    if self.batches.contains_key(case)
                        || self.cases[case].balances.values().any(|v| *v != 0)
                    {
                        return Err(
                            "obligation source case still holds resources or a batch".into()
                        );
                    }
                }
                for case in &archive.case_ids {
                    self.cases.remove(case);
                }
                for id in &batch.obligation_ids {
                    self.obligations.remove(id);
                }
                self.batches.remove(&request.case_id);
                self.cases.remove(&request.case_id);
                self.archived_batches
                    .insert(request.case_id.clone(), archive);
                Ok(())
            }
            _ => Err("command does not match the compiled clearing action".into()),
        }
    }

    /// Export before submitting archive. Consensus reconstructs this exact
    /// payload; replay/document/transfer tombstones remain in canonical state.
    pub fn archive_payload(&self, id: &str) -> Result<serde_json::Value> {
        let batch = self.batches.get(id).ok_or("batch not found")?;
        let case = self.cases.get(id).ok_or("case not found")?;
        if !batch.closed || case.balances.values().any(|v| *v != 0) {
            return Err("only a closed batch with no resource balances can be archived".into());
        }
        let obligations: BTreeMap<_, _> = batch
            .obligation_ids
            .iter()
            .map(|id| {
                Ok((
                    id,
                    self.obligations
                        .get(id)
                        .ok_or("archive obligation not found")?,
                ))
            })
            .collect::<Result<_>>()?;
        // Do not include the mutable phase, revision or deployment digest: the
        // archive transition may change the phase but cannot change its payload.
        Ok(
            serde_json::json!({"domain_schema":"zkfmi:workflow:archive:v1","batch_id":id,"batch":batch,"obligations":obligations}),
        )
    }
}

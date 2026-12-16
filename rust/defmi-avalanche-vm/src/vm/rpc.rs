use super::*;

#[tonic::async_trait]
impl Vm for QommVm {
    async fn initialize(
        &self,
        request: Request<InitializeRequest>,
    ) -> Result<Response<InitializeResponse>, Status> {
        self.initialize_vm(request).await
    }

    async fn set_state(
        &self,
        request: Request<SetStateRequest>,
    ) -> Result<Response<SetStateResponse>, Status> {
        let state = wire::State::try_from(request.into_inner().state)
            .map_err(|_| invalid("unknown Avalanche engine state"))?;
        if state == wire::State::Unspecified {
            return Err(invalid("QOMM VM does not support an unspecified state"));
        }
        let mut guard = self.inner.write().await;
        let runtime = guard
            .as_mut()
            .ok_or_else(|| failed("VM is not initialized"))?;
        runtime.engine_state = state;
        Ok(Response::new(set_state_response(&runtime.last_accepted)))
    }

    async fn shutdown(&self, _request: Request<()>) -> Result<Response<()>, Status> {
        self.shutting_down.store(true, Ordering::Release);
        self.events.notify_waiters();
        let runtime = self.inner.write().await.take();
        if let Some(mut runtime) = runtime {
            for (_, pending) in std::mem::take(&mut runtime.pending_sync_requests) {
                let _ = pending
                    .sender
                    .send(Err("VM shut down during state sync".into()));
            }
            for server in runtime.http_servers.drain(..) {
                server
                    .shutdown()
                    .await
                    .map_err(|error| internal(error.to_string()))?;
            }
            runtime.db.close().await.map_err(db_error)?;
        }
        Ok(Response::new(()))
    }

    async fn create_handlers(
        &self,
        _request: Request<()>,
    ) -> Result<Response<CreateHandlersResponse>, Status> {
        let address = self.get_or_spawn_http_server(true).await?;
        Ok(Response::new(CreateHandlersResponse {
            handlers: vec![Handler {
                prefix: String::new(),
                server_addr: address,
            }],
        }))
    }

    async fn new_http_handler(
        &self,
        _request: Request<()>,
    ) -> Result<Response<NewHttpHandlerResponse>, Status> {
        let address = self.get_or_spawn_http_server(false).await?;
        Ok(Response::new(NewHttpHandlerResponse {
            server_addr: address,
        }))
    }

    async fn wait_for_event(
        &self,
        _request: Request<()>,
    ) -> Result<Response<WaitForEventResponse>, Status> {
        loop {
            if self.shutting_down.load(Ordering::Acquire) {
                return Err(Status::cancelled("VM is shutting down"));
            }
            let notified = self.events.notified();
            let message = {
                let mut guard = self.inner.write().await;
                let runtime = guard
                    .as_mut()
                    .ok_or_else(|| failed("VM is not initialized"))?;
                runtime
                    .engine_events
                    .pop_front()
                    .or_else(|| (!runtime.mempool.is_empty()).then_some(wire::Message::BuildBlock))
            };
            if let Some(message) = message {
                return Ok(Response::new(WaitForEventResponse {
                    message: message as i32,
                }));
            }
            notified.await;
        }
    }

    async fn connected(&self, request: Request<ConnectedRequest>) -> Result<Response<()>, Status> {
        let request = request.into_inner();
        if request.node_id.len() != 20 {
            return Err(invalid("connected peer node ID must contain 20 bytes"));
        }
        let mut guard = self.inner.write().await;
        guard
            .as_mut()
            .ok_or_else(|| failed("VM is not initialized"))?
            .peers
            .insert(request.node_id);
        Ok(Response::new(()))
    }

    async fn disconnected(
        &self,
        request: Request<DisconnectedRequest>,
    ) -> Result<Response<()>, Status> {
        let request = request.into_inner();
        if request.node_id.len() != 20 {
            return Err(invalid("disconnected peer node ID must contain 20 bytes"));
        }
        let mut guard = self.inner.write().await;
        let runtime = guard
            .as_mut()
            .ok_or_else(|| failed("VM is not initialized"))?;
        runtime.peers.remove(&request.node_id);
        let failed_requests = runtime
            .pending_sync_requests
            .iter()
            .filter_map(|(request_id, pending)| {
                (pending.peer == request.node_id).then_some(*request_id)
            })
            .collect::<Vec<_>>();
        for request_id in failed_requests {
            if let Some(pending) = runtime.pending_sync_requests.remove(&request_id) {
                let _ = pending
                    .sender
                    .send(Err("state-sync peer disconnected".into()));
            }
        }
        Ok(Response::new(()))
    }

    async fn build_block(
        &self,
        _request: Request<BuildBlockRequest>,
    ) -> Result<Response<BuildBlockResponse>, Status> {
        loop {
            let preferred = self
                .inner
                .read()
                .await
                .as_ref()
                .ok_or_else(|| failed("VM is not initialized"))?
                .preferred;
            let parent = self.load_block(preferred).await?;
            let mut guard = self.inner.write().await;
            let runtime = guard
                .as_mut()
                .ok_or_else(|| failed("VM is not initialized"))?;
            if runtime.preferred != preferred {
                continue;
            }
            if runtime.engine_state != wire::State::NormalOp {
                return Err(failed("VM is not in normal operation"));
            }
            let mut state = parent.state.clone();
            let block_timestamp = now_seconds().map_err(internal)?.max(parent.block.timestamp);
            let mut transactions = Vec::new();
            let mut receipts = Vec::new();
            let block_height = parent.block.height.saturating_add(1);
            while transactions.len() < MAX_TRANSACTIONS {
                let Some(bytes) = runtime.mempool.pop_front() else {
                    break;
                };
                let id = TransactionEnvelope::decode(&bytes)
                    .and_then(|transaction| transaction.id())
                    .map_err(internal)?;
                runtime.pending.remove(&id);
                match state.apply_with_application_at_height(
                    &bytes,
                    &runtime.authorizer,
                    block_timestamp as u64,
                    block_height,
                    self.application.as_ref(),
                ) {
                    Ok(receipt) => {
                        runtime.processing.insert(id, bytes.clone());
                        transactions.push(bytes);
                        receipts.push(receipt);
                    }
                    Err(reason) if reason.contains("already applied") => {
                        // A peer may win consensus with this gossiped
                        // transaction before the local proposer drains its
                        // copy. It is an accepted duplicate, not an application
                        // rejection; the persisted receipt is authoritative.
                        runtime.rejected.forget(&id);
                    }
                    Err(reason) => runtime.rejected.record(id, reason),
                }
            }
            if transactions.is_empty() {
                return Err(failed("no valid pending transactions"));
            }
            let block = Block {
                parent_id: parent.id,
                timestamp: block_timestamp,
                height: parent.block.height.saturating_add(1),
                transactions,
            };
            let bytes = block.encode().map_err(internal)?;
            let id = block.id().map_err(internal)?;
            let verified = VerifiedBlock {
                block,
                bytes,
                id,
                state,
                receipts,
            };
            runtime.verified.insert(id, verified.clone());
            if !runtime.mempool.is_empty() {
                self.events.notify_one();
            }
            return Ok(Response::new(build_response(&verified)));
        }
    }

    async fn parse_block(
        &self,
        request: Request<ParseBlockRequest>,
    ) -> Result<Response<ParseBlockResponse>, Status> {
        let parsed = parse_block_bytes(request.into_inner().bytes)?;
        Ok(Response::new(parse_response(&parsed)))
    }

    async fn get_block(
        &self,
        request: Request<GetBlockRequest>,
    ) -> Result<Response<GetBlockResponse>, Status> {
        let id = parse_id(&request.into_inner().id, "block ID")?;
        match self.load_block(id).await {
            Ok(block) => Ok(Response::new(GetBlockResponse {
                parent_id: block.block.parent_id.0.to_vec(),
                bytes: block.bytes,
                height: block.block.height,
                timestamp: Some(timestamp(block.block.timestamp)),
                err: wire::Error::Unspecified as i32,
                verify_with_context: false,
            })),
            Err(status) if status.code() == tonic::Code::NotFound => {
                Ok(Response::new(GetBlockResponse {
                    parent_id: Vec::new(),
                    bytes: Vec::new(),
                    height: 0,
                    timestamp: None,
                    err: wire::Error::NotFound as i32,
                    verify_with_context: false,
                }))
            }
            Err(status) => Err(status),
        }
    }

    async fn set_preference(
        &self,
        request: Request<SetPreferenceRequest>,
    ) -> Result<Response<()>, Status> {
        let id = parse_id(&request.into_inner().id, "preferred block ID")?;
        self.load_block(id).await?;
        let mut guard = self.inner.write().await;
        guard
            .as_mut()
            .ok_or_else(|| failed("VM is not initialized"))?
            .preferred = id;
        Ok(Response::new(()))
    }

    async fn health(&self, _request: Request<()>) -> Result<Response<HealthResponse>, Status> {
        let (
            db,
            last,
            pending,
            processing,
            peers,
            node_id,
            genesis_bytes,
            ongoing_sync,
            last_completed_sync,
            sync_running,
            last_sync_error,
            pending_sync_requests,
        ) = {
            let guard = self.inner.read().await;
            let runtime = guard
                .as_ref()
                .ok_or_else(|| failed("VM is not initialized"))?;
            (
                runtime.db.clone(),
                runtime.last_accepted.clone(),
                runtime.pending.len(),
                runtime.processing.len(),
                runtime.peers.len(),
                runtime.node_id.clone(),
                runtime.genesis_bytes.len(),
                runtime.ongoing_sync.clone(),
                runtime.last_completed_sync.clone(),
                runtime.sync_running,
                runtime.last_sync_error.clone(),
                runtime.pending_sync_requests.len(),
            )
        };
        db.health_check().await.map_err(db_error)?;
        let details = serde_json::to_vec(&json!({
            "healthy": true,
            "lastAccepted": last.id.to_string(),
            "height": last.block.height,
            "stateRoot": hex::encode(last.state.root()),
            "pending": pending,
            "processing": processing,
            "peers": peers,
            "nodeIDBytes": node_id.len(),
            "genesisBytes": genesis_bytes,
            "stateSync": {
                "enabled": true,
                "running": sync_running,
                "ongoingHeight": ongoing_sync.as_ref().map(|summary| summary.height),
                "ongoingSummaryID": ongoing_sync
                    .as_ref()
                    .and_then(|summary| summary.id().ok())
                    .map(|id| id.to_string()),
                "lastCompletedHeight": last_completed_sync
                    .as_ref()
                    .map(|summary| summary.height),
                "lastCompletedSummaryID": last_completed_sync
                    .as_ref()
                    .and_then(|summary| summary.id().ok())
                    .map(|id| id.to_string()),
                "pendingRequests": pending_sync_requests,
                "lastError": last_sync_error,
            },
        }))
        .map_err(|error| internal(error.to_string()))?;
        Ok(Response::new(HealthResponse { details }))
    }

    async fn version(&self, _request: Request<()>) -> Result<Response<VersionResponse>, Status> {
        Ok(Response::new(VersionResponse {
            version: VERSION.into(),
        }))
    }

    async fn app_request(&self, request: Request<AppRequestMsg>) -> Result<Response<()>, Status> {
        let request = request.into_inner();
        if request.node_id.len() != 20 {
            return Err(invalid("application request node ID must contain 20 bytes"));
        }
        let sender = self
            .inner
            .read()
            .await
            .as_ref()
            .ok_or_else(|| failed("VM is not initialized"))?
            .app_sender
            .clone();
        let response = async {
            if deadline_expired(request.deadline.as_ref())? {
                return Err("state-sync application request deadline has expired".to_string());
            }
            let chunk_request = ChunkRequest::decode(&request.request)?;
            self.validate_state_summary_chain(&chunk_request.summary)
                .await
                .map_err(|status| status.message().to_string())?;
            let snapshot = self
                .local_state_snapshot(&chunk_request.summary)
                .await
                .map_err(|status| status.message().to_string())?;
            ChunkResponse::build(&chunk_request.summary, &snapshot, chunk_request.index)?.encode()
        }
        .await;
        match response {
            Ok(response) => sender
                .send_response(request.node_id, request.request_id, response)
                .await
                .map_err(|error| internal(error.to_string()))?,
            Err(error) => sender
                .send_error(
                    request.node_id,
                    request.request_id,
                    1,
                    error.chars().take(1_024).collect(),
                )
                .await
                .map_err(|error| internal(error.to_string()))?,
        }
        Ok(Response::new(()))
    }

    async fn app_request_failed(
        &self,
        request: Request<AppRequestFailedMsg>,
    ) -> Result<Response<()>, Status> {
        let request = request.into_inner();
        if request.node_id.len() != 20 {
            return Err(invalid(
                "failed application request node ID must contain 20 bytes",
            ));
        }
        let pending = self
            .inner
            .write()
            .await
            .as_mut()
            .ok_or_else(|| failed("VM is not initialized"))?
            .pending_sync_requests
            .remove(&request.request_id);
        if let Some(pending) = pending {
            let result = if pending.peer == request.node_id {
                Err(format!(
                    "state-sync peer returned error {}: {}",
                    request.error_code, request.error_message
                ))
            } else {
                Err("state-sync failure came from the wrong peer".into())
            };
            let _ = pending.sender.send(result);
        }
        Ok(Response::new(()))
    }

    async fn app_response(&self, request: Request<AppResponseMsg>) -> Result<Response<()>, Status> {
        let request = request.into_inner();
        if request.node_id.len() != 20 {
            return Err(invalid(
                "application response node ID must contain 20 bytes",
            ));
        }
        let pending = self
            .inner
            .write()
            .await
            .as_mut()
            .ok_or_else(|| failed("VM is not initialized"))?
            .pending_sync_requests
            .remove(&request.request_id);
        if let Some(pending) = pending {
            let result = if pending.peer == request.node_id {
                Ok(request.response)
            } else {
                Err("state-sync response came from the wrong peer".into())
            };
            let _ = pending.sender.send(result);
        }
        Ok(Response::new(()))
    }

    async fn app_gossip(&self, request: Request<AppGossipMsg>) -> Result<Response<()>, Status> {
        let request = request.into_inner();
        if request.node_id.len() != 20 {
            return Err(invalid("gossip node ID must contain 20 bytes"));
        }
        self.enqueue(request.msg, false).await.map_err(invalid)?;
        Ok(Response::new(()))
    }

    async fn gather(&self, _request: Request<()>) -> Result<Response<GatherResponse>, Status> {
        Ok(Response::new(GatherResponse {
            metric_families: Vec::new(),
        }))
    }

    async fn get_ancestors(
        &self,
        request: Request<GetAncestorsRequest>,
    ) -> Result<Response<GetAncestorsResponse>, Status> {
        let request = request.into_inner();
        if request.max_blocks_num <= 0 || request.max_blocks_size <= 0 {
            return Ok(Response::new(GetAncestorsResponse {
                blks_bytes: Vec::new(),
            }));
        }
        let mut id = parse_id(&request.blk_id, "ancestor block ID")?;
        let maximum = usize::try_from(request.max_blocks_num)
            .unwrap_or(MAX_ANCESTORS)
            .min(MAX_ANCESTORS);
        let maximum_bytes = usize::try_from(request.max_blocks_size)
            .unwrap_or(MAX_BLOCK_BYTES)
            .min(avalanche_rpcchainvm_qomm::DEFAULT_MAX_MESSAGE_BYTES);
        let time_limit = if request.max_blocks_retrival_time <= 0 {
            Duration::ZERO
        } else {
            Duration::from_nanos(request.max_blocks_retrival_time as u64)
        };
        let started = Instant::now();
        let mut result = Vec::new();
        let mut size = 0usize;
        for _ in 0..maximum {
            if !time_limit.is_zero() && started.elapsed() >= time_limit {
                break;
            }
            let block = match self.load_block(id).await {
                Ok(block) => block,
                Err(status) if status.code() == tonic::Code::NotFound => break,
                Err(status) => return Err(status),
            };
            if size.saturating_add(block.bytes.len()) > maximum_bytes {
                break;
            }
            size += block.bytes.len();
            id = block.block.parent_id;
            let height = block.block.height;
            result.push(block.bytes);
            if height == 0 {
                break;
            }
        }
        Ok(Response::new(GetAncestorsResponse { blks_bytes: result }))
    }

    async fn batched_parse_block(
        &self,
        request: Request<BatchedParseBlockRequest>,
    ) -> Result<Response<BatchedParseBlockResponse>, Status> {
        let request = request.into_inner();
        if request.request.len() > MAX_ANCESTORS {
            return Err(invalid("batched block parse exceeds the block-count limit"));
        }
        let mut response = Vec::with_capacity(request.request.len());
        for bytes in request.request {
            response.push(parse_response(&parse_block_bytes(bytes)?));
        }
        Ok(Response::new(BatchedParseBlockResponse { response }))
    }

    async fn get_block_id_at_height(
        &self,
        request: Request<GetBlockIdAtHeightRequest>,
    ) -> Result<Response<GetBlockIdAtHeightResponse>, Status> {
        let db = self.database().await?;
        match optional_get(&db, &height_key(request.into_inner().height)).await? {
            Some(bytes) => Ok(Response::new(GetBlockIdAtHeightResponse {
                blk_id: parse_id(&bytes, "stored height index")?.0.to_vec(),
                err: wire::Error::Unspecified as i32,
            })),
            None => Ok(Response::new(GetBlockIdAtHeightResponse {
                blk_id: Vec::new(),
                err: wire::Error::NotFound as i32,
            })),
        }
    }

    async fn state_sync_enabled(
        &self,
        _request: Request<()>,
    ) -> Result<Response<StateSyncEnabledResponse>, Status> {
        Ok(Response::new(StateSyncEnabledResponse {
            enabled: true,
            err: wire::Error::Unspecified as i32,
        }))
    }

    async fn get_ongoing_sync_state_summary(
        &self,
        _request: Request<()>,
    ) -> Result<Response<GetOngoingSyncStateSummaryResponse>, Status> {
        let summary = self
            .inner
            .read()
            .await
            .as_ref()
            .ok_or_else(|| failed("VM is not initialized"))?
            .ongoing_sync
            .clone();
        match summary {
            Some(summary) => Ok(Response::new(GetOngoingSyncStateSummaryResponse {
                id: summary.id().map_err(internal)?.0.to_vec(),
                height: summary.height,
                bytes: summary.encode().map_err(internal)?,
                err: wire::Error::Unspecified as i32,
            })),
            None => Ok(Response::new(GetOngoingSyncStateSummaryResponse {
                id: Vec::new(),
                height: 0,
                bytes: Vec::new(),
                err: wire::Error::NotFound as i32,
            })),
        }
    }

    async fn get_last_state_summary(
        &self,
        _request: Request<()>,
    ) -> Result<Response<GetLastStateSummaryResponse>, Status> {
        let last = self
            .inner
            .read()
            .await
            .as_ref()
            .ok_or_else(|| failed("VM is not initialized"))?
            .last_accepted
            .clone();
        let (summary, _) = self.state_summary_for(&last).await?;
        Ok(Response::new(GetLastStateSummaryResponse {
            id: summary.id().map_err(internal)?.0.to_vec(),
            height: summary.height,
            bytes: summary.encode().map_err(internal)?,
            err: wire::Error::Unspecified as i32,
        }))
    }

    async fn parse_state_summary(
        &self,
        request: Request<ParseStateSummaryRequest>,
    ) -> Result<Response<ParseStateSummaryResponse>, Status> {
        let summary = StateSummary::decode(&request.into_inner().bytes).map_err(invalid)?;
        self.validate_state_summary_chain(&summary).await?;
        Ok(Response::new(ParseStateSummaryResponse {
            id: summary.id().map_err(internal)?.0.to_vec(),
            height: summary.height,
            err: wire::Error::Unspecified as i32,
        }))
    }

    async fn get_state_summary(
        &self,
        request: Request<GetStateSummaryRequest>,
    ) -> Result<Response<GetStateSummaryResponse>, Status> {
        let db = self.database().await?;
        let Some(id) = optional_get(&db, &height_key(request.into_inner().height)).await? else {
            return Ok(Response::new(GetStateSummaryResponse {
                id: Vec::new(),
                bytes: Vec::new(),
                err: wire::Error::NotFound as i32,
            }));
        };
        let block = self
            .load_block(parse_id(&id, "stored height index")?)
            .await?;
        let (summary, _) = self.state_summary_for(&block).await?;
        Ok(Response::new(GetStateSummaryResponse {
            id: summary.id().map_err(internal)?.0.to_vec(),
            bytes: summary.encode().map_err(internal)?,
            err: wire::Error::Unspecified as i32,
        }))
    }

    async fn block_verify(
        &self,
        request: Request<BlockVerifyRequest>,
    ) -> Result<Response<BlockVerifyResponse>, Status> {
        let verified = self.verify_candidate(request.into_inner().bytes).await?;
        Ok(Response::new(BlockVerifyResponse {
            timestamp: Some(timestamp(verified.block.timestamp)),
        }))
    }

    async fn block_accept(
        &self,
        request: Request<BlockAcceptRequest>,
    ) -> Result<Response<()>, Status> {
        let id = parse_id(&request.into_inner().id, "accepted block ID")?;
        // Acceptance is a single critical section. Keeping the verified block
        // indexed until the database batch succeeds prevents a transient DB
        // error from making a valid block impossible to retry. Serializing the
        // DB write with the in-memory tip update also prevents two competing
        // children from both committing against the same parent.
        let mut guard = self.inner.write().await;
        let runtime = guard
            .as_mut()
            .ok_or_else(|| failed("VM is not initialized"))?;
        let block = runtime
            .verified
            .get(&id)
            .cloned()
            .ok_or_else(|| failed("accepted block was not verified"))?;
        if block.block.parent_id != runtime.last_accepted.id
            || block.block.height != runtime.last_accepted.block.height.saturating_add(1)
        {
            return Err(failed(
                "accepted block does not extend the last accepted block",
            ));
        }
        let previous_state_head = runtime
            .db
            .get(&state_key(runtime.last_accepted.id))
            .await
            .map_err(db_error)?;
        let staged_state = stage_state(
            &runtime.db,
            &block.state,
            Some((&runtime.last_accepted.state, &previous_state_head)),
        )
        .await
        .map_err(persisted_state_error)?;
        let mut operations = vec![
            BatchOp::Put {
                key: KEY_LAST_ACCEPTED.to_vec(),
                value: id.0.to_vec(),
            },
            BatchOp::Put {
                key: block_key(id),
                value: block.bytes.clone(),
            },
            BatchOp::Put {
                key: state_key(id),
                value: staged_state.head,
            },
            BatchOp::Put {
                key: height_key(block.block.height),
                value: id.0.to_vec(),
            },
        ];
        for receipt in &block.receipts {
            let accepted = AcceptedReceipt {
                transaction_id: receipt.transaction_id.0,
                block_id: id.0,
                height: block.block.height,
                statement: receipt.statement,
                before_root: receipt.before_root,
                after_root: receipt.after_root,
            };
            operations.push(BatchOp::Put {
                key: transaction_key(receipt.transaction_id),
                value: serde_json::to_vec(&accepted)
                    .map_err(|error| internal(error.to_string()))?,
            });
        }
        runtime
            .db
            .write_batch(&operations)
            .await
            .map_err(db_error)?;
        runtime.verified.remove(&id);
        let accepted_transactions = block
            .receipts
            .iter()
            .map(|receipt| receipt.transaction_id)
            .collect::<BTreeSet<_>>();
        runtime.mempool.retain(|bytes| {
            TransactionEnvelope::decode(bytes)
                .and_then(|transaction| transaction.id())
                .is_ok_and(|transaction_id| !accepted_transactions.contains(&transaction_id))
        });
        for receipt in &block.receipts {
            runtime.pending.remove(&receipt.transaction_id);
            runtime.processing.remove(&receipt.transaction_id);
            runtime.rejected.forget(&receipt.transaction_id);
        }
        runtime.last_accepted = block;
        runtime.preferred = id;
        Ok(Response::new(()))
    }

    async fn block_reject(
        &self,
        request: Request<BlockRejectRequest>,
    ) -> Result<Response<()>, Status> {
        let id = parse_id(&request.into_inner().id, "rejected block ID")?;
        let mut guard = self.inner.write().await;
        let runtime = guard
            .as_mut()
            .ok_or_else(|| failed("VM is not initialized"))?;
        let block = runtime
            .verified
            .remove(&id)
            .ok_or_else(|| failed("rejected block was not verified"))?;
        for transaction in block.block.transactions.into_iter().rev() {
            let envelope = TransactionEnvelope::decode(&transaction).map_err(internal)?;
            let transaction_id = envelope.id().map_err(internal)?;
            runtime.processing.remove(&transaction_id);
            if !runtime
                .last_accepted
                .state
                .applied_transactions
                .contains(&transaction_id.0)
                && runtime.pending.insert(transaction_id)
            {
                runtime.mempool.push_front(transaction);
            }
        }
        if !runtime.mempool.is_empty() {
            self.events.notify_one();
        }
        Ok(Response::new(()))
    }

    async fn state_summary_accept(
        &self,
        request: Request<StateSummaryAcceptRequest>,
    ) -> Result<Response<StateSummaryAcceptResponse>, Status> {
        let summary = StateSummary::decode(&request.into_inner().bytes).map_err(invalid)?;
        self.validate_state_summary_chain(&summary).await?;
        let mut guard = self.inner.write().await;
        let runtime = guard
            .as_mut()
            .ok_or_else(|| failed("VM is not initialized"))?;
        if summary.height <= runtime.last_accepted.block.height {
            return Ok(Response::new(StateSummaryAcceptResponse {
                mode: state_summary_accept_response::Mode::Skipped as i32,
                err: wire::Error::Unspecified as i32,
            }));
        }
        if runtime.sync_running {
            let mode = if runtime.ongoing_sync.as_ref() == Some(&summary) {
                state_summary_accept_response::Mode::Static
            } else {
                state_summary_accept_response::Mode::Skipped
            };
            return Ok(Response::new(StateSummaryAcceptResponse {
                mode: mode as i32,
                err: wire::Error::Unspecified as i32,
            }));
        }
        let mut operations = Vec::new();
        if let Some(previous) = runtime.ongoing_sync.as_ref() {
            if previous != &summary {
                let previous_id = previous.id().map_err(internal)?;
                for index in 0..previous.chunk_count {
                    operations.push(BatchOp::Delete {
                        key: state_sync_chunk_key(previous_id, index),
                    });
                }
            }
        }
        operations.push(BatchOp::Put {
            key: KEY_ONGOING_STATE_SYNC.to_vec(),
            value: summary.encode().map_err(internal)?,
        });
        runtime
            .db
            .write_batch(&operations)
            .await
            .map_err(db_error)?;
        runtime.ongoing_sync = Some(summary.clone());
        runtime.sync_running = true;
        runtime.last_sync_error = None;
        drop(guard);
        let vm = self.clone();
        tokio::spawn(async move {
            vm.finish_state_sync(summary).await;
        });
        Ok(Response::new(StateSummaryAcceptResponse {
            mode: state_summary_accept_response::Mode::Static as i32,
            err: wire::Error::Unspecified as i32,
        }))
    }
}

use super::*;

impl QommVm {
    /// Construct a dedicated application host without importing its implementation.
    pub fn with_application(application: Arc<dyn crate::application::ApplicationRuntime>) -> Self {
        Self {
            application,
            ..Self::default()
        }
    }

    pub(super) async fn database(&self) -> Result<Database, Status> {
        self.inner
            .read()
            .await
            .as_ref()
            .map(|runtime| runtime.db.clone())
            .ok_or_else(|| failed("VM is not initialized"))
    }

    pub(super) async fn load_block(&self, id: Id) -> Result<VerifiedBlock, Status> {
        let (db, deployment_crypto_policy) = {
            let guard = self.inner.read().await;
            let runtime = guard
                .as_ref()
                .ok_or_else(|| failed("VM is not initialized"))?;
            if runtime.last_accepted.id == id {
                return Ok(runtime.last_accepted.clone());
            }
            if let Some(block) = runtime.verified.get(&id) {
                return Ok(block.clone());
            }
            (
                runtime.db.clone(),
                runtime.genesis.deployment_crypto_policy.clone(),
            )
        };
        let bytes = db.get(&block_key(id)).await.map_err(db_error)?;
        let parsed = parse_block_bytes(bytes)?;
        if parsed.id != id {
            return Err(internal("stored block ID does not match its key"));
        }
        let state_head = db.get(&state_key(id)).await.map_err(db_error)?;
        let state = load_state(&db, &state_head)
            .await
            .map_err(persisted_state_error)?;
        if state.deployment_crypto_policy != deployment_crypto_policy {
            return Err(failed(
                "stored block deployment crypto policy differs from genesis",
            ));
        }
        crate::application::validate_host_state(self.application.as_ref(), &state)
            .map_err(internal)?;
        Ok(VerifiedBlock { state, ..parsed })
    }

    pub(super) async fn state_summary_for(
        &self,
        block: &VerifiedBlock,
    ) -> Result<(StateSummary, Vec<u8>), Status> {
        let (network_id, chain_id, genesis_hash) = {
            let guard = self.inner.read().await;
            let runtime = guard
                .as_ref()
                .ok_or_else(|| failed("VM is not initialized"))?;
            (
                runtime.network_id,
                runtime.chain_id,
                Id::digest(&runtime.genesis_bytes),
            )
        };
        build_summary(
            network_id,
            chain_id,
            genesis_hash,
            &block.block,
            &block.state,
        )
        .map_err(internal)
    }

    pub(super) async fn validate_state_summary_chain(
        &self,
        summary: &StateSummary,
    ) -> Result<(), Status> {
        let guard = self.inner.read().await;
        let runtime = guard
            .as_ref()
            .ok_or_else(|| failed("VM is not initialized"))?;
        if !summary.matches_chain(
            runtime.network_id,
            runtime.chain_id,
            Id::digest(&runtime.genesis_bytes),
        ) {
            return Err(invalid("state summary belongs to another Avalanche chain"));
        }
        Ok(())
    }

    pub(super) async fn local_state_snapshot(
        &self,
        summary: &StateSummary,
    ) -> Result<Vec<u8>, Status> {
        self.validate_state_summary_chain(summary).await?;
        let block = self.load_block(summary.block_id).await?;
        let (local, snapshot) = self.state_summary_for(&block).await?;
        if &local != summary {
            return Err(failed(
                "requested state summary does not match the local accepted snapshot",
            ));
        }
        Ok(snapshot)
    }

    pub(super) async fn request_state_chunk(
        &self,
        peer: Vec<u8>,
        request: ChunkRequest,
    ) -> Result<Vec<u8>, String> {
        let body = request.encode()?;
        let (request_id, app_sender, receiver) = {
            let mut guard = self.inner.write().await;
            let runtime = guard
                .as_mut()
                .ok_or_else(|| "VM is not initialized".to_string())?;
            let mut selected = None;
            for _ in 0..=runtime.pending_sync_requests.len() {
                runtime.next_app_request_id = runtime.next_app_request_id.wrapping_add(1);
                if runtime.next_app_request_id != 0
                    && !runtime
                        .pending_sync_requests
                        .contains_key(&runtime.next_app_request_id)
                {
                    selected = Some(runtime.next_app_request_id);
                    break;
                }
            }
            let request_id = selected
                .ok_or_else(|| "no state-sync application request ID is available".to_string())?;
            let (sender, receiver) = oneshot::channel();
            runtime.pending_sync_requests.insert(
                request_id,
                PendingSyncRequest {
                    peer: peer.clone(),
                    sender,
                },
            );
            (request_id, runtime.app_sender.clone(), receiver)
        };
        if let Err(error) = app_sender.send_request(vec![peer], request_id, body).await {
            if let Some(runtime) = self.inner.write().await.as_mut() {
                runtime.pending_sync_requests.remove(&request_id);
            }
            return Err(error.to_string());
        }
        match tokio::time::timeout(STATE_SYNC_REQUEST_TIMEOUT, receiver).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err("state-sync response channel closed".into()),
            Err(_) => {
                if let Some(runtime) = self.inner.write().await.as_mut() {
                    runtime.pending_sync_requests.remove(&request_id);
                }
                Err("state-sync chunk request timed out".into())
            }
        }
    }

    pub(super) async fn install_state_summary(&self, summary: StateSummary) -> Result<(), String> {
        let (db, peers, deployment_crypto_policy) = {
            let guard = self.inner.read().await;
            let runtime = guard
                .as_ref()
                .ok_or_else(|| "VM is not initialized".to_string())?;
            (
                runtime.db.clone(),
                runtime.peers.iter().cloned().collect::<Vec<_>>(),
                runtime.genesis.deployment_crypto_policy.clone(),
            )
        };
        if peers.is_empty() {
            return Err("state sync has no connected Avalanche peers".into());
        }
        let summary_id = summary.id()?;
        let chunk_count = usize::try_from(summary.chunk_count)
            .map_err(|_| "state snapshot chunk count exceeds this platform".to_string())?;
        let mut chunks = Vec::with_capacity(chunk_count);
        for index in 0..summary.chunk_count {
            let key = state_sync_chunk_key(summary_id, index);
            let mut accepted = match db.get(&key).await {
                Ok(stored) => ChunkResponse::decode(&stored)
                    .and_then(|response| {
                        response.verify(&summary)?;
                        Ok(response.bytes)
                    })
                    .ok(),
                Err(DbError::NotFound) => None,
                Err(error) => return Err(error.to_string()),
            };
            if accepted.is_none() {
                let mut errors = Vec::new();
                for offset in 0..peers.len() {
                    let index_usize = usize::try_from(index)
                        .map_err(|_| "state chunk index exceeds this platform".to_string())?;
                    let peer = peers[(index_usize + offset) % peers.len()].clone();
                    match self
                        .request_state_chunk(
                            peer,
                            ChunkRequest {
                                summary: summary.clone(),
                                index,
                            },
                        )
                        .await
                        .and_then(|bytes| ChunkResponse::decode(&bytes))
                        .and_then(|response| {
                            response.verify(&summary)?;
                            Ok(response)
                        }) {
                        Ok(response) => {
                            db.put(&key, &response.encode()?)
                                .await
                                .map_err(|error| error.to_string())?;
                            accepted = Some(response.bytes);
                            break;
                        }
                        Err(error) => errors.push(error),
                    }
                }
                if accepted.is_none() {
                    return Err(format!(
                        "all state-sync peers failed chunk {index}: {}",
                        errors.join("; ")
                    ));
                }
            }
            chunks.push(
                accepted.ok_or_else(|| "state chunk was not accepted from any peer".to_string())?,
            );
        }
        let snapshot_len = usize::try_from(summary.snapshot_len)
            .map_err(|_| "state snapshot length exceeds this platform".to_string())?;
        let mut snapshot = Vec::with_capacity(snapshot_len);
        for chunk in chunks {
            snapshot.extend_from_slice(&chunk);
        }
        if snapshot.len() != snapshot_len {
            return Err("assembled state snapshot has the wrong length".into());
        }
        let decoded = decode_snapshot(&summary, &snapshot)?;
        if decoded.state.deployment_crypto_policy != deployment_crypto_policy {
            return Err("state-sync deployment crypto policy differs from genesis".into());
        }
        crate::application::validate_host_state(self.application.as_ref(), &decoded.state)?;
        let staged_state = stage_state(&db, &decoded.state, None)
            .await
            .map_err(|error| error.to_string())?;
        let mut operations = vec![
            BatchOp::Put {
                key: KEY_LAST_ACCEPTED.to_vec(),
                value: summary.block_id.0.to_vec(),
            },
            BatchOp::Put {
                key: block_key(summary.block_id),
                value: decoded.block_bytes.clone(),
            },
            BatchOp::Put {
                key: state_key(summary.block_id),
                value: staged_state.head,
            },
            BatchOp::Put {
                key: height_key(summary.height),
                value: summary.block_id.0.to_vec(),
            },
            BatchOp::Delete {
                key: KEY_ONGOING_STATE_SYNC.to_vec(),
            },
            BatchOp::Put {
                key: KEY_LAST_COMPLETED_STATE_SYNC.to_vec(),
                value: summary.encode()?,
            },
        ];
        for index in 0..summary.chunk_count {
            operations.push(BatchOp::Delete {
                key: state_sync_chunk_key(summary_id, index),
            });
        }
        {
            let guard = self.inner.read().await;
            let runtime = guard
                .as_ref()
                .ok_or_else(|| "VM is not initialized".to_string())?;
            if runtime.ongoing_sync.as_ref() != Some(&summary) || !runtime.sync_running {
                return Err("state-sync target changed before installation".into());
            }
        }
        db.write_batch(&operations)
            .await
            .map_err(|error| error.to_string())?;
        let accepted = VerifiedBlock {
            block: decoded.block,
            bytes: decoded.block_bytes,
            id: summary.block_id,
            state: decoded.state,
            receipts: Vec::new(),
        };
        let mut guard = self.inner.write().await;
        let runtime = guard
            .as_mut()
            .ok_or_else(|| "VM is not initialized".to_string())?;
        if runtime.ongoing_sync.as_ref() != Some(&summary) || !runtime.sync_running {
            return Err("state-sync target changed during installation".into());
        }
        runtime.last_accepted = accepted;
        runtime.preferred = summary.block_id;
        runtime.verified.clear();
        runtime.mempool.clear();
        runtime.pending.clear();
        runtime.processing.clear();
        runtime.rejected.clear();
        runtime.ongoing_sync = None;
        runtime.last_completed_sync = Some(summary);
        runtime.last_sync_error = None;
        Ok(())
    }

    pub(super) async fn finish_state_sync(self, summary: StateSummary) {
        let result = self.install_state_summary(summary.clone()).await;
        let mut guard = self.inner.write().await;
        let Some(runtime) = guard.as_mut() else {
            return;
        };
        runtime.sync_running = false;
        if let Err(error) = result {
            runtime.last_sync_error = Some(error);
        }
        runtime
            .engine_events
            .push_back(wire::Message::StateSyncFinished);
        drop(guard);
        self.events.notify_one();
    }

    pub(super) async fn initialize_vm(
        &self,
        request: Request<InitializeRequest>,
    ) -> Result<Response<InitializeResponse>, Status> {
        if self.inner.read().await.is_some() {
            return Err(failed("VM is already initialized"));
        }
        let request = request.into_inner();
        let subnet_id = parse_id(&request.subnet_id, "subnet ID")?;
        let chain_id = parse_id(&request.chain_id, "chain ID")?;
        if request.node_id.len() != 20 {
            return Err(invalid("Avalanche node ID must contain 20 bytes"));
        }
        for (name, value) in [
            ("X-chain ID", &request.x_chain_id),
            ("C-chain ID", &request.c_chain_id),
            ("AVAX asset ID", &request.avax_asset_id),
        ] {
            parse_id(value, name)?;
        }
        if !request.upgrade_bytes.is_empty() {
            return Err(invalid(
                "QOMM VM upgrade bytes are not supported by this version",
            ));
        }
        if !request.config_bytes.is_empty() {
            let config: Value = serde_json::from_slice(&request.config_bytes)
                .map_err(|error| invalid(format!("VM config is invalid JSON: {error}")))?;
            if config != json!({}) {
                return Err(invalid(
                    "this QOMM VM version accepts only an empty config object",
                ));
            }
        }
        let genesis = Genesis::decode(&request.genesis_bytes).map_err(invalid)?;
        let authorizer = genesis.authorizer(&chain_id.to_string()).map_err(invalid)?;
        let genesis_hash = Id::digest(&request.genesis_bytes);
        let db = Database::connect(&request.db_server_addr)
            .await
            .map_err(db_error)?;
        let app_sender = AppSender::connect(&request.server_addr)
            .await
            .map_err(|error| internal(error.to_string()))?;

        let last_accepted = match optional_get(&db, KEY_GENESIS_HASH).await? {
            None => {
                let block = Block {
                    parent_id: genesis_hash,
                    timestamp: genesis.timestamp,
                    height: 0,
                    transactions: Vec::new(),
                };
                let bytes = block.encode().map_err(internal)?;
                let id = block.id().map_err(internal)?;
                let state = State {
                    deployment_crypto_policy: genesis.deployment_crypto_policy.clone(),
                    ..State::default()
                };
                let staged_state = stage_state(&db, &state, None)
                    .await
                    .map_err(persisted_state_error)?;
                db.write_batch(&[
                    BatchOp::Put {
                        key: KEY_GENESIS_HASH.to_vec(),
                        value: genesis_hash.0.to_vec(),
                    },
                    BatchOp::Put {
                        key: KEY_GENESIS_BYTES.to_vec(),
                        value: request.genesis_bytes.clone(),
                    },
                    BatchOp::Put {
                        key: KEY_LAST_ACCEPTED.to_vec(),
                        value: id.0.to_vec(),
                    },
                    BatchOp::Put {
                        key: block_key(id),
                        value: bytes.clone(),
                    },
                    BatchOp::Put {
                        key: state_key(id),
                        value: staged_state.head,
                    },
                    BatchOp::Put {
                        key: height_key(0),
                        value: id.0.to_vec(),
                    },
                ])
                .await
                .map_err(db_error)?;
                VerifiedBlock {
                    block,
                    bytes,
                    id,
                    state,
                    receipts: Vec::new(),
                }
            }
            Some(stored_hash) => {
                if stored_hash != genesis_hash.0
                    || optional_get(&db, KEY_GENESIS_BYTES).await?.as_deref()
                        != Some(request.genesis_bytes.as_slice())
                {
                    return Err(failed("genesis differs from the initialized chain"));
                }
                let last_id = parse_id(
                    &db.get(KEY_LAST_ACCEPTED).await.map_err(db_error)?,
                    "stored last accepted ID",
                )?;
                let parsed =
                    parse_block_bytes(db.get(&block_key(last_id)).await.map_err(db_error)?)?;
                if parsed.id != last_id {
                    return Err(internal("stored last accepted block has the wrong ID"));
                }
                let state_head = db.get(&state_key(last_id)).await.map_err(db_error)?;
                let state = load_state(&db, &state_head)
                    .await
                    .map_err(persisted_state_error)?;
                if state.deployment_crypto_policy != genesis.deployment_crypto_policy {
                    return Err(failed(
                        "persisted deployment crypto policy differs from genesis",
                    ));
                }
                crate::application::validate_host_state(self.application.as_ref(), &state)
                    .map_err(internal)?;
                VerifiedBlock { state, ..parsed }
            }
        };
        let ongoing_sync = match optional_get(&db, KEY_ONGOING_STATE_SYNC).await? {
            Some(bytes) => {
                let summary = StateSummary::decode(&bytes).map_err(internal)?;
                if !summary.matches_chain(request.network_id, chain_id, genesis_hash) {
                    return Err(failed(
                        "persisted state-sync target belongs to another Avalanche chain",
                    ));
                }
                if summary.height <= last_accepted.block.height {
                    return Err(failed(
                        "persisted state-sync target is not ahead of the accepted state",
                    ));
                }
                Some(summary)
            }
            None => None,
        };
        let last_completed_sync = match optional_get(&db, KEY_LAST_COMPLETED_STATE_SYNC).await? {
            Some(bytes) => {
                let summary = StateSummary::decode(&bytes).map_err(internal)?;
                if !summary.matches_chain(request.network_id, chain_id, genesis_hash)
                    || summary.height > last_accepted.block.height
                {
                    return Err(failed(
                        "persisted completed state-sync summary is inconsistent with the chain",
                    ));
                }
                Some(summary)
            }
            None => None,
        };
        let response = initialize_response(&last_accepted);
        let runtime = Runtime {
            db,
            network_id: request.network_id,
            subnet_id,
            chain_id,
            node_id: request.node_id,
            genesis,
            genesis_bytes: request.genesis_bytes,
            authorizer,
            engine_state: wire::State::Bootstrapping,
            preferred: last_accepted.id,
            last_accepted,
            verified: BTreeMap::new(),
            mempool: VecDeque::new(),
            pending: BTreeSet::new(),
            processing: BTreeMap::new(),
            rejected: RejectionLog::new(MAX_REJECTIONS),
            peers: BTreeSet::new(),
            engine_events: VecDeque::new(),
            ongoing_sync,
            last_completed_sync,
            sync_running: false,
            last_sync_error: None,
            next_app_request_id: 0,
            pending_sync_requests: BTreeMap::new(),
            app_sender,
            api_server_address: None,
            fallback_server_address: None,
            http_servers: Vec::new(),
        };
        self.shutting_down.store(false, Ordering::Release);
        *self.inner.write().await = Some(runtime);
        Ok(Response::new(response))
    }
}

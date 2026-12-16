use super::*;

impl QommVm {
    pub(super) async fn verify_candidate(&self, bytes: Vec<u8>) -> Result<VerifiedBlock, Status> {
        let mut candidate = parse_block_bytes(bytes)?;
        if let Some(existing) = self
            .inner
            .read()
            .await
            .as_ref()
            .and_then(|runtime| runtime.verified.get(&candidate.id))
            .cloned()
        {
            return Ok(existing);
        }
        let parent = self.load_block(candidate.block.parent_id).await?;
        if candidate.block.height != parent.block.height.saturating_add(1) {
            return Err(invalid("block height does not follow its parent"));
        }
        if candidate.block.timestamp < parent.block.timestamp {
            return Err(invalid("block timestamp precedes its parent"));
        }
        if candidate.block.timestamp > now_seconds().map_err(internal)? + MAX_FUTURE_SKEW_SECONDS {
            return Err(invalid("block timestamp is too far in the future"));
        }
        let mut state = parent.state.clone();
        let authorizer = self
            .inner
            .read()
            .await
            .as_ref()
            .ok_or_else(|| failed("VM is not initialized"))?
            .authorizer
            .clone();
        let mut receipts = Vec::with_capacity(candidate.block.transactions.len());
        for transaction in &candidate.block.transactions {
            receipts.push(
                state
                    .apply_with_application_at_height(
                        transaction,
                        &authorizer,
                        candidate.block.timestamp as u64,
                        candidate.block.height,
                        self.application.as_ref(),
                    )
                    .map_err(invalid)?,
            );
        }
        candidate.state = state;
        candidate.receipts = receipts;
        let mut guard = self.inner.write().await;
        let runtime = guard
            .as_mut()
            .ok_or_else(|| failed("VM is not initialized"))?;
        runtime.verified.insert(candidate.id, candidate.clone());
        Ok(candidate)
    }

    pub(super) async fn enqueue(&self, bytes: Vec<u8>, gossip: bool) -> Result<Id, String> {
        if bytes.is_empty() || bytes.len() > MAX_TRANSACTION_BYTES {
            return Err("transaction size is outside the allowed range".into());
        }
        let transaction = TransactionEnvelope::decode(&bytes)?;
        let id = transaction.id()?;
        let (db, sender) = {
            let guard = self.inner.read().await;
            let runtime = guard
                .as_ref()
                .ok_or_else(|| "VM is not initialized".to_string())?;
            (runtime.db.clone(), runtime.app_sender.clone())
        };
        if db
            .has(&transaction_key(id))
            .await
            .map_err(|error| error.to_string())?
        {
            return Ok(id);
        }
        if gossip
            && transaction.method == "defmivm.issueApplication"
            && self.application.requires_accepted_state_admission()
        {
            let (mut candidate, authorizer, timestamp) = {
                let guard = self.inner.read().await;
                let runtime = guard.as_ref().ok_or("VM is not initialized")?;
                (
                    runtime.last_accepted.state.clone(),
                    runtime.authorizer.clone(),
                    now_seconds()?.max(runtime.last_accepted.block.timestamp) as u64,
                )
            };
            candidate.apply_with_application(
                &bytes,
                &authorizer,
                timestamp,
                self.application.as_ref(),
            )?;
        }
        if gossip
            && matches!(
                transaction.method.as_str(),
                "defmivm.issueOptimisticAdvance"
                    | "defmivm.issueOptimisticAnswer"
                    | "defmivm.issueOptimisticAccountSettlement"
            )
        {
            // Reject a premature/invalid public request before gossip can
            // repeatedly requeue it until its original failure disappears.
            // This is admission only: consensus re-executes the transaction
            // against its actual parent and block timestamp before acceptance.
            let (mut candidate, authorizer, timestamp) = {
                let guard = self.inner.read().await;
                let runtime = guard.as_ref().ok_or("VM is not initialized")?;
                (
                    runtime.last_accepted.state.clone(),
                    runtime.authorizer.clone(),
                    now_seconds()?.max(runtime.last_accepted.block.timestamp) as u64,
                )
            };
            candidate.apply_with_application(
                &bytes,
                &authorizer,
                timestamp,
                self.application.as_ref(),
            )?;
        }
        {
            let mut guard = self.inner.write().await;
            let runtime = guard
                .as_mut()
                .ok_or_else(|| "VM is not initialized".to_string())?;
            if runtime.pending.contains(&id) || runtime.processing.contains_key(&id) {
                return Ok(id);
            }
            if runtime.mempool.len() >= MAX_MEMPOOL_TRANSACTIONS {
                return Err("DeFMI pending transaction pool is full".into());
            }
            runtime.rejected.forget(&id);
            runtime.pending.insert(id);
            runtime.mempool.push_back(bytes.clone());
        }
        self.events.notify_one();
        if gossip {
            if let Err(error) = sender.send_gossip(vec![], 64, 0, 0, bytes).await {
                eprintln!("qomm-avalanche-vm: transaction gossip deferred: {error}");
            }
        }
        Ok(id)
    }

    pub(super) async fn get_or_spawn_http_server(&self, api: bool) -> Result<String, Status> {
        {
            let guard = self.inner.read().await;
            let runtime = guard
                .as_ref()
                .ok_or_else(|| failed("VM is not initialized"))?;
            let existing = if api {
                &runtime.api_server_address
            } else {
                &runtime.fallback_server_address
            };
            if let Some(address) = existing {
                return Ok(address.clone());
            }
        }
        let server = spawn_http_server(QommHttp {
            vm: self.clone(),
            api,
        })
        .await
        .map_err(|error| internal(error.to_string()))?;
        let address = server.address.to_string();
        let mut guard = self.inner.write().await;
        let runtime = guard
            .as_mut()
            .ok_or_else(|| failed("VM shut down while creating its HTTP handler"))?;
        let slot = if api {
            &mut runtime.api_server_address
        } else {
            &mut runtime.fallback_server_address
        };
        if let Some(existing) = slot {
            let existing = existing.clone();
            drop(guard);
            server
                .shutdown()
                .await
                .map_err(|error| internal(error.to_string()))?;
            return Ok(existing);
        }
        *slot = Some(address.clone());
        runtime.http_servers.push(server);
        Ok(address)
    }

    pub(super) async fn json_rpc(&self, body: &[u8]) -> (i32, Vec<u8>) {
        let request = match serde_json::from_slice::<JsonRpcRequest>(body) {
            Ok(request) => request,
            Err(error) => {
                return rpc_error(Value::Null, -32700, format!("parse error: {error}"));
            }
        };
        let id = request.id.unwrap_or(Value::Null);
        if request.jsonrpc != "2.0"
            || request.method.is_empty()
            || request.method.len() > 96
            || !matches!(id, Value::Null | Value::String(_) | Value::Number(_))
            || !request.params.is_object()
        {
            return rpc_error(id, -32600, "invalid JSON-RPC request".into());
        }
        match self.rpc_result(&request.method, request.params).await {
            Ok(result) => (
                200,
                serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": id, "result": result}))
                    .expect("JSON-RPC result is serializable"),
            ),
            Err(RpcFailure::MethodNotFound) => rpc_error(id, -32601, "method not found".into()),
            Err(RpcFailure::InvalidParams(message)) => rpc_error(id, -32602, message),
            Err(RpcFailure::Application(message)) => rpc_error(id, -32000, message),
        }
    }

    pub(super) async fn rpc_result(
        &self,
        method: &str,
        params: Value,
    ) -> Result<Value, RpcFailure> {
        match method {
            "defmivm.application" => {
                let guard = self.inner.read().await;
                let runtime = guard
                    .as_ref()
                    .ok_or_else(|| RpcFailure::Application("VM is not initialized".into()))?;
                let fields = params.as_object().ok_or_else(|| {
                    RpcFailure::Application("application query must be an object".into())
                })?;
                self.application
                    .query(&runtime.last_accepted.state, fields)
                    .map_err(RpcFailure::Application)
            }
            "defmivm.network" => {
                let guard = self.inner.read().await;
                let runtime = guard
                    .as_ref()
                    .ok_or_else(|| RpcFailure::Application("VM is not initialized".into()))?;
                Ok(json!({
                    "networkID": runtime.network_id,
                    "subnetID": runtime.subnet_id.to_string(),
                    "chainID": runtime.chain_id.to_string(),
                }))
            }
            "defmivm.genesis" => {
                let guard = self.inner.read().await;
                let runtime = guard
                    .as_ref()
                    .ok_or_else(|| RpcFailure::Application("VM is not initialized".into()))?;
                let mut genesis = json!({
                    "timestamp": runtime.genesis.timestamp,
                    "committee": {
                        "epoch": runtime.genesis.epoch,
                        "threshold": runtime.genesis.threshold,
                        "members": runtime.genesis.members.iter().map(|member| json!({
                            "nodeID": member.node_id,
                            "key": member.key,
                        })).collect::<Vec<_>>()
                    }
                });
                if let Some(policy) = &runtime.genesis.deployment_crypto_policy {
                    genesis
                        .as_object_mut()
                        .expect("genesis RPC object")
                        .insert("deployment_crypto_policy".into(), json!(policy));
                }
                Ok(json!({"genesis": genesis}))
            }
            "defmivm.stateRoot" => {
                let guard = self.inner.read().await;
                let runtime = guard
                    .as_ref()
                    .ok_or_else(|| RpcFailure::Application("VM is not initialized".into()))?;
                Ok(json!({"stateRoot": hex::encode(runtime.last_accepted.state.root())}))
            }
            "defmivm.queryApplication" => {
                let params = params.as_object().ok_or_else(|| {
                    RpcFailure::InvalidParams("application query expects an object".into())
                })?;
                let guard = self.inner.read().await;
                let runtime = guard
                    .as_ref()
                    .ok_or_else(|| RpcFailure::Application("VM is not initialized".into()))?;
                let accepted = &runtime.last_accepted;
                let result = self
                    .application
                    .query(&accepted.state, params)
                    .map_err(RpcFailure::Application)?;
                Ok(
                    json!({"stateRoot": hex::encode(accepted.state.root()), "acceptedHeight":accepted.block.height,
                    "blockID":accepted.id.to_string(), "result":result}),
                )
            }
            "defmivm.stateSyncStatus" => {
                let guard = self.inner.read().await;
                let runtime = guard
                    .as_ref()
                    .ok_or_else(|| RpcFailure::Application("VM is not initialized".into()))?;
                Ok(json!({
                    "enabled": true,
                    "running": runtime.sync_running,
                    "ongoingHeight": runtime.ongoing_sync.as_ref().map(|summary| summary.height),
                    "ongoingSummaryID": runtime.ongoing_sync.as_ref()
                        .and_then(|summary| summary.id().ok())
                        .map(|id| id.to_string()),
                    "lastCompletedHeight": runtime.last_completed_sync
                        .as_ref()
                        .map(|summary| summary.height),
                    "lastCompletedSummaryID": runtime.last_completed_sync.as_ref()
                        .and_then(|summary| summary.id().ok())
                        .map(|id| id.to_string()),
                    "pendingRequests": runtime.pending_sync_requests.len(),
                    "lastError": runtime.last_sync_error,
                }))
            }
            "defmivm.lastAccepted" => {
                let guard = self.inner.read().await;
                let runtime = guard
                    .as_ref()
                    .ok_or_else(|| RpcFailure::Application("VM is not initialized".into()))?;
                Ok(json!({
                    "blockID": runtime.last_accepted.id.to_string(),
                    "blockBytes": BASE64.encode(&runtime.last_accepted.bytes),
                }))
            }
            query
                if matches!(
                    query,
                    "defmivm.asset"
                        | "defmivm.account"
                        | "defmivm.optimisticClaim"
                        | "defmivm.optimisticExecution"
                        | "defmivm.optimisticPolicy"
                        | "defmivm.optimisticBond"
                        | "defmivm.guarantor"
                        | "defmivm.creditFacility"
                        | "defmivm.cSDIssuer"
                        | "defmivm.csdIssuer"
                        | "defmivm.creditHold"
                        | "defmivm.note"
                        | "defmivm.noteSerial"
                        | "defmivm.listNotes"
                        | "defmivm.listConfidentialNotes"
                        | "defmivm.confidentialAssetIdentity"
                        | "defmivm.confidentialNoteClaim"
                        | "defmivm.noteReservation"
                        | "defmivm.applicationNoteReservation"
                        | "defmivm.applicationReserveScope"
                        | "defmivm.standingNotePool"
                        | "defmivm.noteClaim"
                        | "defmivm.listNoteClaims"
                        | "defmivm.settlementVerifier"
                        | "defmivm.admissionCursor"
                        | "defmivm.crossDomain"
                        | "defmivm.crossDomainOpsStatus"
                        | "defmivm.crossDomainLeg"
                        | "defmivm.crossDomainCommittee"
                        | "defmivm.bojLiquidity"
                        | "defmivm.bojParticipant"
                        | "defmivm.bojCollateral"
                        | "defmivm.bojReservation"
                        | "defmivm.participantRegistry"
                        | "defmivm.participant"
                        | "defmivm.mpcService"
                        | "defmivm.participantAccountBinding"
                        | "defmivm.participantServiceBinding"
                        | "defmivm.standingMandate"
                        | "defmivm.mandateReservation"
                ) =>
            {
                let guard = self.inner.read().await;
                let runtime = guard
                    .as_ref()
                    .ok_or_else(|| RpcFailure::Application("VM is not initialized".into()))?;
                canonical_state_snapshot(
                    &runtime.last_accepted.state,
                    query,
                    &params,
                    runtime.last_accepted.block.height,
                    u64::try_from(runtime.last_accepted.block.timestamp).map_err(|_| {
                        RpcFailure::Application("accepted block timestamp is negative".into())
                    })?,
                    runtime.last_accepted.id,
                )
            }
            "defmivm.previewStandingNotePoolAllocation" => {
                let guard = self.inner.read().await;
                let runtime = guard
                    .as_ref()
                    .ok_or_else(|| RpcFailure::Application("VM is not initialized".into()))?;
                let params = params.as_object().ok_or_else(|| {
                    RpcFailure::InvalidParams(
                        "standing-pool allocation preview params must be an object".into(),
                    )
                })?;
                let accepted_at =
                    u64::try_from(runtime.last_accepted.block.timestamp).map_err(|_| {
                        RpcFailure::Application("accepted block timestamp is negative".into())
                    })?;
                crate::execution::preview_standing_note_pool_allocation(
                    &runtime.last_accepted.state,
                    params,
                    &runtime.authorizer,
                    accepted_at,
                )
                .map_err(RpcFailure::Application)
            }
            #[cfg(feature = "research-pqc-notes")]
            query if crate::research_pqc_notes::QUERY_METHODS.contains(&query) => {
                let guard = self.inner.read().await;
                let runtime = guard
                    .as_ref()
                    .ok_or_else(|| RpcFailure::Application("VM is not initialized".into()))?;
                let accepted = &runtime.last_accepted;
                let result = accepted
                    .state
                    .research_pqc_notes
                    .query(query, &params)
                    .map_err(RpcFailure::InvalidParams)?;
                Ok(json!({
                    "stateRoot": hex::encode(accepted.state.root()),
                    "acceptedHeight": accepted.block.height,
                    "blockID": accepted.id.to_string(),
                    "result": result,
                }))
            }
            "defmivm.txStatus" => self.transaction_status(&params).await,
            issue if issue.starts_with("defmivm.issue") => {
                let transaction =
                    TransactionEnvelope::new(issue, params).map_err(RpcFailure::InvalidParams)?;
                let id = self
                    .enqueue(
                        transaction.encode().map_err(RpcFailure::InvalidParams)?,
                        true,
                    )
                    .await
                    .map_err(RpcFailure::Application)?;
                Ok(json!({"txID": id.to_string()}))
            }
            _ => Err(RpcFailure::MethodNotFound),
        }
    }

    pub(super) async fn transaction_status(&self, params: &Value) -> Result<Value, RpcFailure> {
        let include_block = params
            .get("includeBlockDetails")
            .map(|v| {
                v.as_bool().ok_or_else(|| {
                    RpcFailure::InvalidParams("includeBlockDetails must be a boolean".into())
                })
            })
            .transpose()?
            .unwrap_or(false);
        let value = params
            .get("txID")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcFailure::InvalidParams("txID must be a string".into()))?;
        let id = parse_text_id(value, "txID").map_err(RpcFailure::InvalidParams)?;
        let db = self
            .database()
            .await
            .map_err(|error| RpcFailure::Application(error.to_string()))?;
        if let Some(bytes) = optional_get(&db, &transaction_key(id))
            .await
            .map_err(|error| RpcFailure::Application(error.to_string()))?
        {
            let receipt: AcceptedReceipt = serde_json::from_slice(&bytes).map_err(|error| {
                RpcFailure::Application(format!("stored transition receipt is corrupt: {error}"))
            })?;
            let mut result = json!({
                "status": "accepted",
                "receiptAvailable": true,
                "txID": id.to_string(),
                "blockID": Id(receipt.block_id).to_string(),
                "height": receipt.height,
                "statement": hex::encode(receipt.statement),
                "beforeRoot": hex::encode(receipt.before_root),
                "afterRoot": hex::encode(receipt.after_root),
            });
            if include_block {
                let block = db
                    .get(&block_key(Id(receipt.block_id)))
                    .await
                    .map_err(|e| {
                        RpcFailure::Application(format!(
                            "accepted transaction block unavailable: {e}"
                        ))
                    })?;
                let (at, method) = receipt
                    .block_details(id, &block)
                    .map_err(RpcFailure::Application)?;
                result["acceptedAt"] = json!(at);
                result["method"] = json!(method);
            }
            return Ok(result);
        }
        let guard = self.inner.read().await;
        let runtime = guard
            .as_ref()
            .ok_or_else(|| RpcFailure::Application("VM is not initialized".into()))?;
        let (status, reason) = status_without_receipt(
            &runtime.last_accepted.state,
            &runtime.pending,
            &runtime.processing,
            &runtime.rejected,
            &id,
        );
        let mut result = json!({"status": status, "txID": id.to_string()});
        if status == "accepted" {
            result["receiptAvailable"] = json!(false);
        }
        if let Some(reason) = reason {
            if let Some(obj) = result.as_object_mut() {
                obj.insert("reason".into(), Value::String(reason.to_string()));
            }
        }
        Ok(result)
    }
}

/// What this node says of a transaction it holds no acceptance receipt for.
/// The accepted state names every transaction ever applied, so a node that
/// state-synced or was restored past the transaction's block still answers
/// `accepted`; only the block details a receipt carries are beyond it.
pub(super) fn status_without_receipt<'a>(
    accepted: &State,
    pending: &BTreeSet<Id>,
    processing: &BTreeMap<Id, Vec<u8>>,
    rejected: &'a RejectionLog,
    id: &Id,
) -> (&'static str, Option<&'a str>) {
    if accepted.applied_transactions.contains(&id.0) {
        ("accepted", None)
    } else if pending.contains(id) {
        ("pending", None)
    } else if processing.contains_key(id) {
        ("processing", None)
    } else if let Some(reason) = rejected.reason(id) {
        ("rejected", Some(reason))
    } else {
        ("unknown", None)
    }
}

pub(super) enum RpcFailure {
    MethodNotFound,
    InvalidParams(String),
    Application(String),
}

pub(super) fn rpc_error(id: Value, code: i64, message: String) -> (i32, Vec<u8>) {
    (
        200,
        serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {"code": code, "message": message},
        }))
        .expect("JSON-RPC error is serializable"),
    )
}

#[derive(Clone)]
pub(super) struct QommHttp {
    pub(super) vm: QommVm,
    pub(super) api: bool,
}

impl QommHttp {
    pub(super) fn json_content_type() -> Element {
        Element {
            key: "Content-Type".into(),
            values: vec!["application/json".into()],
        }
    }

    pub(super) fn body_too_large() -> HandleSimpleHttpResponse {
        HandleSimpleHttpResponse {
            code: 413,
            headers: vec![Self::json_content_type()],
            body: br#"{"error":"request body exceeds DeFMI RPC limit"}"#.to_vec(),
        }
    }

    pub(super) async fn dispatch(&self, method: &str, body: &[u8]) -> HandleSimpleHttpResponse {
        let content_type = Self::json_content_type();
        if !self.api {
            return HandleSimpleHttpResponse {
                code: 404,
                headers: vec![content_type],
                body: br#"{"error":"not found"}"#.to_vec(),
            };
        }
        if method != "POST" {
            return HandleSimpleHttpResponse {
                code: 405,
                headers: vec![content_type],
                body: br#"{"error":"method not allowed"}"#.to_vec(),
            };
        }
        if body.is_empty() || body.len() > MAX_HTTP_BODY_BYTES {
            return Self::body_too_large();
        }
        let (code, body) = self.vm.json_rpc(body).await;
        HandleSimpleHttpResponse {
            code,
            headers: vec![content_type],
            body,
        }
    }
}

#[tonic::async_trait]
impl Http for QommHttp {
    async fn handle(
        &self,
        request: Request<HttpRequest>,
    ) -> Result<Response<HttpResponse>, Status> {
        let request = request.into_inner();
        let writer = request
            .response_writer
            .ok_or_else(|| invalid("Avalanche HTTP request omitted its response writer"))?;
        let request = request
            .request
            .ok_or_else(|| invalid("Avalanche HTTP request omitted its request metadata"))?;
        if writer.server_addr.is_empty() {
            return Err(invalid("Avalanche HTTP response-writer address is empty"));
        }
        let mut bridge = HttpBridge::connect(&writer.server_addr, MAX_HTTP_BODY_BYTES)
            .await
            .map_err(|error| Status::unavailable(error.to_string()))?;
        let upgrade = request.header.iter().any(|header| {
            header.key.eq_ignore_ascii_case("upgrade")
                && header.values.iter().any(|value| !value.is_empty())
        });
        let response = if upgrade {
            HandleSimpleHttpResponse {
                code: 426,
                headers: vec![Self::json_content_type()],
                body: br#"{"error":"QOMM JSON-RPC does not support protocol upgrades"}"#.to_vec(),
            }
        } else if request.content_length > MAX_HTTP_BODY_BYTES as i64 {
            Self::body_too_large()
        } else {
            match bridge.read_body().await {
                Ok(body) => self.dispatch(&request.method, &body).await,
                Err(HttpBridgeError::BodyTooLarge { .. }) => Self::body_too_large(),
                Err(error) => return Err(Status::internal(error.to_string())),
            }
        };
        bridge
            .write_response(response.code, &response.headers, &response.body)
            .await
            .map_err(|error| Status::unavailable(error.to_string()))?;
        Ok(Response::new(HttpResponse {
            header: response.headers,
        }))
    }

    async fn handle_simple(
        &self,
        request: Request<HandleSimpleHttpRequest>,
    ) -> Result<Response<HandleSimpleHttpResponse>, Status> {
        let request = request.into_inner();
        Ok(Response::new(
            self.dispatch(&request.method, &request.body).await,
        ))
    }
}

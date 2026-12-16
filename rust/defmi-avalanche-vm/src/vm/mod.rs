//! AvalancheGo RPCChainVM protocol-45 implementation for QOMM.
//!
//! AvalancheGo owns consensus scheduling and the physical database. This
//! process owns canonical transaction parsing and the DeFMI state machine.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    str::FromStr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use avalanche_rpcchainvm_qomm::{
    app_sender::AppSender,
    database::{BatchOp, Database, DbError},
    http_bridge::{HttpBridge, HttpBridgeError},
    pb::{
        http::{
            http_server::Http, Element, HandleSimpleHttpRequest, HandleSimpleHttpResponse,
            HttpRequest, HttpResponse,
        },
        vm::{
            self as wire, state_summary_accept_response, vm_server::Vm, AppGossipMsg,
            AppRequestFailedMsg, AppRequestMsg, AppResponseMsg, BatchedParseBlockRequest,
            BatchedParseBlockResponse, BlockAcceptRequest, BlockRejectRequest, BlockVerifyRequest,
            BlockVerifyResponse, BuildBlockRequest, BuildBlockResponse, ConnectedRequest,
            CreateHandlersResponse, DisconnectedRequest, GatherResponse, GetAncestorsRequest,
            GetAncestorsResponse, GetBlockIdAtHeightRequest, GetBlockIdAtHeightResponse,
            GetBlockRequest, GetBlockResponse, GetLastStateSummaryResponse,
            GetOngoingSyncStateSummaryResponse, GetStateSummaryRequest, GetStateSummaryResponse,
            Handler, HealthResponse, InitializeRequest, InitializeResponse, NewHttpHandlerResponse,
            ParseBlockRequest, ParseBlockResponse, ParseStateSummaryRequest,
            ParseStateSummaryResponse, SetPreferenceRequest, SetStateRequest, SetStateResponse,
            StateSummaryAcceptRequest, StateSummaryAcceptResponse, StateSyncEnabledResponse,
            VersionResponse, WaitForEventResponse,
        },
    },
    plugin::{spawn_http_server, HttpServerHandle},
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use defmi::facility::QuorumAuthorizer;
use defmi::settlement_verifier::settlement_verifier_key;
use prost_types::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{oneshot, Notify, RwLock};
use tonic::{Request, Response, Status};

use crate::{
    block::{Block, MAX_BLOCK_BYTES, MAX_TRANSACTIONS, MAX_TRANSACTION_BYTES},
    genesis::Genesis,
    id::Id,
    rejections::RejectionLog,
    state::{id_key, State, TransitionReceipt},
    state_store::{load_state, stage_state, PersistedStateError},
    state_sync::{build_summary, decode_snapshot, ChunkRequest, ChunkResponse, StateSummary},
    transaction::TransactionEnvelope,
    VERSION,
};

const MAX_MEMPOOL_TRANSACTIONS: usize = 4_096;
const MAX_REJECTIONS: usize = 4_096;
const MAX_ANCESTORS: usize = 1_024;
const MAX_FUTURE_SKEW_SECONDS: i64 = 10;
const MAX_HTTP_BODY_BYTES: usize = MAX_TRANSACTION_BYTES + 64 * 1024;

const KEY_GENESIS_HASH: &[u8] = b"qomm/v1/meta/genesis-hash";
const KEY_GENESIS_BYTES: &[u8] = b"qomm/v1/meta/genesis-bytes";
const KEY_LAST_ACCEPTED: &[u8] = b"qomm/v1/meta/last-accepted";
const KEY_ONGOING_STATE_SYNC: &[u8] = b"qomm/v1/meta/ongoing-state-sync";
const KEY_LAST_COMPLETED_STATE_SYNC: &[u8] = b"qomm/v1/meta/last-completed-state-sync";
const PREFIX_BLOCK: &[u8] = b"qomm/v1/block/";
const PREFIX_STATE: &[u8] = b"qomm/v1/state/";
const PREFIX_HEIGHT: &[u8] = b"qomm/v1/height/";
const PREFIX_TRANSACTION: &[u8] = b"qomm/v1/transaction/";
const PREFIX_STATE_SYNC_CHUNK: &[u8] = b"qomm/v1/state-sync/chunk/";
const STATE_SYNC_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone)]
pub struct QommVm {
    application: Arc<dyn crate::application::ApplicationRuntime>,
    inner: Arc<RwLock<Option<Runtime>>>,
    events: Arc<Notify>,
    shutting_down: Arc<AtomicBool>,
}

impl Default for QommVm {
    fn default() -> Self {
        Self {
            application: Arc::new(crate::workflow::WorkflowRuntime),
            inner: Arc::new(RwLock::new(None)),
            events: Arc::new(Notify::new()),
            shutting_down: Arc::new(AtomicBool::new(false)),
        }
    }
}

struct Runtime {
    db: Database,
    network_id: u32,
    subnet_id: Id,
    chain_id: Id,
    node_id: Vec<u8>,
    genesis: Genesis,
    genesis_bytes: Vec<u8>,
    authorizer: QuorumAuthorizer,
    engine_state: wire::State,
    last_accepted: VerifiedBlock,
    preferred: Id,
    verified: BTreeMap<Id, VerifiedBlock>,
    mempool: VecDeque<Vec<u8>>,
    pending: BTreeSet<Id>,
    processing: BTreeMap<Id, Vec<u8>>,
    rejected: RejectionLog,
    peers: BTreeSet<Vec<u8>>,
    engine_events: VecDeque<wire::Message>,
    ongoing_sync: Option<StateSummary>,
    last_completed_sync: Option<StateSummary>,
    sync_running: bool,
    last_sync_error: Option<String>,
    next_app_request_id: u32,
    pending_sync_requests: BTreeMap<u32, PendingSyncRequest>,
    app_sender: AppSender,
    api_server_address: Option<String>,
    fallback_server_address: Option<String>,
    http_servers: Vec<HttpServerHandle>,
}

struct PendingSyncRequest {
    peer: Vec<u8>,
    sender: oneshot::Sender<Result<Vec<u8>, String>>,
}

#[derive(Clone)]
struct VerifiedBlock {
    block: Block,
    bytes: Vec<u8>,
    id: Id,
    state: State,
    receipts: Vec<TransitionReceipt>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AcceptedReceipt {
    transaction_id: [u8; 32],
    block_id: [u8; 32],
    height: u64,
    statement: [u8; 32],
    before_root: [u8; 32],
    after_root: [u8; 32],
}

impl AcceptedReceipt {
    fn block_details(&self, id: Id, bytes: &[u8]) -> Result<(u64, String), String> {
        let block = Block::decode(bytes)?;
        if id.0 != self.transaction_id
            || block.id()?.0 != self.block_id
            || block.height != self.height
        {
            return Err("accepted receipt disagrees with the stored block".into());
        }
        let transaction = block
            .transactions
            .iter()
            .find(|tx| Id::digest(tx) == id)
            .ok_or("accepted transaction is missing from its block")?;
        let envelope = TransactionEnvelope::decode(transaction)?;
        let at = u64::try_from(block.timestamp).map_err(|_| "invalid accepted block timestamp")?;
        Ok((at, envelope.method))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonRpcRequest {
    jsonrpc: String,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default = "empty_object")]
    params: Value,
}

fn empty_object() -> Value {
    json!({})
}

fn block_key(id: Id) -> Vec<u8> {
    prefixed(PREFIX_BLOCK, &id.0)
}

fn state_key(id: Id) -> Vec<u8> {
    prefixed(PREFIX_STATE, &id.0)
}

fn height_key(height: u64) -> Vec<u8> {
    prefixed(PREFIX_HEIGHT, &height.to_be_bytes())
}

fn transaction_key(id: Id) -> Vec<u8> {
    prefixed(PREFIX_TRANSACTION, &id.0)
}

fn state_sync_chunk_key(summary_id: Id, index: u32) -> Vec<u8> {
    let mut suffix = Vec::with_capacity(36);
    suffix.extend_from_slice(&summary_id.0);
    suffix.extend_from_slice(&index.to_be_bytes());
    prefixed(PREFIX_STATE_SYNC_CHUNK, &suffix)
}

fn prefixed(prefix: &[u8], suffix: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(prefix.len() + suffix.len());
    key.extend_from_slice(prefix);
    key.extend_from_slice(suffix);
    key
}

fn now_seconds() -> Result<i64, String> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock precedes the Unix epoch".to_string())?
        .as_secs();
    i64::try_from(seconds).map_err(|_| "system clock exceeds the supported range".to_string())
}

fn timestamp(seconds: i64) -> Timestamp {
    Timestamp { seconds, nanos: 0 }
}

fn deadline_expired(deadline: Option<&Timestamp>) -> Result<bool, String> {
    let Some(deadline) = deadline else {
        return Ok(false);
    };
    if deadline.seconds < 0 || !(0..1_000_000_000).contains(&deadline.nanos) {
        return Err("application request deadline is not a valid timestamp".into());
    }
    let deadline_seconds = u64::try_from(deadline.seconds)
        .map_err(|_| "application request deadline precedes the Unix epoch".to_string())?;
    let deadline_nanos = u32::try_from(deadline.nanos)
        .map_err(|_| "application request deadline nanoseconds are invalid".to_string())?;
    let deadline = UNIX_EPOCH
        .checked_add(Duration::new(deadline_seconds, deadline_nanos))
        .ok_or_else(|| "application request deadline exceeds the supported range".to_string())?;
    Ok(SystemTime::now() >= deadline)
}

fn invalid(message: impl Into<String>) -> Status {
    Status::invalid_argument(message.into())
}

fn failed(message: impl Into<String>) -> Status {
    Status::failed_precondition(message.into())
}

fn internal(message: impl Into<String>) -> Status {
    Status::internal(message.into())
}

fn db_error(error: DbError) -> Status {
    match error {
        DbError::NotFound => Status::not_found(error.to_string()),
        DbError::Closed => failed(error.to_string()),
        other => internal(other.to_string()),
    }
}

fn persisted_state_error(error: PersistedStateError) -> Status {
    match error {
        PersistedStateError::Database(error) => db_error(error),
        PersistedStateError::Invalid(message) => internal(message),
    }
}

#[derive(Debug)]
struct ParseError(String);

impl From<String> for ParseError {
    fn from(error: String) -> Self {
        Self(error)
    }
}

impl From<ParseError> for Status {
    fn from(error: ParseError) -> Self {
        invalid(error.0)
    }
}

fn parse_id(bytes: &[u8], name: &str) -> Result<Id, ParseError> {
    Id::from_slice(bytes).map_err(|error| ParseError(format!("{name}: {error}")))
}

fn parse_text_id(value: &str, name: &str) -> Result<Id, String> {
    if let Ok(id) = Id::from_str(value) {
        return Ok(id);
    }
    let decoded = hex::decode(value).map_err(|_| format!("{name} is neither CB58 nor hex"))?;
    Id::from_slice(&decoded).map_err(|_| format!("{name} must contain 32 bytes"))
}

fn parse_block_bytes(bytes: Vec<u8>) -> Result<VerifiedBlock, ParseError> {
    let block = Block::decode(&bytes)?;
    let id = block.id()?;
    Ok(VerifiedBlock {
        block,
        bytes,
        id,
        state: State::default(),
        receipts: Vec::new(),
    })
}

fn parse_response(block: &VerifiedBlock) -> ParseBlockResponse {
    ParseBlockResponse {
        id: block.id.0.to_vec(),
        parent_id: block.block.parent_id.0.to_vec(),
        height: block.block.height,
        timestamp: Some(timestamp(block.block.timestamp)),
        verify_with_context: false,
    }
}

fn build_response(block: &VerifiedBlock) -> BuildBlockResponse {
    BuildBlockResponse {
        id: block.id.0.to_vec(),
        parent_id: block.block.parent_id.0.to_vec(),
        bytes: block.bytes.clone(),
        height: block.block.height,
        timestamp: Some(timestamp(block.block.timestamp)),
        verify_with_context: false,
    }
}

fn initialize_response(block: &VerifiedBlock) -> InitializeResponse {
    InitializeResponse {
        last_accepted_id: block.id.0.to_vec(),
        last_accepted_parent_id: block.block.parent_id.0.to_vec(),
        height: block.block.height,
        bytes: block.bytes.clone(),
        timestamp: Some(timestamp(block.block.timestamp)),
    }
}

fn set_state_response(block: &VerifiedBlock) -> SetStateResponse {
    SetStateResponse {
        last_accepted_id: block.id.0.to_vec(),
        last_accepted_parent_id: block.block.parent_id.0.to_vec(),
        height: block.block.height,
        bytes: block.bytes.clone(),
        timestamp: Some(timestamp(block.block.timestamp)),
    }
}

async fn optional_get(db: &Database, key: &[u8]) -> Result<Option<Vec<u8>>, Status> {
    match db.get(key).await {
        Ok(value) => Ok(Some(value)),
        Err(DbError::NotFound) => Ok(None),
        Err(error) => Err(db_error(error)),
    }
}

mod http;
mod rpc;
mod snapshot_core;
mod snapshot_domains;
mod sync;
#[cfg(test)]
mod tests;

use http::RpcFailure;
#[cfg(test)]
use http::{rpc_error, status_without_receipt};
use snapshot_core::{canonical_state_snapshot, snapshot_id};

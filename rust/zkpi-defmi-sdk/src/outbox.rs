//! Generic participant-local durable outbox for DeFMI / Avalanche custom-VM
//! transactions.
//!
//! A transport acknowledgement is never settlement, and a pruned node returning
//! `AcceptedWithoutReceipt` (`receiptAvailable: false`) still means consensus
//! accepted the transaction. Recovery therefore queries `defmivm.txStatus`
//! before sending and NEVER reissues a transaction that has been observed as
//! accepted (with or without a local receipt).

use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use defmi::avalanche::{
    AcceptedTransition, AvalancheClient, AvalancheRpcClient, TransactionFinality,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

const MAX_RECORD_BYTES: usize = 4 * 1024 * 1024;

fn validate_cb58_id(label: &str, value: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > 128 {
        return Err(format!("{label} must be 1..=128 base58 characters"));
    }
    if !value.bytes().all(|b| {
        matches!(
            b,
            b'1'..=b'9' | b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z' | b'a'..=b'k' | b'm'..=b'z'
        )
    }) {
        return Err(format!("{label} contains non-base58 characters"));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NetworkIdentity {
    #[serde(rename = "networkID")]
    pub network_id: u32,
    #[serde(rename = "subnetID")]
    pub subnet_id: String,
    #[serde(rename = "chainID")]
    pub chain_id: String,
}

impl NetworkIdentity {
    pub fn read(client: &AvalancheRpcClient) -> Result<Self, String> {
        let network: Self = serde_json::from_value(client.call("defmivm.network", json!({}))?)
            .map_err(|error| error.to_string())?;
        network.validate()?;
        Ok(network)
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_cb58_id("subnetID", &self.subnet_id)?;
        validate_cb58_id("chainID", &self.chain_id)?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AcceptedReceiptRecord {
    pub tx_id: String,
    pub block_id: String,
    pub height: u64,
    pub statement: String,
    pub before_root: String,
    pub after_root: String,
}

impl AcceptedReceiptRecord {
    pub fn from_transition(transition: &AcceptedTransition) -> Self {
        Self {
            tx_id: transition.tx_id.clone(),
            block_id: transition.block_id.clone(),
            height: transition.height,
            statement: hex::encode(transition.statement),
            before_root: hex::encode(transition.before_root),
            after_root: hex::encode(transition.after_root),
        }
    }

    pub fn validate_against(
        &self,
        expected_tx_id: &str,
        expected_statement: &[u8; 32],
        expected_before_root: &[u8; 32],
    ) -> Result<(), String> {
        if self.tx_id != expected_tx_id {
            return Err("accepted receipt txID does not match saved command".into());
        }
        validate_cb58_id("blockID", &self.block_id)?;
        if self.height == 0 {
            return Err("accepted receipt height must be positive".into());
        }
        if self.statement != hex::encode(expected_statement) {
            return Err("accepted receipt statement does not match authorized command".into());
        }
        if self.before_root != hex::encode(expected_before_root) {
            return Err("accepted receipt beforeRoot does not match authorized command".into());
        }
        let after_bytes = hex::decode(&self.after_root)
            .map_err(|_| "accepted receipt afterRoot is not valid hex".to_string())?;
        if after_bytes.len() != 32 {
            return Err("accepted receipt afterRoot must be 32 bytes".into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum DeliveryState {
    Queued,
    /// Persisted and fsynced before the RPC leaves the process.
    Submitted,
    Pending,
    Unknown,
    /// Consensus accepted the transaction, but the queried node no longer holds
    /// the local receipt index. Must NEVER be reissued; query an archival node
    /// to upgrade to `AcceptedWithReceipt`.
    AcceptedWithoutReceipt,
    AcceptedWithReceipt {
        receipt: AcceptedReceiptRecord,
    },
    Rejected {
        reason: String,
    },
}

impl DeliveryState {
    pub fn is_accepted(&self) -> bool {
        matches!(
            self,
            Self::AcceptedWithoutReceipt | Self::AcceptedWithReceipt { .. }
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutboxRecord {
    pub version: u32,
    pub network: NetworkIdentity,
    pub tx_id: String,
    pub method: String,
    pub params: Value,
    pub expected_statement: String,
    pub expected_before_root: String,
    pub delivery: DeliveryState,
    pub submission_attempts: u64,
    pub last_rejection: Option<String>,
}

impl OutboxRecord {
    fn parse_hex32(label: &str, value: &str) -> Result<[u8; 32], String> {
        hex::decode(value)
            .map_err(|_| format!("{label} is not valid hex"))?
            .try_into()
            .map_err(|_| format!("{label} must be 32 bytes"))
    }

    pub fn validate(&self) -> Result<([u8; 32], [u8; 32]), String> {
        if self.version != 1 {
            return Err("unsupported outbox record version".into());
        }
        self.network.validate()?;
        validate_cb58_id("txID", &self.tx_id)?;
        if self.method.is_empty() {
            return Err("outbox method must be non-empty".into());
        }
        let statement = Self::parse_hex32("expected_statement", &self.expected_statement)?;
        let before_root = Self::parse_hex32("expected_before_root", &self.expected_before_root)?;
        if let DeliveryState::AcceptedWithReceipt { receipt } = &self.delivery {
            receipt.validate_against(&self.tx_id, &statement, &before_root)?;
        }
        Ok((statement, before_root))
    }
}

/// Single-writer participant outbox using OS advisory file locking, mode 0700
/// private directory, `O_NOFOLLOW`, and atomic fsynced writes.
pub struct ParticipantOutbox {
    directory: PathBuf,
    _lock: File,
}

impl ParticipantOutbox {
    pub fn open(directory: impl AsRef<Path>) -> Result<Self, String> {
        let directory = directory.as_ref();
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(directory) {
            Ok(()) => {
                File::open(
                    directory
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or(Path::new(".")),
                )
                .and_then(|file| file.sync_all())
                .map_err(|error| error.to_string())?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.to_string()),
        }
        Self::open_existing(directory)
    }

    pub fn open_existing(directory: impl AsRef<Path>) -> Result<Self, String> {
        let directory = directory.as_ref();
        let metadata = fs::symlink_metadata(directory).map_err(|error| error.to_string())?;
        if !metadata.is_dir() || metadata.permissions().mode() & 0o077 != 0 {
            return Err("outbox must be a private directory (mode 0700)".into());
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(directory.join(".lock"))
            .map_err(|error| error.to_string())?;
        lock.try_lock()
            .map_err(|error| format!("outbox is already in use: {error}"))?;
        Ok(Self {
            directory: directory.to_path_buf(),
            _lock: lock,
        })
    }

    pub fn enqueue(
        &self,
        network: NetworkIdentity,
        tx_id: impl Into<String>,
        method: impl Into<String>,
        params: Value,
        expected_statement: [u8; 32],
        expected_before_root: [u8; 32],
    ) -> Result<OutboxRecord, String> {
        let record = OutboxRecord {
            version: 1,
            network,
            tx_id: tx_id.into(),
            method: method.into(),
            params,
            expected_statement: hex::encode(expected_statement),
            expected_before_root: hex::encode(expected_before_root),
            delivery: DeliveryState::Queued,
            submission_attempts: 0,
            last_rejection: None,
        };
        record.validate()?;
        let path = self.path(&record.tx_id)?;
        if path.try_exists().map_err(|error| error.to_string())? {
            let existing = self.get(&record.tx_id)?;
            if existing.network != record.network
                || existing.method != record.method
                || existing.params != record.params
                || existing.expected_statement != record.expected_statement
                || existing.expected_before_root != record.expected_before_root
            {
                return Err("transaction ID is already bound to a different command".into());
            }
            return Ok(existing);
        }
        self.save(&record)?;
        Ok(record)
    }

    pub fn get(&self, tx_id: &str) -> Result<OutboxRecord, String> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(self.path(tx_id)?)
            .map_err(|error| error.to_string())?;
        let mut bytes = Vec::new();
        file.take(MAX_RECORD_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| error.to_string())?;
        if bytes.len() > MAX_RECORD_BYTES {
            return Err("outbox record exceeds size limit".into());
        }
        let record: OutboxRecord =
            serde_json::from_slice(&bytes).map_err(|error| error.to_string())?;
        if record.tx_id != tx_id {
            return Err("outbox filename and transaction ID differ".into());
        }
        record.validate()?;
        Ok(record)
    }

    /// Reconcile local state against the canonical VM RPC. Never reissues an
    /// already accepted transaction (even when `AcceptedWithoutReceipt`).
    pub fn reconcile(
        &self,
        client: &AvalancheRpcClient,
        tx_id: &str,
        send_unknown: bool,
    ) -> Result<OutboxRecord, String> {
        self.reconcile_with_policy(client, tx_id, send_unknown, false)
    }

    /// Explicit operator retry for a previously rejected command. Still refuses
    /// to resend any transaction previously observed as accepted.
    pub fn retry_rejected(
        &self,
        client: &AvalancheRpcClient,
        tx_id: &str,
    ) -> Result<OutboxRecord, String> {
        self.reconcile_with_policy(client, tx_id, true, true)
    }

    fn apply_finality(
        record: &mut OutboxRecord,
        expected_statement: &[u8; 32],
        expected_before_root: &[u8; 32],
        finality: TransactionFinality,
    ) -> Result<(), String> {
        match finality {
            TransactionFinality::AcceptedWithReceipt(accepted) => {
                let candidate = AcceptedReceiptRecord::from_transition(&accepted);
                candidate.validate_against(
                    &record.tx_id,
                    expected_statement,
                    expected_before_root,
                )?;
                if let DeliveryState::AcceptedWithReceipt { receipt: previous } = &record.delivery {
                    if previous != &candidate {
                        return Err(
                            "endpoint contradicts a previously accepted receipt; no resend performed"
                                .into(),
                        );
                    }
                }
                record.delivery = DeliveryState::AcceptedWithReceipt { receipt: candidate };
            }
            TransactionFinality::AcceptedWithoutReceipt { tx_id } => {
                if tx_id != record.tx_id {
                    return Err("accepted status txID does not match saved command".into());
                }
                if !matches!(record.delivery, DeliveryState::AcceptedWithReceipt { .. }) {
                    record.delivery = DeliveryState::AcceptedWithoutReceipt;
                }
            }
            TransactionFinality::Pending => {
                if record.delivery.is_accepted() {
                    return Err(
                        "endpoint returned pending for a previously accepted transaction; no resend performed"
                            .into(),
                    );
                }
                record.delivery = DeliveryState::Pending;
            }
            TransactionFinality::Unknown => {
                if record.delivery.is_accepted() {
                    return Err(
                        "endpoint returned unknown for a previously accepted transaction; no resend performed"
                            .into(),
                    );
                }
                record.delivery = DeliveryState::Unknown;
            }
            TransactionFinality::Rejected { tx_id, reason } => {
                if tx_id != record.tx_id {
                    return Err("rejected status txID does not match saved command".into());
                }
                if record.delivery.is_accepted() {
                    return Err(
                        "endpoint returned rejected for a previously accepted transaction; no resend performed"
                            .into(),
                    );
                }
                record.last_rejection = Some(reason.clone());
                record.delivery = DeliveryState::Rejected { reason };
            }
        }
        Ok(())
    }

    fn reconcile_with_policy(
        &self,
        client: &AvalancheRpcClient,
        tx_id: &str,
        send_unknown: bool,
        retry_rejected: bool,
    ) -> Result<OutboxRecord, String> {
        let mut record = self.get(tx_id)?;
        let (expected_statement, expected_before_root) = record.validate()?;
        if NetworkIdentity::read(client)? != record.network {
            return Err("RPC endpoint is on a different network, subnet or chain".into());
        }
        let observed = client.tx_status_finality(tx_id)?;
        Self::apply_finality(
            &mut record,
            &expected_statement,
            &expected_before_root,
            observed.clone(),
        )?;
        self.save(&record)?;

        let may_submit = !record.delivery.is_accepted()
            && ((matches!(observed, TransactionFinality::Unknown)
                && send_unknown
                && record.last_rejection.is_none())
                || (matches!(
                    observed,
                    TransactionFinality::Unknown | TransactionFinality::Rejected { .. }
                ) && retry_rejected));

        if may_submit {
            record.submission_attempts = record
                .submission_attempts
                .checked_add(1)
                .ok_or("outbox submission attempt counter overflow")?;
            record.delivery = DeliveryState::Submitted;
            self.save(&record)?;
            let response = client.call(&record.method, record.params.clone())?;
            if response.get("txID").and_then(Value::as_str) != Some(tx_id) {
                return Err(
                    "submission returned a different transaction ID; reconcile before proceeding"
                        .into(),
                );
            }
            let after = client.tx_status_finality(tx_id)?;
            Self::apply_finality(
                &mut record,
                &expected_statement,
                &expected_before_root,
                after,
            )?;
            self.save(&record)?;
        }
        Ok(record)
    }

    fn path(&self, tx_id: &str) -> Result<PathBuf, String> {
        validate_cb58_id("txID", tx_id)?;
        Ok(self.directory.join(format!("{tx_id}.json")))
    }

    fn save(&self, record: &OutboxRecord) -> Result<(), String> {
        record.validate()?;
        let encoded = serde_json::to_vec(record).map_err(|error| error.to_string())?;
        if encoded.len() > MAX_RECORD_BYTES {
            return Err("outbox record exceeds size limit".into());
        }
        let path = self.path(&record.tx_id)?;
        let temporary = path.with_extension("tmp");
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temporary)
            .map_err(|error| error.to_string())?;
        file.write_all(&encoded)
            .and_then(|()| file.sync_all())
            .map_err(|error| error.to_string())?;
        fs::rename(temporary, path).map_err(|error| error.to_string())?;
        File::open(&self.directory)
            .and_then(|file| file.sync_all())
            .map_err(|error| error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    };
    use std::thread;
    use std::time::Duration;

    fn temp_outbox() -> (PathBuf, ParticipantOutbox) {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "zkpi-sdk-outbox-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let outbox = ParticipantOutbox::open(&dir).expect("open outbox");
        (dir, outbox)
    }

    fn sample_network() -> NetworkIdentity {
        NetworkIdentity {
            network_id: 1337,
            subnet_id: "2bRCr6B4MiEfSjidDwxDpdSpecviPYf7o9f7k8V1k2h7t8h3P".into(),
            chain_id: "2cRCr6B4MiEfSjidDwxDpdSpecviPYf7o9f7k8V1k2h7t8h3Q".into(),
        }
    }

    fn spawn_rpc_server(
        responses: Vec<Value>,
    ) -> (
        AvalancheRpcClient,
        Arc<Mutex<Vec<String>>>,
        thread::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let calls = Arc::new(Mutex::new(Vec::new()));
        let calls_bg = Arc::clone(&calls);
        let handle = thread::spawn(move || {
            for response in responses {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                let mut content_length = 0usize;
                let mut line = String::new();
                loop {
                    line.clear();
                    reader.read_line(&mut line).expect("header");
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                    if let Some(rest) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        content_length = rest.trim().parse().expect("len");
                    }
                }
                let mut body = vec![0u8; content_length];
                reader.read_exact(&mut body).expect("body");
                let req: Value = serde_json::from_slice(&body).expect("json");
                let method = req["method"].as_str().unwrap_or("").to_string();
                calls_bg.lock().expect("lock").push(method);
                let payload = json!({
                    "jsonrpc": "2.0",
                    "id": req["id"],
                    "result": response,
                })
                .to_string();
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                stream.write_all(reply.as_bytes()).expect("write");
            }
        });
        let client = AvalancheRpcClient::new(
            &format!("http://{addr}/ext/bc/test/rpc"),
            Duration::from_secs(5),
            true,
        )
        .expect("rpc client");
        (client, calls, handle)
    }

    #[test]
    fn accepted_without_receipt_never_reissues_and_upgrades_on_archival_read() {
        let (dir, outbox) = temp_outbox();
        let net = sample_network();
        let tx_id = "2dRCr6B4MiEfSjidDwxDpdSpecviPYf7o9f7k8V1k2h7t8h3R";
        let block_id = "2eRCr6B4MiEfSjidDwxDpdSpecviPYf7o9f7k8V1k2h7t8h3S";
        let statement = [0x11u8; 32];
        let before_root = [0x22u8; 32];
        let after_root = [0x33u8; 32];

        outbox
            .enqueue(
                net.clone(),
                tx_id,
                "defmivm.issueApplication",
                json!({"op": 1}),
                statement,
                before_root,
            )
            .expect("enqueue");

        // 1. Pruned node responds accepted without receipt -> MUST NOT submit!
        let (client, calls, handle) = spawn_rpc_server(vec![
            serde_json::to_value(&net).unwrap(),
            json!({
                "txID": tx_id,
                "status": "accepted",
                "receiptAvailable": false
            }),
            // 2. Archival node later supplies full receipt -> upgrades cleanly!
            serde_json::to_value(&net).unwrap(),
            json!({
                "txID": tx_id,
                "status": "accepted",
                "receiptAvailable": true,
                "blockID": block_id,
                "height": 7,
                "statement": hex::encode(statement),
                "beforeRoot": hex::encode(before_root),
                "afterRoot": hex::encode(after_root),
            }),
            // 3. Another pruned node returning unknown later -> MUST error, never resend!
            serde_json::to_value(&net).unwrap(),
            json!({
                "txID": tx_id,
                "status": "unknown"
            }),
        ]);

        let pruned = outbox.reconcile(&client, tx_id, true).expect("pruned");
        assert_eq!(pruned.delivery, DeliveryState::AcceptedWithoutReceipt);
        assert_eq!(pruned.submission_attempts, 0);

        let upgraded = outbox.reconcile(&client, tx_id, true).expect("archival");
        assert!(matches!(
            upgraded.delivery,
            DeliveryState::AcceptedWithReceipt { .. }
        ));
        assert_eq!(upgraded.submission_attempts, 0);

        let contradiction = outbox
            .reconcile(&client, tx_id, true)
            .expect_err("unknown after accepted must fail");
        assert!(contradiction.contains("previously accepted"));

        handle.join().expect("server");
        let observed_methods = calls.lock().unwrap().clone();
        assert!(
            !observed_methods
                .iter()
                .any(|m| m == "defmivm.issueApplication"),
            "accepted transaction must never be reissued: {observed_methods:?}"
        );
        let _ = fs::remove_dir_all(dir);
    }
}

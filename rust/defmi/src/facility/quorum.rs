use super::*;

#[derive(Clone, Debug)]
pub struct NodeApproval {
    pub node_id: String,
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct QuorumApproval {
    pub statement: [u8; 32],
    pub signer_epoch: u64,
    pub suite: zkfmi_crypto::suite::Suite,
    pub committee_digest: [u8; 32],
    pub domain: String,
    pub before_root: [u8; 32],
    pub approvals: Vec<NodeApproval>,
}

#[derive(Clone, Debug)]
pub struct QuorumAuthorizer {
    nodes: BTreeMap<String, zkfmi_crypto::key::KeyRecord>,
    threshold: usize,
    epoch: u64,
    domain: String,
    committee_digest: [u8; 32],
    deployment_crypto_policy: Option<DeploymentCryptoPolicy>,
    execution_time: Option<u64>,
}

impl QuorumAuthorizer {
    pub fn domain(&self) -> &str {
        &self.domain
    }

    pub fn deployment_crypto_policy(&self) -> Option<&DeploymentCryptoPolicy> {
        self.deployment_crypto_policy.as_ref()
    }

    /// A bridge used only for reads or independently authorized wallet actions.
    /// It cannot produce or verify a governance approval.
    pub fn read_only() -> Self {
        Self {
            nodes: BTreeMap::new(),
            threshold: usize::MAX,
            epoch: 0,
            domain: "read-only".into(),
            committee_digest: ZERO,
            deployment_crypto_policy: None,
            execution_time: None,
        }
    }

    pub fn new(
        nodes: BTreeMap<String, zkfmi_crypto::key::KeyRecord>,
        threshold: usize,
        epoch: u64,
        domain: impl Into<String>,
    ) -> Result<Self, String> {
        Self::new_inner(nodes, threshold, epoch, domain.into(), None)
    }

    pub fn new_for_deployment(
        nodes: BTreeMap<String, zkfmi_crypto::key::KeyRecord>,
        threshold: usize,
        epoch: u64,
        domain: impl Into<String>,
        deployment_crypto_policy: DeploymentCryptoPolicy,
    ) -> Result<Self, String> {
        deployment_crypto_policy
            .validate()
            .map_err(|error| error.to_string())?;
        Self::new_inner(
            nodes,
            threshold,
            epoch,
            domain.into(),
            Some(deployment_crypto_policy),
        )
    }

    pub(super) fn new_inner(
        nodes: BTreeMap<String, zkfmi_crypto::key::KeyRecord>,
        threshold: usize,
        epoch: u64,
        domain: String,
        deployment_crypto_policy: Option<DeploymentCryptoPolicy>,
    ) -> Result<Self, String> {
        use zkfmi_crypto::{
            key::KeyPurpose,
            suite::{Suite, SuiteId},
        };
        if nodes.is_empty()
            || nodes.len() > 64
            || !(1..=nodes.len()).contains(&threshold)
            || epoch == 0
        {
            return Err("invalid k-of-n signer configuration".into());
        }
        let allowed =
            |character: char| character.is_ascii_alphanumeric() || "._:/+-".contains(character);
        if nodes
            .keys()
            .any(|node| node.is_empty() || node.len() > 128 || !node.chars().all(allowed))
            || !domain.is_ascii()
            || domain.is_empty()
            || domain.len() > 128
        {
            return Err("invalid governance node identity or domain".into());
        }
        let mut classical = BTreeSet::new();
        let mut pq = BTreeSet::new();
        let mut key_ids = BTreeSet::new();
        let expected_suite = deployment_crypto_policy
            .as_ref()
            .map_or(Suite::new(SuiteId::Ed25519MlDsa65), |policy| {
                policy.signing_suite()
            });
        for (node, key) in &nodes {
            key.validate().map_err(|e| e.to_string())?;
            if key.suite != expected_suite
                || key.purpose != KeyPurpose::Governance
                || key.participant_id.as_str() != node
                || !key_ids.insert(key.key_id.clone())
            {
                return Err("invalid governance key metadata".into());
            }
            let ed: [u8; 32] = key.public_key[..32]
                .try_into()
                .map_err(|_| "invalid governance key")?;
            let valid_distinct_ed =
                ed != ZERO && VerifyingKey::from_bytes(&ed).is_ok() && classical.insert(ed);
            if expected_suite.id == SuiteId::Ed25519MlDsa65 {
                let valid_distinct_pq = !key.public_key[32..].iter().all(|byte| *byte == 0)
                    && pq.insert(key.public_key[32..].to_vec());
                if !valid_distinct_ed || !valid_distinct_pq {
                    let message = if deployment_crypto_policy.is_none() {
                        "governance identities must use distinct valid key components"
                    } else {
                        "hybrid governance identities must use distinct valid Ed25519 and ML-DSA-65 keys"
                    };
                    return Err(message.into());
                }
            } else if !valid_distinct_ed {
                return Err("governance identities must use distinct valid Ed25519 keys".into());
            }
        }
        let committee_digest = match &deployment_crypto_policy {
            Some(policy) => digest(
                b"QOMM:DEFMI:GOVERNANCE-COMMITTEE:v3",
                &json!({
                    "nodes": nodes,
                    "threshold": threshold,
                    "epoch": epoch,
                    "domain": domain,
                    "deployment_crypto_policy": policy,
                }),
            )?,
            None => digest(
                b"QOMM:DEFMI:GOVERNANCE-COMMITTEE:v2",
                &json!({"nodes": nodes, "threshold": threshold, "epoch": epoch, "domain": domain}),
            )?,
        };
        Ok(Self {
            nodes,
            threshold,
            epoch,
            domain,
            committee_digest,
            deployment_crypto_policy,
            execution_time: None,
        })
    }

    /// Bind the host's authoritative execution time once at its transaction entry.
    /// A request-supplied timestamp must never be used here.
    pub fn at(&self, now: u64) -> Self {
        let mut out = self.clone();
        out.execution_time = Some(now);
        out
    }

    pub(super) fn signing_body(
        &self,
        statement: &[u8; 32],
        before_root: &[u8; 32],
        node: &str,
    ) -> Vec<u8> {
        let domain = self.domain.as_bytes();
        let mut body = DOMAIN.to_vec();
        body.extend(self.epoch.to_be_bytes());
        body.extend(self.committee_digest);
        body.extend((domain.len() as u16).to_be_bytes());
        body.extend(domain);
        body.extend((node.len() as u16).to_be_bytes());
        body.extend(node.as_bytes());
        body.extend(before_root);
        body.extend(statement);
        body
    }

    pub fn verify(
        &self,
        expected: &[u8; 32],
        before_root: &[u8; 32],
        approval: &QuorumApproval,
    ) -> bool {
        use zkfmi_crypto::{
            key::KeyPurpose,
            suite::{Suite, SuiteId},
        };
        let Some(now) = self.execution_time else {
            return false;
        };
        if approval.statement != *expected
            || approval.before_root != *before_root
            || approval.domain != self.domain
            || approval.signer_epoch != self.epoch
            || approval.suite
                != self
                    .deployment_crypto_policy
                    .as_ref()
                    .map_or(Suite::new(SuiteId::Ed25519MlDsa65), |policy| {
                        policy.signing_suite()
                    })
            || approval.committee_digest != self.committee_digest
            || approval.approvals.len() > self.nodes.len()
            || approval.approvals.len() < self.threshold
        {
            return false;
        }
        let mut seen = BTreeSet::new();
        approval.approvals.iter().all(|signed| {
            seen.insert(signed.node_id.clone())
                && self.nodes.get(&signed.node_id).is_some_and(|key| {
                    if key.valid_at(now).is_err() {
                        return false;
                    }
                    let body = self.signing_body(expected, before_root, &signed.node_id);
                    match &self.deployment_crypto_policy {
                        Some(policy) => policy
                            .verify(
                                KeyPurpose::Governance,
                                &key.public_key,
                                &body,
                                &signed.signature,
                            )
                            .is_ok(),
                        None => HybridVerifier
                            .verify(
                                KeyPurpose::Governance,
                                &key.public_key,
                                &body,
                                &signed.signature,
                            )
                            .is_ok(),
                    }
                })
        })
    }

    /// Wall-clock preflight for native hosts and clients. Consensus execution
    /// always uses at(block_timestamp) instead, so all validators see one clock.
    pub fn verify_now(
        &self,
        expected: &[u8; 32],
        before_root: &[u8; 32],
        approval: &QuorumApproval,
    ) -> bool {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .is_ok_and(|time| {
                self.at(time.as_secs())
                    .verify(expected, before_root, approval)
            })
    }

    pub fn approve(
        &self,
        statement: [u8; 32],
        before_root: [u8; 32],
        signers: &BTreeMap<String, crate::governance::GovernanceSigner>,
    ) -> Result<QuorumApproval, String> {
        if signers.is_empty() || signers.keys().any(|node| !self.nodes.contains_key(node)) {
            return Err("approval signers must be configured quorum nodes".into());
        }
        let mut approvals = Vec::new();
        for (node, key) in signers {
            if self.nodes[node] != key.verifying_key() {
                return Err("approval signer key does not match the quorum configuration".into());
            }
            approvals.push(NodeApproval {
                node_id: node.clone(),
                signature: match &self.deployment_crypto_policy {
                    Some(policy) => key.sign_for_deployment(
                        policy,
                        &self.signing_body(&statement, &before_root, node),
                    )?,
                    None => key.sign(&self.signing_body(&statement, &before_root, node))?,
                },
            });
        }
        Ok(QuorumApproval {
            statement,
            signer_epoch: self.epoch,
            suite: self.deployment_crypto_policy.as_ref().map_or(
                zkfmi_crypto::suite::Suite::new(zkfmi_crypto::suite::SuiteId::Ed25519MlDsa65),
                |policy| policy.signing_suite(),
            ),
            committee_digest: self.committee_digest,
            domain: self.domain.clone(),
            before_root,
            approvals,
        })
    }
}

#[derive(Clone, Debug)]
pub struct SettlementReceipt {
    pub operation_id: [u8; 32],
    pub nullifier: [u8; 32],
    pub statement: [u8; 32],
    pub before_root: [u8; 32],
    pub after_root: [u8; 32],
    pub previous_receipt: [u8; 32],
    pub committed_at_ns: u64,
    pub elapsed_ns: u64,
    pub request_bytes: u64,
    pub response_bytes: u64,
    pub database_bytes_before: u64,
    pub database_bytes_after: u64,
    pub signature: Vec<u8>,
}

impl SettlementReceipt {
    pub fn unsigned(&self) -> Result<Vec<u8>, String> {
        let mut body = RECEIPT_DOMAIN.to_vec();
        body.extend(canonical(&json!({
            "operation_id": hex::encode(self.operation_id),
            "nullifier": hex::encode(self.nullifier),
            "statement": hex::encode(self.statement),
            "before_root": hex::encode(self.before_root),
            "after_root": hex::encode(self.after_root),
            "previous_receipt": hex::encode(self.previous_receipt),
            "committed_at_ns": self.committed_at_ns,
            "elapsed_ns": self.elapsed_ns,
            "request_bytes": self.request_bytes,
            "response_bytes": self.response_bytes,
            "database_bytes_before": self.database_bytes_before,
            "database_bytes_after": self.database_bytes_after,
        }))?);
        Ok(body)
    }

    pub fn digest(&self) -> Result<[u8; 32], String> {
        let mut hash = Sha256::new();
        hash.update(self.unsigned()?);
        hash.update(&self.signature);
        Ok(hash.finalize().into())
    }

    pub fn verify(&self, key: &[u8]) -> bool {
        self.unsigned().is_ok_and(|body| {
            HybridVerifier
                .verify(KeyPurpose::AuditCheckpoint, key, &body, &self.signature)
                .is_ok()
        })
    }
}

#[repr(C)]
pub(super) struct Sqlite3 {
    _private: [u8; 0],
}

#[link(name = "sqlite3")]
unsafe extern "C" {
    pub(super) fn sqlite3_open_v2(
        filename: *const c_char,
        database: *mut *mut Sqlite3,
        flags: c_int,
        vfs: *const c_char,
    ) -> c_int;
    pub(super) fn sqlite3_close(database: *mut Sqlite3) -> c_int;
    pub(super) fn sqlite3_exec(
        database: *mut Sqlite3,
        sql: *const c_char,
        callback: Option<
            unsafe extern "C" fn(
                data: *mut c_void,
                columns: c_int,
                values: *mut *mut c_char,
                names: *mut *mut c_char,
            ) -> c_int,
        >,
        data: *mut c_void,
        error: *mut *mut c_char,
    ) -> c_int;
    pub(super) fn sqlite3_errmsg(database: *mut Sqlite3) -> *const c_char;
    pub(super) fn sqlite3_free(pointer: *mut c_void);
}

pub(super) struct Database(*mut Sqlite3);

unsafe impl Send for Database {}

impl Drop for Database {
    fn drop(&mut self) {
        unsafe {
            sqlite3_close(self.0);
        }
    }
}

unsafe extern "C" fn collect_rows(
    data: *mut c_void,
    columns: c_int,
    values: *mut *mut c_char,
    _names: *mut *mut c_char,
) -> c_int {
    let rows = &mut *(data as *mut Vec<Vec<Option<String>>>);
    let values = std::slice::from_raw_parts(values, columns as usize);
    rows.push(
        values
            .iter()
            .map(|value| {
                if value.is_null() {
                    None
                } else {
                    Some(CStr::from_ptr(*value).to_string_lossy().into_owned())
                }
            })
            .collect(),
    );
    0
}

impl Database {
    pub(super) fn open(path: &Path) -> Result<Self, String> {
        let filename = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| "database path contains a NUL byte".to_string())?;
        let mut database = ptr::null_mut();
        let result = unsafe {
            sqlite3_open_v2(
                filename.as_ptr(),
                &mut database,
                0x0000_0002 | 0x0000_0004 | 0x0001_0000,
                ptr::null(),
            )
        };
        if result != 0 || database.is_null() {
            return Err("could not open DeFMI database".into());
        }
        Ok(Self(database))
    }

    pub(super) fn error(&self) -> String {
        unsafe { CStr::from_ptr(sqlite3_errmsg(self.0)) }
            .to_string_lossy()
            .into_owned()
    }

    pub(super) fn execute(&self, sql: &str) -> Result<(), String> {
        let sql = CString::new(sql).map_err(|_| "SQL contains a NUL byte".to_string())?;
        let mut error = ptr::null_mut();
        let code = unsafe { sqlite3_exec(self.0, sql.as_ptr(), None, ptr::null_mut(), &mut error) };
        if code == 0 {
            return Ok(());
        }
        let message = if error.is_null() {
            self.error()
        } else {
            let message = unsafe { CStr::from_ptr(error) }
                .to_string_lossy()
                .into_owned();
            unsafe { sqlite3_free(error.cast()) };
            message
        };
        Err(message)
    }

    pub(super) fn query(&self, sql: &str) -> Result<Vec<Vec<Option<String>>>, String> {
        let sql = CString::new(sql).map_err(|_| "SQL contains a NUL byte".to_string())?;
        let mut rows = Vec::new();
        let mut error = ptr::null_mut();
        let code = unsafe {
            sqlite3_exec(
                self.0,
                sql.as_ptr(),
                Some(collect_rows),
                (&mut rows as *mut Vec<Vec<Option<String>>>).cast(),
                &mut error,
            )
        };
        if code == 0 {
            return Ok(rows);
        }
        let message = if error.is_null() {
            self.error()
        } else {
            let message = unsafe { CStr::from_ptr(error) }
                .to_string_lossy()
                .into_owned();
            unsafe { sqlite3_free(error.cast()) };
            message
        };
        Err(message)
    }
}

pub(super) fn blob(value: &[u8]) -> String {
    format!("X'{}'", hex::encode(value))
}

pub(super) fn quoted(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

#[derive(Serialize, Deserialize)]
pub(super) struct ReceiptWire {
    operation_id: String,
    nullifier: String,
    statement: String,
    before_root: String,
    after_root: String,
    previous_receipt: String,
    committed_at_ns: u64,
    elapsed_ns: u64,
    request_bytes: u64,
    response_bytes: u64,
    database_bytes_before: u64,
    database_bytes_after: u64,
    signature: String,
}

impl ReceiptWire {
    pub(super) fn from_receipt(receipt: &SettlementReceipt) -> Self {
        Self {
            operation_id: hex::encode(receipt.operation_id),
            nullifier: hex::encode(receipt.nullifier),
            statement: hex::encode(receipt.statement),
            before_root: hex::encode(receipt.before_root),
            after_root: hex::encode(receipt.after_root),
            previous_receipt: hex::encode(receipt.previous_receipt),
            committed_at_ns: receipt.committed_at_ns,
            elapsed_ns: receipt.elapsed_ns,
            request_bytes: receipt.request_bytes,
            response_bytes: receipt.response_bytes,
            database_bytes_before: receipt.database_bytes_before,
            database_bytes_after: receipt.database_bytes_after,
            signature: hex::encode(&receipt.signature),
        }
    }

    pub(super) fn into_receipt(self) -> Result<SettlementReceipt, String> {
        let signature = hex::decode(self.signature)
            .map_err(|_| "receipt signature is malformed".to_string())?;
        if signature.len() != 3373 {
            return Err("legacy or malformed receipt signature: explicit archived checkpoint migration required".into());
        }
        Ok(SettlementReceipt {
            operation_id: parse_hex32(&self.operation_id, "operation_id")?,
            nullifier: parse_hex32(&self.nullifier, "nullifier")?,
            statement: parse_hex32(&self.statement, "statement")?,
            before_root: parse_hex32(&self.before_root, "before_root")?,
            after_root: parse_hex32(&self.after_root, "after_root")?,
            previous_receipt: parse_hex32(&self.previous_receipt, "previous_receipt")?,
            committed_at_ns: self.committed_at_ns,
            elapsed_ns: self.elapsed_ns,
            request_bytes: self.request_bytes,
            response_bytes: self.response_bytes,
            database_bytes_before: self.database_bytes_before,
            database_bytes_after: self.database_bytes_after,
            signature,
        })
    }
}

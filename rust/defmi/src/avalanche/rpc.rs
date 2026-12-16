use super::*;

#[derive(Clone, Debug)]
pub(super) struct Endpoint {
    pub(super) tls: bool,
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) path: String,
    pub(super) authority: String,
}

pub(super) fn parse_endpoint(
    endpoint: &str,
    allow_insecure_localhost: bool,
) -> Result<Endpoint, String> {
    let (tls, rest) = if let Some(rest) = endpoint.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = endpoint.strip_prefix("http://") {
        (false, rest)
    } else {
        return Err("Avalanche endpoint must be an absolute HTTP(S) URL".into());
    };
    let (authority, path) = rest
        .split_once('/')
        .map_or((rest, "/".to_string()), |(authority, path)| {
            (authority, format!("/{path}"))
        });
    if authority.is_empty() || authority.contains('@') {
        return Err("Avalanche endpoint must be an absolute HTTP(S) URL".into());
    }
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, suffix) = bracketed
            .split_once(']')
            .ok_or_else(|| "Avalanche endpoint has an invalid IPv6 host".to_string())?;
        let port = suffix
            .strip_prefix(':')
            .map(|port| port.parse::<u16>())
            .transpose()
            .map_err(|_| "Avalanche endpoint has an invalid port".to_string())?
            .unwrap_or(if tls { 443 } else { 80 });
        (host.to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') => (
                host.to_string(),
                port.parse::<u16>()
                    .map_err(|_| "Avalanche endpoint has an invalid port".to_string())?,
            ),
            _ => (authority.to_string(), if tls { 443 } else { 80 }),
        }
    };
    if host.is_empty() {
        return Err("Avalanche endpoint must be an absolute HTTP(S) URL".into());
    }
    let loopback = matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1");
    if !tls && !(allow_insecure_localhost && loopback) {
        return Err(
            "plaintext Avalanche RPC is allowed only for an explicit localhost test".into(),
        );
    }
    Ok(Endpoint {
        tls,
        host,
        port,
        path,
        authority: authority.to_string(),
    })
}

pub(super) trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

pub(super) fn decode_chunked(mut body: &[u8]) -> Result<Vec<u8>, String> {
    let mut decoded = Vec::new();
    loop {
        let line_end = body
            .windows(2)
            .position(|window| window == b"\r\n")
            .ok_or_else(|| "Avalanche RPC returned malformed chunked HTTP".to_string())?;
        let length = std::str::from_utf8(&body[..line_end])
            .ok()
            .and_then(|line| line.split(';').next())
            .and_then(|length| usize::from_str_radix(length.trim(), 16).ok())
            .ok_or_else(|| "Avalanche RPC returned malformed chunked HTTP".to_string())?;
        body = &body[line_end + 2..];
        if length == 0 {
            return Ok(decoded);
        }
        if body.len() < length + 2 || &body[length..length + 2] != b"\r\n" {
            return Err("Avalanche RPC returned malformed chunked HTTP".into());
        }
        decoded.extend_from_slice(&body[..length]);
        if decoded.len() > MAX_RESPONSE {
            return Err("Avalanche RPC response exceeded one MiB".into());
        }
        body = &body[length + 2..];
    }
}

pub(super) fn http_post(
    endpoint: &Endpoint,
    body: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    http_post_with_tls(endpoint, body, timeout, true)
}

pub(super) fn http_post_with_tls(
    endpoint: &Endpoint,
    body: &[u8],
    timeout: Duration,
    require_hybrid: bool,
) -> Result<Vec<u8>, String> {
    let tcp = TcpStream::connect((endpoint.host.as_str(), endpoint.port))
        .map_err(|error| format!("Avalanche RPC transport failed: {error}"))?;
    tcp.set_read_timeout(Some(timeout))
        .map_err(|error| error.to_string())?;
    tcp.set_write_timeout(Some(timeout))
        .map_err(|error| error.to_string())?;
    let mut stream: Box<dyn ReadWrite> = if endpoint.tls {
        let mut builder =
            SslConnector::builder(SslMethod::tls_client()).map_err(|error| error.to_string())?;
        if require_hybrid {
            zkfmi_crypto::tls::require_pqc_transport(&mut builder, SslVerifyMode::PEER).map_err(
                |error| format!("Avalanche RPC hybrid TLS configuration failed: {error}"),
            )?;
        } else {
            builder.set_verify(SslVerifyMode::PEER);
            builder
                .set_min_proto_version(Some(openssl::ssl::SslVersion::TLS1_2))
                .map_err(|error| error.to_string())?;
        }

        builder
            .set_default_verify_paths()
            .map_err(|error| error.to_string())?;
        Box::new(
            builder
                .build()
                .connect(&endpoint.host, tcp)
                .map_err(|error| format!("Avalanche RPC TLS authentication failed: {error}"))?,
        )
    } else {
        Box::new(tcp)
    };
    write!(
        stream,
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        endpoint.path,
        endpoint.authority,
        body.len()
    )
    .map_err(|error| format!("Avalanche RPC transport failed: {error}"))?;
    stream
        .write_all(body)
        .map_err(|error| format!("Avalanche RPC transport failed: {error}"))?;
    stream
        .flush()
        .map_err(|error| format!("Avalanche RPC transport failed: {error}"))?;
    let mut raw = Vec::new();
    stream
        .take((MAX_RESPONSE + 65_536 + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|error| format!("Avalanche RPC transport failed: {error}"))?;
    let header_end = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| "Avalanche RPC returned malformed HTTP".to_string())?;
    let headers = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| "Avalanche RPC returned malformed HTTP headers".to_string())?;
    let mut lines = headers.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| "Avalanche RPC returned malformed HTTP status".to_string())?;
    if !(200..300).contains(&status) {
        return Err(format!(
            "Avalanche RPC HTTP endpoint returned status {status}"
        ));
    }
    let chunked = lines.any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            name.eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
        })
    });
    let body = &raw[header_end + 4..];
    let body = if chunked {
        decode_chunked(body)?
    } else {
        body.to_vec()
    };
    if body.len() > MAX_RESPONSE {
        return Err("Avalanche RPC response exceeded one MiB".into());
    }
    Ok(body)
}

pub(super) type Transport = dyn Fn(&[u8], Duration) -> Result<Vec<u8>, String> + Send + Sync;

pub struct AvalancheRpcClient {
    pub(super) timeout: Duration,
    pub(super) next_id: AtomicU64,
    pub(super) transport: Arc<Transport>,
}

/// Opt-in audit journal of every state-changing transition this process
/// issues to the L1.  When `QOMM_DEFMI_JOURNAL_DIR` names a directory, each
/// `defmivm.issue*` request is written there verbatim (method and params) as
/// `<unix-ms>-<counter>-<method>.json` before it is sent.  Everything in it
/// is what the chain receives, so nothing here is secret; the record lets an
/// operator or an acceptance run re-present a transition to the L1 and show
/// it refuses a second application (the compare-and-swap on the pool note,
/// the hold, and the admission cursor are only observable that way from
/// outside the process that issued them).
pub(super) fn journal_issued_transition(method: &str, params: &Value) {
    if !method.starts_with("defmivm.issue") {
        return;
    }
    let Ok(directory) = std::env::var("QOMM_DEFMI_JOURNAL_DIR") else {
        return;
    };
    if directory.is_empty() {
        return;
    }
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
    let millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis())
        .unwrap_or(0);
    let path =
        std::path::Path::new(&directory).join(format!("{millis:013}-{counter:06}-{method}.json"));
    let record = json!({"method": method, "params": params});
    if std::fs::create_dir_all(&directory).is_err()
        || std::fs::write(
            &path,
            serde_json::to_vec_pretty(&record).unwrap_or_default(),
        )
        .is_err()
    {
        eprintln!("defmi: could not journal {method} under {directory}");
    }
}

/// Public C-Chain asset queries use the public network's HTTPS boundary. This
/// client cannot carry native DeFMI methods, private MPC messages or governance
/// requests; the native client continues to require hybrid TLS.
pub struct PublicEvmRpcClient(AvalancheRpcClient);

impl PublicEvmRpcClient {
    pub fn new(endpoint: &str, timeout: Duration) -> Result<Self, String> {
        if timeout.is_zero() {
            return Err("RPC timeout must be positive".into());
        }
        let parsed = parse_endpoint(endpoint, false)?;
        let client =
            AvalancheRpcClient::with_transport(endpoint, timeout, false, move |body, timeout| {
                http_post_with_tls(&parsed, body, timeout, false)
            })?;
        Ok(Self(client))
    }
    pub fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        if !matches!(
            method,
            "eth_chainId"
                | "eth_getBlockByNumber"
                | "eth_getCode"
                | "eth_getStorageAt"
                | "eth_call"
                | "eth_estimateGas"
                | "eth_getTransactionCount"
                | "eth_getBalance"
                | "eth_gasPrice"
                | "eth_maxPriorityFeePerGas"
                | "eth_getTransactionReceipt"
                | "eth_getTransactionByHash"
                | "eth_getLogs"
        ) {
            return Err("method is not a public EVM asset query".into());
        }
        self.0.call(method, params)
    }
    /// Separate mutation entry point. The caller must validate the signed
    /// transaction's chain, sender, instruction and fee bounds before broadcast.
    pub fn broadcast_signed_transaction(&self, raw: &str) -> Result<Value, String> {
        let bytes = hex::decode(
            raw.strip_prefix("0x")
                .ok_or("raw transaction requires 0x prefix")?,
        )
        .map_err(|_| "invalid raw transaction hex")?;
        if bytes.is_empty() || bytes.len() > 128 * 1024 {
            return Err("invalid raw transaction size".into());
        }
        self.0
            .call("eth_sendRawTransaction", serde_json::json!([raw]))
    }
}

impl AvalancheRpcClient {
    pub fn new(
        endpoint: &str,
        timeout: Duration,
        allow_insecure_localhost: bool,
    ) -> Result<Self, String> {
        if timeout.is_zero() {
            return Err("RPC timeout must be positive".into());
        }
        let endpoint = parse_endpoint(endpoint, allow_insecure_localhost)?;
        Ok(Self {
            timeout,
            next_id: AtomicU64::new(1),
            transport: Arc::new(move |body, timeout| http_post(&endpoint, body, timeout)),
        })
    }

    pub fn with_transport<F>(
        endpoint: &str,
        timeout: Duration,
        allow_insecure_localhost: bool,
        transport: F,
    ) -> Result<Self, String>
    where
        F: Fn(&[u8], Duration) -> Result<Vec<u8>, String> + Send + Sync + 'static,
    {
        parse_endpoint(endpoint, allow_insecure_localhost)?;
        if timeout.is_zero() {
            return Err("RPC timeout must be positive".into());
        }
        Ok(Self {
            timeout,
            next_id: AtomicU64::new(1),
            transport: Arc::new(transport),
        })
    }

    pub fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        let request_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": request_id,
            "method": method,
            "params": params,
        }))
        .map_err(|error| error.to_string())?;
        journal_issued_transition(method, &params);
        let raw = (self.transport)(&body, self.timeout)?;
        if raw.len() > MAX_RESPONSE {
            return Err("Avalanche RPC response exceeded one MiB".into());
        }
        let envelope: Value = serde_json::from_slice(&raw)
            .map_err(|_| "Avalanche RPC returned invalid JSON".to_string())?;
        if envelope.get("id").and_then(Value::as_u64) != Some(request_id) {
            return Err("Avalanche RPC response identifier does not match".into());
        }
        if let Some(error) = envelope.get("error").filter(|value| !value.is_null()) {
            let message = error
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("unknown error");
            return Err(format!("Avalanche RPC rejected the request: {message}"));
        }
        envelope
            .get("result")
            .cloned()
            .ok_or_else(|| "Avalanche RPC response has no result".to_string())
    }

    pub(super) fn transaction_id(result: &Value) -> Result<String, String> {
        result
            .get("txID")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| "L1 did not return a transaction identifier".to_string())
    }

    pub fn participant_registry_snapshot(&self) -> Result<Value, String> {
        self.call("defmivm.participantRegistry", json!({}))
    }

    pub fn participant_snapshot(&self, participant_id: [u8; 32]) -> Result<Value, String> {
        self.call(
            "defmivm.participant",
            json!({"participantID": hex::encode(participant_id)}),
        )
    }

    pub fn mpc_service_snapshot(&self, service_id: [u8; 32]) -> Result<Value, String> {
        self.call(
            "defmivm.mpcService",
            json!({"serviceID": hex::encode(service_id)}),
        )
    }

    pub fn participant_account_binding_snapshot(
        &self,
        binding_id: [u8; 32],
    ) -> Result<Value, String> {
        self.call(
            "defmivm.participantAccountBinding",
            json!({"bindingID": hex::encode(binding_id)}),
        )
    }

    pub fn participant_service_binding_snapshot(
        &self,
        binding_id: [u8; 32],
    ) -> Result<Value, String> {
        self.call(
            "defmivm.participantServiceBinding",
            json!({"bindingID": hex::encode(binding_id)}),
        )
    }

    pub fn standing_mandate_snapshot(&self, mandate_id: [u8; 32]) -> Result<Value, String> {
        self.call(
            "defmivm.standingMandate",
            json!({"mandateID": hex::encode(mandate_id)}),
        )
    }

    pub fn mandate_reservation_snapshot(&self, reservation_id: [u8; 32]) -> Result<Value, String> {
        self.call(
            "defmivm.mandateReservation",
            json!({"reservationID": hex::encode(reservation_id)}),
        )
    }

    pub fn issue_participant_registry(
        &self,
        configuration: &RegistryConfiguration,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueParticipantRegistry",
            json!({
                "configuration": registry_configuration_json(configuration),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    pub fn issue_participant(
        &self,
        registration: &RegisterParticipant,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueParticipant",
            json!({
                "registration": register_participant_json(registration),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    pub fn issue_participant_control(
        &self,
        control: &ParticipantControl,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueParticipantControl",
            json!({
                "control": participant_control_json(control),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    pub fn issue_participant_key_rotation(
        &self,
        rotation: &RotateParticipantKey,
        entity_approval: &EntityApproval,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueParticipantKeyRotation",
            json!({
                "rotation": participant_key_rotation_json(rotation),
                "entityApproval": entity_approval_json(entity_approval),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    pub fn issue_mpc_service(
        &self,
        service: &MpcService,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueMpcService",
            json!({
                "service": mpc_service_json(service),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    pub fn issue_participant_account_binding(
        &self,
        binding: &AccountBinding,
        entity_approval: &EntityApproval,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueParticipantAccountBinding",
            json!({
                "binding": account_binding_json(binding),
                "entityApproval": entity_approval_json(entity_approval),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    pub fn issue_participant_service_binding(
        &self,
        binding: &ParticipantServiceBinding,
        entity_approval: &EntityApproval,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueParticipantServiceBinding",
            json!({
                "binding": participant_service_binding_json(binding),
                "entityApproval": entity_approval_json(entity_approval),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    pub fn issue_standing_mandate(
        &self,
        mandate: &StandingMandate,
        entity_approval: &EntityApproval,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueStandingMandate",
            json!({
                "mandate": standing_mandate_json(mandate),
                "entityApproval": entity_approval_json(entity_approval),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    pub fn issue_standing_mandate_control(
        &self,
        control: &MandateControl,
        entity_approval: &EntityApproval,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueStandingMandateControl",
            json!({
                "control": mandate_control_json(control),
                "entityApproval": entity_approval_json(entity_approval),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    pub fn issue_mandate_reservation(
        &self,
        reservation: &MandateReservation,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueMandateReservation",
            json!({
                "reservation": mandate_reservation_json(reservation),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    pub fn issue_mandate_reservation_transition(
        &self,
        transition: &MandateReservationTransition,
        approval: &QuorumApproval,
        expected_before_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueMandateReservationTransition",
            json!({
                "transition": mandate_reservation_transition_json(transition),
                "approval": approval_json(approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
            }),
        )?)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn issue_participant_product_reservation(
        &self,
        transition: &CreditFacilityTransition,
        authorization: &ReservationAuthorization,
        escrow: &ReservationEscrow,
        mandate_reservation: &MandateReservation,
        underlying_approval: &QuorumApproval,
        mandate_approval: &QuorumApproval,
        expected_before_root: [u8; 32],
        expected_after_underlying_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueParticipantProductReservation",
            json!({
                "underlying": {
                    "transition": credit_transition_json(transition),
                    "authorization": reservation_authorization_json(authorization),
                    "escrow": reservation_escrow_json(escrow),
                },
                "mandateReservation": mandate_reservation_json(mandate_reservation),
                "underlyingApproval": approval_json(underlying_approval),
                "mandateApproval": approval_json(mandate_approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
                "expectedAfterUnderlyingRoot": hex::encode(expected_after_underlying_root),
            }),
        )?)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn issue_participant_note_product_reservation(
        &self,
        transition: &CreditFacilityTransition,
        authorization: &ReservationAuthorization,
        escrow: &NoteReservationEscrow,
        mandate_reservation: &MandateReservation,
        underlying_approval: &QuorumApproval,
        mandate_approval: &QuorumApproval,
        expected_before_root: [u8; 32],
        expected_after_underlying_root: [u8; 32],
    ) -> Result<String, String> {
        Self::transaction_id(&self.call(
            "defmivm.issueParticipantNoteProductReservation",
            json!({
                "underlying": {
                    "transition": credit_transition_json(transition),
                    "authorization": reservation_authorization_json(authorization),
                    "escrow": note_reservation_escrow_json(escrow),
                },
                "mandateReservation": mandate_reservation_json(mandate_reservation),
                "underlyingApproval": approval_json(underlying_approval),
                "mandateApproval": approval_json(mandate_approval),
                "expectedBeforeRoot": hex::encode(expected_before_root),
                "expectedAfterUnderlyingRoot": hex::encode(expected_after_underlying_root),
            }),
        )?)
    }
}

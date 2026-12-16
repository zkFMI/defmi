//! Live Avalanche C-Chain asset access. RPC observations are explicitly trusted
//! node observations; they are not a consensus proof for another chain.
use defmi::avalanche::PublicEvmRpcClient;
use primitive_types::U256;

/// EIP-1559 fee limits approved with a persisted transaction. The maximum cost
/// is gas_limit * max_fee_per_gas; these values are never silently raised.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FeePolicy {
    pub gas_limit: u64,
    pub max_fee_per_gas: u64,
    pub max_priority_fee_per_gas: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignedTransfer {
    pub instruction: TransferInstruction,
    pub nonce: u64,
    pub fees: FeePolicy,
    pub raw_transaction: String,
    pub transaction_hash: String,
}
pub struct EvmWallet {
    key: k256::ecdsa::SigningKey,
    chain_id: u64,
}
impl EvmWallet {
    pub fn generate(chain_id: u64) -> Result<Self> {
        use rand_core::RngCore;
        let mut seed = zeroize::Zeroizing::new([0u8; 32]);
        rand_core::OsRng.fill_bytes(&mut *seed);
        Self::from_bytes(chain_id, &seed[..])
    }
    pub fn from_bytes(chain_id: u64, secret: &[u8]) -> Result<Self> {
        if ![CHAIN_ID, FUJI_CHAIN_ID].contains(&chain_id) {
            return Err("unsupported wallet network".into());
        }
        Ok(Self {
            key: k256::ecdsa::SigningKey::from_slice(secret)
                .map_err(|_| "invalid EVM private key")?,
            chain_id,
        })
    }
    pub fn export_secret(&self) -> zeroize::Zeroizing<String> {
        zeroize::Zeroizing::new(hex::encode(self.key.to_bytes()))
    }
    pub fn address(&self) -> String {
        let point = self.key.verifying_key().to_sec1_point(false);
        format!(
            "0x{}",
            hex::encode(&Keccak256::digest(&point.as_bytes()[1..])[12..])
        )
    }
}
fn append_transaction(
    stream: &mut rlp::RlpStream,
    instruction: &TransferInstruction,
    nonce: u64,
    fees: &FeePolicy,
) -> Result<()> {
    if fees.gas_limit == 0
        || fees.max_fee_per_gas == 0
        || fees.max_priority_fee_per_gas > fees.max_fee_per_gas
    {
        return Err("invalid EIP-1559 fee limits".into());
    }
    let tx = instruction.transaction()?;
    let to = bytes(&instruction.asset.contract, 20)?;
    let data = hex::decode(field(&tx, "data")?.trim_start_matches("0x"))
        .map_err(|_| "invalid calldata")?;
    stream
        .append(&instruction.asset.chain_id)
        .append(&nonce)
        .append(&fees.max_priority_fee_per_gas)
        .append(&fees.max_fee_per_gas)
        .append(&fees.gas_limit)
        .append(&to.as_slice())
        .append(&0u8)
        .append(&data.as_slice())
        .begin_list(0);
    Ok(())
}
fn unsigned_transaction(
    instruction: &TransferInstruction,
    nonce: u64,
    fees: &FeePolicy,
) -> Result<Vec<u8>> {
    let mut stream = rlp::RlpStream::new_list(9);
    append_transaction(&mut stream, instruction, nonce, fees)?;
    let mut out = vec![2];
    out.extend_from_slice(&stream.out());
    Ok(out)
}
fn scalar_bytes(value: &[u8]) -> &[u8] {
    &value[value.iter().position(|b| *b != 0).unwrap_or(value.len())..]
}
impl SignedTransfer {
    pub fn verify(&self) -> Result<()> {
        use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
        let raw = hex::decode(
            self.raw_transaction
                .strip_prefix("0x")
                .ok_or("raw transaction requires 0x prefix")?,
        )
        .map_err(|_| "invalid transaction bytes")?;
        if raw.first() != Some(&2) || raw.len() > 128 * 1024 {
            return Err("expected bounded EIP-1559 transaction".into());
        }
        let rlp = rlp::Rlp::new(&raw[1..]);
        if rlp.item_count().map_err(|_| "malformed transaction")? != 12 {
            return Err("invalid EIP-1559 fields".into());
        }
        let parity: u8 = rlp.val_at(9).map_err(|_| "invalid recovery parity")?;
        if parity > 1 {
            return Err("invalid EVM recovery parity".into());
        }
        let r: Vec<u8> = rlp.val_at(10).map_err(|_| "invalid signature r")?;
        let s: Vec<u8> = rlp.val_at(11).map_err(|_| "invalid signature s")?;
        if r.is_empty() || s.is_empty() || r.len() > 32 || s.len() > 32 || r[0] == 0 || s[0] == 0 {
            return Err("noncanonical signature scalar".into());
        }
        let mut sig = [0u8; 64];
        sig[32 - r.len()..32].copy_from_slice(&r);
        sig[64 - s.len()..].copy_from_slice(&s);
        let signature = Signature::from_slice(&sig).map_err(|_| "invalid signature")?;
        if signature.normalize_s() != signature {
            return Err("noncanonical high-s EVM signature".into());
        }
        let message = Keccak256::digest(unsigned_transaction(
            &self.instruction,
            self.nonce,
            &self.fees,
        )?);
        let key = VerifyingKey::recover_from_prehash(
            &message,
            &signature,
            RecoveryId::from_byte(parity).ok_or("invalid recovery id")?,
        )
        .map_err(|_| "EVM signature recovery failed")?;
        let point = key.to_sec1_point(false);
        let sender = format!(
            "0x{}",
            hex::encode(&Keccak256::digest(&point.as_bytes()[1..])[12..])
        );
        if sender != address(&self.instruction.from)? {
            return Err("signed sender differs from the payment instruction".into());
        }
        let mut expected = rlp::RlpStream::new_list(12);
        append_transaction(&mut expected, &self.instruction, self.nonce, &self.fees)?;
        expected
            .append(&parity)
            .append(&r.as_slice())
            .append(&s.as_slice());
        let mut canonical = vec![2];
        canonical.extend_from_slice(&expected.out());
        if raw != canonical
            || self.transaction_hash != format!("0x{}", hex::encode(Keccak256::digest(&raw)))
        {
            return Err("raw transaction differs from its instruction, nonce, fees or hash".into());
        }
        Ok(())
    }
}
impl AvalancheAssets {
    pub fn wallet_status(&self, account: &str) -> Result<Value> {
        let account = address(account)?;
        let block = self.accepted()?;
        let usdc = if self.chain_id == FUJI_CHAIN_ID {
            FUJI_USDC
        } else {
            USDC
        };
        let balance = self.rpc.call(
            "eth_call",
            json!([{"to":usdc,"data":format!("0x70a08231{}",word(&account)?)},block["number"]]),
        )?;
        let usdc_balance = U256::from_str_radix(
            balance
                .as_str()
                .ok_or("missing USDC balance")?
                .trim_start_matches("0x"),
            16,
        )
        .map_err(|_| "invalid USDC balance")?;
        Ok(json!({"chain_id":self.chain_id,"address":account,
            "accepted_block":block["hash"],"usdc_contract":usdc,"usdc_base_units":usdc_balance.to_string(),
            "balance_wei":self.rpc.call("eth_getBalance",json!([account,"finalized"]))?,
            "pending_nonce":self.rpc.call("eth_getTransactionCount",json!([account,"pending"]))?}))
    }
    pub fn sign_transfer(
        &self,
        instruction: TransferInstruction,
        wallet: &EvmWallet,
        fees: FeePolicy,
    ) -> Result<SignedTransfer> {
        if wallet.chain_id != self.chain_id || address(&instruction.from)? != wallet.address() {
            return Err("wallet network or sender differs from instruction".into());
        }
        let prepared = self.prepare(instruction.clone())?;
        if quantity(&Value::String(prepared.gas_estimate))? > fees.gas_limit {
            return Err("approved gas limit is below the actual contract estimate".into());
        }
        let status = self.wallet_status(&instruction.from)?;
        let balance = status["balance_wei"]
            .as_str()
            .ok_or("missing wallet balance")?;
        let balance = U256::from_str_radix(balance.trim_start_matches("0x"), 16)
            .map_err(|_| "invalid balance")?;
        if balance < U256::from(fees.gas_limit) * U256::from(fees.max_fee_per_gas) {
            return Err("insufficient AVAX for the approved maximum gas cost".into());
        }
        let nonce = quantity(&status["pending_nonce"])?;
        let message = Keccak256::digest(unsigned_transaction(&instruction, nonce, &fees)?);
        let (signature, recovery) = wallet.key.sign_prehash_recoverable(&message);
        if recovery.to_byte() > 1 {
            return Err("unsupported EVM recovery id".into());
        }
        let signature = signature.to_bytes();
        let mut stream = rlp::RlpStream::new_list(12);
        append_transaction(&mut stream, &instruction, nonce, &fees)?;
        stream
            .append(&recovery.to_byte())
            .append(&scalar_bytes(&signature[..32]))
            .append(&scalar_bytes(&signature[32..]));
        let mut raw = vec![2];
        raw.extend_from_slice(&stream.out());
        let signed = SignedTransfer {
            instruction,
            nonce,
            fees,
            transaction_hash: format!("0x{}", hex::encode(Keccak256::digest(&raw))),
            raw_transaction: format!("0x{}", hex::encode(raw)),
        };
        signed.verify()?;
        Ok(signed)
    }
    /// Caller persists these exact bytes before broadcast and binds the hash to
    /// its approved workflow payment. Retrying never signs a new nonce.
    pub fn broadcast(&self, signed: &SignedTransfer) -> Result<Value> {
        signed.verify()?;
        if signed.instruction.asset.chain_id != self.chain_id {
            return Err("signed transaction targets another network".into());
        }
        let old = self
            .rpc
            .call("eth_getTransactionByHash", json!([signed.transaction_hash]))?;
        if !old.is_null() {
            return Ok(json!({"transaction_hash":signed.transaction_hash,"already_known":true}));
        }
        self.prepare(signed.instruction.clone())?;
        let result = self
            .rpc
            .broadcast_signed_transaction(&signed.raw_transaction)?;
        if result.as_str() != Some(&signed.transaction_hash) {
            return Err("broadcast outcome unknown: RPC hash differs; inspect the persisted transaction hash".into());
        }
        Ok(json!({"transaction_hash":signed.transaction_hash,"already_known":false}))
    }
}

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};
use std::{
    collections::BTreeMap,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub const CHAIN_ID: u64 = 43114;
pub const FUJI_CHAIN_ID: u64 = 43113;
pub const FUJI_USDC: &str = "0x5425890298aed601595a70ab815c96711a31bc65";
pub const FUJI_RPC: &str = "https://api.avax-test.network/ext/bc/C/rpc";
pub const USDC: &str = "0xb97ef9ef8734c71904d8002f8b6bc66dd9c48a6e";
pub const BENJI: &str = "0xe08b4c1005603427420e64252a8b120cace4d122";
pub const OFFICIAL_RPC: &str = "https://api.avax.network/ext/bc/C/rpc";
const TRANSFER: &str = "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
type Result<T> = std::result::Result<T, String>;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AssetIdentity {
    pub chain_id: u64,
    pub contract: String,
    pub decimals: u8,
    pub symbol: String,
    pub runtime_code_hash: String,
    pub proxy_implementations: BTreeMap<String, String>,
    pub dependency_code_hashes: BTreeMap<String, String>,
    pub issuer_source: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TransferInstruction {
    pub operation_id: String,
    pub asset: AssetIdentity,
    pub from: String,
    pub to: String,
    /// Integer base units, never a floating-point token quantity.
    pub amount: String,
    pub valid_after: u64,
    pub valid_until: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TransferObservation {
    pub chain_id: u64,
    pub instruction_digest: String,
    pub transaction_hash: String,
    pub block_hash: String,
    pub block_number: u64,
    pub block_timestamp: u64,
    pub log_index: u64,
    pub receipt_digest: String,
    pub trust_model: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FailedTransferObservation {
    pub chain_id: u64,
    pub instruction_digest: String,
    pub transaction_hash: String,
    pub block_hash: String,
    pub block_number: u64,
    pub block_timestamp: u64,
    pub receipt_digest: String,
    pub trust_model: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedTransfer {
    pub instruction: TransferInstruction,
    pub instruction_digest: String,
    pub observed_block: String,
    pub transaction: Value,
    pub gas_estimate: String,
}
pub struct AvalancheAssets {
    rpc: PublicEvmRpcClient,
    chain_id: u64,
}
fn bytes(value: &str, size: usize) -> Result<Vec<u8>> {
    let raw = value
        .strip_prefix("0x")
        .ok_or("hex value requires 0x prefix")?;
    let result = hex::decode(raw).map_err(|_| "malformed hex")?;
    if result.len() != size {
        return Err(format!("expected {size} bytes"));
    }
    Ok(result)
}
fn address(value: &str) -> Result<String> {
    let value = bytes(value, 20)?;
    if value.iter().all(|b| *b == 0) {
        return Err("zero address is not a transfer party or asset".into());
    }
    Ok(format!("0x{}", hex::encode(value)))
}
fn quantity(v: &Value) -> Result<u64> {
    let value = v.as_str().ok_or("expected hexadecimal quantity")?;
    u64::from_str_radix(
        value
            .strip_prefix("0x")
            .ok_or("quantity requires 0x prefix")?,
        16,
    )
    .map_err(|_| "quantity is outside u64".into())
}
fn field<'a>(value: &'a Value, name: &str) -> Result<&'a str> {
    value
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing {name}"))
}
fn code_hash(code: &str) -> Result<String> {
    let code = hex::decode(
        code.strip_prefix("0x")
            .ok_or("bytecode requires 0x prefix")?,
    )
    .map_err(|_| "malformed bytecode")?;
    if code.is_empty() {
        return Err("asset has no deployed code".into());
    }
    Ok(format!("0x{}", hex::encode(Keccak256::digest(code))))
}
fn word(value: &str) -> Result<String> {
    Ok(format!("{:0>64}", address(value)?.trim_start_matches("0x")))
}
fn abi_string(value: &Value) -> Result<String> {
    let value = value.as_str().ok_or("missing ABI string")?;
    let bytes = hex::decode(value.strip_prefix("0x").ok_or("missing ABI prefix")?)
        .map_err(|_| "invalid ABI string")?;
    if bytes.len() < 64
        || bytes[..31].iter().any(|b| *b != 0)
        || bytes[31] != 32
        || bytes[32..63].iter().any(|b| *b != 0)
    {
        return Err("invalid ABI string header".into());
    }
    let length = bytes[63] as usize;
    let text = bytes.get(64..64 + length).ok_or("truncated ABI string")?;
    if text.is_empty() || text.iter().any(|b| !b.is_ascii_graphic()) {
        return Err("invalid token symbol".into());
    }
    String::from_utf8(text.to_vec()).map_err(|e| e.to_string())
}
impl TransferInstruction {
    pub fn amount_word(&self) -> Result<String> {
        if self.amount.is_empty()
            || self.amount.starts_with('0')
            || !self.amount.bytes().all(|b| b.is_ascii_digit())
        {
            return Err("token amount must be a canonical positive decimal string".into());
        }
        let amount =
            U256::from_dec_str(&self.amount).map_err(|_| "token amount exceeds uint256")?;
        Ok(format!("{amount:064x}"))
    }
    pub fn validate(&self) -> Result<()> {
        if self.operation_id.is_empty()
            || self.operation_id.len() > 128
            || self.valid_after >= self.valid_until
            || ![CHAIN_ID, FUJI_CHAIN_ID].contains(&self.asset.chain_id)
        {
            return Err("invalid transfer instruction".into());
        }
        if address(&self.from)? == address(&self.to)? {
            return Err("self transfer is not a payment".into());
        }
        address(&self.asset.contract)?;
        bytes(&self.asset.runtime_code_hash, 32)?;
        self.amount_word()?;
        Ok(())
    }
    pub fn digest(&self) -> Result<String> {
        self.validate()?;
        crate::workflow::hash("zkfmi:avalanche:transfer:v1", self)
    }
    pub fn transaction(&self) -> Result<Value> {
        self.validate()?;
        Ok(
            json!({"chainId":format!("0x{:x}",self.asset.chain_id),"from":address(&self.from)?,"to":address(&self.asset.contract)?,"value":"0x0",
            "data":format!("0xa9059cbb{}{}",word(&self.to)?,self.amount_word()?)}),
        )
    }
}
impl AvalancheAssets {
    pub fn new(endpoint: &str) -> Result<Self> {
        let rpc = PublicEvmRpcClient::new(endpoint, Duration::from_secs(20))?;
        let chain_id = quantity(&rpc.call("eth_chainId", json!([]))?)?;
        if ![CHAIN_ID, FUJI_CHAIN_ID].contains(&chain_id) {
            return Err("RPC is not Avalanche C-Chain mainnet or Fuji".into());
        }
        Ok(Self { rpc, chain_id })
    }
    fn accepted(&self) -> Result<Value> {
        // Explicit finality tag: do not fall back to pending/unfinalized blocks.
        let block = self
            .rpc
            .call("eth_getBlockByNumber", json!(["finalized", false]))?;
        bytes(field(&block, "hash")?, 32)?;
        quantity(&block["number"])?;
        let timestamp = quantity(&block["timestamp"])?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "local clock is before Unix epoch")?
            .as_secs();
        if timestamp > now.saturating_add(30) || now.saturating_sub(timestamp) > 120 {
            return Err("configured RPC does not expose a fresh finalized C-Chain block".into());
        }
        Ok(block)
    }
    fn identity_at(&self, contract: &str, height: &str) -> Result<AssetIdentity> {
        let contract = address(contract)?;
        let source = match (self.chain_id, contract.as_str()) {
            (CHAIN_ID, USDC) | (FUJI_CHAIN_ID, FUJI_USDC) => {
                "https://developers.circle.com/stablecoins/usdc-contract-addresses"
            }
            (CHAIN_ID, BENJI) => {
                "https://digitalassets.franklintempleton.com/benji/benji-contracts/"
            }
            _ => return Err("asset is not in the reviewed Avalanche issuer catalogue".into()),
        };
        let code = self.rpc.call("eth_getCode", json!([contract, height]))?;
        let decimals = self.rpc.call(
            "eth_call",
            json!([{"to":contract,"data":"0x313ce567"},height]),
        )?;
        let decimals = quantity(&decimals)?;
        if decimals > 18 {
            return Err("unsupported token precision".into());
        }
        let symbol = abi_string(&self.rpc.call(
            "eth_call",
            json!([{"to":contract,"data":"0x95d89b41"},height]),
        )?)?;
        let mut proxy_implementations = BTreeMap::new();
        let mut dependency_code_hashes = BTreeMap::new();
        let slots = [
            "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc".to_string(),
            format!(
                "0x{}",
                hex::encode(Keccak256::digest(b"org.zeppelinos.proxy.implementation"))
            ),
        ];

        // Follow proxy implementations for every reviewed module as well as
        // the token. Pinning only a proxy's runtime code misses upgrades.
        let mut pending = std::collections::BTreeSet::from([contract.clone()]);
        if contract == BENJI {
            pending.extend(
                [
                    "0x5bb59a51e1c469537eeab04af6b44c2e980fba5c",
                    "0x41766ef57bd228e214200a527283d7c53b73c729",
                    "0xdf67bf51f121297fcad7a65ccc98579b43ac6c56",
                    "0x9ac1580474da8c725735555036ebac9d486e47f3",
                    "0xf208ff7c8aa13a3bf79b56146aafe81e1ca27044",
                    "0x7a7eee7f40a6dd8784f4b4f7f47d73f886aa2682",
                    "0x72fa8846c8d6750e1ea5f28e2ec4a75c838117e3",
                ]
                .into_iter()
                .map(String::from),
            );
        }
        let mut visited = std::collections::BTreeSet::new();
        while let Some(target) = pending.pop_first() {
            if !visited.insert(target.clone()) {
                continue;
            }
            if visited.len() > 32 {
                return Err("asset dependency graph exceeds the approved bound".into());
            }
            if target != contract {
                let code = self.rpc.call("eth_getCode", json!([target, height]))?;
                dependency_code_hashes.insert(
                    target.clone(),
                    code_hash(code.as_str().ok_or("missing dependency code")?)?,
                );
            }
            for slot in &slots {
                let raw = self
                    .rpc
                    .call("eth_getStorageAt", json!([target, slot, height]))?;
                let raw = bytes(raw.as_str().ok_or("missing proxy slot")?, 32)?;
                if raw.iter().all(|b| *b == 0) {
                    continue;
                }
                if raw[..12].iter().any(|b| *b != 0) {
                    return Err("implementation slot is not an address".into());
                }
                let implementation = format!("0x{}", hex::encode(&raw[12..]));
                let slot_key = if target == contract {
                    slot.clone()
                } else {
                    format!("{target}:{slot}")
                };
                proxy_implementations.insert(slot_key, implementation.clone());
                if !visited.contains(&implementation) {
                    pending.insert(implementation);
                }
            }
        }
        Ok(AssetIdentity {
            chain_id: self.chain_id,
            contract,
            decimals: decimals as u8,
            symbol,
            runtime_code_hash: code_hash(code.as_str().ok_or("missing code")?)?,
            proxy_implementations,
            dependency_code_hashes,
            issuer_source: source.into(),
        })
    }
    pub fn discover(&self, contract: &str) -> Result<Value> {
        let block = self.accepted()?;
        let asset = self.identity_at(contract, field(&block, "number")?)?;
        Ok(
            json!({"asset":asset,"accepted_block":block,"trust_model":"configured Avalanche RPC; issuer identity from pinned official catalogue"}),
        )
    }
    pub fn prepare(&self, instruction: TransferInstruction) -> Result<PreparedTransfer> {
        instruction.validate()?;
        if instruction.asset.chain_id != self.chain_id {
            return Err("instruction and RPC network differ".into());
        }
        let observed = self.discover(&instruction.asset.contract)?;
        let asset: AssetIdentity =
            serde_json::from_value(observed["asset"].clone()).map_err(|e| e.to_string())?;
        if asset != instruction.asset {
            return Err("asset identity changed since authorization".into());
        }
        // The latest accepted block may predate an instruction on an idle
        // network. Its timestamp establishes snapshot freshness, not the
        // current time at which a new transaction will be submitted. Receipt
        // verification separately enforces the actual inclusion timestamp.
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "system clock precedes UNIX epoch")?
            .as_secs();
        if now < instruction.valid_after || now >= instruction.valid_until {
            return Err("transfer is outside its authorized lifetime".into());
        }
        let tx = instruction.transaction()?;
        // Execute the actual contract's access/transfer checks with the actual
        // sender. In particular, a BENJI registration failure is never bypassed.
        let result = self.rpc.call(
            "eth_call",
            json!([tx, observed["accepted_block"]["number"]]),
        )?;
        if result != "0x" && quantity(&result)? != 1 {
            return Err("token contract refused the transfer".into());
        }
        let gas = self.rpc.call("eth_estimateGas", json!([tx]))?;
        quantity(&gas)?;
        Ok(PreparedTransfer {
            instruction_digest: instruction.digest()?,
            instruction,
            observed_block: field(&observed["accepted_block"], "hash")?.into(),
            transaction: tx,
            gas_estimate: gas.as_str().ok_or("missing gas estimate")?.into(),
        })
    }
    pub fn observe(
        &self,
        instruction: &TransferInstruction,
        transaction_hash: &str,
        log_index: u64,
    ) -> Result<TransferObservation> {
        instruction.validate()?;
        if instruction.asset.chain_id != self.chain_id {
            return Err("instruction and RPC network differ".into());
        }
        bytes(transaction_hash, 32)?;
        let accepted = self.accepted()?;
        let receipt = self
            .rpc
            .call("eth_getTransactionReceipt", json!([transaction_hash]))?;
        if receipt.is_null() {
            return Err("transaction is not accepted; outcome is unknown".into());
        }
        if field(&receipt, "transactionHash")?.to_lowercase() != transaction_hash.to_lowercase()
            || quantity(&receipt["status"])? != 1
        {
            return Err("transaction did not succeed".into());
        }
        let block_number = quantity(&receipt["blockNumber"])?;
        if block_number > quantity(&accepted["number"])? {
            return Err("transaction is not finalized".into());
        }
        let block = self.rpc.call(
            "eth_getBlockByNumber",
            json!([receipt["blockNumber"], false]),
        )?;
        let block_hash = field(&block, "hash")?;
        if block_hash != field(&receipt, "blockHash")? {
            return Err("receipt is not in the canonical finalized block".into());
        }
        let timestamp = quantity(&block["timestamp"])?;
        if timestamp < instruction.valid_after || timestamp >= instruction.valid_until {
            return Err("payment occurred outside its authorization lifetime".into());
        }
        if self.identity_at(&instruction.asset.contract, field(&receipt, "blockNumber")?)?
            != instruction.asset
        {
            return Err("payment used a different asset identity or implementation".into());
        }
        let log = receipt["logs"]
            .as_array()
            .ok_or("receipt has no log array")?
            .iter()
            .find(|log| quantity(&log["logIndex"]).ok() == Some(log_index))
            .ok_or("transfer log is absent")?;
        let topics = log["topics"].as_array().ok_or("log has no topics")?;
        if log["removed"] == true
            || field(log, "transactionHash")?.to_lowercase() != transaction_hash.to_lowercase()
            || field(log, "blockHash")? != block_hash
            || address(field(log, "address")?)? != address(&instruction.asset.contract)?
            || topics.len() != 3
            || topics[0] != format!("0x{TRANSFER}")
            || topics[1] != format!("0x{}", word(&instruction.from)?)
            || topics[2] != format!("0x{}", word(&instruction.to)?)
            || log["data"] != format!("0x{}", instruction.amount_word()?)
        {
            return Err("accepted transfer differs from the complete payment instruction".into());
        }
        Ok(TransferObservation{chain_id:self.chain_id,instruction_digest:instruction.digest()?,transaction_hash:transaction_hash.to_lowercase(),block_hash:block_hash.into(),block_number,block_timestamp:timestamp,log_index,
            receipt_digest:crate::workflow::hash("zkfmi:avalanche:accepted-receipt:v1",&receipt)?,trust_model:"accepted C-Chain receipt checked through the configured RPC; not a cross-chain consensus proof".into()})
    }
    /// An affirmative status-0 receipt in a canonical finalized block is the
    /// only evidence that permits a new signed attempt for this payment.
    pub fn observe_failure(
        &self,
        instruction: &TransferInstruction,
        transaction_hash: &str,
    ) -> Result<FailedTransferObservation> {
        instruction.validate()?;
        if instruction.asset.chain_id != self.chain_id {
            return Err("instruction and RPC network differ".into());
        }
        bytes(transaction_hash, 32)?;
        let accepted = self.accepted()?;
        let receipt = self
            .rpc
            .call("eth_getTransactionReceipt", json!([transaction_hash]))?;
        if receipt.is_null() {
            return Err("transaction outcome is unknown".into());
        }
        if field(&receipt, "transactionHash")?.to_lowercase() != transaction_hash.to_lowercase()
            || quantity(&receipt["status"])? != 0
        {
            return Err("receipt does not affirm a failed transaction".into());
        }
        let tx = self
            .rpc
            .call("eth_getTransactionByHash", json!([transaction_hash]))?;
        let expected_input = instruction.transaction()?["data"]
            .as_str()
            .ok_or("missing transfer calldata")?
            .to_owned();
        if tx.is_null()
            || field(&tx, "hash")?.to_lowercase() != transaction_hash.to_lowercase()
            || address(field(&tx, "from")?)? != address(&instruction.from)?
            || address(field(&tx, "to")?)? != address(&instruction.asset.contract)?
            || quantity(&tx["value"])? != 0
            || quantity(&tx["chainId"])? != self.chain_id
            || field(&tx, "input")?.to_lowercase() != expected_input
        {
            return Err("failed transaction differs from the authorized token transfer".into());
        }
        let block_number = quantity(&receipt["blockNumber"])?;
        if block_number > quantity(&accepted["number"])? {
            return Err("failed transaction is not finalized".into());
        }
        let block = self.rpc.call(
            "eth_getBlockByNumber",
            json!([receipt["blockNumber"], false]),
        )?;
        let block_hash = field(&block, "hash")?;
        if block_hash != field(&receipt, "blockHash")? {
            return Err("failed receipt is not in the canonical finalized block".into());
        }
        let timestamp = quantity(&block["timestamp"])?;
        Ok(FailedTransferObservation {
            chain_id: self.chain_id,
            instruction_digest: instruction.digest()?,
            transaction_hash: transaction_hash.to_lowercase(),
            block_hash: block_hash.into(),
            block_number,
            block_timestamp: timestamp,
            receipt_digest: crate::workflow::hash("zkfmi:avalanche:failed-receipt:v1", &receipt)?,
            trust_model: "failed C-Chain receipt checked through the configured RPC; not a cross-chain consensus proof".into(),
        })
    }
}

/// Exact conversion from the deployment's integer accounting unit to token
/// base units. No FX rate, rounding or inferred USD/BENJI equivalence.
pub fn base_units(amount: u64, ledger_decimals: u8, token_decimals: u8) -> Result<String> {
    if amount == 0 || ledger_decimals > token_decimals || token_decimals > 18 {
        return Err("invalid precision mapping; fractional token units cannot be rounded".into());
    }
    Ok(
        (U256::from(amount) * U256::from(10u64).pow(U256::from(token_decimals - ledger_decimals)))
            .to_string(),
    )
}

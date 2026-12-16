use defmi::avalanche::AvalancheRpcClient;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    env,
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
    time::{Duration, Instant},
};
use zkfmi_crypto::{
    backend::{Ed25519Signer, MlDsa65Signer},
    hybrid::signature::HybridSigner,
    mode::PqcMode,
    traits::Signer,
};
use zkfmi_workflow::*;
use zkpi_defmi_sdk::avalanche_assets::{AvalancheAssets, EvmWallet, FeePolicy, SignedTransfer};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WalletMaterial {
    chain_id: u64,
    private_key: String,
}
impl Drop for WalletMaterial {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.private_key.zeroize();
    }
}
fn wallet(path: &str) -> Result<EvmWallet, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if fs::symlink_metadata(path)
            .map_err(|e| e.to_string())?
            .permissions()
            .mode()
            & 0o077
            != 0
        {
            return Err("private wallet must not be accessible by group or others".into());
        }
    }
    let material: WalletMaterial = read(path)?;
    let bytes = zeroize::Zeroizing::new(
        hex::decode(&material.private_key).map_err(|_| "invalid wallet material")?,
    );
    EvmWallet::from_bytes(material.chain_id, &bytes)
}

fn read<T: serde::de::DeserializeOwned>(path: &str) -> Result<T, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.len() > (1 << 20) {
        return Err("input must be a regular file of at most 1 MiB".into());
    }
    serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?).map_err(|e| e.to_string())
}
fn write(path: &str, value: &impl serde::Serialize) -> Result<(), String> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(Path::new(path))
        .map_err(|e| format!("{path}: {e}"))?;
    file.write_all(&serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    file.sync_all().map_err(|e| e.to_string())
}
fn rpc(endpoint: &str) -> Result<AvalancheRpcClient, String> {
    AvalancheRpcClient::new(endpoint, Duration::from_secs(15), true)
}
fn query(
    client: &AvalancheRpcClient,
    domain: &str,
    kind: &str,
    id: Option<&str>,
) -> Result<Value, String> {
    let mut params = json!({"domain":domain,"query":kind});
    if let Some(id) = id {
        params["id"] = json!(id);
    }
    client.call("defmivm.application", params)
}
fn submit(
    client: &AvalancheRpcClient,
    deployment: &Deployment,
    signed: &SignedRequest,
) -> Result<Value, String> {
    let wanted = signed.request.digest()?;
    if signed.request.deployment_digest != deployment.digest()? {
        return Err("signed request targets another deployment".into());
    }
    if let Ok(old) = query(
        client,
        &deployment.domain,
        "receipt",
        Some(&signed.request.request_id),
    ) {
        if old["value"]["request_digest"] == wanted {
            return Ok(old);
        }
        return Err("request ID already exists with different bytes".into());
    }
    let tx = client.call("defmivm.issueApplication", signed.rpc_params()?)?;
    let tx_id = tx["txID"]
        .as_str()
        .ok_or("submission returned no transaction ID")?;
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(45) {
        if let Ok(receipt) = query(
            client,
            &deployment.domain,
            "receipt",
            Some(&signed.request.request_id),
        ) {
            if receipt["value"]["request_digest"] != wanted {
                return Err("canonical receipt digest mismatch".into());
            }
            return Ok(json!({"transaction":tx,"canonical":receipt}));
        }
        let status = client.call("defmivm.txStatus", json!({"txID":tx_id}))?;
        if status["status"] == "rejected" {
            return Err(format!("transaction rejected: {}", status["reason"]));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Err(format!("submission outcome unknown; query receipt {} and resend identical signed bytes; transaction {tx_id}",signed.request.request_id))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SigningMaterial {
    mode: PqcMode,
    seeds: String,
}
impl Drop for SigningMaterial {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.seeds.zeroize();
    }
}
fn signing(path: &str, deployment: &Deployment) -> Result<Box<dyn Signer>, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if fs::symlink_metadata(path)
            .map_err(|e| e.to_string())?
            .permissions()
            .mode()
            & 0o077
            != 0
        {
            return Err(
                "private signing material must not be accessible by group or others".into(),
            );
        }
    }
    let material: SigningMaterial = read(path)?;
    if material.mode != deployment.crypto_policy.mode {
        return Err("signing material does not match the canonical cryptographic policy".into());
    }
    let bytes =
        hex::decode(&material.seeds).map_err(|_| "private signing material is malformed")?;
    let key: Box<dyn Signer> = match material.mode {
        PqcMode::Off => Box::new(Ed25519Signer::from_seed(
            &bytes
                .as_slice()
                .try_into()
                .map_err(|_| "Ed25519 seed must contain 32 bytes")?,
        )),
        PqcMode::On => {
            if bytes.len() != 64 {
                return Err(
                    "hybrid signing material requires both independent 32-byte seeds".into(),
                );
            }
            Box::new(HybridSigner::new(
                Ed25519Signer::from_seed(&bytes[..32].try_into().unwrap()),
                MlDsa65Signer::from_seed(&bytes[32..].try_into().unwrap()),
            ))
        }
    };
    Ok(key)
}
fn run() -> Result<(), String> {
    let a: Vec<_> = env::args().skip(1).collect();
    match a.first().map(String::as_str) {
        Some("wallet-create") if a.len()==3=>{
            let chain_id=a[1].parse().map_err(|_|"invalid chain ID")?;
            let wallet=EvmWallet::generate(chain_id)?;
            write(&a[2],&json!({"chain_id":chain_id,"private_key":wallet.export_secret().as_str()}))?;
            println!("{}",json!({"chain_id":chain_id,"address":wallet.address()}));
        }
        Some("wallet-status") if a.len()==3=>{
            println!("{}",AvalancheAssets::new(&a[1])?.wallet_status(&a[2])?);
        }
        Some("sign-transfer") if a.len()==6=>{
            let signed=AvalancheAssets::new(&a[1])?.sign_transfer(read(&a[2])?,&wallet(&a[3])?,read::<FeePolicy>(&a[4])?)?;
            write(&a[5],&signed)?;
            println!("{}",json!({"transaction_hash":signed.transaction_hash,"nonce":signed.nonce}));
        }
        Some("bind-transfer") if a.len()==9=>{
            let d:Deployment=read(&a[2])?;
            let signed:SignedTransfer=read(&a[5])?;signed.verify()?;
            let client=rpc(&a[1])?;
            let observed=query(&client,&d.domain,"batch",Some(&a[3]))?;
            let batch:Batch=serde_json::from_value(observed["value"].clone()).map_err(|e|e.to_string())?;
            let payment=batch.payments.iter().find(|p|p.id==a[4]).ok_or("payment not found")?;
            if batch.closed || payment.results.last().is_some_and(|r|r.succeeded) || (payment.transaction_hash.is_some() && !payment.attempts.last().is_some_and(|a|a.failure.is_some())) || payment.transfer.as_ref()!=Some(&signed.instruction) {return Err("signed transfer does not match an available canonical payment attempt".into());}
            let transition=d.program.transitions.get(&a[7]).ok_or("unknown binding transition")?;
            if !matches!(&transition.clearing,Some(Clearing::BindTokenTransaction{channel}) if Some(channel)==payment.channel.as_ref()) {return Err("wrong transaction binding transition".into());}
            let summary=query(&client,&d.domain,"summary",None)?;
            if summary["value"]["deploymentDigest"]!=d.digest()? || summary["revision"]!=observed["revision"] {return Err("canonical deployment or revision changed".into());}
            let request=Request{deployment_digest:d.digest()?,request_id:a[6].clone(),case_id:a[3].clone(),expected_revision:observed["revision"].as_u64().ok_or("missing revision")?,transition:a[7].clone(),inputs:BTreeMap::new(),command:Some(Command::BindTokenTransaction{payment_id:payment.id.clone(),transaction_hash:signed.transaction_hash})};
            write(&a[8],&request)?;
        }
        Some("broadcast-transfer") if a.len()==7=>{
            let d:Deployment=read(&a[2])?;let signed:SignedTransfer=read(&a[6])?;signed.verify()?;
            let client=rpc(&a[1])?;
            let configuration=query(&client,&d.domain,"configuration",None)?;
            let accepted:Deployment=serde_json::from_value(configuration["value"].clone()).map_err(|e|e.to_string())?;
            if accepted.digest()?!=d.digest()? {return Err("canonical workflow configuration changed".into());}
            let observed=query(&client,&d.domain,"batch",Some(&a[3]))?;
            let batch:Batch=serde_json::from_value(observed["value"].clone()).map_err(|e|e.to_string())?;
            let payment=batch.payments.iter().find(|p|p.id==a[4]).ok_or("payment not found")?;
            if batch.closed || payment.results.last().is_some_and(|r|r.succeeded) || payment.attempts.last().is_some_and(|a|a.failure.is_some()) || payment.transfer.as_ref()!=Some(&signed.instruction) || payment.transaction_hash.as_ref()!=Some(&signed.transaction_hash) {return Err("broadcast requires the exact open instruction and payer-bound transaction hash in canonical state".into());}
            println!("{}",AvalancheAssets::new(&a[5])?.broadcast(&signed)?);
        }
        Some("asset") if a.len()==3=>{
            let value=zkpi_defmi_sdk::avalanche_assets::AvalancheAssets::new(&a[1])?.discover(&a[2])?;
            println!("{}",serde_json::to_string_pretty(&value).map_err(|e|e.to_string())?);
        }
        Some("prepare-transfer") if a.len()==4=>{
            let value=zkpi_defmi_sdk::avalanche_assets::AvalancheAssets::new(&a[1])?.prepare(read(&a[2])?)?;
            write(&a[3],&value)?;
        }
        Some("observe-transfer") if a.len()==6=>{
            let value=zkpi_defmi_sdk::avalanche_assets::AvalancheAssets::new(&a[1])?.observe(&read(&a[2])?,&a[3],a[4].parse().map_err(|_|"invalid log index")?)?;
            write(&a[5],&value)?;
        }
        Some("observe-failure") if a.len() == 5 => {
            let value = AvalancheAssets::new(&a[1])?
                .observe_failure(&read(&a[2])?, &a[3])?;
            write(&a[4], &value)?;
        }
        Some("payment-instruction") if a.len()==6=>{
            let observed=query(&rpc(&a[1])?,&a[2],"batch",Some(&a[3]))?;
            let batch:Batch=serde_json::from_value(observed["value"].clone()).map_err(|e|e.to_string())?;
            let payment=batch.payments.iter().find(|p|p.id==a[4]).ok_or("payment not found")?;
            write(&a[5],payment.transfer.as_ref().ok_or("payment has no authorized token instruction")?)?;
        }
        Some("reconcile-transfer") if a.len()==11=>{
            let d:Deployment=read(&a[2])?;
            let client=rpc(&a[1])?;
            let observed=query(&client,&d.domain,"batch",Some(&a[3]))?;
            let batch:Batch=serde_json::from_value(observed["value"].clone()).map_err(|e|e.to_string())?;
            let payment=batch.payments.iter().find(|p|p.id==a[4]).ok_or("payment not found")?;
            if batch.closed || payment.results.last().is_some_and(|r|r.succeeded) {return Err("payment already completed".into());}
            let observation=zkpi_defmi_sdk::avalanche_assets::AvalancheAssets::new(&a[5])?.observe(
                payment.transfer.as_ref().ok_or("payment has no authorized token instruction")?,&a[6],a[7].parse().map_err(|_|"invalid log index")?)?;
            let summary=query(&client,&d.domain,"summary",None)?;
            if summary["value"]["deploymentDigest"]!=d.digest()? || summary["revision"]!=observed["revision"] {return Err("workflow changed during external observation; read and reconcile again".into());}
            let transition=d.program.transitions.get(&a[9]).ok_or("unknown result transition")?;
            if !matches!(&transition.clearing,Some(Clearing::RecordPaymentResult {channel}) if Some(channel)==payment.channel.as_ref()) {
                return Err("transition does not accept this payment channel".into());
            }
            let request=Request {deployment_digest:d.digest()?,request_id:a[8].clone(),case_id:a[3].clone(),expected_revision:summary["revision"].as_u64().ok_or("missing accepted revision")?,transition:a[9].clone(),inputs:BTreeMap::new(),command:Some(Command::TokenResult{payment_id:payment.id.clone(),observation})};
            write(&a[10],&request)?;
        }
        Some("reconcile-failure") if a.len() == 10 => {
            let d: Deployment = read(&a[2])?;
            let client = rpc(&a[1])?;
            let observed = query(&client, &d.domain, "batch", Some(&a[3]))?;
            let batch: Batch = serde_json::from_value(observed["value"].clone())
                .map_err(|e| e.to_string())?;
            let payment = batch.payments.iter().find(|p| p.id == a[4]).ok_or("payment not found")?;
            if batch.closed || payment.results.last().is_some_and(|r| r.succeeded)
                || payment.transaction_hash.as_ref() != Some(&a[6]) {
                return Err("failure requires the current bound transaction".into());
            }
            let observation = AvalancheAssets::new(&a[5])?.observe_failure(
                payment.transfer.as_ref().ok_or("missing token instruction")?, &a[6])?;
            let summary = query(&client, &d.domain, "summary", None)?;
            if summary["value"]["deploymentDigest"] != d.digest()?
                || summary["revision"] != observed["revision"] {
                return Err("workflow changed during external observation; read and reconcile again".into());
            }
            let transition = d.program.transitions.get(&a[8]).ok_or("unknown result transition")?;
            if !matches!(&transition.clearing, Some(Clearing::RecordPaymentResult { channel }) if Some(channel) == payment.channel.as_ref()) {
                return Err("transition does not accept this payment channel".into());
            }
            let request = Request {
                deployment_digest: d.digest()?, request_id: a[7].clone(), case_id: a[3].clone(),
                expected_revision: summary["revision"].as_u64().ok_or("missing accepted revision")?,
                transition: a[8].clone(), inputs: BTreeMap::new(),
                command: Some(Command::TokenFailure { payment_id: payment.id.clone(), observation }),
            };
            write(&a[9], &request)?;
        }
        Some("renew-instruction") if a.len() == 9 => {
            let d: Deployment = read(&a[2])?;
            let client = rpc(&a[1])?;
            let observed = query(&client, &d.domain, "batch", Some(&a[3]))?;
            let batch: Batch = serde_json::from_value(observed["value"].clone())
                .map_err(|e| e.to_string())?;
            let payment = batch.payments.iter().find(|p| p.id == a[4]).ok_or("payment not found")?;
            if batch.closed || payment.results.last().is_some_and(|r| r.succeeded)
                || !payment.attempts.last().is_some_and(|a| a.failure.is_some()) {
                return Err("renewal requires an affirmatively failed token attempt".into());
            }
            let summary = query(&client, &d.domain, "summary", None)?;
            if summary["value"]["deploymentDigest"] != d.digest()?
                || summary["revision"] != observed["revision"] {
                return Err("canonical deployment or revision changed".into());
            }
            let transition = d.program.transitions.get(&a[7]).ok_or("unknown binding transition")?;
            if !matches!(&transition.clearing, Some(Clearing::BindTokenTransaction { channel }) if Some(channel) == payment.channel.as_ref()) {
                return Err("wrong transaction binding transition".into());
            }
            let request = Request {
                deployment_digest: d.digest()?, request_id: a[6].clone(), case_id: a[3].clone(),
                expected_revision: summary["revision"].as_u64().ok_or("missing accepted revision")?,
                transition: a[7].clone(), inputs: BTreeMap::new(),
                command: Some(Command::RenewTokenInstruction {
                    payment_id: payment.id.clone(),
                    valid_until: a[5].parse().map_err(|_| "invalid expiration")?,
                }),
            };
            write(&a[8], &request)?;
        }
        Some("check") if a.len()==2=>{let d:Deployment=read(&a[1])?; println!("{}",json!({"deploymentDigest":d.digest()?,"cryptoPolicy":d.crypto_policy}));}
        Some("prepare") if a.len()==5=>{
            let d:Deployment=read(&a[2])?;
            let observed=query(&rpc(&a[1])?,&d.domain,"summary",None)?;
            if observed["value"]["deploymentDigest"]!=d.digest()? { return Err("RPC configuration differs from the reviewed deployment".into()); }
            let mut source:Value=read(&a[3])?;
            source["deployment_digest"]=json!(d.digest()?);
            source["expected_revision"]=observed["value"]["revision"].clone();
            let request:Request=serde_json::from_value(source).map_err(|e|e.to_string())?;
            write(&a[4],&request)?;
        }
        Some("sign") if a.len()==6=>{
            let d:Deployment=read(&a[1])?;
            let value:Value=read(&a[2])?;
            let mut signed:SignedRequest=if value.get("request").is_some() { serde_json::from_value(value).map_err(|e|e.to_string())? }
                else { SignedRequest{request:serde_json::from_value(value).map_err(|e|e.to_string())?,signatures:BTreeMap::new()} };
            signed.approve(&d,a[3].clone(),signing(&a[4],&d)?.as_ref())?;
            write(&a[5],&signed)?;
        }
        Some("submit") if a.len()==4=>{
            let value=submit(&rpc(&a[1])?,&read(&a[2])?,&read(&a[3])?)?;
            println!("{}",serde_json::to_string_pretty(&value).map_err(|e|e.to_string())?);
        }
        Some("query") if a.len()==4 || a.len()==5=>{
            println!("{}",serde_json::to_string_pretty(&query(&rpc(&a[1])?,&a[2],&a[3],a.get(4).map(String::as_str))?).map_err(|e|e.to_string())?);
        }
        Some("configure") if a.len()==3=>{
            let params:Value=read(&a[2])?;
            if params["application"]!="zkfmi.workflow.v1" || params.get("configuration").is_none() { return Err("expected an approved native workflow configuration transaction".into()); }
            let deployment:Deployment=serde_json::from_value(params["configuration"].clone()).map_err(|e|e.to_string())?;
            let digest=deployment.digest()?;
            let client=rpc(&a[1])?;
            let tx=client.call("defmivm.issueApplication",params)?;
            let tx_id=tx["txID"].as_str().ok_or("submission returned no transaction ID")?;
            let start=Instant::now();
            loop {
                if let Ok(configuration)=query(&client,&deployment.domain,"configuration",None) {
                    let accepted:Deployment=serde_json::from_value(configuration["value"].clone()).map_err(|e|e.to_string())?;
                    if accepted.digest()?==digest {println!("{}",json!({"transaction":tx,"canonical":configuration}));break;}
                }
                let status=client.call("defmivm.txStatus",json!({"txID":tx_id}))?;
                if status["status"]=="rejected" {return Err(format!("configuration rejected: {}",status["reason"]));}
                if start.elapsed()>Duration::from_secs(45) {return Err(format!("configuration outcome unknown; query transaction {tx_id} and canonical configuration"));}
                std::thread::sleep(Duration::from_millis(250));
            }
        }
        _=>return Err("usage: zkfmi-workflow wallet-create CHAIN_ID SECRET | wallet-status EVM_RPC ADDRESS | sign-transfer EVM_RPC INSTRUCTION SECRET FEES OUTBOX | bind-transfer RPC DEPLOYMENT BATCH PAYMENT OUTBOX REQUEST_ID TRANSITION OUT | broadcast-transfer RPC DEPLOYMENT BATCH PAYMENT EVM_RPC OUTBOX | check DEPLOYMENT | prepare RPC DEPLOYMENT OPERATION OUT | sign DEPLOYMENT REQUEST ACTOR PRIVATE_KEY OUT | submit RPC DEPLOYMENT SIGNED | query RPC DOMAIN QUERY [ID] | configure RPC APPROVED_CONFIGURATION | asset EVM_RPC CONTRACT | payment-instruction RPC DOMAIN BATCH PAYMENT OUT | prepare-transfer EVM_RPC INSTRUCTION OUT | observe-transfer EVM_RPC INSTRUCTION TX_HASH LOG_INDEX OUT | observe-failure EVM_RPC INSTRUCTION TX_HASH OUT | reconcile-transfer RPC DEPLOYMENT BATCH PAYMENT EVM_RPC TX_HASH LOG_INDEX REQUEST_ID TRANSITION OUT | reconcile-failure RPC DEPLOYMENT BATCH PAYMENT EVM_RPC TX_HASH REQUEST_ID TRANSITION OUT | renew-instruction RPC DEPLOYMENT BATCH PAYMENT VALID_UNTIL REQUEST_ID TRANSITION OUT".into())
    }
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("zkfmi-workflow: {e}");
        std::process::exit(1);
    }
}

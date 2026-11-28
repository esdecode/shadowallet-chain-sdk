//! Minimal, testable Solana JSON-RPC client.
//!
//! The wire layer is abstracted behind [`Transport`] so protocol tests run
//! deterministically without a network. Reads are retried a bounded number of
//! times on transport-level failures only; `sendTransaction` is never retried.
//! Every response is shape-validated before use.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Value, json};

use crate::error::SolanaError;
use crate::network::SolanaNetwork;
use crate::pubkey::{Pubkey, TOKEN_2022_PROGRAM, TOKEN_PROGRAM};

const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_RETRIES: u32 = 2;
const BACKOFF_BASE: Duration = Duration::from_millis(300);
/// Longest delay a single call sleeps through by itself.
const MAX_INLINE_WAIT: Duration = Duration::from_secs(3);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Defensive cap on token accounts accepted from a single response.
const MAX_TOKEN_ACCOUNTS: usize = 512;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Raw JSON-RPC transport: POST a request body, return the response body.
pub trait Transport: Send + Sync {
    fn post(&self, body: String) -> BoxFuture<'_, Result<Vec<u8>, SolanaError>>;
}

#[derive(Debug, Clone)]
pub struct HttpTransport {
    client: reqwest::Client,
    url: String,
}

impl HttpTransport {
    pub fn new(url: &str) -> Result<Self, SolanaError> {
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            return Err(SolanaError::Transport("rpc url must be http(s)".into()));
        }
        let client = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .connect_timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| SolanaError::Transport(e.to_string()))?;
        Ok(Self {
            client,
            url: url.to_owned(),
        })
    }
}

impl Transport for HttpTransport {
    fn post(&self, body: String) -> BoxFuture<'_, Result<Vec<u8>, SolanaError>> {
        Box::pin(async move {
            let response = self
                .client
                .post(&self.url)
                .header("content-type", "application/json")
                .body(body)
                .send()
                .await
                .map_err(|e| SolanaError::Transport(e.without_url().to_string()))?;
            let status = response.status();
            let retry_after = response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_retry_after);
            if status.as_u16() == 429 || (status.as_u16() == 503 && retry_after.is_some()) {
                return Err(SolanaError::RateLimited {
                    retry_after_secs: retry_after,
                });
            }
            if status.is_server_error() {
                return Err(SolanaError::Transport(format!("retryable http {status}")));
            }
            let bytes = response
                .bytes()
                .await
                .map_err(|e| SolanaError::Transport(e.without_url().to_string()))?;
            if bytes.len() > MAX_RESPONSE_BYTES {
                return Err(SolanaError::InvalidResponse("response too large".into()));
            }
            if !status.is_success() {
                return Err(SolanaError::InvalidResponse(format!("http {status}")));
            }
            Ok(bytes.to_vec())
        })
    }
}

/// `Retry-After` in delta-seconds. The HTTP-date form is not interpreted (the backoff applies instead).
fn parse_retry_after(value: &str) -> Option<u64> {
    value.trim().parse::<u64>().ok()
}

/// How long to wait before retry number `attempt` (1-based), or `None` when the call must not wait inline: the node
/// asked for longer than [`MAX_INLINE_WAIT`], so the caller gets the error (with the node's delay) and decides.
/// `jitter` is any value; it spreads retries over up to half of the base delay and never shortens a `Retry-After`.
fn retry_delay(attempt: u32, retry_after_secs: Option<u64>, jitter: u64) -> Option<Duration> {
    let base = match retry_after_secs {
        Some(seconds) => {
            let asked = Duration::from_secs(seconds);
            if asked > MAX_INLINE_WAIT {
                return None;
            }
            asked.max(BACKOFF_BASE)
        }
        None => BACKOFF_BASE * (1 << attempt.saturating_sub(1).min(4)),
    };
    let spread = u64::try_from(base.as_millis() / 2).unwrap_or(0);
    Some(base + Duration::from_millis(jitter % (spread + 1)))
}

fn jitter_seed() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::from(d.subsec_nanos()) / 1_000)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountInfo {
    pub lamports: u64,
    pub owner: Pubkey,
    pub data: Vec<u8>,
    pub executable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenAccount {
    pub address: Pubkey,
    pub mint: Pubkey,
    pub owner: Pubkey,
    pub token_program: Pubkey,
    pub amount: u64,
    pub decimals: u8,
    pub state: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxStatus {
    pub slot: u64,
    pub confirmations: Option<u64>,
    pub failed: bool,
    pub error: Option<String>,
    pub confirmation_status: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureInfo {
    pub signature: String,
    pub slot: u64,
    pub block_time: Option<i64>,
    pub failed: bool,
    pub confirmation_status: Option<String>,
}

/// Net effect of a confirmed transaction on one owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxEffect {
    pub signature: String,
    pub slot: u64,
    pub block_time: Option<i64>,
    pub fee: u64,
    pub failed: bool,
    /// Lamport balance delta of the owner's system account (includes the fee
    /// when the owner is the fee payer).
    pub native_delta: i128,
    /// `(mint, raw amount delta)` for token accounts owned by the owner.
    pub token_deltas: Vec<(Pubkey, i128)>,
}

/// What kind of value moved in an explicit top-level transfer instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParsedTransferKind {
    Sol,
    Token,
}

/// A transfer the transaction states explicitly in a top-level System or SPL
/// Token instruction. Nothing here is inferred from balance changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTransfer {
    pub kind: ParsedTransferKind,
    /// System: the source wallet. Token: the signing authority.
    pub from: Pubkey,
    /// System: the destination wallet. Token: the destination token account.
    pub to: Pubkey,
    /// Token only: owner of the destination token account, when the ledger's
    /// token balances name it.
    pub to_owner: Option<Pubkey>,
    /// Token only: mint, when stated (`transferChecked`) or resolvable from
    /// the token balances.
    pub mint: Option<Pubkey>,
    pub amount: u64,
    pub decimals: Option<u8>,
}

/// Balance effect plus the explicit transfers and an honest flag for what the
/// parser could not explain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxDetails {
    pub effect: TxEffect,
    pub transfers: Vec<ParsedTransfer>,
    /// Distinct program ids of top-level instructions that are not plain
    /// transfers (compute budget excluded).
    pub other_programs: Vec<String>,
    /// Cross-program invocations exist; transfers inside them are not listed.
    pub has_inner_instructions: bool,
}

const TOKEN_PROGRAM_NAMES: [&str; 2] = ["spl-token", "spl-token-2022"];
const COMPUTE_BUDGET: &str = "ComputeBudget111111111111111111111111111111";
const MAX_PARSED_INSTRUCTIONS: usize = 64;

#[derive(Clone)]
pub struct SolanaRpc {
    transport: Arc<dyn Transport>,
    network: SolanaNetwork,
    next_id: Arc<AtomicU64>,
}

impl std::fmt::Debug for SolanaRpc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SolanaRpc")
            .field("network", &self.network)
            .finish()
    }
}

fn invalid(what: &str) -> SolanaError {
    SolanaError::InvalidResponse(what.to_owned())
}

fn as_u64(value: &Value, what: &str) -> Result<u64, SolanaError> {
    value.as_u64().ok_or_else(|| invalid(what))
}

/// Account key as either a plain base58 string (`json` encoding) or an
/// object with a `pubkey` field (`jsonParsed` encoding).
fn key_of(value: &Value, what: &str) -> Result<Pubkey, SolanaError> {
    match value.get("pubkey") {
        Some(inner) => pubkey_of(inner, what),
        None => pubkey_of(value, what),
    }
}

fn pubkey_of(value: &Value, what: &str) -> Result<Pubkey, SolanaError> {
    let text = value.as_str().ok_or_else(|| invalid(what))?;
    Pubkey::from_base58(text).map_err(|_| invalid(what))
}

fn decode_account(value: &Value) -> Result<AccountInfo, SolanaError> {
    let data = value
        .get("data")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("account data"))?;
    Ok(AccountInfo {
        lamports: as_u64(&value["lamports"], "lamports")?,
        owner: pubkey_of(&value["owner"], "owner")?,
        data: B64.decode(data).map_err(|_| invalid("account data b64"))?,
        executable: value["executable"].as_bool().unwrap_or(false),
    })
}

impl SolanaRpc {
    pub fn new(transport: Arc<dyn Transport>, network: SolanaNetwork) -> Self {
        Self {
            transport,
            network,
            next_id: Arc::new(AtomicU64::new(1)),
        }
    }

    pub fn http(url: &str, network: SolanaNetwork) -> Result<Self, SolanaError> {
        Ok(Self::new(Arc::new(HttpTransport::new(url)?), network))
    }

    pub fn network(&self) -> SolanaNetwork {
        self.network
    }

    async fn call(
        &self,
        method: &str,
        params: Value,
        idempotent: bool,
    ) -> Result<Value, SolanaError> {
        let mut attempt = 0u32;
        loop {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            let body =
                json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}).to_string();
            let outcome = match self.transport.post(body).await {
                Ok(bytes) => Self::parse_response(&bytes, id),
                Err(error) => Err(error),
            };
            let error = match outcome {
                Ok(value) => return Ok(value),
                Err(error) => error,
            };
            let retry_after = match &error {
                SolanaError::Transport(_) => None,
                SolanaError::RateLimited { retry_after_secs } => *retry_after_secs,
                _ => return Err(error),
            };
            if !idempotent || attempt >= MAX_RETRIES {
                return Err(error);
            }
            attempt += 1;
            match retry_delay(attempt, retry_after, jitter_seed()) {
                Some(delay) => tokio::time::sleep(delay).await,
                None => return Err(error),
            }
        }
    }

    fn parse_response(bytes: &[u8], id: u64) -> Result<Value, SolanaError> {
        let value: Value =
            serde_json::from_slice(bytes).map_err(|_| invalid("response is not json"))?;
        if value["id"].as_u64() != Some(id) {
            return Err(invalid("response id mismatch"));
        }
        if let Some(error) = value.get("error") {
            let code = error["code"].as_i64().unwrap_or(0);
            let message: String = error["message"]
                .as_str()
                .unwrap_or("unknown")
                .chars()
                .take(300)
                .collect();
            if code == 429 {
                return Err(SolanaError::RateLimited {
                    retry_after_secs: None,
                });
            }
            return Err(SolanaError::Rpc { code, message });
        }
        value
            .get("result")
            .cloned()
            .ok_or_else(|| invalid("missing result"))
    }

    pub async fn get_genesis_hash(&self) -> Result<String, SolanaError> {
        let result = self.call("getGenesisHash", json!([]), true).await?;
        result
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| invalid("genesis hash"))
    }

    /// Bind this client to its declared network. A public network must report
    /// its well-known genesis hash; `Localnet` must NOT report any public one.
    pub async fn verify_network(&self) -> Result<(), SolanaError> {
        let genesis = self.get_genesis_hash().await?;
        match self.network.genesis_hash() {
            Some(expected) if expected == genesis => Ok(()),
            Some(_) => Err(SolanaError::WrongNetwork(format!(
                "rpc is not {}",
                self.network.id()
            ))),
            None => {
                let public = SolanaNetwork::ALL
                    .iter()
                    .filter_map(|n| n.genesis_hash())
                    .any(|g| g == genesis);
                if public {
                    Err(SolanaError::WrongNetwork(
                        "localnet endpoint reports a public cluster genesis".into(),
                    ))
                } else {
                    Ok(())
                }
            }
        }
    }

    pub async fn get_balance(&self, address: &Pubkey) -> Result<u64, SolanaError> {
        let result = self
            .call(
                "getBalance",
                json!([address.to_base58(), {"commitment": "confirmed"}]),
                true,
            )
            .await?;
        as_u64(&result["value"], "balance")
    }

    pub async fn get_account_info(
        &self,
        address: &Pubkey,
    ) -> Result<Option<AccountInfo>, SolanaError> {
        let result = self
            .call(
                "getAccountInfo",
                json!([address.to_base58(), {"encoding": "base64", "commitment": "confirmed"}]),
                true,
            )
            .await?;
        match &result["value"] {
            Value::Null => Ok(None),
            value => decode_account(value).map(Some),
        }
    }

    /// Returns `(blockhash, last_valid_block_height)`.
    pub async fn get_latest_blockhash(&self) -> Result<([u8; 32], u64), SolanaError> {
        let result = self
            .call(
                "getLatestBlockhash",
                json!([{"commitment": "confirmed"}]),
                true,
            )
            .await?;
        let text = result["value"]["blockhash"]
            .as_str()
            .ok_or_else(|| invalid("blockhash"))?;
        let bytes = bs58::decode(text)
            .into_vec()
            .map_err(|_| invalid("blockhash"))?;
        let hash: [u8; 32] = bytes.try_into().map_err(|_| invalid("blockhash length"))?;
        Ok((
            hash,
            as_u64(&result["value"]["lastValidBlockHeight"], "height")?,
        ))
    }

    /// Faucet request. Only meaningful on `Localnet`/`Devnet`/`Testnet`; the
    /// call is refused on mainnet.
    pub async fn request_airdrop(
        &self,
        address: &Pubkey,
        lamports: u64,
    ) -> Result<String, SolanaError> {
        if self.network.is_mainnet() {
            return Err(SolanaError::WrongNetwork("no faucet on mainnet".into()));
        }
        let result = self
            .call(
                "requestAirdrop",
                json!([address.to_base58(), lamports]),
                false,
            )
            .await?;
        result
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| invalid("airdrop signature"))
    }

    pub async fn get_block_height(&self) -> Result<u64, SolanaError> {
        let result = self
            .call("getBlockHeight", json!([{"commitment": "confirmed"}]), true)
            .await?;
        as_u64(&result, "block height")
    }

    /// `None` means the node no longer recognizes the message's blockhash.
    pub async fn get_fee_for_message(&self, message: &[u8]) -> Result<Option<u64>, SolanaError> {
        let result = self
            .call(
                "getFeeForMessage",
                json!([B64.encode(message), {"commitment": "confirmed"}]),
                true,
            )
            .await?;
        match &result["value"] {
            Value::Null => Ok(None),
            value => as_u64(value, "fee").map(Some),
        }
    }

    pub async fn get_minimum_balance_for_rent_exemption(
        &self,
        data_len: u64,
    ) -> Result<u64, SolanaError> {
        let result = self
            .call("getMinimumBalanceForRentExemption", json!([data_len]), true)
            .await?;
        as_u64(&result, "rent")
    }

    pub async fn get_signature_statuses(
        &self,
        signatures: &[String],
    ) -> Result<Vec<Option<TxStatus>>, SolanaError> {
        if signatures.is_empty() || signatures.len() > 256 {
            return Err(SolanaError::InvalidTransaction(
                "bad signature batch".into(),
            ));
        }
        let result = self
            .call(
                "getSignatureStatuses",
                json!([signatures, {"searchTransactionHistory": true}]),
                true,
            )
            .await?;
        let values = result["value"]
            .as_array()
            .ok_or_else(|| invalid("statuses"))?;
        if values.len() != signatures.len() {
            return Err(invalid("status count"));
        }
        values
            .iter()
            .map(|v| {
                if v.is_null() {
                    return Ok(None);
                }
                let err = &v["err"];
                Ok(Some(TxStatus {
                    slot: as_u64(&v["slot"], "slot")?,
                    confirmations: v["confirmations"].as_u64(),
                    failed: !err.is_null(),
                    error: (!err.is_null()).then(|| err.to_string().chars().take(200).collect()),
                    confirmation_status: v["confirmationStatus"].as_str().map(str::to_owned),
                }))
            })
            .collect()
    }

    /// Submit a signed transaction. Never retried: a lost response must be
    /// reconciled by signature status, not by blind resubmission.
    pub async fn send_transaction(&self, raw: &[u8]) -> Result<String, SolanaError> {
        let result = self
            .call(
                "sendTransaction",
                json!([B64.encode(raw), {
                    "encoding": "base64",
                    "preflightCommitment": "confirmed",
                    "skipPreflight": false,
                    "maxRetries": 0
                }]),
                false,
            )
            .await?;
        result
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| invalid("signature"))
    }

    /// Token accounts owned by `owner` under the SPL Token and Token-2022
    /// programs. Amounts and decimals come from the node's parsed account
    /// state; untrusted token metadata is never consulted.
    pub async fn get_token_accounts_by_owner(
        &self,
        owner: &Pubkey,
    ) -> Result<Vec<TokenAccount>, SolanaError> {
        let mut accounts = Vec::new();
        for program in [*TOKEN_PROGRAM, *TOKEN_2022_PROGRAM] {
            let result = self
                .call(
                    "getTokenAccountsByOwner",
                    json!([owner.to_base58(), {"programId": program.to_base58()},
                           {"encoding": "jsonParsed", "commitment": "confirmed"}]),
                    true,
                )
                .await?;
            let values = result["value"]
                .as_array()
                .ok_or_else(|| invalid("token accounts"))?;
            for v in values {
                if accounts.len() >= MAX_TOKEN_ACCOUNTS {
                    break;
                }
                let info = &v["account"]["data"]["parsed"]["info"];
                let amount = info["tokenAmount"]["amount"]
                    .as_str()
                    .and_then(|s| s.parse::<u64>().ok())
                    .ok_or_else(|| invalid("token amount"))?;
                let decimals = info["tokenAmount"]["decimals"]
                    .as_u64()
                    .and_then(|d| u8::try_from(d).ok())
                    .ok_or_else(|| invalid("token decimals"))?;
                let account = TokenAccount {
                    address: pubkey_of(&v["pubkey"], "token account")?,
                    mint: pubkey_of(&info["mint"], "mint")?,
                    owner: pubkey_of(&info["owner"], "token owner")?,
                    token_program: program,
                    amount,
                    decimals,
                    state: info["state"].as_str().unwrap_or("unknown").to_owned(),
                };
                if &account.owner != owner {
                    return Err(invalid("token account owner mismatch"));
                }
                accounts.push(account);
            }
        }
        Ok(accounts)
    }

    pub async fn get_token_account_balance(
        &self,
        account: &Pubkey,
    ) -> Result<(u64, u8), SolanaError> {
        let result = self
            .call(
                "getTokenAccountBalance",
                json!([account.to_base58(), {"commitment": "confirmed"}]),
                true,
            )
            .await?;
        let amount = result["value"]["amount"]
            .as_str()
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(|| invalid("token balance"))?;
        let decimals = result["value"]["decimals"]
            .as_u64()
            .and_then(|d| u8::try_from(d).ok())
            .ok_or_else(|| invalid("token decimals"))?;
        Ok((amount, decimals))
    }

    pub async fn get_signatures_for_address(
        &self,
        address: &Pubkey,
        limit: u32,
        before: Option<&str>,
    ) -> Result<Vec<SignatureInfo>, SolanaError> {
        let mut options = json!({"limit": limit.clamp(1, 100), "commitment": "confirmed"});
        if let Some(before) = before {
            options["before"] = json!(before);
        }
        let result = self
            .call(
                "getSignaturesForAddress",
                json!([address.to_base58(), options]),
                true,
            )
            .await?;
        result
            .as_array()
            .ok_or_else(|| invalid("signatures"))?
            .iter()
            .map(|v| {
                Ok(SignatureInfo {
                    signature: v["signature"]
                        .as_str()
                        .ok_or_else(|| invalid("signature"))?
                        .to_owned(),
                    slot: as_u64(&v["slot"], "slot")?,
                    block_time: v["blockTime"].as_i64(),
                    failed: !v["err"].is_null(),
                    confirmation_status: v["confirmationStatus"].as_str().map(str::to_owned),
                })
            })
            .collect()
    }

    /// Exact balance effect of a transaction on `owner` (ledger pre/post
    /// balances only).
    pub async fn get_transaction_effect(
        &self,
        signature: &str,
        owner: &Pubkey,
    ) -> Result<Option<TxEffect>, SolanaError> {
        Ok(self
            .get_transaction_details(signature, owner)
            .await?
            .map(|d| d.effect))
    }

    /// Balance effect plus the explicit top-level transfers, for history.
    pub async fn get_transaction_details(
        &self,
        signature: &str,
        owner: &Pubkey,
    ) -> Result<Option<TxDetails>, SolanaError> {
        let result = self
            .call(
                "getTransaction",
                json!([signature, {"encoding": "jsonParsed", "commitment": "confirmed",
                                   "maxSupportedTransactionVersion": 0}]),
                true,
            )
            .await?;
        if result.is_null() {
            return Ok(None);
        }
        parse_details(&result, signature, owner).map(Some)
    }
}

fn parse_details(
    result: &Value,
    signature: &str,
    owner: &Pubkey,
) -> Result<TxDetails, SolanaError> {
    let meta = &result["meta"];
    let keys: Vec<Pubkey> = result["transaction"]["message"]["accountKeys"]
        .as_array()
        .ok_or_else(|| invalid("account keys"))?
        .iter()
        .map(|k| key_of(k, "account key"))
        .collect::<Result<_, _>>()?;
    let pre = meta["preBalances"]
        .as_array()
        .ok_or_else(|| invalid("pre"))?;
    let post = meta["postBalances"]
        .as_array()
        .ok_or_else(|| invalid("post"))?;
    if pre.len() != keys.len() || post.len() != keys.len() {
        return Err(invalid("balance array length"));
    }
    let mut native_delta = 0i128;
    if let Some(index) = keys.iter().position(|k| k == owner) {
        native_delta =
            i128::from(as_u64(&post[index], "post")?) - i128::from(as_u64(&pre[index], "pre")?);
    }
    let mut token_deltas: Vec<(Pubkey, i128)> = Vec::new();
    let sum = |field: &str, sign: i128, out: &mut Vec<(Pubkey, i128)>| -> Result<(), SolanaError> {
        for entry in meta[field].as_array().into_iter().flatten() {
            if entry["owner"].as_str() != Some(&owner.to_base58()) {
                continue;
            }
            let mint = pubkey_of(&entry["mint"], "mint")?;
            let amount = entry["uiTokenAmount"]["amount"]
                .as_str()
                .and_then(|s| s.parse::<u64>().ok())
                .ok_or_else(|| invalid("token amount"))?;
            match out.iter_mut().find(|(m, _)| *m == mint) {
                Some((_, total)) => *total += sign * i128::from(amount),
                None => out.push((mint, sign * i128::from(amount))),
            }
        }
        Ok(())
    };
    sum("postTokenBalances", 1, &mut token_deltas)?;
    sum("preTokenBalances", -1, &mut token_deltas)?;
    token_deltas.retain(|(_, d)| *d != 0);

    // token account -> (owner, mint), from the ledger's token balances.
    let mut token_accounts: Vec<(Pubkey, Option<Pubkey>, Option<Pubkey>)> = Vec::new();
    for field in ["postTokenBalances", "preTokenBalances"] {
        for entry in meta[field].as_array().into_iter().flatten() {
            let Some(index) = entry["accountIndex"]
                .as_u64()
                .and_then(|i| usize::try_from(i).ok())
            else {
                continue;
            };
            let Some(account) = keys.get(index) else {
                continue;
            };
            let token_owner = entry["owner"]
                .as_str()
                .and_then(|o| Pubkey::from_base58(o).ok());
            let mint = entry["mint"]
                .as_str()
                .and_then(|m| Pubkey::from_base58(m).ok());
            if !token_accounts.iter().any(|(a, _, _)| a == account) {
                token_accounts.push((*account, token_owner, mint));
            }
        }
    }

    let mut transfers = Vec::new();
    let mut other_programs: Vec<String> = Vec::new();
    let mut note_other = |program: &str| {
        if program != COMPUTE_BUDGET && !other_programs.iter().any(|p| p == program) {
            other_programs.push(program.to_owned());
        }
    };
    let instructions = result["transaction"]["message"]["instructions"]
        .as_array()
        .ok_or_else(|| invalid("instructions"))?;
    for ix in instructions.iter().take(MAX_PARSED_INSTRUCTIONS) {
        let program_id = ix["programId"].as_str().unwrap_or("unknown");
        let program = ix["program"].as_str().unwrap_or("");
        let kind = ix["parsed"]["type"].as_str().unwrap_or("");
        let info = &ix["parsed"]["info"];
        match (program, kind) {
            ("system", "transfer") => {
                let from = pubkey_of(&info["source"], "transfer source");
                let to = pubkey_of(&info["destination"], "transfer destination");
                let lamports = info["lamports"].as_u64();
                match (from, to, lamports) {
                    (Ok(from), Ok(to), Some(amount)) => transfers.push(ParsedTransfer {
                        kind: ParsedTransferKind::Sol,
                        from,
                        to,
                        to_owner: None,
                        mint: None,
                        amount,
                        decimals: None,
                    }),
                    _ => note_other(program_id),
                }
            }
            (name, "transfer" | "transferChecked") if TOKEN_PROGRAM_NAMES.contains(&name) => {
                let source = pubkey_of(&info["source"], "token source");
                let dest = pubkey_of(&info["destination"], "token destination");
                let authority = pubkey_of(
                    if info["authority"].is_null() {
                        &info["multisigAuthority"]
                    } else {
                        &info["authority"]
                    },
                    "token authority",
                );
                let checked = kind == "transferChecked";
                let amount = if checked {
                    info["tokenAmount"]["amount"]
                        .as_str()
                        .and_then(|a| a.parse::<u64>().ok())
                } else {
                    info["amount"].as_str().and_then(|a| a.parse::<u64>().ok())
                };
                let (Ok(source), Ok(dest), Ok(authority), Some(amount)) =
                    (source, dest, authority, amount)
                else {
                    note_other(program_id);
                    continue;
                };
                let mint = if checked {
                    info["mint"]
                        .as_str()
                        .and_then(|m| Pubkey::from_base58(m).ok())
                } else {
                    token_accounts
                        .iter()
                        .find(|(a, _, _)| *a == source)
                        .and_then(|(_, _, m)| *m)
                };
                let to_owner = token_accounts
                    .iter()
                    .find(|(a, _, _)| *a == dest)
                    .and_then(|(_, o, _)| *o);
                transfers.push(ParsedTransfer {
                    kind: ParsedTransferKind::Token,
                    from: authority,
                    to: dest,
                    to_owner,
                    mint,
                    amount,
                    decimals: checked
                        .then(|| info["tokenAmount"]["decimals"].as_u64())
                        .flatten()
                        .and_then(|d| u8::try_from(d).ok()),
                });
            }
            _ => note_other(program_id),
        }
    }
    if instructions.len() > MAX_PARSED_INSTRUCTIONS {
        note_other("more-instructions-than-parsed");
    }
    let has_inner_instructions = meta["innerInstructions"].as_array().is_some_and(|a| {
        a.iter()
            .any(|i| i["instructions"].as_array().is_some_and(|x| !x.is_empty()))
    });

    Ok(TxDetails {
        effect: TxEffect {
            signature: signature.to_owned(),
            slot: as_u64(&result["slot"], "slot")?,
            block_time: result["blockTime"].as_i64(),
            fee: as_u64(&meta["fee"], "fee")?,
            failed: !meta["err"].is_null(),
            native_delta,
            token_deltas,
        },
        transfers,
        other_programs,
        has_inner_instructions,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Scripted transport: pops queued responses and records requests.
    struct Scripted {
        responses: Mutex<Vec<Result<String, SolanaError>>>,
        requests: Mutex<Vec<Value>>,
    }

    impl Scripted {
        fn new(responses: Vec<Result<String, SolanaError>>) -> Arc<Self> {
            Arc::new(Self {
                responses: Mutex::new(responses.into_iter().rev().collect()),
                requests: Mutex::new(Vec::new()),
            })
        }
    }

    impl Transport for Scripted {
        fn post(&self, body: String) -> BoxFuture<'_, Result<Vec<u8>, SolanaError>> {
            Box::pin(async move {
                let request: Value = serde_json::from_str(&body).unwrap();
                let id = request["id"].clone();
                self.requests.lock().unwrap().push(request);
                let next = self.responses.lock().unwrap().pop().unwrap();
                next.map(|result| {
                    let mut value: Value = serde_json::from_str(&result).unwrap();
                    value["id"] = id;
                    value["jsonrpc"] = json!("2.0");
                    value.to_string().into_bytes()
                })
            })
        }
    }

    fn rpc(t: &Arc<Scripted>) -> SolanaRpc {
        SolanaRpc::new(t.clone(), SolanaNetwork::Localnet)
    }

    fn ok(result: Value) -> Result<String, SolanaError> {
        Ok(json!({"result": result}).to_string())
    }

    #[test]
    fn retry_delay_is_bounded_jittered_and_never_shorter_than_retry_after() {
        for jitter in [0, 1, 149, 150, 999_999, u64::MAX] {
            let first = retry_delay(1, None, jitter).unwrap();
            assert!(first >= BACKOFF_BASE && first <= BACKOFF_BASE * 3 / 2);
            let second = retry_delay(2, None, jitter).unwrap();
            assert!(second >= BACKOFF_BASE * 2 && second <= BACKOFF_BASE * 3);
            let asked = retry_delay(1, Some(2), jitter).unwrap();
            assert!(asked >= Duration::from_secs(2) && asked <= Duration::from_secs(3));
        }
        // far attempts stay bounded
        assert!(retry_delay(40, None, 0).unwrap() <= BACKOFF_BASE * 16);
        // a longer wait is the caller's decision, never slept through
        assert_eq!(retry_delay(1, Some(10), 0), None);
        assert_eq!(parse_retry_after(" 10 "), Some(10));
        assert_eq!(parse_retry_after("Wed, 21 Oct 2026 07:28:00 GMT"), None);
    }

    #[tokio::test]
    async fn a_long_retry_after_is_returned_at_once_with_its_delay() {
        let limited = SolanaError::RateLimited {
            retry_after_secs: Some(10),
        };
        let t = Scripted::new(vec![Err(limited.clone())]);
        assert_eq!(rpc(&t).get_balance(&Pubkey([3; 32])).await, Err(limited));
        assert_eq!(t.requests.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn rate_limits_without_a_delay_are_retried_a_bounded_number_of_times() {
        let limited = || {
            Err::<String, _>(SolanaError::RateLimited {
                retry_after_secs: None,
            })
        };
        let t = Scripted::new(vec![
            limited(),
            Ok(json!({"error": {"code": 429, "message": "slow down"}}).to_string()),
            ok(json!({"context": {"slot": 1}, "value": 7})),
        ]);
        assert_eq!(rpc(&t).get_balance(&Pubkey([3; 32])).await, Ok(7));
        assert_eq!(t.requests.lock().unwrap().len(), 3);
        let t = Scripted::new(vec![limited(), limited(), limited()]);
        assert!(matches!(
            rpc(&t).get_balance(&Pubkey([3; 32])).await,
            Err(SolanaError::RateLimited { .. })
        ));
        assert_eq!(t.requests.lock().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn a_rate_limited_broadcast_is_never_retried() {
        let t = Scripted::new(vec![Err(SolanaError::RateLimited {
            retry_after_secs: Some(1),
        })]);
        assert!(rpc(&t).send_transaction(&[1, 2, 3]).await.is_err());
        assert_eq!(t.requests.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn balance_and_request_shape() {
        let t = Scripted::new(vec![ok(json!({"context": {"slot": 1}, "value": 42}))]);
        let balance = rpc(&t).get_balance(&Pubkey([3; 32])).await.unwrap();
        assert_eq!(balance, 42);
        let req = t.requests.lock().unwrap()[0].clone();
        assert_eq!(req["method"], "getBalance");
        assert_eq!(req["params"][0], Pubkey([3; 32]).to_base58());
    }

    #[tokio::test]
    async fn rpc_error_and_malformed_responses_are_rejected() {
        let t = Scripted::new(vec![
            Ok(json!({"error": {"code": -32002, "message": "boom"}}).to_string()),
            ok(json!({"value": "not a number"})),
            ok(json!({"value": null})),
        ]);
        let r = rpc(&t);
        assert!(matches!(
            r.get_balance(&Pubkey([3; 32])).await,
            Err(SolanaError::Rpc { code: -32002, .. })
        ));
        assert!(matches!(
            r.get_balance(&Pubkey([3; 32])).await,
            Err(SolanaError::InvalidResponse(_))
        ));
        assert_eq!(r.get_account_info(&Pubkey([3; 32])).await.unwrap(), None);
    }

    #[tokio::test]
    async fn reads_retry_boundedly_and_send_never_retries() {
        let flaky = || Err(SolanaError::Transport("down".into()));
        let t = Scripted::new(vec![flaky(), flaky(), ok(json!({"value": 7}))]);
        assert_eq!(rpc(&t).get_balance(&Pubkey([3; 32])).await.unwrap(), 7);
        assert_eq!(t.requests.lock().unwrap().len(), 3);

        let t = Scripted::new(vec![flaky(), flaky(), flaky()]);
        assert!(rpc(&t).get_balance(&Pubkey([3; 32])).await.is_err());
        assert_eq!(t.requests.lock().unwrap().len(), 3); // 1 + MAX_RETRIES

        let t = Scripted::new(vec![flaky(), ok(json!("sig"))]);
        assert!(rpc(&t).send_transaction(&[1, 2, 3]).await.is_err());
        assert_eq!(t.requests.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn network_binding() {
        let local = Scripted::new(vec![ok(json!(
            "SomeFreshLocalGenesis111111111111111111111111"
        ))]);
        assert!(rpc(&local).verify_network().await.is_ok());

        // A "localnet" client talking to a mainnet node is refused.
        let mainnet = SolanaNetwork::MainnetBeta.genesis_hash().unwrap();
        let t = Scripted::new(vec![ok(json!(mainnet))]);
        assert!(matches!(
            rpc(&t).verify_network().await,
            Err(SolanaError::WrongNetwork(_))
        ));

        // A "devnet" client talking to mainnet is refused.
        let t = Scripted::new(vec![ok(json!(mainnet))]);
        let devnet = SolanaRpc::new(t, SolanaNetwork::Devnet);
        assert!(matches!(
            devnet.verify_network().await,
            Err(SolanaError::WrongNetwork(_))
        ));
    }

    #[tokio::test]
    async fn token_accounts_are_parsed_and_owner_checked() {
        let owner = Pubkey([4; 32]);
        let entry = |owner_key: &Pubkey| {
            json!({"pubkey": Pubkey([5; 32]).to_base58(), "account": {"data": {"parsed": {"info": {
                "mint": Pubkey([6; 32]).to_base58(),
                "owner": owner_key.to_base58(),
                "state": "initialized",
                "tokenAmount": {"amount": "1500", "decimals": 6}
            }}}}})
        };
        let t = Scripted::new(vec![
            ok(json!({"value": [entry(&owner)]})),
            ok(json!({"value": []})),
        ]);
        let accounts = rpc(&t).get_token_accounts_by_owner(&owner).await.unwrap();
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].amount, 1500);
        assert_eq!(accounts[0].decimals, 6);
        assert_eq!(accounts[0].token_program, *TOKEN_PROGRAM);

        let t = Scripted::new(vec![ok(json!({"value": [entry(&Pubkey([9; 32]))]}))]);
        assert!(rpc(&t).get_token_accounts_by_owner(&owner).await.is_err());
    }

    #[tokio::test]
    async fn transaction_effect_from_balances() {
        let owner = Pubkey([4; 32]);
        let other = Pubkey([5; 32]);
        let tx = json!({
            "slot": 10, "blockTime": 1700000000,
            "transaction": {"message": {"accountKeys": [owner.to_base58(), other.to_base58()],
                                       "instructions": []}},
            "meta": {"fee": 5000, "err": null,
                     "preBalances": [10000, 0], "postBalances": [4000, 1000],
                     "preTokenBalances": [], "postTokenBalances": []}
        });
        let t = Scripted::new(vec![ok(tx)]);
        let effect = rpc(&t)
            .get_transaction_effect("sig", &owner)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(effect.native_delta, -6000);
        assert_eq!(effect.fee, 5000);
        assert!(!effect.failed);
    }

    fn parsed_tx(instructions: serde_json::Value, inner: serde_json::Value) -> serde_json::Value {
        let me = Pubkey([4; 32]);
        let other = Pubkey([5; 32]);
        let my_ata = Pubkey([6; 32]);
        let their_ata = Pubkey([7; 32]);
        let mint = Pubkey([8; 32]);
        json!({
            "slot": 12, "blockTime": 1700000100,
            "transaction": {"message": {
                "accountKeys": [
                    {"pubkey": me.to_base58(), "signer": true},
                    {"pubkey": other.to_base58(), "signer": false},
                    {"pubkey": my_ata.to_base58(), "signer": false},
                    {"pubkey": their_ata.to_base58(), "signer": false}
                ],
                "instructions": instructions}},
            "meta": {"fee": 5000, "err": null,
                     "preBalances": [10000, 0, 2039280, 2039280],
                     "postBalances": [3000, 2000, 2039280, 2039280],
                     "innerInstructions": inner,
                     "preTokenBalances": [
                        {"accountIndex": 2, "mint": mint.to_base58(), "owner": me.to_base58(),
                         "uiTokenAmount": {"amount": "900"}},
                        {"accountIndex": 3, "mint": mint.to_base58(), "owner": other.to_base58(),
                         "uiTokenAmount": {"amount": "0"}}],
                     "postTokenBalances": [
                        {"accountIndex": 2, "mint": mint.to_base58(), "owner": me.to_base58(),
                         "uiTokenAmount": {"amount": "400"}},
                        {"accountIndex": 3, "mint": mint.to_base58(), "owner": other.to_base58(),
                         "uiTokenAmount": {"amount": "500"}}]}
        })
    }

    #[tokio::test]
    async fn details_report_only_explicit_transfers() {
        let me = Pubkey([4; 32]);
        let other = Pubkey([5; 32]);
        let tx = parsed_tx(
            json!([
                {"program": "system", "programId": "11111111111111111111111111111111",
                 "parsed": {"type": "transfer",
                            "info": {"source": me.to_base58(), "destination": other.to_base58(),
                                     "lamports": 2000}}},
                {"program": "spl-token", "programId": TOKEN_PROGRAM.to_base58(),
                 "parsed": {"type": "transferChecked",
                            "info": {"source": Pubkey([6; 32]).to_base58(),
                                     "destination": Pubkey([7; 32]).to_base58(),
                                     "mint": Pubkey([8; 32]).to_base58(),
                                     "authority": me.to_base58(),
                                     "tokenAmount": {"amount": "500", "decimals": 6}}}},
                {"programId": COMPUTE_BUDGET, "accounts": [], "data": "3"}
            ]),
            json!([]),
        );
        let t = Scripted::new(vec![ok(tx)]);
        let d = rpc(&t)
            .get_transaction_details("sig", &me)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(d.effect.native_delta, -7000);
        assert_eq!(d.effect.token_deltas, vec![(Pubkey([8; 32]), -500)]);
        assert_eq!(d.transfers.len(), 2);
        assert_eq!(d.transfers[0].kind, ParsedTransferKind::Sol);
        assert_eq!(d.transfers[0].to, other);
        assert_eq!(d.transfers[1].kind, ParsedTransferKind::Token);
        assert_eq!(d.transfers[1].to_owner, Some(other));
        assert_eq!(d.transfers[1].mint, Some(Pubkey([8; 32])));
        assert_eq!(d.transfers[1].decimals, Some(6));
        assert!(d.other_programs.is_empty(), "compute budget is ignored");
        assert!(!d.has_inner_instructions);
        // The request must ask for jsonParsed, version 0 transactions.
        let requests = t.requests.lock().unwrap();
        assert_eq!(requests[0]["params"][1]["encoding"], "jsonParsed");
    }

    #[tokio::test]
    async fn details_flag_unknown_programs_and_inner_instructions() {
        let me = Pubkey([4; 32]);
        let tx = parsed_tx(
            json!([{"programId": "Swap111111111111111111111111111111111111111",
                    "accounts": [], "data": "abc"}]),
            json!([{"index": 0, "instructions": [{"program": "system"}]}]),
        );
        let t = Scripted::new(vec![ok(tx)]);
        let d = rpc(&t)
            .get_transaction_details("sig", &me)
            .await
            .unwrap()
            .unwrap();
        assert!(d.transfers.is_empty(), "no recipient is invented");
        assert_eq!(
            d.other_programs,
            vec!["Swap111111111111111111111111111111111111111".to_owned()]
        );
        assert!(d.has_inner_instructions);
        assert_eq!(d.effect.native_delta, -7000, "ledger effect is still exact");
    }

    #[tokio::test]
    async fn details_reject_malformed_transfer_fields() {
        let me = Pubkey([4; 32]);
        let tx = parsed_tx(
            json!([{"program": "system", "programId": "11111111111111111111111111111111",
                    "parsed": {"type": "transfer",
                               "info": {"source": "not-a-key", "destination": "x",
                                        "lamports": -1}}}]),
            json!([]),
        );
        let t = Scripted::new(vec![ok(tx)]);
        let d = rpc(&t)
            .get_transaction_details("sig", &me)
            .await
            .unwrap()
            .unwrap();
        assert!(d.transfers.is_empty());
        assert_eq!(
            d.other_programs.len(),
            1,
            "unparseable is reported, not hidden"
        );
    }
}

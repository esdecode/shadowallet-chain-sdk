//! TronGrid account index: `transactions` (TRX and contract calls, both directions) and `transactions/trc20`.
//! Positions are block timestamps in milliseconds; each stream is walked backwards from the newest page, then
//! forwards. TRC-20 entries carry no block number, and unlisted tokens carry no contract address: the caller reads
//! it from the node.

use serde_json::Value;

use crate::http;
use crate::model::{Meter, clean_label, is_decimal, number_transfers};
use crate::{
    Budget, HistoryCache, HistoryError, Kind, Record, SyncReport, SyncState, TronAddressCodec,
};

const PAGE: usize = 50;
/// Re-read window below the covered time, for index lag.
const MARGIN_MS: u64 = 120_000;
const MAX_BODY: usize = 8 * 1024 * 1024;

pub struct TronGridSource {
    base: String,
    codec: TronAddressCodec,
    client: reqwest::Client,
}

struct Page {
    items: Vec<Value>,
    fingerprint: Option<String>,
}

impl TronGridSource {
    pub fn new(base: &str, codec: TronAddressCodec) -> Result<Self, HistoryError> {
        Ok(Self {
            base: http::check_base_url(base)?,
            codec,
            client: http::client()?,
        })
    }

    pub fn id(&self) -> String {
        format!("trongrid:{}", self.base)
    }

    async fn page(&self, path: &str) -> Result<Page, HistoryError> {
        let url = format!("{}{path}", self.base);
        let (status, body) = http::send(|| self.client.get(&url), MAX_BODY).await?;
        parse_page(status, &body)
    }

    pub async fn sync(
        &self,
        cache: &mut HistoryCache,
        account: &str,
        address: &str,
        budget: Budget,
    ) -> SyncReport {
        let mut meter = Meter::new(budget);
        let mut added = 0;
        let mut complete = true;
        for (stream, suffix) in [("trx", ""), ("trc20", "/trc20")] {
            match self
                .sync_stream(
                    cache, account, address, stream, suffix, &mut meter, &mut added,
                )
                .await
            {
                Ok(done) => complete &= done,
                Err(e) => return SyncReport::from_error(&e, added),
            }
        }
        if complete && let Err(e) = cache.end_cycle(account, &self.id()) {
            return SyncReport::from_error(&e, added);
        }
        SyncReport {
            state: if complete {
                SyncState::Complete
            } else {
                SyncState::Incomplete
            },
            added,
            progress_percent: None,
            indexed_to_block: None,
            coverage_note: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn sync_stream(
        &self,
        cache: &mut HistoryCache,
        account: &str,
        address: &str,
        stream: &str,
        suffix: &str,
        meter: &mut Meter,
        added: &mut usize,
    ) -> Result<bool, HistoryError> {
        let source = self.id();
        let path =
            format!("/v1/accounts/{address}/transactions{suffix}?limit={PAGE}&only_confirmed=true");
        let mut cursor = cache.cursor(account, &source, stream)?;
        while !cursor.done {
            if !meter.take() {
                return Ok(false);
            }
            // "Up to now" carries the current time (and a day of room), so no cached answer can be served for it.
            let upper = cursor
                .low
                .unwrap_or_else(|| (crate::cache::now_secs() + 86_400) * 1000);
            let mut url = format!("{path}&order_by=block_timestamp,desc&max_timestamp={upper}");
            if let Some(f) = &cursor.token {
                url.push_str("&fingerprint=");
                url.push_str(f);
            }
            let page = self.page(&url).await?;
            let records = self.parse(stream, address, &page.items)?;
            if cursor.high.is_none() {
                cursor.high = page.items.first().and_then(timestamp);
            }
            match (&page.fingerprint, page.items.last().and_then(timestamp)) {
                (Some(f), Some(oldest)) => {
                    // Continue by time (stable across restarts); only a page that did not move in time needs the
                    // service's own continuation token.
                    if cursor.low.is_none_or(|low| oldest < low) {
                        cursor.low = Some(oldest);
                        cursor.token = None;
                    } else {
                        cursor.token = Some(f.clone());
                    }
                }
                _ => {
                    cursor.done = true;
                    cursor.token = None;
                }
            }
            *added += cache.commit_page(account, &source, stream, &records, &cursor)?;
        }
        while !cursor.fresh() {
            if !meter.take() {
                return Ok(false);
            }
            let start = cursor
                .forward
                .unwrap_or_else(|| cursor.high.unwrap_or(0).saturating_sub(MARGIN_MS));
            let mut url = format!("{path}&order_by=block_timestamp,asc&min_timestamp={start}");
            if let Some(f) = &cursor.token {
                url.push_str("&fingerprint=");
                url.push_str(f);
            }
            let page = self.page(&url).await?;
            let records = self.parse(stream, address, &page.items)?;
            let last = page.items.last().and_then(timestamp);
            if let Some(last) = last {
                cursor.high = Some(cursor.high.unwrap_or(0).max(last));
            }
            match &page.fingerprint {
                Some(f) => {
                    if let Some(last) = last.filter(|l| *l > start) {
                        cursor.forward = Some(last);
                        cursor.token = None;
                    } else {
                        cursor.forward = Some(start);
                        cursor.token = Some(f.clone());
                    }
                }
                None => {
                    cursor.set_caught_up(true);
                    cursor.forward = None;
                    cursor.token = None;
                }
            }
            *added += cache.commit_page(account, &source, stream, &records, &cursor)?;
        }
        Ok(true)
    }

    fn parse(
        &self,
        stream: &str,
        address: &str,
        items: &[Value],
    ) -> Result<Vec<Record>, HistoryError> {
        if stream == "trc20" {
            parse_trc20(address, items)
        } else {
            parse_transactions(address, self.codec, items)
        }
    }
}

fn parse_page(status: u16, body: &[u8]) -> Result<Page, HistoryError> {
    let value: Value = serde_json::from_slice(body)
        .map_err(|_| HistoryError::Service(format!("HTTP {status}: the answer is not JSON")))?;
    let message = value
        .get("error")
        .or_else(|| value.get("Error"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if message.contains("frequency limit") || message.contains("rate limit") {
        return Err(HistoryError::RateLimited {
            retry_after_secs: 5,
        });
    }
    let ok = status == 200 && value.get("success").and_then(Value::as_bool) == Some(true);
    match value.get("data").and_then(Value::as_array) {
        Some(items) if ok => Ok(Page {
            items: items.clone(),
            fingerprint: value
                .pointer("/meta/fingerprint")
                .and_then(Value::as_str)
                .filter(|f| f.bytes().all(|b| b.is_ascii_alphanumeric()))
                .map(str::to_owned),
        }),
        _ => Err(HistoryError::Service(
            format!("HTTP {status}: {message}")
                .chars()
                .filter(|c| !c.is_control())
                .take(200)
                .collect(),
        )),
    }
}

fn timestamp(v: &Value) -> Option<u64> {
    v.get("block_timestamp").and_then(Value::as_u64)
}

fn is_txid(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn parse_transactions(
    address: &str,
    codec: TronAddressCodec,
    items: &[Value],
) -> Result<Vec<Record>, HistoryError> {
    let malformed = |what: &str| HistoryError::Service(format!("malformed entry: {what}"));
    let mut out = Vec::new();
    for item in items {
        // Internal transfers share this list but have another shape.
        let Some(contract) = item.pointer("/raw_data/contract/0") else {
            continue;
        };
        let tx_hash = item
            .get("txID")
            .and_then(Value::as_str)
            .filter(|s| is_txid(s))
            .ok_or_else(|| malformed("transaction id"))?
            .to_ascii_lowercase();
        let operation = contract.get("type").and_then(Value::as_str).unwrap_or("");
        let value = &contract["parameter"]["value"];
        let address_of = |key: &str| value.get(key).and_then(Value::as_str).and_then(codec);
        let owner = address_of("owner_address").ok_or_else(|| malformed("owner"))?;
        let number = |key: &str| value.get(key).and_then(Value::as_u64).unwrap_or(0);
        let (to, amount, label) = match operation {
            "TransferContract" => (
                address_of("to_address").ok_or_else(|| malformed("recipient"))?,
                number("amount"),
                None,
            ),
            "TriggerSmartContract" => (
                address_of("contract_address").ok_or_else(|| malformed("contract"))?,
                number("call_value"),
                Some(operation),
            ),
            // TRC-10 deposits from strangers are the usual spam; they are history only when we sent them.
            _ if owner == address => (
                address_of("to_address")
                    .or_else(|| address_of("receiver_address"))
                    .unwrap_or_default(),
                0,
                Some(operation),
            ),
            _ => continue,
        };
        if owner != address && to != address {
            continue;
        }
        let result = item
            .pointer("/ret/0/contractRet")
            .and_then(Value::as_str)
            .unwrap_or("SUCCESS");
        out.push(Record {
            tx_hash,
            sub: String::new(),
            kind: Kind::Native,
            from: owner,
            to,
            value: amount.to_string(),
            contract: None,
            symbol: None,
            decimals: None,
            block: item.get("blockNumber").and_then(Value::as_u64).unwrap_or(0),
            time: timestamp(item).unwrap_or(0) / 1000,
            success: result == "SUCCESS",
            fee: item
                .pointer("/ret/0/fee")
                .and_then(Value::as_u64)
                .map(|f| f.to_string()),
            operation: label.map(str::to_owned),
            verified: false,
        });
    }
    number_transfers(&mut out);
    Ok(out)
}

pub(crate) fn parse_trc20(address: &str, items: &[Value]) -> Result<Vec<Record>, HistoryError> {
    let malformed = |what: &str| HistoryError::Service(format!("malformed entry: {what}"));
    let mut out = Vec::new();
    for item in items {
        if item.get("type").and_then(Value::as_str) != Some("Transfer") {
            continue;
        }
        let get = |key: &str| item.get(key).and_then(Value::as_str);
        let tx_hash = get("transaction_id")
            .filter(|s| is_txid(s))
            .ok_or_else(|| malformed("transaction id"))?
            .to_ascii_lowercase();
        let (Some(from), Some(to)) = (get("from"), get("to")) else {
            return Err(malformed("transfer parties"));
        };
        if from != address && to != address {
            return Err(malformed("a transfer does not involve this address"));
        }
        let value = get("value")
            .filter(|s| is_decimal(s))
            .ok_or_else(|| malformed("amount"))?;
        out.push(Record {
            tx_hash,
            sub: String::new(),
            kind: Kind::Token,
            from: from.to_owned(),
            to: to.to_owned(),
            value: value.to_owned(),
            contract: item
                .pointer("/token_info/address")
                .and_then(Value::as_str)
                .map(str::to_owned),
            symbol: item
                .pointer("/token_info/symbol")
                .and_then(Value::as_str)
                .and_then(|s| clean_label(s, 12)),
            decimals: item
                .pointer("/token_info/decimals")
                .and_then(Value::as_u64)
                .and_then(|d| u8::try_from(d).ok())
                .filter(|d| *d <= 36),
            block: 0,
            time: timestamp(item).unwrap_or(0) / 1000,
            success: true,
            fee: None,
            operation: None,
            verified: false,
        });
    }
    number_transfers(&mut out);
    Ok(out)
}

#[cfg(test)]
mod tests;

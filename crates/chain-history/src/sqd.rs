//! SQD Portal: server-side filtered transactions and ERC-20 `Transfer` logs of one address, for chains without a
//! keyless Etherscan-compatible service. The portal answers one block range at a time, oldest first; the position
//! is stored after every answer, so a long scan continues across calls and restarts. Internal value transfers are
//! not read.

use std::collections::HashMap;

use serde_json::{Value, json};

use crate::http;
use crate::model::{Meter, is_native_pseudo_token, number_transfers};
use crate::{
    Budget, HistoryCache, HistoryError, Kind, Record, SyncReport, SyncState, hex_to_decimal,
};

const MARGIN: u64 = 64;
const MAX_BODY: usize = 32 * 1024 * 1024;
const TRANSFER_TOPIC: &str = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

pub struct SqdSource {
    base: String,
    client: reqwest::Client,
}

impl SqdSource {
    /// `base` is a dataset URL, for example `https://portal.sqd.dev/datasets/polygon-amoy-testnet`.
    pub fn new(base: &str) -> Result<Self, HistoryError> {
        Ok(Self {
            base: http::check_base_url(base)?,
            client: http::client()?,
        })
    }

    pub fn id(&self) -> String {
        format!("sqd:{}", self.base)
    }

    async fn head(&self) -> Result<u64, HistoryError> {
        let url = format!("{}/head", self.base);
        let (status, body) = http::send(|| self.client.get(&url), 64 * 1024).await?;
        serde_json::from_slice::<Value>(&body)
            .ok()
            .filter(|_| status == 200)
            .and_then(|v| v.get("number").and_then(Value::as_u64))
            .ok_or_else(|| HistoryError::Service(format!("HTTP {status}: no head block")))
    }

    /// One answer: records and the last block it covers, `None` when there is nothing at or after `from`.
    async fn range(
        &self,
        address: &str,
        from: u64,
        to: u64,
    ) -> Result<Option<(Vec<Record>, u64)>, HistoryError> {
        let padded = format!("0x{}{}", "0".repeat(24), &address[2..]);
        let query = json!({
            "type": "evm", "fromBlock": from, "toBlock": to,
            "fields": {
                "block": {"number": true, "timestamp": true},
                "transaction": {"transactionIndex": true, "hash": true, "from": true, "to": true, "value": true,
                                "status": true, "gasUsed": true, "effectiveGasPrice": true, "sighash": true},
                "log": {"transactionIndex": true, "logIndex": true, "address": true, "topics": true, "data": true}
            },
            "transactions": [{"from": [address]}, {"to": [address]}],
            "logs": [
                {"topic0": [TRANSFER_TOPIC], "topic1": [padded], "transaction": true},
                {"topic0": [TRANSFER_TOPIC], "topic2": [padded], "transaction": true}
            ]
        });
        let url = format!("{}/stream", self.base);
        let (status, body) = http::send(|| self.client.post(&url).json(&query), MAX_BODY).await?;
        if status == 204 {
            return Ok(None);
        }
        if status != 200 {
            let detail: String = String::from_utf8_lossy(&body)
                .chars()
                .filter(|c| !c.is_control())
                .take(200)
                .collect();
            return Err(HistoryError::Service(format!("HTTP {status}: {detail}")));
        }
        parse_stream(address, from, to, &body).map(Some)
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
        let mut position = None;
        let result = self
            .sync_inner(
                cache,
                account,
                address,
                &mut meter,
                &mut added,
                &mut position,
            )
            .await;
        let progress = position.map(|(next, head): (u64, u64)| {
            (next.min(head).saturating_mul(100) / head.max(1)).min(100) as u8
        });
        let mut report = match result {
            Ok(complete) => SyncReport {
                state: if complete {
                    SyncState::Complete
                } else {
                    SyncState::Incomplete
                },
                added,
                progress_percent: None,
                indexed_to_block: None,
            },
            Err(e) => SyncReport::from_error(&e, added),
        };
        report.progress_percent = progress;
        report.indexed_to_block = position.map(|(_, head)| head);
        report
    }

    async fn sync_inner(
        &self,
        cache: &mut HistoryCache,
        account: &str,
        address: &str,
        meter: &mut Meter,
        added: &mut usize,
        position: &mut Option<(u64, u64)>,
    ) -> Result<bool, HistoryError> {
        let address = address.to_ascii_lowercase();
        if address.len() != 42 {
            return Err(HistoryError::Service("invalid address".to_owned()));
        }
        let source = self.id();
        let mut cursor = cache.cursor(account, &source, "stream")?;
        // `low` is the next block to read.
        let mut next = cursor.low.unwrap_or(0);
        *position = cursor.high.map(|head| (next, head));
        if !meter.take() {
            return Ok(false);
        }
        let head = self.head().await?;
        if cursor.done {
            next = next.saturating_sub(MARGIN);
        }
        *position = Some((next, head));
        while next <= head {
            if !meter.take() {
                return Ok(false);
            }
            let Some((records, last)) = self.range(&address, next, head).await? else {
                break;
            };
            next = last + 1;
            cursor.low = Some(next);
            cursor.high = Some(head);
            cursor.done |= next > head;
            *position = Some((next, head));
            *added += cache.commit_page(account, &source, "stream", &records, &cursor)?;
        }
        cursor.done = true;
        cursor.low = Some(next);
        cursor.high = Some(head);
        cache.commit_page(account, &source, "stream", &[], &cursor)?;
        Ok(true)
    }
}

fn hex_u128(v: &Value) -> Option<u128> {
    let s = v.as_str()?;
    u128::from_str_radix(s.strip_prefix("0x").unwrap_or(s), 16).ok()
}

/// One JSON object per line, one line per block that has matches plus the last block of the range.
pub(crate) fn parse_stream(
    address: &str,
    from_block: u64,
    to_block: u64,
    body: &[u8],
) -> Result<(Vec<Record>, u64), HistoryError> {
    let malformed = |what: &str| HistoryError::Service(format!("malformed answer: {what}"));
    let text = std::str::from_utf8(body).map_err(|_| malformed("not text"))?;
    let mut out = Vec::new();
    let mut last = None;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let v: Value = serde_json::from_str(line).map_err(|_| malformed("a line is not JSON"))?;
        let number = v
            .pointer("/header/number")
            .and_then(Value::as_u64)
            .ok_or_else(|| malformed("block without a number"))?;
        if number < from_block || number > to_block || last.is_some_and(|l| number <= l) {
            return Err(malformed("blocks out of order or outside the request"));
        }
        last = Some(number);
        let time = v
            .pointer("/header/timestamp")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let list = |key: &str| {
            v.get(key)
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default()
        };
        let mut by_index: HashMap<u64, (String, bool)> = HashMap::new();
        for t in list("transactions") {
            let hash = t
                .get("hash")
                .and_then(Value::as_str)
                .ok_or_else(|| malformed("transaction without a hash"))?
                .to_ascii_lowercase();
            let index = t
                .get("transactionIndex")
                .and_then(Value::as_u64)
                .ok_or_else(|| malformed("transaction without an index"))?;
            let success = t.get("status").and_then(Value::as_u64) != Some(0);
            by_index.insert(index, (hash.clone(), success));
            let from = t
                .get("from")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            let to = t
                .get("to")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            // Parents of matching logs are listed too; they are history only when the address is a party.
            if from != address && to != address {
                continue;
            }
            let value = t
                .get("value")
                .and_then(Value::as_str)
                .and_then(hex_to_decimal)
                .ok_or_else(|| malformed("transaction amount"))?;
            let fee = t
                .get("gasUsed")
                .and_then(hex_u128)
                .zip(t.get("effectiveGasPrice").and_then(hex_u128))
                .and_then(|(u, p)| u.checked_mul(p))
                .map(|f| f.to_string());
            out.push(Record {
                tx_hash: hash,
                sub: String::new(),
                kind: Kind::Native,
                from,
                to,
                value,
                contract: None,
                symbol: None,
                decimals: None,
                block: number,
                time,
                success,
                fee,
                operation: t
                    .get("sighash")
                    .and_then(Value::as_str)
                    .filter(|s| s.len() == 10)
                    .map(str::to_ascii_lowercase),
                verified: false,
            });
        }
        for log in list("logs") {
            let topics: Vec<String> = log
                .get("topics")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|t| t.as_str().map(str::to_ascii_lowercase))
                .collect();
            // Three topics is ERC-20; four is an NFT.
            if topics.len() != 3 || topics[0] != TRANSFER_TOPIC {
                continue;
            }
            let party = |t: &str| (t.len() == 66).then(|| format!("0x{}", &t[26..]));
            let (Some(from), Some(to)) = (party(&topics[1]), party(&topics[2])) else {
                return Err(malformed("transfer topics"));
            };
            if from != address && to != address {
                return Err(malformed("a transfer does not involve this address"));
            }
            if log
                .get("address")
                .and_then(Value::as_str)
                .is_some_and(|a| is_native_pseudo_token(&a.to_ascii_lowercase()))
            {
                continue;
            }
            let Some(value) = log
                .get("data")
                .and_then(Value::as_str)
                .filter(|d| d.len() == 66)
                .and_then(hex_to_decimal)
            else {
                continue;
            };
            let index = log
                .get("transactionIndex")
                .and_then(Value::as_u64)
                .ok_or_else(|| malformed("log without a transaction index"))?;
            let (hash, _) = by_index
                .get(&index)
                .cloned()
                .ok_or_else(|| malformed("log without its transaction"))?;
            out.push(Record {
                tx_hash: hash,
                sub: String::new(),
                kind: Kind::Token,
                from,
                to,
                value,
                contract: log
                    .get("address")
                    .and_then(Value::as_str)
                    .map(str::to_ascii_lowercase),
                symbol: None,
                decimals: None,
                block: number,
                time,
                success: true,
                fee: None,
                operation: None,
                verified: false,
            });
        }
    }
    let last = last.ok_or_else(|| malformed("empty answer"))?;
    number_transfers(&mut out);
    Ok((out, last))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const ME: &str = "0x1111111111111111111111111111111111111111";
    const OTHER: &str = "0x2222222222222222222222222222222222222222";

    fn topic(a: &str) -> String {
        format!("0x{}{}", "0".repeat(24), &a[2..])
    }

    #[test]
    fn transactions_and_transfers_of_the_address_are_read() {
        let line1 = json!({"header": {"number": 10, "timestamp": 1000},
            "transactions": [
                {"transactionIndex": 0, "hash": "0xAA", "from": ME, "to": OTHER, "value": "0x10", "status": 1,
                 "gasUsed": "0x5208", "effectiveGasPrice": "0x3b9aca00", "sighash": null},
                {"transactionIndex": 1, "hash": "0xbb", "from": OTHER, "to": OTHER, "value": "0x0", "status": 1}],
            "logs": [{"transactionIndex": 1, "logIndex": 0, "address": "0xTOKEN",
                      "topics": [TRANSFER_TOPIC, topic(OTHER), topic(ME)],
                      "data": format!("0x{:064x}", 7)}]});
        let line2 = json!({"header": {"number": 20, "timestamp": 2000}});
        let body = format!("{line1}\n{line2}\n");
        let (records, last) = parse_stream(ME, 1, 100, body.as_bytes()).unwrap();
        assert_eq!(last, 20);
        assert_eq!(
            records.len(),
            2,
            "the parent of an incoming transfer is not our transaction"
        );
        assert_eq!(records[0].value, "16");
        assert_eq!(records[0].fee.as_deref(), Some("21000000000000"));
        assert_eq!(
            (
                records[1].kind,
                records[1].value.as_str(),
                records[1].tx_hash.as_str()
            ),
            (Kind::Token, "7", "0xbb")
        );
    }

    #[test]
    fn answers_outside_the_request_or_for_someone_else_are_refused() {
        let far = json!({"header": {"number": 500}}).to_string();
        assert!(parse_stream(ME, 1, 100, far.as_bytes()).is_err());
        assert!(parse_stream(ME, 1, 100, b"").is_err());
        assert!(parse_stream(ME, 1, 100, b"<html>").is_err());
        let foreign = json!({"header": {"number": 5}, "transactions": [{"transactionIndex": 0, "hash": "0xaa"}],
            "logs": [{"transactionIndex": 0, "address": "0xt", "topics": [TRANSFER_TOPIC, topic(OTHER), topic(OTHER)],
                      "data": format!("0x{:064x}", 7)}]})
        .to_string();
        assert!(parse_stream(ME, 1, 100, foreign.as_bytes()).is_err());
    }
}

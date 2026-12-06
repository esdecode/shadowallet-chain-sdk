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

/// This source never reads internal (contract-to-contract) value transfers, on every call, win or lose: a wallet
/// backed by it under-reports value moved through contracts (DEX swaps, multisig forwarders, and the like).
pub const MISSING_INTERNAL_TRANSFERS: &str =
    "this history source does not report internal value transfers made by contracts (for example, funds moved by a \
     swap or a multisig); only direct transactions and token transfers are covered";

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
                coverage_note: None,
            },
            Err(e) => SyncReport::from_error(&e, added),
        };
        report.progress_percent = progress;
        report.indexed_to_block = position.map(|(_, head)| head);
        // A structural gap of this source, not a transient outcome of this one call: set on every call, including
        // a failed one, so a retry or an error never makes it look like it went away.
        report.coverage_note = Some(MISSING_INTERNAL_TRANSFERS);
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
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use std::sync::{Arc, Mutex};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    const ME: &str = "0x1111111111111111111111111111111111111111";
    const OTHER: &str = "0x2222222222222222222222222222222222222222";
    const TOKEN: &str = "0x3333333333333333333333333333333333333333";

    fn topic(a: &str) -> String {
        format!("0x{}{}", "0".repeat(24), &a[2..])
    }

    fn hash(n: u64) -> String {
        format!("0x{n:064x}")
    }

    /// One indexed block, as the portal's `/stream` would describe it.
    #[derive(Default, Clone)]
    struct Block {
        number: u64,
        txs: Vec<Value>,
        logs: Vec<Value>,
    }

    /// A fake SQD Portal: `/head` and `/stream` of a fixed, in-memory block range. `/stream` returns at most
    /// `chunk` matching blocks per call (real portals stream a bounded amount per response too), so a long history
    /// exercises the same budgeted, multi-call path as the real client.
    #[derive(Default)]
    struct Chain {
        blocks: Vec<Block>,
        head: u64,
        chunk: usize,
        broken: Option<(u16, String)>,
        stream_calls: usize,
    }

    fn native_tx(n: u64, block: u64, index: u64, outgoing: bool, value: u64) -> Value {
        let (from, to) = if outgoing { (ME, OTHER) } else { (OTHER, ME) };
        let _ = block;
        json!({"transactionIndex": index, "hash": hash(n), "from": from, "to": to,
            "value": format!("0x{value:x}"), "status": 1, "gasUsed": "0x5208",
            "effectiveGasPrice": "0x3b9aca00"})
    }

    fn token_log(index: u64, outgoing: bool, value: u64) -> Value {
        let (from, to) = if outgoing { (ME, OTHER) } else { (OTHER, ME) };
        json!({"transactionIndex": index, "logIndex": 0, "address": TOKEN,
            "topics": [TRANSFER_TOPIC, topic(from), topic(to)], "data": format!("0x{value:064x}")})
    }

    fn head_body(chain: &Chain) -> (u16, String) {
        (200, json!({"number": chain.head}).to_string())
    }

    fn stream_body(chain: &mut Chain, from: u64, to: u64) -> (u16, String) {
        chain.stream_calls += 1;
        let matching: Vec<&Block> = chain
            .blocks
            .iter()
            .filter(|b| b.number >= from && b.number <= to)
            .collect();
        let chunk = chain.chunk.max(1);
        let taken: Vec<&Block> = matching.iter().take(chunk).copied().collect();
        if taken.is_empty() {
            // Nothing at all in range: the portal still names the end of what it covered.
            return (200, json!({"header": {"number": to, "timestamp": to * 12}}).to_string());
        }
        let mut lines: Vec<String> = taken
            .iter()
            .map(|b| {
                json!({"header": {"number": b.number, "timestamp": b.number * 12},
                    "transactions": b.txs, "logs": b.logs})
                .to_string()
            })
            .collect();
        let covered_all = taken.len() == matching.len();
        let last_taken = taken.last().unwrap().number;
        if covered_all && last_taken < to {
            lines.push(json!({"header": {"number": to, "timestamp": to * 12}}).to_string());
        }
        (200, lines.join("\n"))
    }

    async fn serve(chain: Arc<Mutex<Chain>>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let chain = chain.clone();
                tokio::spawn(async move {
                    let mut buffer = vec![0u8; 16384];
                    let n = socket.read(&mut buffer).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&buffer[..n]).into_owned();
                    let mut head_line = request.lines().next().unwrap_or("").split_whitespace();
                    let method = head_line.next().unwrap_or("");
                    let path = head_line.next().unwrap_or("");
                    let (status, body) = {
                        let mut chain = chain.lock().unwrap();
                        if let Some(broken) = chain.broken.clone() {
                            broken
                        } else if method == "GET" && path.ends_with("/head") {
                            head_body(&chain)
                        } else if method == "POST" && path.ends_with("/stream") {
                            let json_start = request.find("\r\n\r\n").map(|i| i + 4).unwrap_or(request.len());
                            let v: Value = serde_json::from_str(&request[json_start..]).unwrap();
                            let from = v["fromBlock"].as_u64().unwrap();
                            let to = v["toBlock"].as_u64().unwrap();
                            stream_body(&mut chain, from, to)
                        } else {
                            (404, String::new())
                        }
                    };
                    let reply = format!(
                        "HTTP/1.1 {status} X\r\ncontent-type: application/x-ndjson\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(reply.as_bytes()).await;
                });
            }
        });
        url
    }

    fn small() -> Budget {
        Budget {
            max_requests: 3,
            max_time: std::time::Duration::from_secs(30),
        }
    }

    /// 7 blocks of activity: outgoing/incoming native transfers and a token transfer each way, read with a portal
    /// that returns only 1 block per `/stream` call, across several budgeted syncs, and a restart in between.
    #[tokio::test]
    async fn incoming_outgoing_and_token_transfers_are_read_completely_without_duplicates() {
        let blocks = vec![
            Block { number: 1, txs: vec![native_tx(1, 1, 0, true, 10)], logs: vec![] },
            Block { number: 2, txs: vec![native_tx(2, 2, 0, false, 20)], logs: vec![] },
            Block {
                number: 3,
                txs: vec![native_tx(3, 3, 0, true, 0)],
                logs: vec![token_log(0, true, 500)],
            },
            Block {
                number: 4,
                txs: vec![native_tx(4, 4, 0, false, 0)],
                logs: vec![token_log(0, false, 700)],
            },
            Block { number: 5, txs: vec![native_tx(5, 5, 0, true, 30)], logs: vec![] },
            Block { number: 6, txs: vec![native_tx(6, 6, 0, false, 40)], logs: vec![] },
            Block { number: 7, txs: vec![native_tx(7, 7, 0, true, 50)], logs: vec![] },
        ];
        let chain = Arc::new(Mutex::new(Chain {
            blocks,
            head: 7,
            chunk: 1,
            ..Default::default()
        }));
        let url = serve(chain.clone()).await;
        let source = SqdSource::new(&url).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("h.db");
        let mut calls = 0;
        loop {
            // A fresh cache handle each time: positions must survive a restart.
            let mut cache = HistoryCache::open(&path).unwrap();
            let report = source.sync(&mut cache, "e|me", ME, small()).await;
            assert_eq!(report.coverage_note, Some(MISSING_INTERNAL_TRANSFERS));
            calls += 1;
            assert!(calls < 40, "did not finish");
            match report.state {
                SyncState::Complete => break,
                SyncState::Incomplete => {}
                other => panic!("{other:?}"),
            }
        }
        assert!(chain.lock().unwrap().stream_calls > 1, "the chunking actually forced more than one call");
        let cache = HistoryCache::open(&path).unwrap();
        let rows = cache.records("e|me", 10_000).unwrap();
        assert_eq!(rows.iter().filter(|r| r.kind == Kind::Native).count(), 7);
        assert_eq!(rows.iter().filter(|r| r.kind == Kind::Token).count(), 2);
        assert!(rows.iter().any(|r| r.from == ME && r.to == OTHER && r.kind == Kind::Native));
        assert!(rows.iter().any(|r| r.from == OTHER && r.to == ME && r.kind == Kind::Native));
        assert!(rows.iter().any(|r| r.kind == Kind::Token && r.from == ME && r.value == "500"));
        assert!(rows.iter().any(|r| r.kind == Kind::Token && r.from == OTHER && r.value == "700"));

        // A later block is picked up by a plain refresh, still without duplicates, after a simulated restart.
        chain.lock().unwrap().blocks.push(Block {
            number: 8,
            txs: vec![native_tx(8, 8, 0, false, 99)],
            logs: vec![],
        });
        chain.lock().unwrap().head = 8;
        let mut cache = HistoryCache::open(&path).unwrap();
        let report = source.sync(&mut cache, "e|me", ME, Budget::default()).await;
        assert_eq!((report.state, report.added), (SyncState::Complete, 1));
        assert_eq!(report.coverage_note, Some(MISSING_INTERNAL_TRANSFERS));
        let cache = HistoryCache::open(&path).unwrap();
        assert_eq!(cache.records("e|me", 10_000).unwrap().len(), 10, "7 native + 2 token + the new one, once each");
    }

    #[tokio::test]
    async fn the_coverage_note_survives_an_unreachable_service() {
        let source = SqdSource::new("http://127.0.0.1:1").unwrap();
        let mut cache = HistoryCache::open_in_memory().unwrap();
        let report = source.sync(&mut cache, "e|me", ME, Budget::default()).await;
        assert!(matches!(report.state, SyncState::Failed { .. }));
        assert_eq!(
            report.coverage_note,
            Some(MISSING_INTERNAL_TRANSFERS),
            "a structural gap of the source is not hidden by an unrelated transient failure"
        );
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

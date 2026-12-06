//! Etherscan-compatible account API (Etherscan V2, Blockscout, Routescan).
//!
//! Three streams: `txlist` (top-level transactions, both directions, failed ones included), `tokentx` (ERC-20
//! transfers) and `txlistinternal` (value moved by contracts). Each is walked backwards from the newest page first,
//! so a restored wallet shows recent activity at once, and forwards from the highest covered block afterwards.

use serde_json::Value;

use crate::http;
use crate::model::{Meter, clean_label, is_decimal, is_native_pseudo_token, number_transfers};
use crate::{Budget, HistoryCache, HistoryError, Kind, Record, SyncReport, SyncState};

const PAGE: u32 = 100;
/// Blocks below the covered height that are read again, for indexer lag and small reorganizations.
const MARGIN: u64 = 20;
const MAX_BODY: usize = 8 * 1024 * 1024;
const FAR_BLOCK: u64 = 999_999_999;
/// Distance of the upper bound above the chain head, so an indexer ahead of a lagging node is not cut off.
const HEAD_ROOM: u64 = 10_000;

const STREAMS: [(&str, Kind); 3] = [
    ("txlist", Kind::Native),
    ("tokentx", Kind::Token),
    ("txlistinternal", Kind::Internal),
];

/// How far one sync got.
enum Outcome {
    Complete,
    More,
    /// Read to the end of what the service offers; it says these parts are not fully indexed.
    Unfinished(String),
}

pub struct EtherscanSource {
    base: String,
    /// The upper block bound of "everything up to now".
    ceiling: u64,
    api_key: Option<String>,
    client: reqwest::Client,
}

impl EtherscanSource {
    /// `base` is the API endpoint, for example `https://eth-sepolia.blockscout.com/api` or
    /// `https://api.etherscan.io/v2/api?chainid=421614`.
    pub fn new(base: &str, api_key: Option<&str>) -> Result<Self, HistoryError> {
        Ok(Self {
            base: http::check_base_url(base)?,
            ceiling: FAR_BLOCK,
            api_key: api_key
                .map(str::trim)
                .filter(|k| !k.is_empty())
                .map(str::to_owned),
            client: http::client()?,
        })
    }

    /// Bound "up to now" queries by the chain head, read from the caller's node. Some services cache an answer per
    /// exact query (Routescan served an hour-old list for a repeated one, so a restored wallet missed its newest
    /// payments and called the history complete). With the head in the query it changes with every block.
    pub fn at_chain_head(mut self, head: u64) -> Self {
        self.ceiling = head.saturating_add(HEAD_ROOM);
        self
    }

    /// Cursor namespace. Another service has its own positions; the records are shared.
    pub fn id(&self) -> String {
        format!("etherscan:{}", self.base)
    }

    async fn page(
        &self,
        action: &str,
        address: &str,
        start: u64,
        end: u64,
        page: u32,
        ascending: bool,
    ) -> Result<Answer, HistoryError> {
        let join = if self.base.contains('?') { '&' } else { '?' };
        let sort = if ascending { "asc" } else { "desc" };
        let mut url = format!(
            "{}{join}module=account&action={action}&address={address}&startblock={start}&endblock={end}&page={page}&offset={PAGE}&sort={sort}",
            self.base
        );
        if let Some(key) = &self.api_key {
            url.push_str("&apikey=");
            url.extend(key.chars().filter(char::is_ascii_alphanumeric));
        }
        let (status, body) = http::send(|| self.client.get(&url), MAX_BODY).await?;
        parse_envelope(status, &body, self.api_key.as_deref())
    }

    /// Bring the cache of `address` forward and backwards within `budget`.
    pub async fn sync(
        &self,
        cache: &mut HistoryCache,
        account: &str,
        address: &str,
        budget: Budget,
    ) -> SyncReport {
        let mut meter = Meter::new(budget);
        let mut added = 0;
        match self
            .sync_inner(cache, account, address, &mut meter, &mut added)
            .await
        {
            Ok(outcome) => SyncReport {
                state: match outcome {
                    Outcome::Complete => SyncState::Complete,
                    Outcome::More => SyncState::Incomplete,
                    Outcome::Unfinished(what) => SyncState::SourceIncomplete {
                        message: format!(
                            "the history service has not finished indexing some {what} of this account; entries may be missing"
                        ),
                    },
                },
                added,
                progress_percent: None,
                indexed_to_block: None,
                coverage_note: None,
            },
            Err(e) => SyncReport::from_error(&e, added),
        }
    }

    async fn sync_inner(
        &self,
        cache: &mut HistoryCache,
        account: &str,
        address: &str,
        meter: &mut Meter,
        added: &mut usize,
    ) -> Result<Outcome, HistoryError> {
        let address = address.to_ascii_lowercase();
        let source = self.id();
        let mut complete = true;
        let mut first_error = None;
        let mut unfinished: Vec<&str> = Vec::new();
        for (stream, kind) in STREAMS {
            let mut partial = false;
            let outcome = self
                .sync_stream(
                    cache,
                    account,
                    &source,
                    &address,
                    stream,
                    kind,
                    meter,
                    added,
                    &mut partial,
                )
                .await;
            if partial {
                // Once everything the service offers is read, the stream starts over next time, so that what it
                // had not indexed yet is picked up later.
                if matches!(outcome, Ok(true)) {
                    cache.commit_page(account, &source, stream, &[], &crate::Cursor::default())?;
                }
                unfinished.push(match kind {
                    Kind::Native => "transactions",
                    Kind::Token => "token transfers",
                    Kind::Internal => "internal transfers",
                });
            }
            match outcome {
                Ok(done) => complete &= done,
                // A limit applies to the whole service: stop. Another failure (an endpoint one service lacks)
                // must not keep the other streams from loading.
                Err(e @ HistoryError::RateLimited { .. }) => return Err(e),
                Err(e) => {
                    first_error.get_or_insert(e);
                }
            }
        }
        // A cycle ends when everything is read, and also when it failed: the next sync reads every stream again.
        if complete || first_error.is_some() {
            cache.end_cycle(account, &source)?;
        }
        match first_error {
            Some(e) => Err(e),
            None if complete && !unfinished.is_empty() => {
                Ok(Outcome::Unfinished(unfinished.join(" and ")))
            }
            None if complete => Ok(Outcome::Complete),
            None => Ok(Outcome::More),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn sync_stream(
        &self,
        cache: &mut HistoryCache,
        account: &str,
        source: &str,
        address: &str,
        stream: &str,
        kind: Kind,
        meter: &mut Meter,
        added: &mut usize,
        partial: &mut bool,
    ) -> Result<bool, HistoryError> {
        let mut cursor = cache.cursor(account, source, stream)?;
        // 1. Backwards from the newest, until the beginning.
        let from_the_start = cursor.low.is_none() && cursor.high.is_none() && !cursor.done;
        let mut walked = 0;
        while !cursor.done {
            if !meter.take() {
                return Ok(false);
            }
            let end = cursor.low.unwrap_or(self.ceiling);
            let page = cursor.page.max(1);
            let answer = self.page(stream, address, 0, end, page, false).await?;
            *partial |= answer.partial;
            let raw = answer.items;
            let records = parse_records(kind, address, &raw)?;
            if cursor.high.is_none() {
                cursor.high = raw.first().and_then(|v| number(v, "blockNumber"));
            }
            walked += 1;
            if raw.len() < PAGE as usize {
                cursor.done = true;
                cursor.page = 0;
                // The whole history fitted into one request: it is as fresh as a forward round would make it. Public
                // services allow few requests, so none is spent on reading the same range twice.
                cursor.set_caught_up(from_the_start && walked == 1);
            } else {
                match raw.last().and_then(|v| number(v, "blockNumber")) {
                    // The boundary block is read again from its first page, so none of it can be skipped.
                    Some(oldest) if oldest < end => {
                        cursor.low = Some(oldest);
                        cursor.page = 1;
                    }
                    _ => cursor.page = page + 1,
                }
            }
            *added += cache.commit_page(account, source, stream, &records, &cursor)?;
        }
        // 2. Forwards: everything since the covered height, including what arrived while walking backwards.
        while !cursor.fresh() {
            if !meter.take() {
                return Ok(false);
            }
            let start = match cursor.forward {
                Some(start) => start,
                None => {
                    cursor.page = 1;
                    cursor.high.unwrap_or(0).saturating_sub(MARGIN)
                }
            };
            let page = cursor.page.max(1);
            let answer = self
                .page(stream, address, start, self.ceiling, page, true)
                .await?;
            *partial |= answer.partial;
            let raw = answer.items;
            let records = parse_records(kind, address, &raw)?;
            let last = raw.last().and_then(|v| number(v, "blockNumber"));
            if let Some(last) = last {
                cursor.high = Some(cursor.high.unwrap_or(0).max(last));
            }
            if raw.len() < PAGE as usize {
                cursor.set_caught_up(true);
                cursor.forward = None;
                cursor.page = 0;
            } else {
                match last {
                    Some(last) if last > start => {
                        cursor.forward = Some(last);
                        cursor.page = 1;
                    }
                    _ => {
                        cursor.forward = Some(start);
                        cursor.page = page + 1;
                    }
                }
            }
            *added += cache.commit_page(account, source, stream, &records, &cursor)?;
        }
        Ok(true)
    }
}

/// Entries of one answer. `partial` is Blockscout's status "2": the entries are real, but the service has not
/// finished indexing the range, so more may exist in it.
struct Answer {
    items: Vec<Value>,
    partial: bool,
}

/// `{"status":"1","result":[...]}`. An empty list is only accepted when the service says there is nothing.
fn parse_envelope(status: u16, body: &[u8], key: Option<&str>) -> Result<Answer, HistoryError> {
    let value: Value = serde_json::from_slice(body)
        .map_err(|_| HistoryError::Service(format!("HTTP {status}: the answer is not JSON")))?;
    let message = value.get("message").and_then(Value::as_str).unwrap_or("");
    let result = value.get("result");
    if let Some(list) = result.and_then(Value::as_array) {
        let says_ok = value.get("status").and_then(Value::as_str) == Some("1");
        let says_none = {
            let m = message.to_ascii_lowercase();
            m.starts_with("no ") && m.contains("found")
        };
        let partial = value.get("status").and_then(Value::as_str) == Some("2");
        if (200..300).contains(&status) && (says_ok || partial || (list.is_empty() && says_none)) {
            return Ok(Answer {
                items: list.clone(),
                partial,
            });
        }
    }
    let detail = result.and_then(Value::as_str).unwrap_or("");
    let mut text: String = format!("HTTP {status}: {message} {detail}")
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect();
    if let Some(key) = key {
        text = text.replace(key, "<key>");
    }
    if text.to_ascii_lowercase().contains("rate limit") {
        return Err(HistoryError::RateLimited {
            retry_after_secs: 5,
        });
    }
    Err(HistoryError::Service(text.trim().to_owned()))
}

fn text<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

fn number(v: &Value, key: &str) -> Option<u64> {
    text(v, key).and_then(|s| s.parse().ok())
}

fn is_hash(s: &str) -> bool {
    s.len() == 66 && s.starts_with("0x") && s[2..].bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_address(s: &str) -> bool {
    s.len() == 42 && s.starts_with("0x") && s[2..].bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn parse_records(
    kind: Kind,
    address: &str,
    raw: &[Value],
) -> Result<Vec<Record>, HistoryError> {
    let malformed = |what: &str| HistoryError::Service(format!("malformed entry: {what}"));
    let mut out = Vec::with_capacity(raw.len());
    for v in raw {
        // NFT transfers have a token id and no amount; they are not part of this history.
        if kind == Kind::Token && v.get("tokenID").is_some() && v.get("value").is_none() {
            continue;
        }
        let tx_hash = text(v, "hash")
            .or_else(|| text(v, "transactionHash"))
            .map(str::to_ascii_lowercase)
            .filter(|h| is_hash(h))
            .ok_or_else(|| malformed("transaction hash"))?;
        let from = text(v, "from")
            .map(str::to_ascii_lowercase)
            .filter(|a| is_address(a))
            .ok_or_else(|| malformed("sender"))?;
        // A contract creation has an empty `to` and names the new contract separately.
        let to = [text(v, "to"), text(v, "contractAddress")]
            .into_iter()
            .flatten()
            .map(str::to_ascii_lowercase)
            .find(|a| is_address(a))
            .unwrap_or_default();
        let to = if kind == Kind::Token {
            text(v, "to")
                .map(str::to_ascii_lowercase)
                .filter(|a| is_address(a))
                .ok_or_else(|| malformed("recipient"))?
        } else {
            to
        };
        if from != address && to != address {
            return Err(malformed("it does not involve this address"));
        }
        let value = text(v, "value")
            .filter(|s| is_decimal(s))
            .ok_or_else(|| malformed("amount"))?
            .to_owned();
        // Contract creations and delegate calls without value move nothing.
        if kind == Kind::Internal && value == "0" {
            continue;
        }
        let block = number(v, "blockNumber").ok_or_else(|| malformed("block number"))?;
        let failed = text(v, "isError") == Some("1") || text(v, "txreceipt_status") == Some("0");
        let fee = (kind == Kind::Native)
            .then(|| {
                let used: u128 = text(v, "gasUsed")?.parse().ok()?;
                let price: u128 = text(v, "gasPrice")?.parse().ok()?;
                // OP-stack services report the L1 data fee separately.
                let l1: u128 = text(v, "L1FeesPaid")
                    .or_else(|| text(v, "l1Fee"))
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                used.checked_mul(price)?
                    .checked_add(l1)
                    .map(|f| f.to_string())
            })
            .flatten();
        let contract = (kind == Kind::Token)
            .then(|| {
                text(v, "contractAddress")
                    .map(str::to_ascii_lowercase)
                    .filter(|a| is_address(a))
                    .ok_or_else(|| malformed("token contract"))
            })
            .transpose()?;
        if contract.as_deref().is_some_and(is_native_pseudo_token) {
            continue;
        }
        let operation = (kind == Kind::Native)
            .then(|| {
                let input = text(v, "input").unwrap_or("0x");
                (input.len() >= 10).then(|| input[..10].to_ascii_lowercase())
            })
            .flatten()
            .filter(|m| m[2..].bytes().all(|b| b.is_ascii_hexdigit()));
        out.push(Record {
            tx_hash,
            sub: String::new(),
            kind,
            from,
            to,
            value,
            contract,
            symbol: (kind == Kind::Token)
                .then(|| text(v, "tokenSymbol").and_then(|s| clean_label(s, 12)))
                .flatten(),
            decimals: (kind == Kind::Token)
                .then(|| number(v, "tokenDecimal").and_then(|d| u8::try_from(d).ok()))
                .flatten()
                .filter(|d| *d <= 36),
            block,
            time: number(v, "timeStamp").unwrap_or(0),
            success: !failed,
            fee,
            operation,
            verified: false,
        });
    }
    number_transfers(&mut out);
    Ok(out)
}

#[cfg(test)]
mod tests;

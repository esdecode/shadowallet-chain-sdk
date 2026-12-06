use std::time::{Duration, Instant};

#[derive(Debug, thiserror::Error)]
pub enum HistoryError {
    /// The service asked us to slow down. Retry no earlier than `retry_after_secs`.
    #[error("the history service limited the requests; retry after {retry_after_secs} s")]
    RateLimited { retry_after_secs: u64 },
    /// The service answered with an error, or could not be reached. The text never contains an API key.
    #[error("history service: {0}")]
    Service(String),
    #[error("history cache: {0}")]
    Store(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A top-level transaction (native value transfer or contract call).
    Native,
    /// A value transfer made by a contract inside a transaction.
    Internal,
    /// A fungible token `Transfer` event.
    Token,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Native => "native",
            Kind::Internal => "internal",
            Kind::Token => "token",
        }
    }

    pub fn parse(s: &str) -> Option<Kind> {
        match s {
            "native" => Some(Kind::Native),
            "internal" => Some(Kind::Internal),
            "token" => Some(Kind::Token),
            _ => None,
        }
    }
}

/// One history entry. Addresses are as the source writes them for TRON (Base58) and lower-case `0x` hex for EVM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub tx_hash: String,
    /// Unique within the transaction: `n` (top level), `i:<n>:...` or `t:...`.
    pub sub: String,
    pub kind: Kind,
    pub from: String,
    pub to: String,
    /// Amount in the asset's base units, decimal.
    pub value: String,
    pub contract: Option<String>,
    pub symbol: Option<String>,
    pub decimals: Option<u8>,
    pub block: u64,
    /// Unix seconds; 0 when the source gave none.
    pub time: u64,
    pub success: bool,
    /// Network fee of the whole transaction in base units, on `Native` records only. Paid by `from`.
    pub fee: Option<String>,
    /// The kind of operation when it is not a plain transfer (TRON contract type, EVM method id).
    pub operation: Option<String>,
    /// True after the caller confirmed this record against its own node.
    pub verified: bool,
}

impl Record {
    /// Sub-key of a token or internal transfer. Identical transfers inside one transaction are told apart by their
    /// order of appearance, so every source produces the same key for the same transfer.
    pub(crate) fn transfer_sub(prefix: &str, r: &Record, occurrence: usize) -> String {
        format!(
            "{prefix}:{}:{}:{}:{}:{occurrence}",
            r.contract.as_deref().unwrap_or(""),
            r.from,
            r.to,
            r.value
        )
    }
}

/// Give every token/internal record of a fetched set its sub-key (see [`Record::transfer_sub`]).
pub(crate) fn number_transfers(records: &mut [Record]) {
    use std::collections::HashMap;
    let mut seen: HashMap<String, usize> = HashMap::new();
    for r in records.iter_mut() {
        let prefix = match r.kind {
            Kind::Native => {
                "n".clone_into(&mut r.sub);
                continue;
            }
            Kind::Internal => "i",
            Kind::Token => "t",
        };
        let base = format!("{}|{}", r.tx_hash, Record::transfer_sub(prefix, r, 0));
        let n = seen.entry(base).or_insert(0);
        r.sub = Record::transfer_sub(prefix, r, *n);
        *n += 1;
    }
}

/// How much one sync call may do. A sync stops cleanly at the budget and continues at the next call.
#[derive(Debug, Clone, Copy)]
pub struct Budget {
    pub max_requests: u32,
    pub max_time: Duration,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            max_requests: 12,
            max_time: Duration::from_secs(20),
        }
    }
}

pub(crate) struct Meter {
    budget: Budget,
    started: Instant,
    pub used: u32,
}

impl Meter {
    pub fn new(budget: Budget) -> Self {
        Self {
            budget,
            started: Instant::now(),
            used: 0,
        }
    }

    /// Take one request from the budget; `false` when it is spent.
    pub fn take(&mut self) -> bool {
        if self.used >= self.budget.max_requests || self.started.elapsed() >= self.budget.max_time {
            return false;
        }
        self.used += 1;
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncState {
    /// Everything the source has, up to the moment of this sync, is cached.
    Complete,
    /// More remains; call again.
    Incomplete,
    /// Everything the service returned is cached, but it says it has not finished indexing part of the account's
    /// history, so entries may be missing. That part is read again by the next sync.
    SourceIncomplete {
        message: String,
    },
    RateLimited {
        retry_after_secs: u64,
    },
    Failed {
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncReport {
    pub state: SyncState,
    /// Records that were not cached before this call.
    pub added: usize,
    /// Share of the block range scanned, for sources that scan blocks.
    pub progress_percent: Option<u8>,
    /// The newest block the source has indexed, when it says so.
    pub indexed_to_block: Option<u64>,
    /// A structural gap of this source, true regardless of how this particular call went (unlike
    /// [`SyncState::SourceIncomplete`], which is the service saying one sync is not finished yet). `None` when the
    /// source does not know of one. Set every call, not only on success, so a transient error never hides it.
    pub coverage_note: Option<&'static str>,
}

impl SyncReport {
    pub(crate) fn from_error(error: &HistoryError, added: usize) -> Self {
        let state = match error {
            HistoryError::RateLimited { retry_after_secs } => SyncState::RateLimited {
                retry_after_secs: *retry_after_secs,
            },
            other => SyncState::Failed {
                message: other.to_string(),
            },
        };
        Self {
            state,
            added,
            progress_percent: None,
            indexed_to_block: None,
            coverage_note: None,
        }
    }
}

/// TRON addresses arrive as 42 hex characters in some endpoints; the caller converts them to Base58Check.
pub type TronAddressCodec = fn(&str) -> Option<String>;

/// Unsigned hexadecimal (with or without `0x`) of any size to a decimal string.
pub fn hex_to_decimal(hex: &str) -> Option<String> {
    let digits = hex.strip_prefix("0x").unwrap_or(hex);
    if digits.len() > 64 {
        return None;
    }
    // Little-endian base-10 limbs.
    let mut dec: Vec<u8> = vec![0];
    for c in digits.chars() {
        let mut carry = c.to_digit(16)?;
        for d in dec.iter_mut() {
            let v = u32::from(*d) * 16 + carry;
            *d = (v % 10) as u8;
            carry = v / 10;
        }
        while carry > 0 {
            dec.push((carry % 10) as u8);
            carry /= 10;
        }
    }
    Some(dec.iter().rev().map(|d| char::from(b'0' + d)).collect())
}

/// "Token" transfers that are only the native currency seen a second time: the system address that logs plain ETH
/// transfers (EIP-7708, active on Sepolia) and Polygon's native token predeploy. The value is already in the
/// transaction or internal-transfer record.
pub(crate) fn is_native_pseudo_token(contract: &str) -> bool {
    matches!(
        contract,
        "0xfffffffffffffffffffffffffffffffffffffffe" | "0x0000000000000000000000000000000000001010"
    )
}

pub(crate) fn is_decimal(s: &str) -> bool {
    !s.is_empty() && s.len() <= 78 && s.bytes().all(|b| b.is_ascii_digit())
}

/// A token label from an indexer is hostile input: printable characters only, short.
pub(crate) fn clean_label(s: &str, max: usize) -> Option<String> {
    let cleaned: String = s
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(max)
        .collect();
    let cleaned = cleaned.trim().to_owned();
    (!cleaned.is_empty()).then_some(cleaned)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn hex_amounts_of_any_size_become_decimal() {
        assert_eq!(hex_to_decimal("0x0").unwrap(), "0");
        assert_eq!(hex_to_decimal("0x").unwrap(), "0");
        assert_eq!(
            hex_to_decimal("0xde0b6b3a7640000").unwrap(),
            "1000000000000000000"
        );
        assert_eq!(
            hex_to_decimal(&"f".repeat(64)).unwrap(),
            "115792089237316195423570985008687907853269984665640564039457584007913129639935"
        );
        assert!(hex_to_decimal("0xzz").is_none());
        assert!(hex_to_decimal(&"1".repeat(65)).is_none());
    }

    #[test]
    fn identical_transfers_in_one_transaction_stay_distinct_and_stable() {
        let one = Record {
            tx_hash: "0xaa".into(),
            sub: String::new(),
            kind: Kind::Token,
            from: "a".into(),
            to: "b".into(),
            value: "5".into(),
            contract: Some("c".into()),
            symbol: None,
            decimals: None,
            block: 1,
            time: 0,
            success: true,
            fee: None,
            operation: None,
            verified: false,
        };
        let mut set = vec![one.clone(), one.clone()];
        number_transfers(&mut set);
        assert_ne!(set[0].sub, set[1].sub);
        let mut again = vec![one.clone(), one];
        number_transfers(&mut again);
        assert_eq!((&set[0].sub, &set[1].sub), (&again[0].sub, &again[1].sub));
    }

    #[test]
    fn labels_are_cleaned() {
        assert_eq!(clean_label(" US\u{202e}DC\n", 12).unwrap(), "USDC");
        assert!(clean_label("\u{200b}", 12).is_none());
    }
}

//! The durable cache. It lives in the account's own wallet database (same encryption, same deletion), in two
//! tables of its own. Every row is scoped by `account` = `network|address`.

use std::path::Path;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::{HistoryError, Kind, Record};

/// Where one stream of one source stands.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Cursor {
    /// Highest position (block or millisecond timestamp) covered from below.
    pub high: Option<u64>,
    /// Lowest position reached by the backwards walk, inclusive.
    pub low: Option<u64>,
    /// Page within `low` when one block or millisecond holds more than a page.
    #[serde(default)]
    pub page: u32,
    /// Opaque continuation token for the same case.
    #[serde(default)]
    pub token: Option<String>,
    /// The backwards walk reached the beginning.
    #[serde(default)]
    pub done: bool,
    /// Start of the forward round in progress.
    #[serde(default)]
    pub forward: Option<u64>,
    /// This stream finished its forward round in the sync cycle in progress. Cleared when every stream has, so
    /// no stream can use up each call's budget before the others had their turn.
    #[serde(default)]
    pub caught_up: bool,
    /// When that happened (Unix seconds).
    #[serde(default)]
    pub caught_up_at: u64,
}

/// How long a finished forward round counts for the cycle in progress. A cycle that never ends (the process was
/// stopped, a call failed) must not make later syncs skip a stream and call stale history up to date.
const CYCLE_SECS: u64 = 120;

pub(crate) fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl Cursor {
    /// True while this stream's forward round of the current cycle is recent enough to be skipped.
    pub(crate) fn fresh(&self) -> bool {
        self.caught_up && now_secs().saturating_sub(self.caught_up_at) < CYCLE_SECS
    }

    pub(crate) fn set_caught_up(&mut self, done: bool) {
        self.caught_up = done;
        self.caught_up_at = if done { now_secs() } else { 0 };
    }
}

fn db(e: rusqlite::Error) -> HistoryError {
    HistoryError::Store(e.to_string())
}

pub struct HistoryCache {
    conn: Connection,
}

impl HistoryCache {
    /// Open the account database, encrypted when a key resolver covers the path.
    pub fn open(path: &Path) -> Result<Self, HistoryError> {
        let conn = shadowallet_chain_securedb::open_resolved(path)
            .map_err(|e| HistoryError::Store(e.to_string()))?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self, HistoryError> {
        Self::init(Connection::open_in_memory().map_err(db)?)
    }

    fn init(conn: Connection) -> Result<Self, HistoryError> {
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(db)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS history_record(
               account TEXT NOT NULL, tx_hash TEXT NOT NULL, sub TEXT NOT NULL, kind TEXT NOT NULL,
               from_addr TEXT NOT NULL, to_addr TEXT NOT NULL, value TEXT NOT NULL, contract TEXT,
               symbol TEXT, decimals INTEGER, block INTEGER NOT NULL, time INTEGER NOT NULL,
               success INTEGER NOT NULL, fee TEXT, operation TEXT, verified INTEGER NOT NULL DEFAULT 0,
               PRIMARY KEY(account, tx_hash, sub));
             CREATE INDEX IF NOT EXISTS history_record_order ON history_record(account, time DESC, block DESC);
             CREATE TABLE IF NOT EXISTS history_cursor(
               account TEXT NOT NULL, source TEXT NOT NULL, stream TEXT NOT NULL, state TEXT NOT NULL,
               PRIMARY KEY(account, source, stream));",
        )
        .map_err(db)?;
        Ok(Self { conn })
    }

    pub fn cursor(
        &self,
        account: &str,
        source: &str,
        stream: &str,
    ) -> Result<Cursor, HistoryError> {
        let text: Option<String> = self
            .conn
            .query_row(
                "SELECT state FROM history_cursor WHERE account=?1 AND source=?2 AND stream=?3",
                params![account, source, stream],
                |r| r.get(0),
            )
            .optional()
            .map_err(db)?;
        match text {
            None => Ok(Cursor::default()),
            Some(t) => serde_json::from_str(&t)
                .map_err(|e| HistoryError::Store(format!("corrupt cursor: {e}"))),
        }
    }

    /// Store one fetched page together with the cursor that covers it. Returns how many records are new.
    /// Existing rows are updated in place and keep their `verified` flag unless their content changed.
    pub fn commit_page(
        &mut self,
        account: &str,
        source: &str,
        stream: &str,
        records: &[Record],
        cursor: &Cursor,
    ) -> Result<usize, HistoryError> {
        let state = serde_json::to_string(cursor)
            .map_err(|e| HistoryError::Store(format!("cursor: {e}")))?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db)?;
        let mut added = 0;
        for r in records {
            let known: bool = tx
                .query_row(
                    "SELECT 1 FROM history_record WHERE account=?1 AND tx_hash=?2 AND sub=?3",
                    params![account, r.tx_hash, r.sub],
                    |_| Ok(()),
                )
                .optional()
                .map_err(db)?
                .is_some();
            if !known {
                added += 1;
            }
            // A source without a fee, symbol or decimals must not erase what is already known.
            tx.execute(
                "INSERT INTO history_record(account,tx_hash,sub,kind,from_addr,to_addr,value,contract,symbol,decimals,block,time,success,fee,operation,verified)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)
                 ON CONFLICT(account,tx_hash,sub) DO UPDATE SET
                   verified = CASE WHEN history_record.block = excluded.block AND history_record.success = excluded.success
                                   THEN MAX(history_record.verified, excluded.verified) ELSE excluded.verified END,
                   block = excluded.block,
                   time = CASE WHEN excluded.time > 0 THEN excluded.time ELSE history_record.time END,
                   success = excluded.success,
                   fee = COALESCE(excluded.fee, history_record.fee),
                   symbol = COALESCE(history_record.symbol, excluded.symbol),
                   decimals = COALESCE(history_record.decimals, excluded.decimals),
                   operation = COALESCE(excluded.operation, history_record.operation)",
                params![
                    account, r.tx_hash, r.sub, r.kind.as_str(), r.from, r.to, r.value, r.contract, r.symbol,
                    r.decimals, to_i64(r.block)?, to_i64(r.time)?, r.success, r.fee, r.operation, r.verified
                ],
            )
            .map_err(db)?;
        }
        tx.execute(
            "INSERT INTO history_cursor(account,source,stream,state) VALUES(?1,?2,?3,?4)
             ON CONFLICT(account,source,stream) DO UPDATE SET state=excluded.state",
            params![account, source, stream, state],
        )
        .map_err(db)?;
        tx.commit().map_err(db)?;
        Ok(added)
    }

    /// Every stream of `source` finished its forward round: the next sync starts a new one for each.
    pub fn end_cycle(&mut self, account: &str, source: &str) -> Result<(), HistoryError> {
        let streams: Vec<String> = {
            let mut stmt = self
                .conn
                .prepare("SELECT stream FROM history_cursor WHERE account=?1 AND source=?2")
                .map_err(db)?;
            let rows = stmt
                .query_map(params![account, source], |r| r.get(0))
                .map_err(db)?;
            rows.collect::<Result<_, _>>().map_err(db)?
        };
        for stream in streams {
            let mut cursor = self.cursor(account, source, &stream)?;
            cursor.set_caught_up(false);
            self.commit_page(account, source, &stream, &[], &cursor)?;
        }
        Ok(())
    }

    /// Newest first.
    pub fn records(&self, account: &str, limit: u32) -> Result<Vec<Record>, HistoryError> {
        self.query(
            "WHERE account=?1 ORDER BY time DESC, block DESC, tx_hash, sub LIMIT ?2",
            params![account, limit],
        )
    }

    /// Every record of the given transactions (to show a transaction with all its transfers).
    pub fn records_of(&self, account: &str, tx_hash: &str) -> Result<Vec<Record>, HistoryError> {
        self.query(
            "WHERE account=?1 AND tx_hash=?2 ORDER BY sub",
            params![account, tx_hash],
        )
    }

    pub fn unverified(&self, account: &str, limit: u32) -> Result<Vec<Record>, HistoryError> {
        self.query(
            "WHERE account=?1 AND verified=0 ORDER BY time DESC, block DESC, tx_hash, sub LIMIT ?2",
            params![account, limit],
        )
    }

    pub fn count(&self, account: &str) -> Result<u64, HistoryError> {
        self.conn
            .query_row(
                "SELECT COUNT(*) FROM history_record WHERE account=?1",
                [account],
                |r| r.get::<_, i64>(0),
            )
            .map(|n| n.max(0) as u64)
            .map_err(db)
    }

    pub fn mark_verified(
        &self,
        account: &str,
        tx_hash: &str,
        sub: &str,
    ) -> Result<(), HistoryError> {
        self.conn
            .execute(
                "UPDATE history_record SET verified=1 WHERE account=?1 AND tx_hash=?2 AND sub=?3",
                params![account, tx_hash, sub],
            )
            .map_err(db)?;
        Ok(())
    }

    /// Name the token contract of one record, for sources that omit it (read from the node by the caller).
    pub fn set_contract(
        &self,
        account: &str,
        tx_hash: &str,
        sub: &str,
        contract: &str,
    ) -> Result<(), HistoryError> {
        self.conn
            .execute(
                "UPDATE history_record SET contract=?4 WHERE account=?1 AND tx_hash=?2 AND sub=?3 AND contract IS NULL",
                params![account, tx_hash, sub, contract],
            )
            .map_err(db)?;
        Ok(())
    }

    /// Fill in token metadata read from the chain.
    pub fn set_token_meta(
        &self,
        account: &str,
        contract: &str,
        symbol: Option<&str>,
        decimals: u8,
    ) -> Result<(), HistoryError> {
        self.conn
            .execute(
                "UPDATE history_record SET symbol=COALESCE(?3,symbol), decimals=?4 WHERE account=?1 AND contract=?2",
                params![account, contract, symbol, decimals],
            )
            .map_err(db)?;
        Ok(())
    }

    /// Remove one record that the caller's own node contradicts.
    pub fn remove(&self, account: &str, tx_hash: &str, sub: &str) -> Result<(), HistoryError> {
        self.conn
            .execute(
                "DELETE FROM history_record WHERE account=?1 AND tx_hash=?2 AND sub=?3",
                params![account, tx_hash, sub],
            )
            .map_err(db)?;
        Ok(())
    }

    /// Forget where every source stands (the records stay): the next sync reads from the beginning again.
    pub fn reset_cursors(&self, account: &str) -> Result<(), HistoryError> {
        self.conn
            .execute("DELETE FROM history_cursor WHERE account=?1", [account])
            .map_err(db)?;
        Ok(())
    }

    fn query(&self, tail: &str, p: impl rusqlite::Params) -> Result<Vec<Record>, HistoryError> {
        let sql = format!(
            "SELECT tx_hash,sub,kind,from_addr,to_addr,value,contract,symbol,decimals,block,time,success,fee,operation,verified FROM history_record {tail}"
        );
        let mut stmt = self.conn.prepare(&sql).map_err(db)?;
        let rows = stmt
            .query_map(p, |r| {
                let kind: String = r.get(2)?;
                Ok(Record {
                    tx_hash: r.get(0)?,
                    sub: r.get(1)?,
                    kind: Kind::parse(&kind).unwrap_or(Kind::Native),
                    from: r.get(3)?,
                    to: r.get(4)?,
                    value: r.get(5)?,
                    contract: r.get(6)?,
                    symbol: r.get(7)?,
                    decimals: r.get(8)?,
                    block: r.get::<_, i64>(9)?.max(0) as u64,
                    time: r.get::<_, i64>(10)?.max(0) as u64,
                    success: r.get(11)?,
                    fee: r.get(12)?,
                    operation: r.get(13)?,
                    verified: r.get(14)?,
                })
            })
            .map_err(db)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(db)
    }
}

fn to_i64(v: u64) -> Result<i64, HistoryError> {
    i64::try_from(v).map_err(|_| HistoryError::Store("number out of range".to_owned()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn rec(tx: &str, block: u64) -> Record {
        Record {
            tx_hash: tx.into(),
            sub: "n".into(),
            kind: Kind::Native,
            from: "a".into(),
            to: "b".into(),
            value: "1".into(),
            contract: None,
            symbol: None,
            decimals: None,
            block,
            time: block * 10,
            success: true,
            fee: Some("21".into()),
            operation: None,
            verified: false,
        }
    }

    #[test]
    fn pages_deduplicate_keep_order_scope_and_survive_a_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.db");
        let mut c = HistoryCache::open(&path).unwrap();
        let cursor = Cursor {
            high: Some(9),
            ..Default::default()
        };
        assert_eq!(
            c.commit_page("net|a", "s", "x", &[rec("1", 5), rec("2", 9)], &cursor)
                .unwrap(),
            2
        );
        c.mark_verified("net|a", "1", "n").unwrap();
        // The same page again, without a fee this time: nothing new, nothing lost.
        let mut again = rec("1", 5);
        again.fee = None;
        assert_eq!(
            c.commit_page("net|a", "s", "x", &[again], &cursor).unwrap(),
            0
        );
        assert!(
            c.records("net|other", 10).unwrap().is_empty(),
            "accounts do not mix"
        );
        drop(c);
        let c = HistoryCache::open(&path).unwrap();
        let rows = c.records("net|a", 10).unwrap();
        assert_eq!(
            rows.iter().map(|r| r.tx_hash.as_str()).collect::<Vec<_>>(),
            ["2", "1"]
        );
        assert!(rows[1].verified);
        assert_eq!(rows[1].fee.as_deref(), Some("21"));
        assert_eq!(c.cursor("net|a", "s", "x").unwrap(), cursor);
    }

    #[test]
    fn a_record_that_moved_to_another_block_must_be_verified_again() {
        let mut c = HistoryCache::open_in_memory().unwrap();
        c.commit_page("k", "s", "x", &[rec("1", 5)], &Cursor::default())
            .unwrap();
        c.mark_verified("k", "1", "n").unwrap();
        c.commit_page("k", "s", "x", &[rec("1", 6)], &Cursor::default())
            .unwrap();
        let rows = c.records("k", 10).unwrap();
        assert_eq!((rows[0].block, rows[0].verified), (6, false));
    }
}

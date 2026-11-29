//! Read one public address from a history service and print what was retrieved. Public data only.
//!
//! `cargo run -p shadowallet-chain-history --example sync -- <etherscan|sqd|trongrid> <url> <address> [rounds]`
//! An API key for an Etherscan-compatible service is taken from `HISTORY_API_KEY`.

use std::time::Duration;

use shadowallet_chain_history::{
    Budget, EtherscanSource, HistoryCache, Kind, SqdSource, SyncState, TronGridSource,
};

fn tron_address(hex: &str) -> Option<String> {
    shadowallet_chain_tron::TronAddress::parse(hex)
        .ok()
        .map(|a| a.to_base58())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [source, url, address, rest @ ..] = args.as_slice() else {
        return Err("usage: sync <etherscan|sqd|trongrid> <url> <address> [rounds]".into());
    };
    let rounds: u32 = rest.first().map_or(Ok(5), |r| r.parse())?;
    let mut cache = HistoryCache::open_in_memory()?;
    let account = "probe";
    let budget = Budget {
        max_requests: 12,
        max_time: Duration::from_secs(25),
    };
    let key = std::env::var("HISTORY_API_KEY").ok();
    let started = std::time::Instant::now();
    for round in 1..=rounds {
        let report = match source.as_str() {
            "etherscan" => {
                EtherscanSource::new(url, key.as_deref())?
                    .sync(&mut cache, account, address, budget)
                    .await
            }
            "sqd" => {
                SqdSource::new(url)?
                    .sync(&mut cache, account, address, budget)
                    .await
            }
            "trongrid" => {
                TronGridSource::new(url, tron_address)?
                    .sync(&mut cache, account, address, budget)
                    .await
            }
            other => return Err(format!("unknown source {other}").into()),
        };
        println!(
            "round {round} t={}s state={:?} added={} cached={} progress={:?} indexed_to={:?}",
            started.elapsed().as_secs(),
            report.state,
            report.added,
            cache.count(account)?,
            report.progress_percent,
            report.indexed_to_block
        );
        match report.state {
            SyncState::Complete | SyncState::SourceIncomplete { .. } | SyncState::Failed { .. } => {
                break;
            }
            SyncState::RateLimited { retry_after_secs } => {
                tokio::time::sleep(Duration::from_secs(retry_after_secs.min(30))).await
            }
            SyncState::Incomplete => {}
        }
    }
    let rows = cache.records(account, 100_000)?;
    let count = |k: Kind| rows.iter().filter(|r| r.kind == k).count();
    let me = address.to_ascii_lowercase();
    println!(
        "native={} internal={} token={} outgoing={} incoming={} failed={}",
        count(Kind::Native),
        count(Kind::Internal),
        count(Kind::Token),
        rows.iter()
            .filter(|r| r.from.to_ascii_lowercase() == me)
            .count(),
        rows.iter()
            .filter(|r| r.to.to_ascii_lowercase() == me)
            .count(),
        rows.iter().filter(|r| !r.success).count()
    );
    for r in rows.iter().take(6) {
        println!(
            "  {} block={} time={} {} -> {} value={} {:?} contract={:?} fee={:?} ok={} op={:?} tx={}",
            r.kind.as_str(),
            r.block,
            r.time,
            r.from,
            r.to,
            r.value,
            r.symbol,
            r.contract,
            r.fee,
            r.success,
            r.operation,
            r.tx_hash
        );
    }
    Ok(())
}

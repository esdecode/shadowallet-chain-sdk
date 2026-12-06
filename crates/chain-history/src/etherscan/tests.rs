#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::*;

const ME: &str = "0x1111111111111111111111111111111111111111";
const OTHER: &str = "0x2222222222222222222222222222222222222222";
const TOKEN: &str = "0x3333333333333333333333333333333333333333";

fn hash(n: u64) -> String {
    format!("0x{n:064x}")
}

fn tx(n: u64, block: u64, outgoing: bool) -> Value {
    let (from, to) = if outgoing { (ME, OTHER) } else { (OTHER, ME) };
    json!({"hash": hash(n), "blockNumber": block.to_string(), "timeStamp": (block * 12).to_string(), "from": from,
        "to": to, "value": n.to_string(), "isError": "0", "txreceipt_status": "1", "gasUsed": "21000",
        "gasPrice": "1000000000", "input": "0x"})
}

/// A value moved by a contract inside some other top-level transaction (`txlistinternal`'s own shape: no gas
/// price/limit of its own, since the top-level transaction already pays the fee).
fn internal_tx(n: u64, block: u64, outgoing: bool, value: u64) -> Value {
    let (from, to) = if outgoing { (ME, OTHER) } else { (OTHER, ME) };
    json!({"hash": hash(n), "blockNumber": block.to_string(), "timeStamp": (block * 12).to_string(),
        "from": from, "to": to, "value": value.to_string(), "isError": "0", "type": "call"})
}

#[derive(Default)]
struct Chain {
    txs: Vec<Value>,
    tokens: Vec<Value>,
    internals: Vec<Value>,
    /// Answer `tokentx` as a partially indexed range (status "2").
    tokens_partial: bool,
    /// Answer `txlistinternal` as a partially indexed range (status "2").
    internals_partial: bool,
    /// When set, every request gets this raw HTTP answer.
    broken: Option<(u16, String)>,
    queries: Vec<String>,
}

fn answer(chain: &Chain, query: &str) -> (u16, String) {
    if let Some(broken) = &chain.broken {
        return broken.clone();
    }
    let param = |name: &str| {
        query
            .split('&')
            .find_map(|p| p.strip_prefix(&format!("{name}=")))
            .unwrap_or_default()
            .to_owned()
    };
    let action = param("action");
    let list = match action.as_str() {
        "txlist" => &chain.txs,
        "tokentx" => &chain.tokens,
        "txlistinternal" => &chain.internals,
        _ => {
            return (
                200,
                json!({"status": "0", "message": "No internal transactions found", "result": []})
                    .to_string(),
            );
        }
    };
    let start: u64 = param("startblock").parse().unwrap();
    let end: u64 = param("endblock").parse().unwrap();
    let page: usize = param("page").parse().unwrap();
    let offset: usize = param("offset").parse().unwrap();
    let block = |v: &Value| v["blockNumber"].as_str().unwrap().parse::<u64>().unwrap();
    let mut rows: Vec<&Value> = list
        .iter()
        .filter(|v| (start..=end).contains(&block(v)))
        .collect();
    rows.sort_by_key(|v| (block(v), v["hash"].as_str().unwrap().to_owned()));
    if param("sort") == "desc" {
        rows.reverse();
    }
    let rows: Vec<&Value> = rows
        .into_iter()
        .skip((page - 1) * offset)
        .take(offset)
        .collect();
    if (chain.tokens_partial && action == "tokentx") || (chain.internals_partial && action == "txlistinternal") {
        let body = json!({"status": "2", "message": "Some transfers have not yet been processed", "result": rows});
        return (200, body.to_string());
    }
    let (status, message) = if rows.is_empty() {
        ("0", "No transactions found")
    } else {
        ("1", "OK")
    };
    (
        200,
        json!({"status": status, "message": message, "result": rows}).to_string(),
    )
}

async fn serve(chain: Arc<Mutex<Chain>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://127.0.0.1:{}/api",
        listener.local_addr().unwrap().port()
    );
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let chain = chain.clone();
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 8192];
                let n = socket.read(&mut buffer).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buffer[..n]).into_owned();
                let path = request.split_whitespace().nth(1).unwrap_or("").to_owned();
                let query = path
                    .split_once('?')
                    .map(|(_, q)| q.to_owned())
                    .unwrap_or_default();
                let (status, body) = {
                    let mut chain = chain.lock().unwrap();
                    chain.queries.push(query.clone());
                    answer(&chain, &query)
                };
                let reply = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\nretry-after: 30\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(reply.as_bytes()).await;
            });
        }
    });
    url
}

/// 250 older transactions in 250 blocks, plus 130 in one block: more than a page in a single block.
fn busy_chain() -> Chain {
    let mut txs: Vec<Value> = (1..=250).map(|n| tx(n, n + 100, n % 2 == 0)).collect();
    txs.extend((1000..1130).map(|n| tx(n, 400, true)));
    let tokens = vec![
        json!({"hash": hash(2), "blockNumber": "102", "timeStamp": "1224", "from": ME, "to": OTHER,
        "value": "5000000", "contractAddress": TOKEN, "tokenSymbol": "TUSD", "tokenDecimal": "6"}),
    ];
    Chain {
        txs,
        tokens,
        ..Default::default()
    }
}

fn small() -> Budget {
    Budget {
        max_requests: 3,
        max_time: std::time::Duration::from_secs(30),
    }
}

#[tokio::test]
async fn a_long_history_is_read_completely_across_many_budgeted_syncs() {
    let chain = Arc::new(Mutex::new(busy_chain()));
    let url = serve(chain.clone()).await;
    let source = EtherscanSource::new(&url, Some("SECRETKEY123")).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("h.db");
    let mut calls = 0;
    loop {
        // A new cache each time: the positions survive a restart.
        let mut cache = HistoryCache::open(&path).unwrap();
        let report = source.sync(&mut cache, "e|me", ME, small()).await;
        calls += 1;
        assert!(calls < 40, "did not finish");
        match report.state {
            SyncState::Complete => break,
            SyncState::Incomplete => {}
            other => panic!("{other:?}"),
        }
    }
    let cache = HistoryCache::open(&path).unwrap();
    let rows = cache.records("e|me", 10_000).unwrap();
    assert_eq!(
        rows.iter().filter(|r| r.kind == Kind::Native).count(),
        380,
        "every transaction, once"
    );
    assert_eq!(rows.iter().filter(|r| r.kind == Kind::Token).count(), 1);
    assert!(rows.iter().any(|r| r.from == ME) && rows.iter().any(|r| r.to == ME));
    assert_eq!(
        rows.iter()
            .find(|r| r.tx_hash == hash(4))
            .unwrap()
            .fee
            .as_deref(),
        Some("21000000000000")
    );
    assert!(
        chain
            .lock()
            .unwrap()
            .queries
            .iter()
            .all(|q| q.contains("apikey=SECRETKEY123"))
    );

    // A new transaction later is picked up forwards, without duplicates.
    chain.lock().unwrap().txs.push(tx(5000, 900, false));
    let mut cache = HistoryCache::open(&path).unwrap();
    let report = source.sync(&mut cache, "e|me", ME, Budget::default()).await;
    assert_eq!((report.state, report.added), (SyncState::Complete, 1));
    assert_eq!(
        cache.records("e|me", 10_000).unwrap()[0].tx_hash,
        hash(5000)
    );
}

#[tokio::test]
async fn errors_and_limits_keep_the_cache_and_never_look_like_an_empty_history() {
    let chain = Arc::new(Mutex::new(Chain {
        txs: vec![tx(1, 10, true)],
        ..Default::default()
    }));
    let url = serve(chain.clone()).await;
    let source = EtherscanSource::new(&url, Some("SECRETKEY123")).unwrap();
    let mut cache = HistoryCache::open_in_memory().unwrap();
    assert_eq!(
        source
            .sync(&mut cache, "e|me", ME, Budget::default())
            .await
            .state,
        SyncState::Complete
    );
    assert_eq!(cache.count("e|me").unwrap(), 1);

    for (status, body) in [
        (
            200,
            json!({"status": "0", "message": "NOTOK", "result": "Invalid API Key SECRETKEY123"})
                .to_string(),
        ),
        (
            200,
            json!({"status": "0", "message": "NOTOK", "result": []}).to_string(),
        ),
        (500, "<html>oops</html>".to_owned()),
        (
            403,
            json!({"status": "1", "message": "OK", "result": []}).to_string(),
        ),
    ] {
        chain.lock().unwrap().broken = Some((status, body));
        let report = source.sync(&mut cache, "e|me", ME, Budget::default()).await;
        match &report.state {
            SyncState::Failed { message } => {
                assert!(!message.contains("SECRETKEY123"), "{message}")
            }
            other => panic!("{status}: {other:?}"),
        }
        assert_eq!(cache.count("e|me").unwrap(), 1);
    }
    chain.lock().unwrap().broken = Some((429, String::new()));
    let report = source.sync(&mut cache, "e|me", ME, Budget::default()).await;
    assert_eq!(
        report.state,
        SyncState::RateLimited {
            retry_after_secs: 30
        }
    );
    assert_eq!(cache.count("e|me").unwrap(), 1);
}

#[tokio::test]
async fn a_partially_indexed_answer_is_kept_reported_and_read_again() {
    let chain = Arc::new(Mutex::new(busy_chain()));
    chain.lock().unwrap().txs.truncate(3);
    chain.lock().unwrap().tokens_partial = true;
    let url = serve(chain.clone()).await;
    let source = EtherscanSource::new(&url, None).unwrap();
    let mut cache = HistoryCache::open_in_memory().unwrap();
    let report = source.sync(&mut cache, "e|me", ME, Budget::default()).await;
    match &report.state {
        SyncState::SourceIncomplete { message } => assert!(
            message.contains("not finished indexing some token transfers"),
            "{message}"
        ),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        cache.count("e|me").unwrap(),
        4,
        "3 transactions and the token entry that was known"
    );
    chain.lock().unwrap().tokens_partial = false;
    let report = source.sync(&mut cache, "e|me", ME, Budget::default()).await;
    assert_eq!(report.state, SyncState::Complete);
    assert_eq!(
        cache.count("e|me").unwrap(),
        4,
        "no duplicates after the retry"
    );
}

#[tokio::test]
async fn an_unfinished_cycle_never_hides_new_entries_later() {
    let chain = Arc::new(Mutex::new(Chain {
        txs: vec![tx(1, 100, true)],
        ..Default::default()
    }));
    let url = serve(chain.clone()).await;
    let source = EtherscanSource::new(&url, None).unwrap();
    let mut cache = HistoryCache::open_in_memory().unwrap();
    assert_eq!(
        source
            .sync(&mut cache, "e|me", ME, Budget::default())
            .await
            .state,
        SyncState::Complete
    );
    // The process stops after the first stream's forward round: its "done" mark stays behind.
    let one = Budget {
        max_requests: 1,
        max_time: std::time::Duration::from_secs(30),
    };
    assert_eq!(
        source.sync(&mut cache, "e|me", ME, one).await.state,
        SyncState::Incomplete
    );
    // Much later a new transaction exists.
    let id = source.id();
    let mut left = cache.cursor("e|me", &id, "txlist").unwrap();
    assert!(left.caught_up);
    left.caught_up_at -= 3600;
    cache
        .commit_page("e|me", &id, "txlist", &[], &left)
        .unwrap();
    chain.lock().unwrap().txs.push(tx(2, 200, false));
    let report = source.sync(&mut cache, "e|me", ME, Budget::default()).await;
    assert_eq!((report.state, report.added), (SyncState::Complete, 1));
}

#[tokio::test]
async fn up_to_now_queries_change_with_the_chain_head() {
    let chain = Arc::new(Mutex::new(Chain {
        txs: vec![tx(1, 100, true)],
        ..Default::default()
    }));
    let url = serve(chain.clone()).await;
    let mut cache = HistoryCache::open_in_memory().unwrap();
    for head in [500u64, 501] {
        let source = EtherscanSource::new(&url, None)
            .unwrap()
            .at_chain_head(head);
        chain.lock().unwrap().queries.clear();
        source.sync(&mut cache, "e|me", ME, Budget::default()).await;
        let queries = chain.lock().unwrap().queries.clone();
        assert!(!queries.is_empty());
        let wanted = format!("endblock={}", head + 10_000);
        assert!(queries.iter().all(|q| q.contains(&wanted)), "{queries:?}");
    }
}

#[tokio::test]
async fn an_unreachable_service_is_a_failure_without_the_url() {
    let source = EtherscanSource::new("http://127.0.0.1:1/api", Some("SECRETKEY123")).unwrap();
    let mut cache = HistoryCache::open_in_memory().unwrap();
    match source
        .sync(&mut cache, "e|me", ME, Budget::default())
        .await
        .state
    {
        SyncState::Failed { message } => {
            assert!(
                !message.contains("SECRETKEY123") && !message.contains("apikey"),
                "{message}"
            )
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn internal_transfers_are_read_both_ways_and_their_partial_indexing_is_named() {
    let chain = Arc::new(Mutex::new(Chain {
        txs: vec![tx(1, 10, true)],
        internals: vec![
            internal_tx(2, 11, true, 100),
            internal_tx(3, 12, false, 200),
            // Contract creations and delegate calls with nothing moved are not history.
            internal_tx(4, 13, true, 0),
        ],
        ..Default::default()
    }));
    let url = serve(chain.clone()).await;
    let source = EtherscanSource::new(&url, None).unwrap();
    let mut cache = HistoryCache::open_in_memory().unwrap();
    assert_eq!(
        source
            .sync(&mut cache, "e|me", ME, Budget::default())
            .await
            .state,
        SyncState::Complete
    );
    let rows = cache.records("e|me", 10_000).unwrap();
    let internals: Vec<_> = rows.iter().filter(|r| r.kind == Kind::Internal).collect();
    assert_eq!(internals.len(), 2, "the zero-value internal call moved nothing");
    assert!(internals.iter().any(|r| r.from == ME && r.to == OTHER && r.value == "100"));
    assert!(internals.iter().any(|r| r.from == OTHER && r.to == ME && r.value == "200"));

    // The service has not finished indexing this account's internal transfers specifically; a retry re-reads
    // just that part, without losing what native/token streams already found.
    chain.lock().unwrap().internals_partial = true;
    let report = source.sync(&mut cache, "e|me", ME, Budget::default()).await;
    match &report.state {
        SyncState::SourceIncomplete { message } => {
            assert!(message.contains("internal transfers"), "{message}")
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(cache.records("e|me", 10_000).unwrap().len(), 3, "1 native + 2 internal, no loss");
}

#[test]
fn entries_of_strangers_or_with_broken_fields_are_refused() {
    let mut foreign = tx(1, 1, true);
    foreign["from"] = json!(OTHER);
    foreign["to"] = json!(OTHER);
    assert!(parse_records(Kind::Native, ME, &[foreign]).is_err());
    let mut bad = tx(1, 1, true);
    bad["value"] = json!("-1");
    assert!(parse_records(Kind::Native, ME, &[bad]).is_err());
    // A plain transfer that the chain also logs as a "token" (EIP-7708) must not be listed twice.
    let pseudo = json!({"hash": hash(2), "blockNumber": "102", "timeStamp": "1", "from": ME, "to": OTHER,
        "value": "5", "contractAddress": "0xfffffffffffffffffffffffffffffffffffffffe"});
    assert!(
        parse_records(Kind::Token, ME, &[pseudo])
            .unwrap()
            .is_empty()
    );
    let mut failed = tx(1, 1, true);
    failed["isError"] = json!("1");
    assert!(!parse_records(Kind::Native, ME, &[failed]).unwrap()[0].success);
}

//! Synchronization lifecycle against a REAL public Monero stagenet node (ignored by default, needs internet).
//!
//! Uses a disposable stagenet wallet that owns test coins: `XMR_TEST_PHRASE` (BIP-39 words, never printed) and
//! `XMR_RESTORE` (a height shortly before its first receipt). Proves that
//!  * cooperative cancel + resume, repeated, ends in exactly the state an uninterrupted scan reaches;
//!  * a process killed in the middle of a scan (TerminateProcess / SIGKILL, no cleanup of any kind) leaves an intact
//!    database, resumes from its checkpoint and ends in exactly the same state, without duplicate history.
//!
//! cargo test -p shadowallet-chain-monero --test sync_lifecycle_live -- --ignored --nocapture --test-threads=1
//! The same test binary is pushed to Android (`cargo ndk ... test --no-run`) and run with `adb shell`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../../test-support/net_guard.rs"]
mod net_guard;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use shadowallet_chain_monero::*;

const NODES: [&str; 4] = [
    "http://node2.monerodevs.org:38089",
    "http://node3.monerodevs.org:38089",
    "http://node.sethforprivacy.com:38089",
    "http://stagenet.xmr-tw.org:38081",
];

fn restore() -> u64 {
    std::env::var("XMR_RESTORE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2_250_750)
}

/// Fixed scan target: well inside the chain (no reorg risk) and, when `XMR_SPAN` is set, at most that many blocks after the
/// restore height (a short run on a slow public node that still contains the wallet's first receipts).
fn scan_target(tip: u64) -> u64 {
    let deep = tip - 12;
    match std::env::var("XMR_SPAN")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
    {
        Some(span) => deep.min(restore() + span),
        None => deep,
    }
}

fn account() -> MoneroAccount {
    let phrase =
        std::env::var("XMR_TEST_PHRASE").expect("XMR_TEST_PHRASE (disposable stagenet wallet)");
    let m = bip39::Mnemonic::parse(phrase.trim()).unwrap();
    MoneroAccount::from_seed(Network::Stagenet, &m.to_seed(""), 0).unwrap()
}

/// A public node refuses new connections now and then (seen right after a long scan from the same address), so
/// connecting is retried with a growing pause. Bounded: about five minutes, then the test fails.
async fn node() -> Node {
    let chosen = std::env::var("XMR_NODE").ok();
    let urls: Vec<&str> = match &chosen {
        Some(url) => vec![url.as_str()],
        None => NODES.to_vec(),
    };
    let mut last = String::new();
    for attempt in 1..=15u64 {
        for url in &urls {
            match connect(STAGENET, &net_guard::endpoint(url), None).await {
                Ok(node) => return node,
                Err(error) => last = format!("{error}"),
            }
        }
        eprintln!("connect attempt {attempt} failed: {last}");
        tokio::time::sleep(Duration::from_secs((attempt * 3).min(30))).await;
    }
    panic!("no stagenet node reachable: {last}");
}

fn open_store(path: &Path, acct: &MoneroAccount) -> MoneroStore {
    let store = MoneroStore::open(path).unwrap();
    store
        .register_account(
            "monero-stagenet",
            &acct.primary_address().to_string(),
            restore(),
        )
        .unwrap();
    store
}

/// Everything a user can observe, in a canonical order, as text (no key material is part of it).
fn snapshot(store: &MoneroStore) -> String {
    let mut outputs: Vec<String> = store
        .outputs()
        .unwrap()
        .iter()
        .map(|o| {
            format!(
                "{}:{}:{}:{}:{:?}",
                hex(&o.txid),
                o.index_in_tx,
                o.amount,
                o.height,
                o.spent_in.map(|t| hex(&t))
            )
        })
        .collect();
    outputs.sort();
    let mut history: Vec<String> = store
        .history(10_000)
        .unwrap()
        .iter()
        .map(|t| {
            format!(
                "{}:{}:{}:{}:{:?}:{}",
                hex(&t.txid),
                t.direction,
                t.amount,
                t.fee,
                t.height,
                t.status
            )
        })
        .collect();
    history.sort();
    let unique: std::collections::BTreeSet<_> = history
        .iter()
        .map(|h| h.split(':').next().unwrap().to_owned())
        .collect();
    assert_eq!(
        unique.len(),
        history.len(),
        "no duplicate transaction in the history"
    );
    format!(
        "scanned={} balance={:?} outputs={outputs:?} history={history:?}",
        store.scanned_height().unwrap(),
        balance(store).unwrap()
    )
}

fn hex(b: &[u8; 32]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Scan until `target` (a fixed height, so a reference and an interrupted scan stop at the same block).
async fn scan_to(
    store: &MoneroStore,
    acct: &MoneroAccount,
    node: &Node,
    target: u64,
    cancel: &AtomicBool,
) -> SyncReport {
    let mut last = SyncReport::default();
    loop {
        let done = store.scanned_height().unwrap();
        if done >= target as i64 {
            return last;
        }
        let max = (target as i64 - done) as usize;
        // A node that keeps failing after the SDK's own retries is reported as an error with the checkpoint intact; the
        // user's "Retry" is modelled here (bounded), and the test fails only if the node stays down.
        let mut failures = 0;
        last = loop {
            match sync_cancellable(store, acct, node, max.min(400), cancel).await {
                Ok(report) => break report,
                Err(error) => {
                    failures += 1;
                    println!(
                        "node error #{failures} (state intact, scanned {}): {error}",
                        store.scanned_height().unwrap()
                    );
                    assert!(failures <= 4, "the node stays unreachable");
                    assert!(store.integrity_ok().unwrap());
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
            }
        };
        if last.cancelled {
            return last;
        }
    }
}

/// How many times the cooperative test cancels before it lets the scan finish.
const INTERRUPTIONS: u64 = 7;

#[tokio::test]
#[ignore = "network, needs XMR_TEST_PHRASE"]
async fn cancel_and_resume_cycles_match_an_uninterrupted_scan() {
    let acct = account();
    let node = node().await;
    let target = scan_target(tip(&node).await.unwrap()); // fixed, well inside the chain (no reorg risk)
    let dir = tempfile::tempdir().unwrap();

    let reference = open_store(&dir.path().join("reference.db"), &acct);
    scan_to(&reference, &acct, &node, target, &AtomicBool::new(false)).await;
    let want = snapshot(&reference);
    println!("reference ready, scanned to {target}");

    let cycled_path = dir.path().join("cycled.db");
    let cycled = open_store(&cycled_path, &acct);
    // Interruptions are driven by what the scan has COMMITTED, not by the clock, so they land inside the scan on a
    // fast and on a slow node alike. The first two come before any block is committed: one before the call starts and
    // one while the first blocks are being fetched.
    let mut stopped_mid_scan = 0;
    let mut checkpoints: Vec<i64> = Vec::new();
    for round in 0..INTERRUPTIONS {
        let before = cycled.scanned_height().unwrap();
        if before >= target as i64 {
            break;
        }
        let cancel = Arc::new(AtomicBool::new(round == 0));
        let finished = Arc::new(AtomicBool::new(false));
        let stopper = {
            let (cancel, finished, path) = (cancel.clone(), finished.clone(), cycled_path.clone());
            // a second connection, opened before this round's scan starts
            let watcher = MoneroStore::open(&path).unwrap();
            // a thread, because applying fetched blocks never yields to the async runtime
            std::thread::spawn(move || {
                if round == 1 {
                    std::thread::sleep(Duration::from_millis(50));
                } else if round >= 2 {
                    while !finished.load(Ordering::Relaxed)
                        && watcher.scanned_height().is_ok_and(|h| h <= before)
                    {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    // vary where in the following blocks the cancel lands
                    std::thread::sleep(Duration::from_millis((round % 3) * 20));
                }
                cancel.store(true, Ordering::Relaxed);
            })
        };
        let r = scan_to(&cycled, &acct, &node, target, &cancel).await;
        finished.store(true, Ordering::Relaxed);
        stopper.join().unwrap();
        let now = cycled.scanned_height().unwrap();
        assert!(now >= before, "the checkpoint never moves backwards");
        if round == 0 {
            assert!(r.cancelled, "a cancel set before the call is honoured");
            assert_eq!(now, before, "nothing is scanned after such a cancel");
        }
        if r.cancelled && now > before && now < target as i64 {
            stopped_mid_scan += 1;
        }
        assert!(cycled.integrity_ok().unwrap());
        checkpoints.push(now);
    }
    scan_to(&cycled, &acct, &node, target, &AtomicBool::new(false)).await;
    println!("stopped mid-scan {stopped_mid_scan} times, checkpoints {checkpoints:?}");
    assert!(
        stopped_mid_scan >= 3,
        "the test must actually interrupt a progressing scan"
    );
    assert!(cycled.integrity_ok().unwrap());
    assert_eq!(
        snapshot(&cycled),
        want,
        "cancel/resume cycles end exactly where an uninterrupted scan ends"
    );
    if std::env::var("XMR_EXPECT_FUNDS").is_ok() {
        assert!(
            !cycled.history(10).unwrap().is_empty(),
            "the funded wallet has history"
        );
    }
}

/// Child process of the kill test: scans forever (until it is killed).
#[tokio::test]
#[ignore = "child process of killed_process_resumes_without_loss"]
async fn scan_child() {
    let Ok(path) = std::env::var("XMR_CHILD_DB") else {
        return;
    };
    let acct = account();
    let node = node().await;
    let store = open_store(&PathBuf::from(path), &acct);
    let never = AtomicBool::new(false);
    let mut failures = 0;
    loop {
        let done = store.scanned_height().unwrap();
        let target = std::env::var("XMR_TARGET").unwrap().parse::<i64>().unwrap();
        if done >= target {
            return;
        }
        // never past the target, so the victim and the reference stop at the same block
        let step = (target - done).min(50) as usize;
        // as in `scan_to`: a node error leaves the checkpoint intact and the scan is retried (bounded)
        if let Err(error) = sync_cancellable(&store, &acct, &node, step, &never).await {
            failures += 1;
            eprintln!("child node error #{failures}: {error}");
            assert!(failures <= 20, "the node stays unreachable");
            assert!(store.integrity_ok().unwrap());
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
    }
}

#[tokio::test]
#[ignore = "network, needs XMR_TEST_PHRASE"]
async fn killed_process_resumes_without_loss() {
    let acct = account();
    let node = node().await;
    let target = scan_target(tip(&node).await.unwrap());
    let dir = tempfile::tempdir().unwrap();

    let reference = open_store(&dir.path().join("reference.db"), &acct);
    scan_to(&reference, &acct, &node, target, &AtomicBool::new(false)).await;
    let want = snapshot(&reference);

    let victim = dir.path().join("victim.db");
    drop(open_store(&victim, &acct));
    let exe = std::env::current_exe().unwrap();
    let mut last_checkpoint = restore() as i64 - 1;
    let mut killed_mid_scan = 0;
    // `None`: killed after a fixed short time, usually before anything is committed. `Some(extra)`: killed `extra`
    // milliseconds after the child has committed new blocks, so the kill lands inside the scan on any node.
    for (i, after_progress_ms) in [None, Some(0u64), Some(30), Some(150), Some(60)]
        .into_iter()
        .enumerate()
    {
        let mut attempts = 0;
        loop {
            let before = last_checkpoint;
            let watcher = MoneroStore::open(&victim).unwrap();
            let mut child = Command::new(&exe)
                .args([
                    "--ignored",
                    "--exact",
                    "scan_child",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env("XMR_CHILD_DB", &victim)
                .env("XMR_TARGET", target.to_string())
                .stdout(Stdio::null())
                .stderr(std::fs::File::create(dir.path().join("child.err")).unwrap())
                .spawn()
                .unwrap();
            let mut child_failed = false;
            match after_progress_ms {
                None => tokio::time::sleep(Duration::from_millis(300)).await,
                Some(extra) => {
                    let started = std::time::Instant::now();
                    while watcher.scanned_height().map_or(true, |h| h <= before)
                        && before < target as i64
                    {
                        // a child that exits without progress met a node error: start another one (bounded)
                        if let Some(status) = child.try_wait().unwrap() {
                            child_failed = !status.success();
                            break;
                        }
                        assert!(
                            started.elapsed() < Duration::from_secs(600),
                            "the child made no progress for ten minutes (kill #{i}): {}",
                            std::fs::read_to_string(dir.path().join("child.err"))
                                .unwrap_or_default()
                        );
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    tokio::time::sleep(Duration::from_millis(extra)).await;
                }
            }
            drop(watcher);
            // Hard kill: TerminateProcess on Windows, SIGKILL on Android/Linux. No cleanup code can run in the child.
            child.kill().unwrap();
            child.wait().unwrap();
            let store = open_store(&victim, &acct);
            assert!(
                store.integrity_ok().unwrap(),
                "database intact after kill #{i}"
            );
            let checkpoint = store.scanned_height().unwrap();
            assert!(
                checkpoint >= last_checkpoint,
                "checkpoint never moves backwards (kill #{i})"
            );
            snapshot(&store); // asserts no duplicate history so far
            last_checkpoint = last_checkpoint.max(checkpoint);
            if child_failed && checkpoint <= before {
                attempts += 1;
                let error =
                    std::fs::read_to_string(dir.path().join("child.err")).unwrap_or_default();
                println!("kill #{i}: the child failed without progress (attempt {attempts})");
                println!(
                    "kill #{i} child error: {}",
                    error.split_whitespace().collect::<Vec<_>>().join(" ")
                );
                assert!(attempts <= 4, "the node stays unreachable");
                tokio::time::sleep(Duration::from_secs(3)).await;
                continue;
            }
            let retried = std::fs::read_to_string(dir.path().join("child.err"))
                .unwrap_or_default()
                .lines()
                .filter(|l| l.contains("failed") || l.contains("node error"))
                .count();
            println!(
                "kill #{i} ({after_progress_ms:?}): checkpoint {before} -> {checkpoint}, node errors retried {retried}"
            );
            if checkpoint > before && checkpoint < target as i64 {
                killed_mid_scan += 1;
            }
            break;
        }
    }
    assert!(
        killed_mid_scan >= 3,
        "the child must be killed in the middle of a progressing scan ({killed_mid_scan})"
    );
    let victim_store = open_store(&victim, &acct);
    scan_to(&victim_store, &acct, &node, target, &AtomicBool::new(false)).await;
    assert!(victim_store.integrity_ok().unwrap());
    assert_eq!(
        snapshot(&victim_store),
        want,
        "a repeatedly killed scan ends exactly where an uninterrupted scan ends"
    );
}

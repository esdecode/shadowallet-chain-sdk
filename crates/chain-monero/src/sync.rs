//! Node connection (genesis identity verified), block scanning, spend detection and reorg rollback.

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};

use monero_wallet::transaction::Timelock;
use monero_wallet::{
    Scanner,
    address::SubaddressIndex,
    block::Block,
    interface::{ProvidesBlockchain, ProvidesBlockchainMeta, ProvidesScannableBlocks},
    transaction::{Input, Transaction},
};

use crate::{
    MAX_ACCOUNTS, MAX_SUBADDRESS_INDEX, MoneroAccount, MoneroError, MoneroNet, MoneroStore,
    OwnedOutput, SPEND_CONFIRMATIONS, TxRecord,
};

pub type Daemon = monero_daemon_rpc::MoneroDaemon<crate::ProxyTransport>;

/// A connected node that was verified to serve the expected network.
pub struct Node {
    pub net: MoneroNet,
    pub daemon: Daemon,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SyncReport {
    pub from: u64,
    pub to: u64,
    pub tip: u64,
    pub new_outputs: u32,
    pub spent_outputs: u32,
    pub reorg_depth: u32,
    /// The caller asked to stop: the scan ended at a block boundary and `to` is the last block that was committed.
    pub cancelled: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Balance {
    pub total: u64,
    pub unlocked: u64,
    pub locked: u64,
    pub spendable_outputs: u32,
}

/// Attempts to fetch one batch of blocks before the error is reported to the caller.
const FETCH_ATTEMPTS: u32 = 4;
/// Blocks per node request (larger responses are rejected by public nodes) and requests in flight at once.
const BATCH_BLOCKS: u64 = 20;
const FETCH_WINDOW: usize = 4;

async fn fetch_batch(
    node: &Node,
    lo: u64,
    hi: u64,
    cancel: &AtomicBool,
) -> Result<Vec<monero_wallet::interface::ScannableBlock>, MoneroError> {
    // Read-only and idempotent: a flaky node is retried with a growing pause; nothing has been written yet.
    let mut attempt = 0u32;
    loop {
        match node
            .daemon
            .contiguous_scannable_blocks(lo as usize..=hi as usize)
            .await
        {
            Ok(blocks) => return Ok(blocks),
            Err(error) => {
                attempt += 1;
                if attempt >= FETCH_ATTEMPTS || cancel.load(Ordering::Relaxed) {
                    return Err(node_err(error));
                }
                tokio::time::sleep(std::time::Duration::from_millis(
                    500 * u64::from(attempt) * u64::from(attempt),
                ))
                .await;
            }
        }
    }
}

fn node_err(e: impl std::fmt::Debug) -> MoneroError {
    MoneroError::Node(format!("{e:?}"))
}

/// Connect to a node over HTTP(S) and verify that block 0 is this network's genesis block.
/// Third-party nodes learn your IP address and which blocks you request; see docs/shadowallet-privacy-features.md.
pub async fn connect(net: MoneroNet, url: &str, proxy: Option<&str>) -> Result<Node, MoneroError> {
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err(MoneroError::Node("node URL must be http(s)".to_owned()));
    }
    let transport = crate::ProxyTransport::new(url, proxy).map_err(node_err)?;
    let daemon = Daemon::new(transport).await.map_err(node_err)?;
    let genesis = daemon.block_by_number(0).await.map_err(node_err)?;
    if genesis.hash() != net.genesis_hash {
        return Err(MoneroError::Network(format!(
            "the node does not serve {}: block 0 is {}",
            net.name,
            hex::encode(genesis.hash())
        )));
    }
    Ok(Node { net, daemon })
}

/// The node's current tip height.
pub async fn tip(node: &Node) -> Result<u64, MoneroError> {
    Ok(node.daemon.latest_block_number().await.map_err(node_err)? as u64)
}

fn timelock_height(t: Timelock) -> u64 {
    match t {
        Timelock::None => 0,
        Timelock::Block(h) => h as u64,
        // time-based locks are never treated as spendable by this wallet
        Timelock::Time(_) => i64::MAX as u64 / 2,
    }
}

/// Confirm that what we stored for `scanned` is still on the node's chain; roll back if not.
async fn check_reorg(store: &MoneroStore, node: &Node, tip: u64) -> Result<u32, MoneroError> {
    let mut scanned = store.scanned_height()?;
    let mut depth = 0u32;
    // The chain can have become SHORTER than the checkpoint (a reorganisation to a shorter chain): every block above the
    // node's tip is gone, and asking the node for it would only produce an error.
    let tip_i = i64::try_from(tip).unwrap_or(i64::MAX);
    if scanned > tip_i {
        let gone = scanned - tip_i;
        if gone > 150 {
            return Err(MoneroError::Scan(
                "reorganization deeper than 150 blocks: refusing to continue".to_owned(),
            ));
        }
        depth = u32::try_from(gone).unwrap_or(u32::MAX);
        scanned = tip_i;
    }
    while scanned >= 0 {
        let Some(stored) = store.block_hash(scanned as u64)? else {
            break;
        };
        let on_chain: Block = node
            .daemon
            .block_by_number(scanned as usize)
            .await
            .map_err(node_err)?;
        if on_chain.hash() == stored {
            break;
        }
        depth += 1;
        scanned -= 1;
        if depth > 150 {
            return Err(MoneroError::Scan(
                "reorganization deeper than 150 blocks: refusing to continue".to_owned(),
            ));
        }
    }
    if depth > 0 {
        store.rollback_to(scanned.max(0) as u64)?;
    }
    Ok(depth)
}

/// Scan from the checkpoint to the node's tip (at most `max_blocks` blocks per call).
pub async fn sync(
    store: &MoneroStore,
    account: &MoneroAccount,
    node: &Node,
    max_blocks: usize,
) -> Result<SyncReport, MoneroError> {
    sync_cancellable(store, account, node, max_blocks, &AtomicBool::new(false)).await
}

/// Like [`sync`], but cooperative: `cancel` is polled before every batch request and after every committed block. A
/// block is applied in one SQLite transaction together with its checkpoint, so a cancel (or a killed process) can only
/// ever lose the block that was being applied; the next call resumes at `scanned_height + 1`. Nothing is interrupted
/// in the middle of a block and no thread is terminated.
pub async fn sync_cancellable(
    store: &MoneroStore,
    account: &MoneroAccount,
    node: &Node,
    max_blocks: usize,
    cancel: &AtomicBool,
) -> Result<SyncReport, MoneroError> {
    if max_blocks == 0 {
        return Err(MoneroError::Scan("max_blocks must be positive".to_owned()));
    }
    let tip = node.daemon.latest_block_number().await.map_err(node_err)? as u64;
    store.set_meta("tip", &tip.to_string())?;
    let reorg_depth = check_reorg(store, node, tip).await?;
    let start = (store.scanned_height()? + 1).max(0) as u64;
    let mut report = SyncReport {
        from: start,
        to: start.saturating_sub(1),
        tip,
        reorg_depth,
        ..Default::default()
    };
    if start > tip {
        return Ok(report);
    }
    // unspent key images (updated as outputs are found): one lookup per input instead of a table scan
    let mut owned: HashMap<[u8; 32], (u64, u32)> = store
        .outputs()?
        .into_iter()
        .filter(|o| o.spent_in.is_none())
        .map(|o| (o.key_image, (o.amount, o.subaddress.map_or(0, |s| s.0))))
        .collect();
    let mut scanner = Scanner::new(account.view_pair().clone());
    // Watch every issued subaddress of every known account plus a recovery lookahead (accounts beyond the known ones,
    // indexes beyond the issued ones). Never silently stop at the twentieth address once more are issued. The range
    // grows while scanning: funds found at the edge of the lookahead widen it immediately, so later blocks of the same
    // pass are not missed.
    let mut registered: HashMap<u32, u32> = HashMap::new();
    let mut extend = |scanner: &mut Scanner, store: &MoneroStore| -> Result<(), MoneroError> {
        let (look_accounts, look_subs) = store.lookahead()?;
        let accounts = store
            .account_count()?
            .saturating_add(look_accounts)
            .min(MAX_ACCOUNTS);
        for a in 0..accounts {
            let known = a < store.account_count()?;
            let want = if known { store.last_issued_in(a)? } else { 0 }
                .saturating_add(look_subs)
                .min(MAX_SUBADDRESS_INDEX);
            let from = match registered.get(&a) {
                Some(done) if *done >= want => continue,
                Some(done) => done + 1,
                None if a == 0 => 1, // (0,0) is the primary address, handled by the scanner itself
                None => 0,
            };
            for i in from..=want {
                if let Some(index) = SubaddressIndex::new(a, i) {
                    scanner.register_subaddress(index);
                }
            }
            registered.insert(a, want);
        }
        Ok(())
    };
    extend(&mut scanner, store)?;
    let end = tip.min(start + max_blocks as u64 - 1);
    let mut next = start;
    while next <= end {
        if cancel.load(Ordering::Relaxed) {
            report.cancelled = true;
            return Ok(report);
        }
        // Measured on mainnet: fetching costs ~170 ms per block, scanning ~5 ms. Several batches are therefore requested
        // concurrently (read-only, idempotent) and then applied strictly in height order, one SQLite transaction per
        // block, so the checkpoint semantics are unchanged.
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        let mut cursor = next;
        while cursor <= end && ranges.len() < FETCH_WINDOW {
            let hi = end.min(cursor + BATCH_BLOCKS - 1);
            ranges.push((cursor, hi));
            cursor = hi + 1;
        }
        let fetched = futures_util::future::join_all(
            ranges
                .iter()
                .map(|&(lo, hi)| fetch_batch(node, lo, hi, cancel)),
        )
        .await;
        let upper = ranges.last().map_or(end, |r| r.1);
        // Apply the batches that arrived, in order; the first failure stops there (earlier batches stay committed).
        let mut blocks = Vec::new();
        for result in fetched {
            blocks.extend(result?);
        }
        for block in blocks {
            store.apply_block(|| {
                let number = block.block.number() as u64;
                let hash = block.block.hash();
                // 1. spends: any input whose key image belongs to one of our outputs
                let mut spent_value: HashMap<[u8; 32], (u64, BTreeSet<u32>)> = HashMap::new();
                let mut fees: HashMap<[u8; 32], u64> = HashMap::new();
                for (txid, tx) in block
                    .block
                    .transactions
                    .iter()
                    .zip(block.transactions.iter())
                {
                    if let Transaction::V2 {
                        proofs: Some(proofs),
                        ..
                    } = tx
                    {
                        fees.insert(*txid, proofs.base.fee);
                    }
                    for input in &tx.prefix().inputs {
                        if let Input::ToKey { key_image, .. } = input {
                            let ki = key_image.to_bytes();
                            if let Some((amount, from_account)) = owned.remove(&ki)
                                && store.mark_spent(&ki, txid)?
                            {
                                let spend = spent_value.entry(*txid).or_default();
                                spend.0 += amount;
                                spend.1.insert(from_account);
                                report.spent_outputs += 1;
                            }
                        }
                    }
                }
                // 2. receipts
                let found = scanner
                    .scan(block)
                    .map_err(|e| MoneroError::Scan(format!("{e:?}")))?
                    .ignore_additional_timelock();
                let mut received: HashMap<[u8; 32], Vec<OwnReceipt>> = HashMap::new();
                for out in found {
                    let key_image = account.key_image(out.key_offset(), out.key());
                    let amount = out.commitment().amount;
                    if let Some(sub) = out.subaddress() {
                        store.ensure_account_count(sub.account() + 1)?;
                        store.watch_subaddress_in(sub.account(), sub.address())?;
                        extend(&mut scanner, store)?;
                    }
                    let owned_output = OwnedOutput {
                        id: 0,
                        txid: out.transaction(),
                        index_in_tx: out.index_in_transaction(),
                        amount,
                        height: number,
                        key_image,
                        subaddress: out.subaddress().map(|s| (s.account(), s.address())),
                        timelock_height: timelock_height(out.additional_timelock()),
                        blob: out.serialize(),
                        spent_in: None,
                        reserved: false,
                    };
                    if store.add_output(&owned_output)? {
                        report.new_outputs += 1;
                        let (account, subaddress) = owned_output.subaddress.unwrap_or((0, 0));
                        owned.insert(owned_output.key_image, (amount, account));
                        received
                            .entry(owned_output.txid)
                            .or_default()
                            .push(OwnReceipt {
                                account,
                                subaddress,
                                amount,
                            });
                    }
                }
                // On seed-only recovery there is no saved send proposal. What was paid is reconstructed from the
                // owned inputs, the outputs that came back to this wallet and the on-chain fee.
                for (txid, (gross, from_accounts)) in spent_value {
                    let back = received.remove(&txid).unwrap_or_default();
                    let fee = fees.get(&txid).copied().unwrap_or(0);
                    let (direction, amount) = classify_spend(gross, fee, &from_accounts, &back)?;
                    store.upsert_tx(&TxRecord {
                        txid,
                        direction: direction.to_owned(),
                        amount,
                        fee,
                        height: Some(number),
                        status: "confirmed".to_owned(),
                        counterparty: None,
                        created_ms: 0,
                    })?;
                    store.set_tx_status(&txid, "confirmed", Some(number))?;
                }
                for (txid, own) in received {
                    let amount = own.iter().map(|r| r.amount).sum();
                    store.upsert_tx(&TxRecord {
                        txid,
                        direction: "in".to_owned(),
                        amount,
                        fee: 0,
                        height: Some(number),
                        status: "confirmed".to_owned(),
                        counterparty: None,
                        created_ms: 0,
                    })?;
                }
                store.record_block(number, &hash)?;
                store.set_scanned(number)?;
                report.to = number;
                Ok(())
            })?;
            if cancel.load(Ordering::Relaxed) {
                report.cancelled = true;
                return Ok(report);
            }
        }
        next = upper + 1;
    }
    Ok(report)
}

/// An output of one transaction that this wallet owns.
#[derive(Debug, Clone, Copy)]
struct OwnReceipt {
    account: u32,
    subaddress: u32,
    amount: u64,
}

/// What a transaction that spends this wallet's outputs did: `("out", paid)` when value left the wallet, or
/// `("self", moved)` when everything except the fee came back to it (a transfer between its own accounts or
/// addresses). Reporting the latter as a payment of "inputs minus everything received minus fee" showed 0.
///
/// `moved` is what landed on addresses that are not change addresses. This wallet sends change to the primary
/// address (0,0); standard Monero wallets use address 0 of a spending account. When the destination was itself such
/// an address, what reached accounts that did not pay is reported (for a payment from account 1 to the primary
/// address that is everything but the fee: account 1 lost it and account 0 gained it). If even that is nothing (a
/// payment to the spending account's own change address), the chain cannot tell payment from change and 0 means
/// "unknown".
fn classify_spend(
    gross: u64,
    fee: u64,
    from_accounts: &BTreeSet<u32>,
    back: &[OwnReceipt],
) -> Result<(&'static str, u64), MoneroError> {
    let returned: u64 = back.iter().map(|r| r.amount).sum();
    let external = gross
        .checked_sub(returned)
        .and_then(|v| v.checked_sub(fee))
        .ok_or_else(|| MoneroError::Scan("invalid outgoing value accounting".to_owned()))?;
    if external > 0 {
        return Ok(("out", external));
    }
    let is_change_address = |r: &OwnReceipt| {
        r.subaddress == 0 && (r.account == 0 || from_accounts.contains(&r.account))
    };
    let mut moved: u64 = back
        .iter()
        .filter(|r| !is_change_address(r))
        .map(|r| r.amount)
        .sum();
    if moved == 0 {
        moved = back
            .iter()
            .filter(|r| !from_accounts.contains(&r.account))
            .map(|r| r.amount)
            .sum();
    }
    Ok(("self", moved))
}

/// Balances as of the stored tip. Outputs reserved by a prepared send are not counted as unlocked.
pub fn balance(store: &MoneroStore) -> Result<Balance, MoneroError> {
    balance_filtered(store, None)
}

/// Balance of one Monero account (major index); funds received on the primary address belong to account 0.
pub fn account_balance(store: &MoneroStore, account: u32) -> Result<Balance, MoneroError> {
    balance_filtered(store, Some(account))
}

fn balance_filtered(store: &MoneroStore, account: Option<u32>) -> Result<Balance, MoneroError> {
    let tip: u64 = store.meta("tip")?.and_then(|v| v.parse().ok()).unwrap_or(0);
    let mut b = Balance::default();
    for o in store
        .outputs()?
        .into_iter()
        .filter(|o| o.spent_in.is_none())
        .filter(|o| account.is_none_or(|a| o.subaddress.map_or(0, |s| s.0) == a))
    {
        b.total += o.amount;
        let confirmed = tip + 1 >= o.height + SPEND_CONFIRMATIONS as u64;
        let timelock_ok = o.timelock_height <= tip + 1;
        if confirmed && timelock_ok && !o.reserved {
            b.unlocked += o.amount;
            b.spendable_outputs += 1;
        } else {
            b.locked += o.amount;
        }
    }
    Ok(b)
}

/// A daemon drops a transaction from its pool after three days. A signed transaction that the node has neither in its pool
/// nor in a block, whose inputs are still unspent on that node, can only be revived by someone who still holds its bytes;
/// after this long that is no longer a realistic risk and the coins would otherwise stay reserved for ever.
pub const PENDING_EXPIRY_MS: u64 = 4 * 24 * 60 * 60 * 1000;

/// Settle outgoing transactions that stayed `pending` for at least `max_age_ms`. A node error, an unreadable answer or a
/// transaction the node still knows is NEVER proof that a transaction is gone: such rows are left alone (their inputs stay
/// reserved). A row is expired, and exactly its inputs freed, only when the node reports the transaction as unknown AND
/// either every input is unspent on that node, or an input was spent on chain by another transaction (it can never confirm).
/// Returns how many transactions were expired.
pub async fn reconcile_pending(
    store: &MoneroStore,
    node: &Node,
    now_ms: u64,
    max_age_ms: u64,
) -> Result<u32, MoneroError> {
    let mut expired = 0u32;
    for row in store.history(200)? {
        if !matches!(row.direction.as_str(), "out" | "self")
            || row.status != "pending"
            || row.created_ms == 0
            || now_ms.saturating_sub(row.created_ms) < max_age_ms
        {
            continue;
        }
        // 1. the node must say, in so many words, that it does not know the transaction
        if transaction_known(node, &row.txid).await != Some(false) {
            continue;
        }
        // 2. what became of its inputs
        let inputs = store.pending_inputs(&row.txid)?;
        if !inputs.is_empty() {
            let Some(status) = key_image_status(node, &inputs).await else {
                continue;
            };
            // 0 unspent, 1 spent in a block, 2 spent in the pool: only "all unspent" frees the coins
            if status.iter().any(|s| *s != 0) {
                continue;
            }
        }
        // inputs already spent by ANOTHER transaction (the scan cleared the link) or all unspent: it cannot confirm
        store.expire_pending(&row.txid)?;
        expired += 1;
    }
    Ok(expired)
}

/// Whether the node has the transaction (in its pool or in a block): `Some(false)` only when it lists the hash as missed and
/// returns no copy of it; `None` for anything unclear.
async fn transaction_known(node: &Node, txid: &[u8; 32]) -> Option<bool> {
    let request = serde_json::json!({ "txs_hashes": [hex::encode(txid)] });
    let answer = node
        .daemon
        .rpc_call("get_transactions", Some(request.to_string()), 1 << 20)
        .await
        .ok()?;
    let value: serde_json::Value = serde_json::from_str(&answer).ok()?;
    if value.get("status")?.as_str()? != "OK" {
        return None;
    }
    let missed = value
        .get("missed_tx")
        .and_then(serde_json::Value::as_array)
        .map(|a| {
            a.iter()
                .any(|h| h.as_str() == Some(hex::encode(txid).as_str()))
        })
        .unwrap_or(false);
    let copies = value
        .get("txs")
        .and_then(serde_json::Value::as_array)
        .map_or(0, Vec::len);
    match (missed, copies) {
        (true, 0) => Some(false),
        (false, n) if n > 0 => Some(true),
        _ => None,
    }
}

/// `is_key_image_spent` for the given key images; `None` when the node's answer is not a clean, complete one.
async fn key_image_status(node: &Node, key_images: &[[u8; 32]]) -> Option<Vec<u64>> {
    let request =
        serde_json::json!({ "key_images": key_images.iter().map(hex::encode).collect::<Vec<_>>() });
    let answer = node
        .daemon
        .rpc_call(
            "is_key_image_spent",
            Some(request.to_string()),
            key_images.len().saturating_mul(16).max(1024),
        )
        .await
        .ok()?;
    let value: serde_json::Value = serde_json::from_str(&answer).ok()?;
    if value.get("status")?.as_str()? != "OK" {
        return None;
    }
    let statuses: Vec<u64> = value
        .get("spent_status")?
        .as_array()?
        .iter()
        .map(serde_json::Value::as_u64)
        .collect::<Option<_>>()?;
    (statuses.len() == key_images.len()).then_some(statuses)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod classify_tests {
    use super::*;

    const XMR: u64 = 1_000_000_000_000;
    const FEE: u64 = 30_000_000;

    fn own(account: u32, subaddress: u32, amount: u64) -> OwnReceipt {
        OwnReceipt {
            account,
            subaddress,
            amount,
        }
    }

    fn from(accounts: &[u32]) -> BTreeSet<u32> {
        accounts.iter().copied().collect()
    }

    #[test]
    fn a_payment_to_someone_else_excludes_change_and_fee() {
        let back = [own(0, 0, 7 * XMR)];
        assert_eq!(
            classify_spend(10 * XMR, FEE, &from(&[0]), &back).unwrap(),
            ("out", 3 * XMR - FEE)
        );
    }

    #[test]
    fn a_transfer_between_own_accounts_shows_the_amount_moved_not_zero() {
        // 10 XMR input from account 0: 2 XMR to account 1, change to the primary address.
        let back = [own(1, 0, 2 * XMR), own(0, 0, 8 * XMR - FEE)];
        assert_eq!(
            classify_spend(10 * XMR, FEE, &from(&[0]), &back).unwrap(),
            ("self", 2 * XMR)
        );
        let to_subaddress = [own(1, 3, 2 * XMR), own(0, 0, 8 * XMR - FEE)];
        assert_eq!(
            classify_spend(10 * XMR, FEE, &from(&[0]), &to_subaddress).unwrap(),
            ("self", 2 * XMR)
        );
    }

    #[test]
    fn a_transfer_back_to_the_primary_address_reports_what_left_the_other_account() {
        // Account 1 pays the primary address; the change also goes there.
        let back = [own(0, 0, XMR), own(0, 0, XMR - FEE)];
        assert_eq!(
            classify_spend(2 * XMR, FEE, &from(&[1]), &back).unwrap(),
            ("self", 2 * XMR - FEE)
        );
    }

    #[test]
    fn a_payment_to_an_own_subaddress_of_the_same_account() {
        let back = [own(0, 4, XMR), own(0, 0, 9 * XMR - FEE)];
        assert_eq!(
            classify_spend(10 * XMR, FEE, &from(&[0]), &back).unwrap(),
            ("self", XMR)
        );
        // To the primary address itself nothing tells payment and change apart: unknown, never invented.
        let primary = [own(0, 0, XMR), own(0, 0, 9 * XMR - FEE)];
        assert_eq!(
            classify_spend(10 * XMR, FEE, &from(&[0]), &primary).unwrap(),
            ("self", 0)
        );
    }

    #[test]
    fn inconsistent_amounts_are_refused() {
        assert!(classify_spend(XMR, FEE, &from(&[0]), &[own(0, 0, XMR)]).is_err());
    }
}

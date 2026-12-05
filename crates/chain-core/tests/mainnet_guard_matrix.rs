//! Named, per-network proof that `net_guard` rejects every mainnet this SDK talks to, accepts the local/testnet
//! endpoints the existing suite genuinely needs, and that the rejection happens before any transport is given a
//! chance to dial. `network_isolation.rs` is the repo-wide static scan; this file is the explicit matrix a
//! report can point at case by case. This file itself is exempt from that scan (see its skip-list) because, like
//! `network_isolation.rs`, it must name real mainnet addresses to prove they are refused.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../../test-support/net_guard.rs"]
mod net_guard;
#[path = "../../../test-support/mainnet_scan.rs"]
mod mainnet_scan;

use std::any::Any;
use std::panic;

fn payload_message(payload: &(dyn Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "<non-string panic payload>".to_owned()
    }
}

// ---------------------------------------------------------------------------------------------------------------
// 1. Negative matrix: every mainnet this SDK has a client for, named individually (task step 5).
// ---------------------------------------------------------------------------------------------------------------

const MAINNET_ENDPOINTS: &[(&str, &str)] = &[
    ("Bitcoin mainnet (Esplora)", "https://blockstream.info/api"),
    ("Litecoin mainnet (Esplora)", "https://litecoinspace.org/api"),
    ("Dogecoin mainnet (indexer)", "https://sochain.com/api/v3/balance/DOGE/x"),
    ("Dogecoin mainnet (RPC)", "https://public-doge-mainnet.rpcnode.dev"),
    (
        "Bitcoin Cash mainnet (REST)",
        "https://rest.bch.actorforth.org/v2/address/utxo/x",
    ),
    ("Solana mainnet-beta", "https://api.mainnet-beta.solana.com"),
    ("Tron mainnet", "https://api.trongrid.io"),
    ("Monero mainnet", "https://xmr-node.cakewallet.com:18081"),
    ("Nano live network", "https://node.example-nano-live.org:7076"),
    ("Ethereum mainnet (chain 1)", "https://ethereum-rpc.publicnode.com"),
    ("BSC mainnet (chain 56)", "https://bsc-rpc.publicnode.com"),
    ("Polygon mainnet (chain 137)", "https://polygon-bor-rpc.publicnode.com"),
    (
        "Avalanche C-Chain mainnet (chain 43114)",
        "https://avalanche-c-chain-rpc.publicnode.com",
    ),
    (
        "Arbitrum One mainnet (chain 42161)",
        "https://arbitrum-one-rpc.publicnode.com",
    ),
    ("Optimism mainnet (chain 10)", "https://optimism-rpc.publicnode.com"),
    ("Base mainnet (chain 8453)", "https://base-rpc.publicnode.com"),
    (
        "Unknown/unrecognized public endpoint",
        "https://not-a-real-rpc-provider.example.net/rpc",
    ),
];

#[test]
fn every_named_mainnet_or_unrecognized_endpoint_is_rejected() {
    for (label, url) in MAINNET_ENDPOINTS {
        assert!(!net_guard::is_loopback(url), "{label} ({url}) looks loopback");
        assert!(!net_guard::is_testnet(url), "{label} ({url}) looks like a listed testnet");
        let outcome = panic::catch_unwind(|| net_guard::endpoint(url));
        let Err(payload) = outcome else {
            panic!("{label} ({url}) was accepted by net_guard::endpoint");
        };
        let message = payload_message(&*payload);
        assert!(
            message.contains("network isolation"),
            "{label}: unexpected panic message: {message}"
        );
        // `local` (used by regtest-only tests) must refuse it too.
        assert!(
            panic::catch_unwind(|| net_guard::local(url)).is_err(),
            "{label} ({url}) was accepted by net_guard::local"
        );
    }
}

#[test]
fn mainnet_evm_chain_ids_are_rejected_and_local_or_testnet_ids_are_not() {
    for (label, id) in [
        ("Ethereum", 1u64),
        ("BNB Smart Chain", 56),
        ("Polygon", 137),
        ("Avalanche C-Chain", 43_114),
        ("Arbitrum One", 42_161),
        ("Optimism", 10),
        ("Base", 8_453),
    ] {
        let outcome = panic::catch_unwind(|| net_guard::chain_id(id));
        assert!(outcome.is_err(), "{label} chain id {id} was accepted");
    }
    // Anvil (31337) and the public testnets this SDK's tests already use must stay usable.
    for id in [31_337u64, 11_155_111, 97, 80_002, 421_614, 84_532, 43_113, 11_155_420] {
        assert_eq!(net_guard::chain_id(id), id, "a local/testnet chain id was rejected");
    }
}

#[test]
fn an_env_var_override_pointed_at_mainnet_is_rejected_by_value_not_by_name() {
    // A developer's shell can export a real endpoint under an innocuous-looking name; the guard checks the
    // resolved *value* it is handed, never the variable name or where it came from, so an override cannot bypass
    // it. `std::env::var` itself just returns a `String`, so simulating its result is faithful to the real path
    // without this workspace-forbidden-unsafe-code test process mutating its own environment.
    let simulated_env_value =
        std::env::var("SHADOWALLET_TEST_NET_GUARD_PROBE_RPC_URL").unwrap_or_else(|_| {
            "https://ethereum-rpc.publicnode.com".to_owned() // the value a leaked mainnet override would carry
        });
    assert_eq!(simulated_env_value, "https://ethereum-rpc.publicnode.com");
    let outcome = panic::catch_unwind(|| net_guard::endpoint(&simulated_env_value));
    assert!(outcome.is_err(), "a mainnet endpoint read from the environment was accepted");
}

// ---------------------------------------------------------------------------------------------------------------
// 2. "Bypass" cases: a direct client, a direct WebSocket, and a dynamically-built URL (task steps 5 and 7).
// ---------------------------------------------------------------------------------------------------------------

/// A transport stub that panics with a distinct, greppable message if ever asked to dial. Proves the guard's
/// panic interrupts control flow before a transport object is used, not just that two panics look similar.
struct PanicIfDialed;
impl PanicIfDialed {
    fn dial_http(&self, _url: &str) -> ! {
        panic!("TRANSPORT DIALED: an HTTP client attempted a real connection")
    }
    fn dial_ws(&self, _url: &str) -> ! {
        panic!("TRANSPORT DIALED: a WebSocket client attempted a real connection")
    }
}

#[test]
fn a_direct_http_client_aimed_at_an_unapproved_endpoint_never_reaches_the_transport() {
    let transport = PanicIfDialed;
    let url = "https://not-a-real-rpc-provider.example.net/rpc";
    let outcome = panic::catch_unwind(|| {
        let checked = net_guard::endpoint(url); // must panic here, before the next line
        transport.dial_http(&checked);
    });
    let payload = outcome.expect_err("an unapproved HTTP endpoint was accepted");
    let message = payload_message(&*payload);
    assert!(message.contains("network isolation"), "wrong panic reached: {message}");
    assert!(!message.contains("TRANSPORT DIALED"), "the transport was dialed: {message}");
}

#[test]
fn a_direct_websocket_client_aimed_at_an_unapproved_endpoint_never_reaches_the_transport() {
    let transport = PanicIfDialed;
    let url = "wss://not-a-real-rpc-provider.example.net/ws";
    let outcome = panic::catch_unwind(|| {
        let checked = net_guard::endpoint(url);
        transport.dial_ws(&checked);
    });
    let payload = outcome.expect_err("an unapproved WebSocket endpoint was accepted");
    let message = payload_message(&*payload);
    assert!(message.contains("network isolation"), "wrong panic reached: {message}");
    assert!(!message.contains("TRANSPORT DIALED"), "the transport was dialed: {message}");
}

#[test]
fn a_runtime_assembled_mainnet_url_is_rejected_even_though_it_is_not_a_source_literal() {
    // `network_isolation.rs` scans source text for URL literals, so it cannot see a string built at runtime.
    // This runtime check is value-based: it inspects the resolved string regardless of how the test produced it,
    // so assembling the URL piecewise does not get a test past the guard.
    let host_part = ["ethereum", "-rpc.publicnode.com"].concat();
    let url = format!("https://{host_part}");
    assert_eq!(url, "https://ethereum-rpc.publicnode.com");
    assert!(
        panic::catch_unwind(|| net_guard::endpoint(&url)).is_err(),
        "a runtime-assembled mainnet URL was accepted"
    );
}

#[test]
fn an_unguarded_literal_mainnet_url_would_still_be_caught_by_the_repo_wide_scan() {
    // Simulates a test author who skips `net_guard` entirely and types the endpoint straight into a client
    // constructor. `mainnet_scan::urls` is the exact literal-URL extractor that `network_isolation.rs` runs over
    // every test source file in this repository (see `no_test_source_names_a_mainnet_service_or_takes_an_unchecked_endpoint`);
    // this proves that extractor still finds the literal in a representative "bypass" snippet, and that the
    // found address is correctly classified as not loopback and not an approved testnet (so the repo-wide scan
    // would report it).
    let bypass_snippet = r#"let client = JsonRpcClient::new("https://ethereum-rpc.publicnode.com");"#;
    let found = mainnet_scan::urls(bypass_snippet);
    assert_eq!(found, vec!["https://ethereum-rpc.publicnode.com"]);
    for url in &found {
        assert!(!net_guard::is_loopback(url), "{url}");
        assert!(!net_guard::is_testnet(url), "{url}");
    }
}

// ---------------------------------------------------------------------------------------------------------------
// 3. Positive matrix: local/regtest/devnet endpoints the existing suite genuinely needs (task step 6).
// ---------------------------------------------------------------------------------------------------------------

const LOCAL_POSITIVE: &[(&str, &str)] = &[
    ("Bitcoin regtest (RPC)", "http://127.0.0.1:18443/wallet/x"),
    ("Litecoin regtest (RPC)", "http://127.0.0.1:19443"),
    ("Dogecoin regtest (RPC)", "http://127.0.0.1:18332"),
    ("Bitcoin Cash regtest (BCHN RPC)", "http://127.0.0.1:28335"),
    ("EVM local node (Anvil)", "http://127.0.0.1:8545"),
    ("Solana localnet", "http://127.0.0.1:8899"),
    ("Monero regtest/local node", "http://127.0.0.1:18081"),
    ("Nano local/regtest node", "http://127.0.0.1:17076"),
];

#[test]
fn local_regtest_and_devnet_endpoints_already_used_by_the_suite_stay_usable() {
    for (label, url) in LOCAL_POSITIVE {
        assert!(net_guard::is_loopback(url), "{label}");
        assert_eq!(net_guard::endpoint(url), *url, "{label}");
        assert_eq!(net_guard::local(url), *url, "{label}");
    }
}

#[test]
fn every_listed_public_testnet_the_suite_already_depends_on_stays_usable() {
    for url in net_guard::TESTNET {
        assert!(net_guard::is_testnet(url), "{url}");
        assert_eq!(net_guard::endpoint(url), *url, "{url}");
        // never also loopback, never a chain id question: endpoint allowlisting alone decides it
        assert!(!net_guard::is_loopback(url), "{url}");
    }
}

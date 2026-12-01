//! Keeps automated tests away from mainnet: checks the guard itself and every test source of this repository.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../../test-support/net_guard.rs"]
mod net_guard;

use std::path::{Path, PathBuf};

#[test]
fn only_loopback_and_listed_test_networks_pass() {
    for url in [
        "http://127.0.0.1:8545",
        "http://localhost:18443/wallet/x",
        "https://[::1]:19556",
        "127.0.0.1:50001",
        "https://mempool.space/signet/api",
        "https://litecoinspace.org/testnet/api",
        "https://testnet.zec.rocks:443",
    ] {
        assert_eq!(net_guard::endpoint(url), url);
    }
}

#[test]
fn mainnet_and_lookalike_endpoints_fail_closed() {
    for url in [
        "https://mempool.space/api",
        "https://mempool.space/signet/../api",
        "https://mempool.space/signetx/api",
        "https://blockstream.info/api",
        "https://litecoinspace.org/api",
        "https://zec.rocks:443",
        "https://testnet.zec.rocks:4430",
        "https://xmr-node.cakewallet.com:18081",
        "https://api.trongrid.io",
        "https://api.mainnet-beta.solana.com",
        "https://ethereum-rpc.publicnode.com",
        "https://nile.trongrid.io.attacker.example",
        "http://127.0.0.1.attacker.example",
        "http://127.0.0.1@attacker.example",
        "http://attacker.example/?u=http://127.0.0.1",
        "file://127.0.0.1/x",
        "electrum.example.org:50001",
        "",
    ] {
        assert!(!net_guard::is_loopback(url), "{url}");
        assert!(
            std::panic::catch_unwind(|| net_guard::endpoint(url)).is_err(),
            "{url} was accepted"
        );
        assert!(
            std::panic::catch_unwind(|| net_guard::local(url)).is_err(),
            "{url} was accepted as local"
        );
    }
    assert!(
        std::panic::catch_unwind(|| net_guard::local("https://mempool.space/signet/api")).is_err()
    );
}

#[test]
fn the_manual_mainnet_probes_are_closed_in_automated_runs() {
    assert!(std::panic::catch_unwind(|| net_guard::manual_mainnet("https://zec.rocks")).is_err());
}

/// Strings that look like endpoints but are only parsed, compared or refused offline: the code under test never dials
/// them (the Rust ones run inside a container without any network, see the release report). (file, URL prefix)
const OFFLINE: &[(&str, &str)] = &[
    (
        "crates/chain-dogecoin/src/indexer.rs",
        "http://example.com/rpc",
    ),
    ("crates/chain-history/src/http.rs", "http://a.example/api"),
    ("crates/chain-history/src/http.rs", "https://a.example/api"),
    (
        "crates/chain-monero/src/transport.rs",
        "http://x.onion:18089",
    ),
    ("crates/chain-monero/src/transport.rs", "http://x:1"),
    (
        "crates/chain-zcash/src/wallet.rs",
        "http://127.0.0.1.evil.example",
    ),
    (
        "crates/chain-zcash/src/wallet.rs",
        "http://127.0.0.1@evil.example",
    ),
    (
        "crates/chain-zcash/src/wallet.rs",
        "http://evil.example/127.0.0.1",
    ),
    (
        "crates/chain-zcash/src/wallet.rs",
        "http://localhost.evil.example:80",
    ),
    ("crates/chain-zcash/src/wallet.rs", "http://zec.rocks:443"),
    ("crates/chain-zcash/src/wallet.rs", "https://zec.rocks:443"),
];

/// Mainnet probes that stay in the tree but are closed by `net_guard::manual_mainnet`.
const MANUAL: &[&str] = &[
    "crates/chain-bitcoin/tests/esplora_https.rs",
    "crates/chain-evm/tests/public_readonly.rs",
    "crates/chain-monero/tests/mainnet_readonly_live.rs",
    "crates/chain-monero/tests/sync_profile_live.rs",
    "crates/chain-zcash/tests/consensus_live.rs",
    "crates/chain-zano/src/lib.rs",
];

fn files(dir: &Path, extension: &str, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        if path.is_dir() {
            if name != "target" && name != "vendor" {
                files(&path, extension, out);
            }
        } else if path.extension().is_some_and(|e| e == extension) {
            out.push(path);
        }
    }
}

/// The part of a source file that is test code: all of a test file, or what follows the first `#[cfg(test)]`.
fn test_code<'a>(relative: &str, text: &'a str) -> &'a str {
    let whole = relative.split('/').any(|part| {
        matches!(part, "tests" | "test" | "integration_test")
            || part.ends_with("tests.rs")
            || part.ends_with("_test.dart")
    });
    if whole {
        text
    } else {
        text.find("#[cfg(test)]").map_or("", |at| &text[at..])
    }
}

fn urls(line: &str) -> Vec<&str> {
    let mut found = Vec::new();
    for scheme in [
        "http://",
        "https://",
        "ws://",
        "wss://",
        "ssl://",
        "tcp://",
        "electrum://",
    ] {
        for (at, _) in line.match_indices(scheme) {
            let rest = &line[at..];
            let end = rest
                .find(['"', '\'', ' ', '`', ')', ',', ';', '<', '>'])
                .unwrap_or(rest.len());
            // a bare scheme or a template (`http://{host}`) names no service
            if end > scheme.len() && !rest[scheme.len()..end].starts_with(['{', '$']) {
                found.push(&rest[..end]);
            }
        }
    }
    found
}

#[test]
fn no_test_source_names_a_mainnet_service_or_takes_an_unchecked_endpoint() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("workspace root");
    let mut sources = Vec::new();
    files(&root.join("crates"), "rs", &mut sources);
    assert!(sources.len() > 60, "the scan found too few files");
    let mut problems = Vec::new();
    for path in sources {
        let relative = path
            .strip_prefix(root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        // the guard and this test list the addresses they refuse
        if relative.ends_with("test-support/net_guard.rs")
            || relative.ends_with("tests/network_isolation.rs")
        {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let code = test_code(&relative, &text);
        let manual = MANUAL.contains(&relative.as_str());
        if manual {
            assert!(code.contains("net_guard::manual_mainnet("), "{relative}");
        }
        for line in code.lines().filter(|l| !l.trim_start().starts_with("//")) {
            for url in urls(line) {
                let allowed = net_guard::is_loopback(url)
                    // the Android emulator's alias for the host's loopback
                    || url.starts_with("http://10.0.2.2:")
                    || net_guard::is_testnet(url)
                    || manual
                    || OFFLINE
                        .iter()
                        .any(|(file, prefix)| relative == *file && url.starts_with(prefix));
                if !allowed {
                    problems.push(format!("{relative}: {url}"));
                }
            }
        }
        if relative.ends_with(".rs") && !manual {
            let reads_endpoint = code.split("env").skip(1).any(|after| {
                let argument = after.split(')').next().unwrap_or_default();
                argument.split('"').nth(1).is_some_and(|name| {
                    ["_URL", "_RPC", "_NODE", "_ELECTRUM", "_ESPLORA"]
                        .iter()
                        .any(|suffix| name.ends_with(suffix) || name.contains("_URL_"))
                        || name == "NANO_RPC"
                })
            });
            if reads_endpoint && !code.contains("net_guard::") {
                problems.push(format!(
                    "{relative}: reads an endpoint from the environment without net_guard"
                ));
            }
        }
    }
    problems.sort();
    problems.dedup();
    assert!(
        problems.is_empty(),
        "network isolation violations:\n{}",
        problems.join("\n")
    );
}

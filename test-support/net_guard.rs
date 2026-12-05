//! Fail-closed network guard for tests. Every endpoint a test hands to networking code goes through this file.
//!
//! Allowed: loopback, and the public TEST networks listed below. Everything else, in particular every mainnet service,
//! panics before a connection can be opened. An endpoint taken from the environment is checked exactly like a literal.
//!
//! The few probes that exist to look at mainnet read-only are refused too, unless the test binary was deliberately built
//! with `RUSTFLAGS="--cfg shadowallet_manual_mainnet_probe"`. No script and no workflow in this repository sets it.
#![allow(dead_code, unexpected_cfgs, clippy::panic)]

/// Public test-network services. An entry matches itself and paths below it, never a sibling host or path.
pub const TESTNET: &[&str] = &[
    "https://blockstream.info/signet",
    "https://blockstream.info/testnet",
    "https://mempool.space/signet",
    "https://mempool.space/testnet4",
    "https://litecoinspace.org/testnet",
    "https://testnet.zec.rocks:443",
    "http://node.sethforprivacy.com:38089",
    "http://stagenet.xmr-tw.org:38081",
    "http://node2.monerodevs.org:38089",
    "http://node3.monerodevs.org:38089",
    "https://nile.trongrid.io",
    "https://api.nileex.io",
    "https://ethereum-sepolia-rpc.publicnode.com",
    "https://sepolia.gateway.tenderly.co",
    "https://sepolia.base.org",
    "https://api.devnet.solana.com",
    "https://solana-devnet.api.onfinality.io/public",
    "https://solana-devnet.gateway.tatum.io",
    "https://dogecoin-testnet.gateway.tatum.io",
    "https://sochain.com/api/v3/balance/DOGETEST",
    "https://sochain.com/api/v3/transaction/DOGETEST",
];

const SCHEMES: &[&str] = &["http", "https", "ws", "wss", "tcp", "ssl", "electrum"];

/// Host of `scheme://host[:port][/...]` or of a bare `host:port`. `None` for anything unusual (credentials, no host).
fn host(url: &str) -> Option<&str> {
    let rest = match url.split_once("://") {
        Some((scheme, rest)) if SCHEMES.contains(&scheme) => rest,
        Some(_) => return None,
        None => url,
    };
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains(['@', '\\', ' ']) {
        return None;
    }
    if let Some(v6) = authority.strip_prefix('[') {
        return v6.split_once(']').map(|(h, _)| h);
    }
    Some(authority.rsplit_once(':').map_or(authority, |(h, _)| h))
}

pub fn is_loopback(url: &str) -> bool {
    matches!(host(url), Some("127.0.0.1" | "localhost" | "::1"))
}

pub fn is_testnet(url: &str) -> bool {
    !url.contains("..")
        && TESTNET.iter().any(|entry| {
            url.strip_prefix(entry)
                .is_some_and(|tail| tail.is_empty() || tail.starts_with('/'))
        })
}

/// A node or service of an isolated local chain.
pub fn local(url: impl AsRef<str>) -> String {
    let url = url.as_ref();
    assert!(
        is_loopback(url),
        "network isolation: this test may only use a loopback endpoint, not {url}"
    );
    url.to_owned()
}

/// A loopback endpoint or a listed public test network.
pub fn endpoint(url: impl AsRef<str>) -> String {
    let url = url.as_ref();
    assert!(
        is_loopback(url) || is_testnet(url),
        "network isolation: refusing {url}; tests may reach only loopback or a listed test network"
    );
    url.to_owned()
}

/// A mainnet service. Refused in every automated run.
pub fn manual_mainnet(url: impl AsRef<str>) -> String {
    let url = url.as_ref();
    if !cfg!(shadowallet_manual_mainnet_probe) {
        panic!(
            "network isolation: {url} is a mainnet service; automated tests must not contact it"
        );
    }
    url.to_owned()
}

/// EVM chain IDs of a real mainnet, as published by each chain's own explorer/docs. This is a SECONDARY check:
/// the endpoint allowlist above (`endpoint`/`is_testnet`/`is_loopback`) is what a test must pass; a chain ID is
/// easy to spoof (anyone can claim to be chain 1) and is never sufficient on its own. Use `chain_id` alongside
/// `endpoint`/`local`, never instead of them, when a test also carries a chain ID (e.g. an EVM provider).
pub const MAINNET_EVM_CHAIN_IDS: &[u64] = &[
    1,      // Ethereum
    56,     // BNB Smart Chain
    137,    // Polygon
    43_114, // Avalanche C-Chain
    42_161, // Arbitrum One
    10,     // Optimism
    8_453,  // Base
];

/// Refuses a known-mainnet EVM chain ID. Returns the id unchanged otherwise, so call sites can inline it.
pub fn chain_id(id: u64) -> u64 {
    assert!(
        !MAINNET_EVM_CHAIN_IDS.contains(&id),
        "network isolation: chain id {id} is a known EVM mainnet; automated tests must not use it"
    );
    id
}

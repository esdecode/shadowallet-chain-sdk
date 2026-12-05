# Pre-test environment validation (network isolation): fails fast, before any test runs, if this process's own
# environment already carries an endpoint-shaped variable (…_URL, …_RPC, …_NODE, …_ESPLORA, …_ENDPOINT) that
# looks like a real mainnet service. A CI runner never has one of these; a developer's shell sometimes does
# (e.g. a real node URL exported for manual testing), and without this check that value would silently leak
# into `cargo test` instead of being refused. This is a coarse, independent sanity net on top of
# `net_guard`/`network_isolation.rs` (the actual, authoritative allowlist), not a replacement for it: it only
# looks at variable *names* and a handful of known mainnet host substrings, and never prints a value.
$ErrorActionPreference = "Stop"

$endpointShaped = Get-ChildItem Env: | Where-Object {
    $_.Name -match '_(URL|RPC|NODE|ESPLORA|ENDPOINT)$' -and $_.Value -match '^[a-zA-Z]+://'
}

$mainnetHints = @(
    'blockstream\.info/api',
    'litecoinspace\.org/api',
    'publicnode\.com',
    'mainnet-beta\.solana\.com',
    'trongrid\.io$',
    'cakewallet\.com',
    'zec\.rocks',
    'rpcnode\.dev'
) -join '|'
$isLoopbackOrKnownTest = '^[a-zA-Z]+://(127\.0\.0\.1|\[?::1\]?|localhost|10\.0\.2\.2)|testnet|signet|devnet|sepolia|nile|stagenet|regtest|simnet|DOGETEST'

$bad = $endpointShaped | Where-Object {
    ($_.Value -match $mainnetHints) -or ($_.Value -notmatch $isLoopbackOrKnownTest)
}

if ($bad) {
    foreach ($v in $bad) {
        Write-Host "NETWORK ISOLATION: $($v.Name) looks like a mainnet endpoint; refusing to run tests with it set" -ForegroundColor Red
    }
    Write-Host "Unset the variable(s) above (or point them at a local/regtest/approved-testnet endpoint) before running tests." -ForegroundColor Yellow
    exit 1
}

Write-Host "NETWORK ISOLATION OK: $($endpointShaped.Count) endpoint-shaped environment variable(s) checked, none look like mainnet" -ForegroundColor Green
exit 0

# Enforces the conditions of the temporary exception for RUSTSEC-2026-0620 (curve25519-dalek 4.1.3, AVX-512 backend).
# cargo-audit and cargo-deny can only ignore an advisory by id; this script makes that ignore narrow and temporary.
# It FAILS when the review date has passed, when the resolved version differs from the reviewed one, when the compiler
# is not a stable release, or when any compiler setting could switch the affected backend on.
# See the wallet repository's docs/security/RUSTSEC-2026-0620.md.
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$advisory = "RUSTSEC-2026-0620"
$reviewDeadline = [DateTime]::new(2027, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)
$reviewedVersion = "4.1.3"
$problems = @()

if ([DateTime]::UtcNow -ge $reviewDeadline) {
    $problems += "the exception expired on 2027-01-01: upgrade curve25519-dalek or have the exception reviewed again"
}

$lock = Get-Content (Join-Path $root "Cargo.lock") -Raw
$versions = [regex]::Matches($lock, '(?m)^name = "curve25519-dalek"\r?\nversion = "([^"]+)"') |
    ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique
if (($versions -join ",") -ne $reviewedVersion) {
    $problems += "reviewed curve25519-dalek $reviewedVersion only; Cargo.lock resolves '$($versions -join ",")'"
}

# The ignore lists may name this advisory and nothing else.
foreach ($file in @("deny.toml", ".cargo\audit.toml")) {
    $text = (Get-Content (Join-Path $root $file) | Where-Object { $_ -notmatch '^\s*#' }) -join "`n"
    $ids = [regex]::Matches($text, 'RUSTSEC-\d{4}-\d{4}') | ForEach-Object { $_.Value } | Sort-Object -Unique
    if (($ids -join ",") -ne $advisory) { $problems += "$file must ignore exactly $advisory, found '$($ids -join ",")'" }
}

Push-Location $root
try { $compiler = (& rustc -vV) -join "`n" } finally { Pop-Location }
if ($compiler -notmatch '(?m)^release: \d+\.\d+\.\d+$') {
    $problems += "the compiler is not a stable release (rustc -vV: $($compiler -replace "`n", '; '))"
}
if ($env:RUSTC_BOOTSTRAP) { $problems += "RUSTC_BOOTSTRAP is set" }
if ($env:RUSTC -or $env:RUSTC_WRAPPER -or $env:RUSTC_WORKSPACE_WRAPPER) { $problems += "a replacement or wrapper compiler is configured" }

$unsafe = 'curve25519_dalek_backend|target-cpu|avx512|RUSTC_BOOTSTRAP'
foreach ($item in Get-ChildItem Env: | Where-Object { $_.Name -match 'RUSTFLAGS$|^CARGO_TARGET_.*_RUSTFLAGS$|^CARGO_CFG_CURVE25519' }) {
    if ($item.Value -match $unsafe) { $problems += "environment variable $($item.Name) can select the affected backend" }
}
$cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $HOME ".cargo" }
$configs = @("$root\.cargo\config.toml", "$root\.cargo\config", "$cargoHome\config.toml", "$cargoHome\config")
foreach ($config in $configs | Where-Object { Test-Path -LiteralPath $_ }) {
    if ((Get-Content -LiteralPath $config -Raw) -match $unsafe) { $problems += "$config can select the affected backend" }
}
foreach ($script in Get-ChildItem $PSScriptRoot -Filter "build-*.ps1") {
    if ((Get-Content $script.FullName -Raw) -match $unsafe) { $problems += "$($script.Name) mentions a setting of the affected backend" }
}

if ($problems) {
    $problems | ForEach-Object { Write-Host "SECURITY EXCEPTION $advisory REFUSED: $_" }
    exit 1
}
Write-Host "OK: $advisory exception conditions hold (curve25519-dalek $reviewedVersion, stable compiler, no AVX-512 setting; review by 2027-01-01)"
exit 0

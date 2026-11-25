<#
.SYNOPSIS
    Generates a private CA and a TLS server certificate for the Networking library.

.DESCRIPTION
    Creates:
      - ca.crt     (PUBLIC  - ship with clients in <exeDir>/config/ca.crt)
      - server.crt (PUBLIC  - place on server in <exeDir>/config/server.crt)
      - ca.key     (SECRET  - keep offline/private; only needed to renew server.crt)
      - server.key (SECRET  - place manually on server in <exeDir>/config/server.key; NEVER commit or ship with clients)

.EXAMPLE
    .\generate_certificates.ps1 -OutDir .\certs
.EXAMPLE
    .\generate_certificates.ps1 -OutDir .\certs -RenewServerOnly
#>
param(
    [string]$OutDir = ".",
    [string]$OpenSSL = "",
    [string]$CaCommonName = "Games CA",
    [string]$ServerCommonName = "Games Server",
    [int]$CaDays = 3650,
    [int]$ServerDays = 825,
    [switch]$RenewServerOnly
)

$ErrorActionPreference = "Stop"

function Resolve-OpenSSL([string]$ExplicitPath) {
    if ($ExplicitPath) {
        if (-not (Test-Path $ExplicitPath)) {
            throw "OpenSSL not found at: $ExplicitPath"
        }
        return $ExplicitPath
    }

    $cmd = Get-Command openssl -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }

    $candidates = @()
    if ($env:OPENSSL_ROOT_DIR) {
        $candidates += (Join-Path $env:OPENSSL_ROOT_DIR "bin\openssl.exe")
    }
    $candidates += "C:\Program Files\OpenSSL-Win64\bin\openssl.exe"

    foreach ($path in $candidates) {
        if (Test-Path $path) { return $path }
    }

    throw "Could not find openssl.exe. Pass -OpenSSL <path> or set OPENSSL_ROOT_DIR."
}

$opensslExe = Resolve-OpenSSL $OpenSSL
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$outPath = (Resolve-Path $OutDir).Path

$caKey = Join-Path $outPath "ca.key"
$caCrt = Join-Path $outPath "ca.crt"
$srvKey = Join-Path $outPath "server.key"
$srvCsr = Join-Path $outPath "server.csr"
$srvCrt = Join-Path $outPath "server.crt"
$caSrl = Join-Path $outPath "ca.srl"

if (-not $RenewServerOnly) {
    Write-Host "1/3 Generating private CA ($CaCommonName, $CaDays days)..."
    & $opensslExe req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc `
        -keyout $caKey -out $caCrt -days $CaDays `
        -subj "/CN=$CaCommonName" `
        -addext "basicConstraints=critical,CA:TRUE" `
        -addext "keyUsage=critical,keyCertSign,cRLSign"
    if ($LASTEXITCODE -ne 0) { throw "Failed to generate CA certificate." }
}
else {
    if (-not (Test-Path $caCrt) -or -not (Test-Path $caKey)) {
        throw "-RenewServerOnly requires existing ca.crt and ca.key in $outPath"
    }
    Write-Host "1/3 Reusing existing CA in $outPath..."
}

Write-Host "2/3 Generating server key and signing request ($ServerCommonName)..."
& $opensslExe req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc `
    -keyout $srvKey -out $srvCsr `
    -subj "/CN=$ServerCommonName" `
    -addext "subjectAltName=DNS:localhost" `
    -addext "extendedKeyUsage=serverAuth" `
    -addext "keyUsage=critical,digitalSignature"
if ($LASTEXITCODE -ne 0) { throw "Failed to generate server key / CSR." }

Write-Host "3/3 Signing server certificate with CA ($ServerDays days)..."
& $opensslExe x509 -req -in $srvCsr -CA $caCrt -CAkey $caKey -CAcreateserial `
    -days $ServerDays -copy_extensions copyall -out $srvCrt
if ($LASTEXITCODE -ne 0) { throw "Failed to sign server certificate." }

# Remove temporary signing artifacts
Remove-Item -Force -ErrorAction SilentlyContinue $srvCsr, $caSrl

Write-Host ""
Write-Host "Done. Generated in: $outPath"
Write-Host "  PUBLIC (safe to ship / commit):"
Write-Host "    $caCrt  -> client config/ca.crt"
Write-Host "    $srvCrt -> server config/server.crt"
Write-Host "  SECRET (NEVER commit or ship with clients):"
Write-Host "    $srvKey -> server config/server.key (place manually on server)"
Write-Host "    $caKey  -> keep offline/private (only needed to issue new server certs)"

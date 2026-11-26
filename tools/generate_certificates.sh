#!/usr/bin/env bash
# Generates a private CA and a TLS server certificate for the Networking library.
#
# Creates:
#   - ca.crt     (PUBLIC  - ship with clients in <exeDir>/config/ca.crt)
#   - server.crt (PUBLIC  - place on server in <exeDir>/config/server.crt)
#   - ca.key     (SECRET  - keep offline/private; only needed to renew server.crt)
#   - server.key (SECRET  - place manually on server in <exeDir>/config/server.key; NEVER commit or ship with clients)
#
# Examples:
#   ./generate_certificates.sh --out-dir ./certs
#   ./generate_certificates.sh --out-dir ./certs --renew-server-only

set -euo pipefail

OUT_DIR="."
OPENSSL_BIN="${OPENSSL_BIN:-openssl}"
CA_CN="Games CA"
SERVER_CN="Games Server"
CA_DAYS=3650
SERVER_DAYS=825
RENEW_SERVER_ONLY=0

usage() {
    cat <<EOF
Usage: $(basename "$0") [options]
  --out-dir <dir>       Output directory (default: .)
  --openssl <path>      Path to openssl binary (default: openssl)
  --ca-cn <name>        CA Common Name (default: "Games CA")
  --server-cn <name>    Server Common Name (default: "Games Server")
  --ca-days <days>      CA validity in days (default: 3650)
  --server-days <days>  Server cert validity in days (default: 825)
  --renew-server-only   Reuse existing ca.crt and ca.key to issue a new server cert
  -h, --help            Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --out-dir)           OUT_DIR="$2"; shift 2 ;;
        --openssl)           OPENSSL_BIN="$2"; shift 2 ;;
        --ca-cn)             CA_CN="$2"; shift 2 ;;
        --server-cn)         SERVER_CN="$2"; shift 2 ;;
        --ca-days)           CA_DAYS="$2"; shift 2 ;;
        --server-days)       SERVER_DAYS="$2"; shift 2 ;;
        --renew-server-only) RENEW_SERVER_ONLY=1; shift ;;
        -h|--help)           usage; exit 0 ;;
        *)                   echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
    esac
done

if ! command -v "$OPENSSL_BIN" >/dev/null 2>&1; then
    echo "Error: openssl binary not found: $OPENSSL_BIN" >&2
    exit 1
fi

mkdir -p "$OUT_DIR"
OUT_PATH="$(cd "$OUT_DIR" && pwd)"

CA_KEY="$OUT_PATH/ca.key"
CA_CRT="$OUT_PATH/ca.crt"
SRV_KEY="$OUT_PATH/server.key"
SRV_CSR="$OUT_PATH/server.csr"
SRV_CRT="$OUT_PATH/server.crt"
CA_SRL="$OUT_PATH/ca.srl"

if [[ "$RENEW_SERVER_ONLY" -eq 0 ]]; then
    echo "1/3 Generating private CA ($CA_CN, $CA_DAYS days)..."
    "$OPENSSL_BIN" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc \
        -keyout "$CA_KEY" -out "$CA_CRT" -days "$CA_DAYS" \
        -subj "/CN=$CA_CN" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign"
    chmod 600 "$CA_KEY"
else
    if [[ ! -f "$CA_CRT" || ! -f "$CA_KEY" ]]; then
        echo "Error: --renew-server-only requires existing ca.crt and ca.key in $OUT_PATH" >&2
        exit 1
    fi
    echo "1/3 Reusing existing CA in $OUT_PATH..."
fi

echo "2/3 Generating server key and signing request ($SERVER_CN)..."
"$OPENSSL_BIN" req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc \
    -keyout "$SRV_KEY" -out "$SRV_CSR" \
    -subj "/CN=$SERVER_CN" \
    -addext "subjectAltName=DNS:localhost" \
    -addext "extendedKeyUsage=serverAuth" \
    -addext "keyUsage=critical,digitalSignature"
chmod 600 "$SRV_KEY"

echo "3/3 Signing server certificate with CA ($SERVER_DAYS days)..."
"$OPENSSL_BIN" x509 -req -in "$SRV_CSR" -CA "$CA_CRT" -CAkey "$CA_KEY" -CAcreateserial \
    -days "$SERVER_DAYS" -copy_extensions copyall -out "$SRV_CRT"

rm -f "$SRV_CSR" "$CA_SRL"

echo ""
echo "Done. Generated in: $OUT_PATH"
echo "  PUBLIC (safe to ship / commit):"
echo "    $CA_CRT  -> client config/ca.crt"
echo "    $SRV_CRT -> server config/server.crt"
echo "  SECRET (NEVER commit or ship with clients):"
echo "    $SRV_KEY -> server config/server.key (place manually on server)"
echo "    $CA_KEY  -> keep offline/private (only needed to issue new server certs)"

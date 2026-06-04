#!/usr/bin/env bash
# =============================================================================
# gen_certs.sh — Generate a local CA + server cert for testing CryptoComm-Auditor
# Creates:
#   certs/ca.key, certs/ca.crt     — self-signed CA
#   certs/server.key, certs/server.crt — server cert signed by local CA
# =============================================================================

set -euo pipefail

CERT_DIR="${1:-certs}"
mkdir -p "$CERT_DIR"

echo "  [1/4] Generating CA private key..."
openssl genrsa -out "$CERT_DIR/ca.key" 4096 2>/dev/null

echo "  [2/4] Generating self-signed CA certificate..."
openssl req -new -x509 -days 3650 -key "$CERT_DIR/ca.key" \
    -out "$CERT_DIR/ca.crt" \
    -subj "/C=IN/ST=Karnataka/L=Bengaluru/O=CryptoComm-Test-CA/CN=CryptoComm-Root-CA" \
    2>/dev/null

echo "  [3/4] Generating server private key and CSR..."
openssl genrsa -out "$CERT_DIR/server.key" 2048 2>/dev/null

openssl req -new -key "$CERT_DIR/server.key" \
    -out "$CERT_DIR/server.csr" \
    -subj "/C=IN/ST=Karnataka/L=Bengaluru/O=CryptoComm-Test/CN=localhost" \
    2>/dev/null

# SAN extension for localhost + 127.0.0.1
cat > "$CERT_DIR/san.ext" <<EOF
[v3_req]
subjectAltName = @alt_names
[alt_names]
DNS.1 = localhost
DNS.2 = *.localhost
IP.1  = 127.0.0.1
EOF

echo "  [4/4] Signing server cert with local CA..."
openssl x509 -req -days 365 \
    -in "$CERT_DIR/server.csr" \
    -CA "$CERT_DIR/ca.crt" \
    -CAkey "$CERT_DIR/ca.key" \
    -CAcreateserial \
    -extfile "$CERT_DIR/san.ext" \
    -extensions v3_req \
    -out "$CERT_DIR/server.crt" \
    2>/dev/null

rm -f "$CERT_DIR/server.csr" "$CERT_DIR/san.ext"

echo ""
echo "  Certificates generated:"
echo "    $CERT_DIR/ca.crt      — root CA certificate"
echo "    $CERT_DIR/ca.key      — root CA private key (keep secret)"
echo "    $CERT_DIR/server.crt  — server certificate (valid 365 days)"
echo "    $CERT_DIR/server.key  — server private key"
echo ""
echo "  Cert info:"
openssl x509 -in "$CERT_DIR/server.crt" -noout -subject -issuer -dates 2>/dev/null | sed 's/^/    /'
echo ""
echo "  To test with auditor:"
echo "    ./auditor mock-server -cert $CERT_DIR/server.crt -key $CERT_DIR/server.key &"
echo "    ./auditor tls-audit -host localhost -port 8443 -insecure"

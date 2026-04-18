#!/usr/bin/env bash
# =============================================================================
# TISP — TLS Certificate Generator
# Generates a local CA and a wildcard certificate for *.tisp.local
#
# Output files:
#   security/tls/certs/ca.key       — CA private key
#   security/tls/certs/ca.crt       — CA certificate (add to browser trust store)
#   security/tls/certs/tisp.key     — Server private key
#   security/tls/certs/tisp.crt     — Server certificate (wildcard *.tisp.local)
#
# Usage: bash security/tls/generate_certs.sh
# =============================================================================

set -euo pipefail

# --- Colors ---
GREEN='\033[0;32m'; BLUE='\033[0;34m'; YELLOW='\033[1;33m'; NC='\033[0m'; BOLD='\033[1m'

info()    { echo -e "${BLUE}[CERTS]${NC} $*"; }
success() { echo -e "${GREEN}[OK]${NC}   $*"; }
warn()    { echo -e "${YELLOW}[WARN]${NC} $*"; }

# --- Certificate output directory ---
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CERT_DIR="$SCRIPT_DIR/certs"
mkdir -p "$CERT_DIR"

info "Generating TLS certificates for TISP platform..."
info "Output directory: $CERT_DIR"

# --- Validity ---
CA_DAYS=3650      # 10 years for CA
CERT_DAYS=825     # ~2.25 years for server cert (browser max)

# =============================================================================
# Step 1: Generate Certificate Authority (CA)
# =============================================================================
info "Step 1/4 — Generating CA private key (4096-bit RSA)..."
openssl genrsa -out "$CERT_DIR/ca.key" 4096 2>/dev/null
success "CA private key generated."

info "Step 2/4 — Generating CA self-signed certificate..."
openssl req -new -x509 \
    -days "$CA_DAYS" \
    -key "$CERT_DIR/ca.key" \
    -out "$CERT_DIR/ca.crt" \
    -subj "/C=US/ST=Security/L=TISP/O=TISP Internal CA/OU=Security/CN=TISP Root CA" \
    2>/dev/null
success "CA certificate generated (valid for $CA_DAYS days)."

# =============================================================================
# Step 2: Generate Server Key
# =============================================================================
info "Step 3/4 — Generating server private key (2048-bit RSA)..."
openssl genrsa -out "$CERT_DIR/tisp.key" 2048 2>/dev/null
success "Server private key generated."

# =============================================================================
# Step 3: Generate CSR and sign with CA
# =============================================================================
info "Step 4/4 — Generating and signing wildcard certificate for *.tisp.local..."

# Subject Alternative Names extension config
cat > "$CERT_DIR/tisp.ext" << 'EOF'
[req]
default_bits       = 2048
prompt             = no
default_md         = sha256
distinguished_name = dn
req_extensions     = req_ext

[dn]
C  = US
ST = Security
L  = TISP
O  = TISP Platform
OU = Security
CN = *.tisp.local

[req_ext]
subjectAltName = @alt_names

[v3_ca]
subjectAltName = @alt_names
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth

[alt_names]
DNS.1 = *.tisp.local
DNS.2 = tisp.local
DNS.3 = localhost
DNS.4 = misp.tisp.local
DNS.5 = opencti.tisp.local
DNS.6 = thehive.tisp.local
DNS.7 = kibana.tisp.local
DNS.8 = cortex.tisp.local
IP.1  = 127.0.0.1
IP.2  = 0.0.0.0
EOF

# Generate CSR
openssl req -new \
    -key    "$CERT_DIR/tisp.key" \
    -out    "$CERT_DIR/tisp.csr" \
    -config "$CERT_DIR/tisp.ext" \
    2>/dev/null

# Sign with CA
openssl x509 -req \
    -days    "$CERT_DAYS" \
    -in      "$CERT_DIR/tisp.csr" \
    -CA      "$CERT_DIR/ca.crt" \
    -CAkey   "$CERT_DIR/ca.key" \
    -CAcreateserial \
    -out     "$CERT_DIR/tisp.crt" \
    -extensions v3_ca \
    -extfile "$CERT_DIR/tisp.ext" \
    2>/dev/null

success "Wildcard certificate generated and signed (valid for $CERT_DAYS days)."

# =============================================================================
# Step 4: Verify
# =============================================================================
SUBJECT=$(openssl x509 -noout -subject -in "$CERT_DIR/tisp.crt" 2>/dev/null)
EXPIRY=$(openssl x509  -noout -enddate -in "$CERT_DIR/tisp.crt" 2>/dev/null)
SANS=$(openssl x509    -noout -text    -in "$CERT_DIR/tisp.crt" 2>/dev/null | grep -A1 "Subject Alternative" | tail -1 | tr -d ' ')

echo ""
echo -e "${BOLD}Certificate Details:${NC}"
echo "  Subject : $SUBJECT"
echo "  Expiry  : $EXPIRY"
echo "  SANs    : $SANS"
echo ""

# =============================================================================
# Done
# =============================================================================
echo -e "${GREEN}${BOLD}=== Certificates Generated ===${NC}"
echo ""
echo "  Files created:"
echo "    $CERT_DIR/ca.key      — CA private key (keep secret)"
echo "    $CERT_DIR/ca.crt      — CA certificate"
echo "    $CERT_DIR/tisp.key    — Server private key (keep secret)"
echo "    $CERT_DIR/tisp.crt    — Wildcard server certificate"
echo ""
echo "  To trust the CA in your browser / OS:"
echo -e "    ${BOLD}Ubuntu/Debian:${NC}"
echo "      sudo cp $CERT_DIR/ca.crt /usr/local/share/ca-certificates/tisp-ca.crt"
echo "      sudo update-ca-certificates"
echo ""
echo -e "    ${BOLD}Chrome / Firefox:${NC}"
echo "      Import $CERT_DIR/ca.crt in browser settings → Certificates → Authorities"
echo ""

#!/usr/bin/env bash
# =============================================================================
# MISP Post-Deployment Initialization Script
# Run this AFTER `docker compose up -d` and MISP is healthy.
# Usage: bash configs/misp/post-init.sh
#
# What this script does:
#   1. Waits until MISP is reachable
#   2. Retrieves the admin API key
#   3. Creates partner organizations (OrgAlpha, OrgBeta, OrgGamma, OrgDelta)
#   4. Enables key MISP feeds (CIRCL, Abuse.ch, Botvrij)
#   5. Configures MISP settings (STIX, TAXII, correlation, tagging)
#   6. Writes the API key back to .env
#
# Note: All API calls go directly into the MISP container via docker exec,
#       bypassing nginx to avoid HTTP->HTTPS redirect loops.
# =============================================================================

set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; BOLD='\033[1m'; NC='\033[0m'

info()    { echo -e "${BLUE}[INFO]${NC} $*"; }
success() { echo -e "${GREEN}[OK]${NC}   $*"; }
warn()    { echo -e "${YELLOW}[WARN]${NC} $*"; }
error()   { echo -e "${RED}[ERROR]${NC} $*"; exit 1; }

# Load .env
if [ -f .env ]; then
    set -a; source .env; set +a
else
    error ".env not found. Run from project root."
fi

MISP_CONTAINER="tisp-misp"
MISP_LOCAL="https://localhost"
MISP_EMAIL="${MISP_ADMIN_EMAIL}"
MISP_PASS="${MISP_ADMIN_PASSWORD}"

# Helper: run curl inside the MISP container (-k to skip self-signed cert check)
misp_curl() {
    docker exec "$MISP_CONTAINER" curl -sk "$@"
}

# =============================================================================
# 1. Wait for MISP to be healthy
# =============================================================================
info "Waiting for MISP to become available..."
MAX_WAIT=300
WAITED=0
until misp_curl "$MISP_LOCAL/users/login" 2>/dev/null | grep -qi "misp\|login\|password"; do
    if [ "$WAITED" -ge "$MAX_WAIT" ]; then
        error "MISP did not become available after ${MAX_WAIT}s. Check: docker compose logs misp"
    fi
    sleep 10
    WAITED=$((WAITED + 10))
    echo -n "."
done
echo ""
success "MISP is available."

# =============================================================================
# 2. Get admin API key
# =============================================================================
info "Fetching admin API key..."

API_KEY=$(misp_curl \
    -X POST "$MISP_LOCAL/users/login" \
    -H "Content-Type: application/json" \
    -d "{\"email\":\"$MISP_EMAIL\",\"password\":\"$MISP_PASS\"}" \
    -c /tmp/misp_cookie.txt -b /tmp/misp_cookie.txt \
    | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('User',{}).get('authkey',''))" 2>/dev/null || true)

# Fallback: basic auth
if [ -z "$API_KEY" ]; then
    API_KEY=$(misp_curl \
        -X GET "$MISP_LOCAL/users/view/me.json" \
        -H "Accept: application/json" \
        --user "$MISP_EMAIL:$MISP_PASS" \
        | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('User',{}).get('authkey',''))" 2>/dev/null || true)
fi

if [ -z "$API_KEY" ]; then
    warn "Could not auto-fetch API key."
    warn "Log into MISP UI → Administration → List Users → Admin → Auth key."
    warn "Then set MISP_ADMIN_API_KEY=<key> in .env manually."
else
    success "API key retrieved: ${API_KEY:0:8}****"
    sed -i "s/^MISP_ADMIN_API_KEY=.*/MISP_ADMIN_API_KEY=${API_KEY}/" .env
    success "Updated MISP_ADMIN_API_KEY in .env"
fi

MISP_KEY="${API_KEY:-${MISP_ADMIN_API_KEY:-}}"

# Helper: MISP API call inside the container
misp_api() {
    local method="$1" endpoint="$2" data="${3:-}"
    docker exec "$MISP_CONTAINER" curl -sk \
        -X "$method" "$MISP_LOCAL/$endpoint" \
        -H "Authorization: $MISP_KEY" \
        -H "Content-Type: application/json" \
        -H "Accept: application/json" \
        ${data:+-d "$data"}
}

if [ -z "$MISP_KEY" ]; then
    warn "No API key available. Skipping automated configuration."
    warn "Configure MISP manually via the web UI at https://misp.tisp.local"
    exit 0
fi

# =============================================================================
# 3. Create Simulation Organizations
# =============================================================================
info "Creating simulation organizations..."

create_org() {
    local name="$1" desc="$2" sector="$3"
    RESULT=$(misp_api POST "organisations/add" \
        "{\"Organisation\":{\"name\":\"$name\",\"description\":\"$desc\",\"sector\":\"$sector\",\"nationality\":\"US\",\"type\":\"ISAC\"}}" \
        2>/dev/null || true)
    if echo "$RESULT" | python3 -c "import sys,json; d=json.load(sys.stdin); exit(0 if d.get('Organisation') else 1)" 2>/dev/null; then
        ORG_ID=$(echo "$RESULT" | python3 -c "import sys,json; print(json.load(sys.stdin)['Organisation']['id'])")
        success "  Created org: $name (ID: $ORG_ID)"
    else
        warn "  Org may already exist: $name"
    fi
}

create_org "OrgAlpha" "Finance sector simulation org"     "Finance"
create_org "OrgBeta"  "Healthcare sector simulation org"  "Health"
create_org "OrgGamma" "Energy sector simulation org"      "Energy"
create_org "OrgDelta" "Government sector simulation org"  "Government"

# =============================================================================
# 4. Enable Core MISP Feeds
# =============================================================================
info "Enabling core MISP feeds..."

enable_feed() {
    local feed_id="$1" name="$2"
    RESULT=$(misp_api POST "feeds/enable/$feed_id" "" 2>/dev/null || true)
    if echo "$RESULT" | grep -qi "success\|enabled\|true" 2>/dev/null; then
        success "  Enabled feed: $name"
    else
        warn "  Could not enable feed $feed_id ($name) — enable manually via MISP UI > Sync Actions > Feeds"
    fi
}

enable_feed "1" "CIRCL OSINT Feed"
enable_feed "2" "Abuse.ch URLhaus"
enable_feed "6" "Botvrij.eu"

# =============================================================================
# 5. Configure MISP Settings
# =============================================================================
info "Applying MISP settings..."

set_setting() {
    local setting="$1" value="$2"
    misp_api POST "servers/serverSettingsEdit/$setting" \
        "{\"value\":\"$value\"}" > /dev/null 2>&1 || true
}

set_setting "Plugin.Export_stix_enabled" "true"
set_setting "Plugin.TAXII_enabled"       "true"
set_setting "MISP.correlation_engine"    "true"
set_setting "MISP.tagging"               "true"

success "MISP settings applied."

# =============================================================================
# Done
# =============================================================================
echo ""
echo -e "${GREEN}${BOLD}=== MISP Post-Init Complete ===${NC}"
echo ""
echo "  MISP UI:  https://misp.tisp.local"
echo "  API Key saved to .env (MISP_ADMIN_API_KEY)"
echo ""
echo "  Next steps:"
echo "    1. Log into MISP UI and verify orgs under Administration > Organisations"
echo "    2. Enable feeds under Sync Actions > Feeds if not already enabled"
echo "    3. Run ingestion scripts: scripts/ingestion/"
echo ""

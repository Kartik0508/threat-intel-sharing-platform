#!/usr/bin/env bash
# =============================================================================
# TISP — Threat Intelligence Sharing Platform
# First-Run Setup Script
# Run this ONCE before starting the platform for the first time.
# Usage: bash setup.sh
# =============================================================================

set -euo pipefail

# --- Colors ---
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; BOLD='\033[1m'; NC='\033[0m'

info()    { echo -e "${BLUE}[INFO]${NC} $*"; }
success() { echo -e "${GREEN}[OK]${NC}   $*"; }
warn()    { echo -e "${YELLOW}[WARN]${NC} $*"; }
error()   { echo -e "${RED}[ERROR]${NC} $*"; exit 1; }

echo -e "${BOLD}"
echo "  ████████╗██╗███████╗██████╗ "
echo "     ██╔══╝██║██╔════╝██╔══██╗"
echo "     ██║   ██║███████╗██████╔╝"
echo "     ██║   ██║╚════██║██╔═══╝ "
echo "     ██║   ██║███████║██║     "
echo "     ╚═╝   ╚═╝╚══════╝╚═╝     "
echo "  Threat Intelligence Sharing Platform"
echo -e "${NC}"
echo "  First-Run Setup Script"
echo "  =================================="
echo ""

# =============================================================================
# 1. Pre-flight checks
# =============================================================================
info "Running pre-flight checks..."

command -v docker  &>/dev/null || error "Docker not found. Install Docker first: https://docs.docker.com/engine/install/"
command -v openssl &>/dev/null || error "OpenSSL not found. Run: sudo apt install openssl"
command -v python3 &>/dev/null || error "Python 3 not found. Run: sudo apt install python3"

DOCKER_COMPOSE="docker compose"
$DOCKER_COMPOSE version &>/dev/null || error "Docker Compose v2 not found. Update Docker."

TOTAL_MEM=$(free -g | awk '/^Mem:/{print $2}')
[ "$TOTAL_MEM" -lt 8 ] && warn "Less than 8 GB RAM detected ($TOTAL_MEM GB). Platform may be slow. 16 GB recommended."

DISK_FREE=$(df -BG / | awk 'NR==2{gsub("G",""); print $4}')
[ "$DISK_FREE" -lt 20 ] && warn "Less than 20 GB free disk ($DISK_FREE GB). Recommend 50+ GB."

success "Pre-flight checks passed."

# =============================================================================
# 2. .env file
# =============================================================================
info "Checking .env file..."
if [ ! -f .env ]; then
    cp .env.example .env
    warn ".env not found — copied from .env.example. Edit .env and set strong passwords before continuing."
    warn "Re-run this script after editing .env."
    exit 0
else
    # Regenerate OpenCTI token if it's still the placeholder
    if grep -q "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx" .env; then
        NEW_TOKEN=$(python3 -c "import uuid; print(uuid.uuid4())")
        sed -i "s/xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx/$NEW_TOKEN/" .env
        success "Generated new OpenCTI admin token: $NEW_TOKEN"
    fi
    success ".env file found."
fi

# =============================================================================
# 3. vm.max_map_count — required for Elasticsearch
# =============================================================================
info "Configuring vm.max_map_count for Elasticsearch..."
CURRENT_MAP=$(sysctl -n vm.max_map_count 2>/dev/null || echo 0)
if [ "$CURRENT_MAP" -lt 262144 ]; then
    sudo sysctl -w vm.max_map_count=262144
    # Make persistent across reboots
    SYSCTL_FILE="/etc/sysctl.d/99-tisp-elasticsearch.conf"
    if ! grep -q "vm.max_map_count" "$SYSCTL_FILE" 2>/dev/null; then
        echo "vm.max_map_count=262144" | sudo tee "$SYSCTL_FILE" > /dev/null
    fi
    success "vm.max_map_count set to 262144 (persistent)."
else
    success "vm.max_map_count already $CURRENT_MAP — OK."
fi

# =============================================================================
# 4. TLS certificates
# =============================================================================
info "Generating TLS certificates..."
CERT_DIR="security/tls/certs"
if [ -f "$CERT_DIR/tisp.crt" ] && [ -f "$CERT_DIR/tisp.key" ]; then
    warn "Certificates already exist in $CERT_DIR. Skipping generation."
    warn "Delete them and re-run setup.sh to regenerate."
else
    chmod +x security/tls/generate_certs.sh
    bash security/tls/generate_certs.sh
    success "TLS certificates generated."
fi

# =============================================================================
# 5. /etc/hosts entries
# =============================================================================
info "Adding /etc/hosts entries..."
HOSTS_ENTRIES=(
    "127.0.0.1 misp.tisp.local"
    "127.0.0.1 opencti.tisp.local"
    "127.0.0.1 thehive.tisp.local"
    "127.0.0.1 kibana.tisp.local"
    "127.0.0.1 cortex.tisp.local"\n    "127.0.0.1 yeti.tisp.local"
)
for entry in "${HOSTS_ENTRIES[@]}"; do
    if grep -qF "$entry" /etc/hosts; then
        success "  Already present: $entry"
    else
        echo "$entry" | sudo tee -a /etc/hosts > /dev/null
        success "  Added: $entry"
    fi
done

# =============================================================================
# 6. File permissions
# =============================================================================
info "Setting file permissions..."
chmod +x security/tls/generate_certs.sh
chmod +x configs/misp/post-init.sh
chmod 600 .env
success "Permissions set."

# =============================================================================
# 7. System libraries required by Python packages
# ssdeep (fuzzy hashing) needs libfuzzy-dev
# yara-python (malware pattern matching) needs libyara-dev + python3-dev
# =============================================================================
info "Installing system libraries for Python packages..."
sudo apt-get install -y -q \
    libfuzzy-dev \
    libyara-dev \
    python3-dev \
    build-essential \
    pkg-config \
    2>/dev/null || warn "Some system libraries failed to install. ssdeep/yara-python may not build."
success "System libraries installed."

# =============================================================================
# 8. Python virtual environment + dependencies (uv)
# =============================================================================
info "Setting up Python environment with uv..."

# --- Install uv if not present ---
if ! command -v uv &>/dev/null; then
    info "uv not found — installing..."
    curl -LsSf https://astral.sh/uv/install.sh | sh
    export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"
    if ! command -v uv &>/dev/null; then
        warn "uv installed but PATH not updated yet. Open a new terminal and re-run setup.sh"
        warn "Or run manually: source \$HOME/.local/bin/env"
        exit 1
    fi
    success "uv installed: $(uv --version)"
else
    success "uv already installed: $(uv --version)"
fi

# --- Create virtual environment ---
# uv venv automatically creates the .venv folder — no need to create it manually
info "Creating virtual environment..."
uv venv
success "Virtual environment created at .venv/"

# --- Activate venv ---
source .venv/bin/activate
success "Virtual environment activated."

# --- Install all dependencies ---
info "Installing Python dependencies from requirements.txt..."

# Install setuptools first — needed by legacy packages (cpe, ssdeep, yara-python)
# that use old-style setup.py build systems
uv pip install setuptools wheel

# Install all packages
# --no-build-isolation: lets yara-python/cpe/pydeep2 use system libs + setuptools
uv pip install -r requirements.txt --no-build-isolation
success "All Python dependencies installed."

echo ""
info "To activate the venv in future terminal sessions:"
echo -e "     ${BOLD}source .venv/bin/activate${NC}"

# =============================================================================
# Done
# =============================================================================
echo ""
echo -e "${GREEN}${BOLD}=== Setup Complete ===${NC}"
echo ""
echo "  Next steps:"
echo ""
echo "  1. Start the platform:"
echo -e "     ${BOLD}docker compose up -d${NC}"
echo ""
echo "  2. Watch startup progress:"
echo -e "     ${BOLD}docker compose logs -f${NC}"
echo ""
echo "  3. Wait ~5 minutes for all services to initialize, then access:"
echo -e "     ${BOLD}MISP:${NC}     https://misp.tisp.local"
echo -e "     ${BOLD}OpenCTI:${NC}  https://opencti.tisp.local"
echo -e "     ${BOLD}TheHive:${NC}  https://thehive.tisp.local"
echo -e "     ${BOLD}Kibana:${NC}   https://kibana.tisp.local"
echo -e "     ${BOLD}Cortex:${NC}   https://cortex.tisp.local"
echo ""
echo "  4. After MISP is healthy, run post-init:"
echo -e "     ${BOLD}bash configs/misp/post-init.sh${NC}"
echo ""
echo "  Default credentials: see .env (MISP_ADMIN_EMAIL / MISP_ADMIN_PASSWORD)"
echo ""

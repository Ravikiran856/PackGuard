#!/usr/bin/env bash
set -euo pipefail

API_URL="${1:-http://127.0.0.1:8000}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "Installing PackGuard Agent..."
if command -v pipx >/dev/null 2>&1; then
  pipx install --force "$SCRIPT_DIR"
else
  python3 -m pip install --user --upgrade "$SCRIPT_DIR"
fi

echo "Installing pip shim..."
PACKGUARD_API_URL="$API_URL" packguard install-shim

echo ""
echo "PackGuard Agent installed! Add to your shell profile:"
echo "  export PACKGUARD_API_URL=\"$API_URL\""
echo "Then run: packguard login"

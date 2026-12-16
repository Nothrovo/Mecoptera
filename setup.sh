#!/usr/bin/env bash
# Mecoptera — Interactive Linux Setup & Operations Wizard
# Supports Terminal GUI (whiptail/dialog) with automatic ANSI interactive fallback.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export ROOT_DIR

# shellcheck source=scripts/setup/lib.sh
source "$ROOT_DIR/scripts/setup/lib.sh"

usage() {
  cat <<'EOF'
Mecoptera Linux Setup Wizard

Usage:
  ./setup.sh                    Launch interactive Terminal GUI Setup Wizard
  ./setup.sh --check-deps       Check OS & dependency status without modifying anything
  ./setup.sh --health           Run non-interactive health & diagnostics report
  ./setup.sh --configure        Run interactive .env configuration wizard
  ./setup.sh --install-docker   Run Docker all-in-one install & deploy
  ./setup.sh --install-native   Run Bare-Metal Linux (Go + Node + PostgreSQL + systemd) install
  ./setup.sh --help             Show this help message
EOF
}

case "${1:-}" in
  "")
    run_interactive_wizard
    ;;
  --help|-h)
    usage
    ;;
  --check-deps)
    detect_os
    build_deps_report
    ;;
  --health)
    detect_os
    run_health_check "cli"
    ;;
  --configure)
    detect_os
    detect_tui_engine
    wizard_configure_env "docker"
    ;;
  --install-docker)
    detect_os
    detect_tui_engine
    deploy_docker_stack
    ;;
  --install-native)
    detect_os
    detect_tui_engine
    deploy_native_baremetal
    ;;
  *)
    log_err "Argumen tidak dikenal: $1"
    usage
    exit 1
    ;;
esac

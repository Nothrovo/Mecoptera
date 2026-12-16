#!/usr/bin/env bash
# Mecoptera Linux Setup Wizard — Helper Library
# Provides adaptive Terminal GUI (whiptail / dialog / ANSI fallback),
# OS/distro detection, conditional dependency installers, .env wizard,
# Docker & Bare-Metal deployment, health checks, service control, and backup.

set -o pipefail

MECOPTERA_BACKTITLE="Mecoptera — Standalone SOC Orchestration & AI Reporting Setup"
GO_TARGET_VERSION="1.26.1"
NODE_TARGET_MAJOR="22"

# ---------- Logging & Privileges ----------

log_info()  { printf "\033[1;34m[INFO]\033[0m %s\n" "$*"; }
log_ok()    { printf "\033[1;32m[OK]\033[0m   %s\n" "$*"; }
log_warn()  { printf "\033[1;33m[WARN]\033[0m %s\n" "$*"; }
log_err()   { printf "\033[1;31m[ERR]\033[0m  %s\n" "$*" >&2; }

has_cmd() { command -v "$1" >/dev/null 2>&1; }

run_priv() {
  if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
    "$@"
  elif has_cmd sudo; then
    sudo "$@"
  else
    log_err "Hak akses root/sudo diperlukan untuk menjalankan: $*"
    return 1
  fi
}

run_as_user() {
  local target="$1"
  shift
  if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
    if has_cmd runuser; then
      runuser -u "$target" -- "$@"
    else
      local cmd
      printf -v cmd '%q ' "$@"
      su -s /bin/sh "$target" -c "$cmd"
    fi
  elif has_cmd sudo; then
    sudo -u "$target" "$@"
  else
    log_err "Hak akses root/sudo diperlukan untuk menjalankan sebagai '$target': $*"
    return 1
  fi
}

# ---------- OS / Package Manager Detection ----------

OS_ID="unknown"
OS_LIKE=""
PKG_MGR="unknown"

detect_os() {
  if [[ -r /etc/os-release ]]; then
    # shellcheck disable=SC1091
    source /etc/os-release
    OS_ID="${ID:-unknown}"
    OS_LIKE="${ID_LIKE:-}"
  fi
  if has_cmd apt-get; then
    PKG_MGR="apt"
  elif has_cmd dnf; then
    PKG_MGR="dnf"
  elif has_cmd yum; then
    PKG_MGR="yum"
  elif has_cmd pacman; then
    PKG_MGR="pacman"
  fi
}

pkg_update_once=0
pkg_install() {
  local pkgs=("$@")
  detect_os
  case "$PKG_MGR" in
    apt)
      if [[ "$pkg_update_once" -eq 0 ]]; then
        run_priv env DEBIAN_FRONTEND=noninteractive apt-get update -qq
        pkg_update_once=1
      fi
      run_priv env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${pkgs[@]}"
      ;;
    dnf)
      run_priv dnf install -y -q "${pkgs[@]}"
      ;;
    yum)
      run_priv yum install -y -q "${pkgs[@]}"
      ;;
    pacman)
      run_priv pacman -Sy --noconfirm --needed "${pkgs[@]}"
      ;;
    *)
      log_err "Package manager Linux tidak dikenali (${OS_ID}). Install manual: ${pkgs[*]}"
      return 1
      ;;
  esac
}

# ---------- Adaptive Terminal GUI (TUI) Engine ----------

TUI_ENGINE="ansi"

detect_tui_engine() {
  if [[ ! -t 0 || ! -t 1 ]]; then
    TUI_ENGINE="ansi"
    return
  fi
  if has_cmd whiptail; then
    TUI_ENGINE="whiptail"
  elif has_cmd dialog; then
    TUI_ENGINE="dialog"
  else
    TUI_ENGINE="ansi"
  fi
}

offer_install_whiptail() {
  detect_tui_engine
  if [[ "$TUI_ENGINE" != "ansi" || ! -t 0 || ! -t 1 ]]; then
    return 0
  fi
  printf "\n"
  log_info "Tampilan GUI Terminal penuh tersedia lewat 'whiptail'."
  read -r -p "Install 'whiptail' sekarang agar menu pakai navigasi panah? [Y/n]: " ans
  if [[ -z "$ans" || "$ans" =~ ^[Yy]$ ]]; then
    case "$PKG_MGR" in
      apt)    pkg_install whiptail ;;
      dnf|yum) pkg_install newt ;;
      pacman) pkg_install libnewt ;;
    esac || true
    detect_tui_engine
  fi
}

ui_msgbox() {
  local title="$1" body="$2"
  case "$TUI_ENGINE" in
    whiptail)
      whiptail --backtitle "$MECOPTERA_BACKTITLE" --title "$title" --scrolltext --msgbox "$body" 20 76
      ;;
    dialog)
      dialog --backtitle "$MECOPTERA_BACKTITLE" --title "$title" --msgbox "$body" 20 76
      ;;
    *)
      printf "\n\033[1;36m=== %s ===\033[0m\n%s\n" "$title" "$body"
      read -r -p "Tekan Enter untuk melanjutkan..." _
      ;;
  esac
}

ui_yesno() {
  local title="$1" prompt="$2" default_no="${3:-no}"
  case "$TUI_ENGINE" in
    whiptail)
      if [[ "$default_no" == "yes" ]]; then
        whiptail --backtitle "$MECOPTERA_BACKTITLE" --title "$title" --defaultno --yesno "$prompt" 12 72
      else
        whiptail --backtitle "$MECOPTERA_BACKTITLE" --title "$title" --yesno "$prompt" 12 72
      fi
      ;;
    dialog)
      if [[ "$default_no" == "yes" ]]; then
        dialog --backtitle "$MECOPTERA_BACKTITLE" --title "$title" --defaultno --yesno "$prompt" 12 72
      else
        dialog --backtitle "$MECOPTERA_BACKTITLE" --title "$title" --yesno "$prompt" 12 72
      fi
      ;;
    *)
      local suffix="[Y/n]" ans
      [[ "$default_no" == "yes" ]] && suffix="[y/N]"
      read -r -p "$prompt $suffix: " ans
      if [[ "$default_no" == "yes" ]]; then
        [[ "$ans" =~ ^[Yy]$ ]]
      else
        [[ -z "$ans" || "$ans" =~ ^[Yy]$ ]]
      fi
      ;;
  esac
}

ui_inputbox() {
  local title="$1" prompt="$2" default_val="$3"
  local out=""
  case "$TUI_ENGINE" in
    whiptail)
      out=$(whiptail --backtitle "$MECOPTERA_BACKTITLE" --title "$title" --inputbox "$prompt" 11 72 "$default_val" 3>&1 1>&2 2>&3) || return 1
      ;;
    dialog)
      out=$(dialog --backtitle "$MECOPTERA_BACKTITLE" --title "$title" --inputbox "$prompt" 11 72 "$default_val" 3>&1 1>&2 2>&3) || return 1
      ;;
    *)
      read -r -p "$prompt [$default_val]: " out
      [[ -z "$out" ]] && out="$default_val"
      ;;
  esac
  printf "%s" "$out"
}

ui_passwordbox() {
  local title="$1" prompt="$2"
  local out=""
  case "$TUI_ENGINE" in
    whiptail)
      out=$(whiptail --backtitle "$MECOPTERA_BACKTITLE" --title "$title" --passwordbox "$prompt" 11 72 3>&1 1>&2 2>&3) || return 1
      ;;
    dialog)
      out=$(dialog --backtitle "$MECOPTERA_BACKTITLE" --title "$title" --passwordbox "$prompt" 11 72 3>&1 1>&2 2>&3) || return 1
      ;;
    *)
      read -r -s -p "$prompt: " out
      printf "\n" >&2
      ;;
  esac
  printf "%s" "$out"
}

# Usage: ui_menu "Title" "Prompt" "tag1" "desc1" "tag2" "desc2" ...
ui_menu() {
  local title="$1" prompt="$2"
  shift 2
  local choice=""
  case "$TUI_ENGINE" in
    whiptail)
      choice=$(whiptail --backtitle "$MECOPTERA_BACKTITLE" --title "$title" --menu "$prompt" 20 76 10 "$@" 3>&1 1>&2 2>&3) || return 1
      ;;
    dialog)
      choice=$(dialog --backtitle "$MECOPTERA_BACKTITLE" --title "$title" --menu "$prompt" 20 76 10 "$@" 3>&1 1>&2 2>&3) || return 1
      ;;
    *)
      printf "\n\033[1;36m╔══════════════════════════════════════════════════════════════╗\033[0m\n" >&2
      printf "\033[1;36m║\033[0m  %-58s  \033[1;36m║\033[0m\n" "$title" >&2
      printf "\033[1;36m╚══════════════════════════════════════════════════════════════╝\033[0m\n" >&2
      printf "%s\n\n" "$prompt" >&2
      local tags=() descs=() i=0
      while [[ $# -ge 2 ]]; do
        tags+=("$1")
        descs+=("$2")
        i=$((i + 1))
        printf "  \033[1;33m[%d]\033[0m %-14s — %s\n" "$i" "$1" "$2" >&2
        shift 2
      done
      printf "  \033[1;31m[0]\033[0m Kembali / Keluar\n\n" >&2
      local num
      read -r -p "Pilih nomor [0-$i]: " num
      if [[ -z "$num" || "$num" == "0" ]]; then
        return 1
      fi
      if [[ "$num" =~ ^[0-9]+$ && "$num" -ge 1 && "$num" -le "$i" ]]; then
        choice="${tags[$((num - 1))]}"
      else
        return 1
      fi
      ;;
  esac
  printf "%s" "$choice"
}

# ---------- Dependency Checks & Smart Conditional Installers ----------

docker_compose_ok() {
  docker compose version >/dev/null 2>&1 || has_cmd docker-compose
}

docker_compose_cmd() {
  if docker compose version >/dev/null 2>&1; then
    echo "docker compose"
  elif has_cmd docker-compose; then
    echo "docker-compose"
  else
    return 1
  fi
}

go_version_ok() {
  has_cmd go || return 1
  local ver
  ver=$(go version 2>/dev/null | awk '{print $3}' | sed 's/^go//')
  local major minor
  major=$(printf "%s" "$ver" | cut -d. -f1)
  minor=$(printf "%s" "$ver" | cut -d. -f2)
  [[ "${major:-0}" -gt 1 ]] || [[ "${major:-0}" -eq 1 && "${minor:-0}" -ge 24 ]]
}

node_version_ok() {
  has_cmd node || return 1
  local major
  major=$(node -v 2>/dev/null | sed 's/^v//' | cut -d. -f1)
  [[ "${major:-0}" -ge 20 ]]
}

postgres_installed() {
  has_cmd psql && (systemctl list-unit-files postgresql.service >/dev/null 2>&1 || has_cmd pg_isready)
}

build_deps_report() {
  local report=""
  report+="OS / Package Mgr : ${OS_ID} (${PKG_MGR})\n"
  report+="--------------------------------------------------\n"
  for tool in curl git openssl tar; do
    if has_cmd "$tool"; then
      report+="$(printf "%-18s : TERPASANG (%s)" "$tool" "$(command -v "$tool")")\n"
    else
      report+="$(printf "%-18s : BELUM TERPASANG" "$tool")\n"
    fi
  done
  if has_cmd docker; then
    report+="$(printf "%-18s : TERPASANG (%s)" "docker" "$(docker --version 2>/dev/null | head -n1)")\n"
  else
    report+="$(printf "%-18s : BELUM TERPASANG" "docker")\n"
  fi
  if docker_compose_ok; then
    report+="$(printf "%-18s : TERPASANG" "docker compose")\n"
  else
    report+="$(printf "%-18s : BELUM TERPASANG" "docker compose")\n"
  fi
  if go_version_ok; then
    report+="$(printf "%-18s : TERPASANG (%s)" "go (>=1.24)" "$(go version 2>/dev/null)")\n"
  else
    report+="$(printf "%-18s : BELUM TERPASANG / PERLU UPGRADE" "go (>=1.24)")\n"
  fi
  if node_version_ok; then
    report+="$(printf "%-18s : TERPASANG (%s)" "node (>=20)" "$(node -v 2>/dev/null)")\n"
  else
    report+="$(printf "%-18s : BELUM TERPASANG / PERLU UPGRADE" "node (>=20)")\n"
  fi
  if postgres_installed; then
    report+="$(printf "%-18s : TERPASANG (%s)" "postgresql" "$(psql --version 2>/dev/null)")\n"
  else
    report+="$(printf "%-18s : BELUM TERPASANG" "postgresql")\n"
  fi
  printf "%b" "$report"
}

install_base_tools() {
  local missing=()
  for t in curl git openssl tar ca-certificates; do
    if [[ "$t" == "ca-certificates" ]]; then
      continue
    fi
    has_cmd "$t" || missing+=("$t")
  done
  if [[ ${#missing[@]} -eq 0 ]]; then
    log_ok "Base tools (curl, git, openssl, tar) sudah lengkap."
    return 0
  fi
  log_info "Menginstall base tools yang belum ada: ${missing[*]}..."
  pkg_install "${missing[@]}" ca-certificates
}

install_docker_if_missing() {
  if has_cmd docker && docker_compose_ok; then
    log_ok "Docker & Docker Compose sudah terpasang — dilewati."
    return 0
  fi
  install_base_tools
  if ! has_cmd docker; then
    log_info "Menginstall Docker Engine & Compose Plugin..."
    case "$PKG_MGR" in
      apt|dnf|yum)
        curl -fsSL https://get.docker.com | run_priv sh
        ;;
      pacman)
        pkg_install docker docker-compose
        ;;
      *)
        return 1
        ;;
    esac
  elif ! docker_compose_ok; then
    log_info "Menginstall Docker Compose plugin..."
    case "$PKG_MGR" in
      apt) pkg_install docker-compose-plugin ;;
      dnf|yum) pkg_install docker-compose-plugin ;;
      pacman) pkg_install docker-compose ;;
    esac
  fi

  if has_cmd systemctl; then
    run_priv systemctl enable --now docker
  fi
  if [[ "${EUID:-$(id -u)}" -ne 0 ]] && getent group docker >/dev/null 2>&1; then
    run_priv usermod -aG docker "${USER:-$(whoami)}" || true
  fi
  log_ok "Docker & Docker Compose siap."
}

install_go_if_missing() {
  if go_version_ok; then
    log_ok "Go ($(go version | awk '{print $3}')) sudah memenuhi syarat — dilewati."
    return 0
  fi
  install_base_tools
  local arch="amd64"
  case "$(uname -m)" in
    x86_64|amd64) arch="amd64" ;;
    aarch64|arm64) arch="arm64" ;;
    *) log_err "Arsitektur tidak didukung untuk auto-install Go: $(uname -m)"; return 1 ;;
  esac
  local url="https://go.dev/dl/go${GO_TARGET_VERSION}.linux-${arch}.tar.gz"
  local tmp_tgz="/tmp/go${GO_TARGET_VERSION}.linux-${arch}.tar.gz"
  log_info "Mengunduh & memasang Go ${GO_TARGET_VERSION} (${arch}) ke /usr/local/go..."
  curl -fsSL "$url" -o "$tmp_tgz"
  run_priv rm -rf /usr/local/go
  run_priv tar -C /usr/local -xzf "$tmp_tgz"
  rm -f "$tmp_tgz"
  run_priv ln -sf /usr/local/go/bin/go /usr/local/bin/go
  run_priv ln -sf /usr/local/go/bin/gofmt /usr/local/bin/gofmt
  export PATH="/usr/local/go/bin:$PATH"
  log_ok "Go terpasang: $(go version)"
}

install_node_if_missing() {
  if node_version_ok; then
    log_ok "Node.js ($(node -v)) sudah memenuhi syarat — dilewati."
    return 0
  fi
  install_base_tools
  log_info "Menginstall Node.js ${NODE_TARGET_MAJOR} LTS..."
  case "$PKG_MGR" in
    apt)
      curl -fsSL "https://deb.nodesource.com/setup_${NODE_TARGET_MAJOR}.x" | run_priv bash -
      pkg_install nodejs
      ;;
    dnf|yum)
      curl -fsSL "https://rpm.nodesource.com/setup_${NODE_TARGET_MAJOR}.x" | run_priv bash -
      pkg_install nodejs
      ;;
    pacman)
      pkg_install nodejs npm
      ;;
    *)
      return 1
      ;;
  esac
  log_ok "Node.js terpasang: $(node -v)"
}

install_postgres_if_missing() {
  if postgres_installed; then
    log_ok "PostgreSQL sudah terpasang — dilewati."
    if has_cmd systemctl; then
      run_priv systemctl enable --now postgresql || true
    fi
    return 0
  fi
  log_info "Menginstall PostgreSQL Server..."
  case "$PKG_MGR" in
    apt)
      pkg_install postgresql postgresql-contrib
      ;;
    dnf|yum)
      pkg_install postgresql-server postgresql-contrib
      run_priv postgresql-setup --initdb || true
      ;;
    pacman)
      pkg_install postgresql
      if [[ ! -d /var/lib/postgres/data/base ]]; then
        run_as_user postgres initdb -D /var/lib/postgres/data
      fi
      ;;
    *)
      return 1
      ;;
  esac
  if has_cmd systemctl; then
    run_priv systemctl enable --now postgresql
  fi
  log_ok "PostgreSQL terpasang dan berjalan."
}

provision_local_postgres_db() {
  local db_name="$1" db_user="$2" db_pass="$3"
  db_name="${db_name//\"/}"
  db_user="${db_user//\"/}"
  if [[ ! "$db_name" =~ ^[A-Za-z0-9_]+$ || ! "$db_user" =~ ^[A-Za-z0-9_]+$ ]]; then
    log_err "Nama database/user hanya boleh mengandung huruf, angka, dan underscore."
    return 1
  fi
  local db_pass_sql="${db_pass//\'/\'\'}"
  local db_user_sql="${db_user//\'/\'\'}"
  local db_name_sql="${db_name//\'/\'\'}"
  log_info "Menyiapkan role & database PostgreSQL lokal ('$db_name')..."
  local role_exists
  role_exists=$(run_as_user postgres psql -tAc "SELECT 1 FROM pg_roles WHERE rolname='${db_user_sql}'" 2>/dev/null || true)
  if [[ "$role_exists" != "1" ]]; then
    run_as_user postgres psql -v ON_ERROR_STOP=1 -c "CREATE USER \"${db_user}\" WITH PASSWORD '${db_pass_sql}';" >/dev/null
  else
    run_as_user postgres psql -v ON_ERROR_STOP=1 -c "ALTER USER \"${db_user}\" WITH PASSWORD '${db_pass_sql}';" >/dev/null
  fi
  local db_exists
  db_exists=$(run_as_user postgres psql -tAc "SELECT 1 FROM pg_database WHERE datname='${db_name_sql}'" 2>/dev/null || true)
  if [[ "$db_exists" != "1" ]]; then
    run_as_user postgres psql -v ON_ERROR_STOP=1 -c "CREATE DATABASE \"${db_name}\" OWNER \"${db_user}\";" >/dev/null
  fi
  log_ok "Database PostgreSQL '$db_name' siap untuk user '$db_user'."
}

# ---------- Credential & Password Hash Helpers ----------

gen_hex32() {
  if has_cmd openssl; then
    openssl rand -hex 32
  else
    head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'
  fi
}

gen_alnum24() {
  if has_cmd openssl; then
    openssl rand -base64 32 | tr -dc 'A-Za-z0-9' | head -c 24
  else
    tr -dc 'A-Za-z0-9' </dev/urandom | head -c 24
  fi
}

hash_scrypt_password() {
  local pw="$1"
  if [[ -x "/usr/local/bin/mecoptera" ]]; then
    MECOPTERA_HASH_PASSWORD="$pw" /usr/local/bin/mecoptera -hash-password
    return $?
  fi
  if has_cmd node; then
    MECOPTERA_PW="$pw" node -e '
      const crypto = require("crypto");
      const salt = crypto.randomBytes(16).toString("hex");
      const dk = crypto.scryptSync(process.env.MECOPTERA_PW, salt, 64, { N: 16384, r: 8, p: 1 }).toString("hex");
      process.stdout.write(`scrypt$${salt}$${dk}\n`);
    '
    return $?
  fi
  if has_cmd python3; then
    MECOPTERA_PW="$pw" python3 -c '
import hashlib, os
salt = os.urandom(16).hex()
dk = hashlib.scrypt(os.environ["MECOPTERA_PW"].encode("utf-8"), salt=salt.encode("utf-8"), n=16384, r=8, p=1, dklen=64).hex()
print(f"scrypt${salt}${dk}")
'
    return $?
  fi
  if go_version_ok; then
    MECOPTERA_HASH_PASSWORD="$pw" go run ./cmd/diptera -hash-password
    return $?
  fi
  return 1
}

read_env_val() {
  local file="$1" key="$2" fallback="${3:-}"
  if [[ -f "$file" ]]; then
    local val
    val=$(grep -E "^${key}=" "$file" | tail -n1 | cut -d= -f2- | sed 's/^"//; s/"$//' || true)
    if [[ -n "$val" ]]; then
      printf "%s" "$val"
      return
    fi
  fi
  printf "%s" "$fallback"
}

# ---------- .env Configuration Wizard ----------

wizard_configure_env() {
  local deploy_mode="${1:-docker}" # docker | native
  local env_file="$ROOT_DIR/.env"

  if [[ -f "$env_file" ]]; then
    if ! ui_yesno "Konfigurasi .env" "File .env sudah ada. Apakah ingin memperbarui / membuat ulang konfigurasi .env?" "yes"; then
      log_info "Menggunakan file .env yang sudah ada."
      return 0
    fi
    cp -a "$env_file" "${env_file}.bak.$(date +%Y%m%d_%H%M%S)"
    chmod 600 "${env_file}.bak."* 2>/dev/null || true
  fi

  local cur_port cur_pgdb cur_pguser cur_pgpass cur_master cur_admin_user cur_admin_name
  cur_port=$(read_env_val "$env_file" "APP_PORT" "8788")
  cur_pgdb=$(read_env_val "$env_file" "POSTGRES_DB" "mecoptera")
  cur_pguser=$(read_env_val "$env_file" "POSTGRES_USER" "mecoptera")
  cur_pgpass=$(read_env_val "$env_file" "POSTGRES_PASSWORD" "")
  cur_master=$(read_env_val "$env_file" "MECOPTERA_MASTER_KEY" "")
  cur_admin_user=$(read_env_val "$env_file" "ADMIN_USERNAME" "admin")
  cur_admin_name=$(read_env_val "$env_file" "ADMIN_DISPLAY_NAME" "Administrator")

  local app_port
  app_port=$(ui_inputbox "Port Aplikasi" "Masukkan port HTTP Mecoptera:" "$cur_port") || return 1
  [[ -z "$app_port" ]] && app_port="8788"

  local sandbox_mode="false"
  if ui_yesno "Mode Eksekusi" "Aktifkan mode PRODUKSI LIVE (SANDBOX_MODE=false)?\n\nPilih <Yes> untuk produksi nyata (membutuhkan master key).\nPilih <No> untuk mode Sandbox/simulasi aman." "no"; then
    sandbox_mode="false"
  else
    sandbox_mode="true"
  fi

  local cookie_secure="false"
  if ui_yesno "HTTPS / Reverse Proxy" "Apakah Mecoptera akan diakses lewat HTTPS (Reverse Proxy)?\n\nJika Ya, COOKIE_SECURE akan diset 'true'." "yes"; then
    cookie_secure="true"
  fi

  local trust_proxy="false"
  if [[ "$cookie_secure" == "true" ]] || ui_yesno "Trust Proxy" "Apakah ada Reverse Proxy terpercaya (Nginx/Caddy/Traefik) di depan Mecoptera yang mengatur X-Forwarded-For?" "yes"; then
    trust_proxy="true"
  fi

  local master_key="$cur_master"
  if [[ -z "$master_key" || "$master_key" == replace-with* ]]; then
    master_key=$(gen_hex32)
  elif ui_yesno "Master Key Vault" "MECOPTERA_MASTER_KEY sudah ada. Pertahankan kunci lama agar data Vault tetap terbaca?\n\n(Pilih <Yes> untuk mempertahankan)" "no"; then
    :
  else
    master_key=$(gen_hex32)
  fi

  local pg_db pg_user pg_pass pg_host
  pg_db=$(ui_inputbox "PostgreSQL Database" "Nama database PostgreSQL:" "$cur_pgdb") || return 1
  pg_user=$(ui_inputbox "PostgreSQL User" "Username database PostgreSQL:" "$cur_pguser") || return 1
  if [[ -z "$cur_pgpass" || "$cur_pgpass" == replace-with* ]]; then
    pg_pass=$(gen_alnum24)
  else
    pg_pass="$cur_pgpass"
  fi

  if [[ "$deploy_mode" == "docker" ]]; then
    pg_host="postgres"
  else
    pg_host=$(ui_inputbox "PostgreSQL Host" "Host PostgreSQL (127.0.0.1 untuk lokal):" "127.0.0.1") || return 1
  fi

  local admin_user admin_name admin_pw admin_hash=""
  admin_user=$(ui_inputbox "Akun Admin Awal" "Username Admin awal (dipakai bila tabel users masih kosong):" "$cur_admin_user") || return 1
  admin_name=$(ui_inputbox "Nama Tampilan Admin" "Display Name Admin awal:" "$cur_admin_name") || return 1

  while true; do
    admin_pw=$(ui_passwordbox "Password Admin" "Masukkan password Admin awal (min. 8 karakter, kosongkan untuk random otomatis):") || return 1
    if [[ -z "$admin_pw" ]]; then
      admin_pw=$(gen_alnum24)
      ui_msgbox "Password Admin Acak" "Password sementara Admin dibuat otomatis:\n\n  Username : $admin_user\n  Password : $admin_pw\n\nCatat sekarang lalu ganti setelah login! (Di .env hanya disimpan hash scrypt)."
      break
    elif [[ ${#admin_pw} -lt 8 ]]; then
      ui_msgbox "Password Terlalu Pendek" "Password harus minimal 8 karakter."
    else
      break
    fi
  done

  if admin_hash=$(hash_scrypt_password "$admin_pw"); then
    log_ok "Password admin berhasil di-hash memakai scrypt (plaintext tidak disimpan di .env)."
  else
    log_warn "Hash helper belum tersedia sebelum build — menyimpan ADMIN_PASSWORD sementara dan sebaiknya diganti setelah instalasi."
  fi

  local ollama_url iris_asoc iris_soc iris_verify="true" wazuh_url=""
  local default_ollama="http://localhost:11434"
  [[ "$deploy_mode" == "docker" ]] && default_ollama="http://host.docker.internal:11434"
  ollama_url=$(ui_inputbox "Ollama GPU Endpoint (Opsional)" "URL server Ollama utama (kosongkan jika akan diatur nanti di UI):" "$(read_env_val "$env_file" "A30_OLLAMA_URL" "$default_ollama")") || return 1
  iris_asoc=$(ui_inputbox "DFIR-IRIS ASOC URL (Opsional)" "URL DFIR-IRIS workspace ASOC (contoh: https://iris.example.com, atau kosongkan):" "$(read_env_val "$env_file" "ASOC_IRIS_BASE_URL" "")") || return 1
  iris_soc=$(ui_inputbox "DFIR-IRIS SOC URL (Opsional)" "URL DFIR-IRIS workspace SOC (opsional, kosongkan bila sama/belum pakai):" "$(read_env_val "$env_file" "SOC_IRIS_BASE_URL" "")") || return 1
  if [[ -n "$iris_asoc" || -n "$iris_soc" ]]; then
    if ! ui_yesno "Verifikasi TLS DFIR-IRIS" "Verifikasi sertifikat TLS DFIR-IRIS secara ketat?\n\nPilih <Yes> untuk sertifikat valid (direkomendasikan).\nPilih <No> hanya jika memakai self-signed certificate internal." "no"; then
      iris_verify="false"
    fi
  fi
  wazuh_url=$(ui_inputbox "Wazuh Indexer URL (Opsional)" "URL Wazuh Indexer (opsional, kosongkan bila belum dikonfigurasi):" "$(read_env_val "$env_file" "WAZUH_INDEXER_URL" "")") || return 1

  local gotenberg_url="http://gotenberg:3000"
  [[ "$deploy_mode" == "native" ]] && gotenberg_url="http://127.0.0.1:3000"

  (
    umask 077
    cat >"$env_file" <<EOF
# Generated by Mecoptera Setup Wizard on $(date -u +%Y-%m-%dT%H:%M:%SZ)
APP_PORT=${app_port}
HOST=0.0.0.0
PORT=${app_port}
STATIC_DIR=./web/dist
SANDBOX_MODE=${sandbox_mode}
MECOPTERA_MASTER_KEY=${master_key}

POSTGRES_DB=${pg_db}
POSTGRES_USER=${pg_user}
POSTGRES_PASSWORD=${pg_pass}
PGHOST=${pg_host}
PGPORT=5432
PGSSL=false

AUTH_ENABLED=true
SESSION_TTL_HOURS=168
COOKIE_SECURE=${cookie_secure}
TRUST_PROXY=${trust_proxy}
IRIS_VERIFY_TLS=${iris_verify}

ADMIN_USERNAME=${admin_user}
ADMIN_DISPLAY_NAME=${admin_name}
EOF
    if [[ -n "$admin_hash" ]]; then
      printf "ADMIN_PASSWORD_HASH=%s\n" "$admin_hash" >>"$env_file"
    else
      printf "ADMIN_PASSWORD=%s\n" "$admin_pw" >>"$env_file"
    fi
    cat >>"$env_file" <<EOF

A30_OLLAMA_URL=${ollama_url}
GTX_OLLAMA_URL=
GOTENBERG_URL=${gotenberg_url}
IP_INTEL_URL=
NEUROPETRA_BASE_URL=

ASOC_IRIS_BASE_URL=${iris_asoc}
SOC_IRIS_BASE_URL=${iris_soc}

WAZUH_INDEXER_URL=${wazuh_url}
WAZUH_INDEX_PATTERN=wazuh-alerts-*
WAZUH_VERIFY_TLS=true
EOF
  )
  chmod 600 "$env_file"
  log_ok "File .env berhasil ditulis dengan izin aman (0600)."
}

# ---------- Deployment Workflows ----------

wait_for_healthz() {
  local port="$1" tries=30
  log_info "Menunggu Mecoptera siap di http://127.0.0.1:${port}/healthz ..."
  for ((i = 1; i <= tries; i++)); do
    local resp
    resp=$(curl -fsS --max-time 2 "http://127.0.0.1:${port}/healthz" 2>/dev/null || true)
    if printf "%s" "$resp" | grep -q '"ok":true'; then
      log_ok "Healthcheck sukses: $resp"
      return 0
    fi
    sleep 2
  done
  log_warn "Healthcheck belum merespons dalam 60 detik. Periksa log layanan."
  return 1
}

deploy_docker_stack() {
  cd "$ROOT_DIR" || return 1
  install_docker_if_missing || return 1
  wizard_configure_env "docker" || return 1

  local dc
  dc=$(docker_compose_cmd) || { log_err "Docker Compose tidak ditemukan."; return 1; }

  log_info "Membangun & menjalankan stack Docker Mecoptera (app + postgres + gotenberg)..."
  run_priv $dc -f docker-compose.yml up -d --build

  local port
  port=$(read_env_val "$ROOT_DIR/.env" "APP_PORT" "8788")
  if wait_for_healthz "$port"; then
    ui_msgbox "Instalasi Docker Selesai" "Mecoptera berhasil terpasang dan berjalan!\n\nURL Konsol Web : http://localhost:${port}\nHealthcheck    : http://localhost:${port}/healthz\n\nLangkah berikutnya:\n1. Buka URL konsol di browser dan login sebagai Admin.\n2. Masuk ke Pipeline Studio untuk memilih model Ollama & mengisi API key di Encrypted Vault."
  else
    ui_msgbox "Peringatan Startup" "Container sudah dijalankan, namun /healthz belum merespons 200 OK.\nSilakan cek log melalui menu 'Kelola Layanan'."
  fi
}

deploy_native_baremetal() {
  cd "$ROOT_DIR" || return 1
  install_base_tools || return 1
  install_go_if_missing || return 1
  install_node_if_missing || return 1
  install_postgres_if_missing || return 1

  wizard_configure_env "native" || return 1

  local pg_db pg_user pg_pass app_port
  pg_db=$(read_env_val "$ROOT_DIR/.env" "POSTGRES_DB" "mecoptera")
  pg_user=$(read_env_val "$ROOT_DIR/.env" "POSTGRES_USER" "mecoptera")
  pg_pass=$(read_env_val "$ROOT_DIR/.env" "POSTGRES_PASSWORD" "")
  app_port=$(read_env_val "$ROOT_DIR/.env" "APP_PORT" "8788")

  provision_local_postgres_db "$pg_db" "$pg_user" "$pg_pass" || return 1

  log_info "Membangun Frontend React 19 (web/dist)..."
  (cd "$ROOT_DIR/web" && npm ci && npm run build) || return 1

  log_info "Mengkompilasi binary Go Mecoptera ke /usr/local/bin/mecoptera..."
  local tmp_bin="/tmp/mecoptera-bin.$$"
  go build -trimpath -ldflags="-s -w" -o "$tmp_bin" ./cmd/diptera || return 1
  run_priv install -m 0755 "$tmp_bin" /usr/local/bin/mecoptera
  rm -f "$tmp_bin"

  if has_cmd docker; then
    if ui_yesno "Gotenberg 8 (Render PDF)" "Docker terdeteksi. Jalankan container Gotenberg 8 lokal di port 3000 agar fitur ekspor PDF langsung aktif?" "no"; then
      if ! docker ps -a --format '{{.Names}}' | grep -qx 'mecoptera-gotenberg'; then
        run_priv docker run -d --name mecoptera-gotenberg --restart unless-stopped -p 127.0.0.1:3000:3000 gotenberg/gotenberg:8
      else
        run_priv docker start mecoptera-gotenberg
      fi
    fi
  else
    log_warn "Docker tidak terpasang — fitur render PDF membutuhkan service Gotenberg 8 di GOTENBERG_URL."
  fi

  local svc_user="${USER:-root}"
  if has_cmd systemctl; then
    log_info "Membuat & mengaktifkan systemd service 'mecoptera.service'..."
    local tmp_unit="/tmp/mecoptera.service.$$"
    cat >"$tmp_unit" <<EOF
[Unit]
Description=Mecoptera Standalone SOC Orchestration Engine
After=network.target postgresql.service

[Service]
Type=simple
User=${svc_user}
WorkingDirectory=${ROOT_DIR}
EnvironmentFile=${ROOT_DIR}/.env
ExecStart=/usr/local/bin/mecoptera
Restart=always
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF
    run_priv install -m 0644 "$tmp_unit" /etc/systemd/system/mecoptera.service
    rm -f "$tmp_unit"
    run_priv systemctl daemon-reload
    run_priv systemctl enable --now mecoptera.service
  fi

  if wait_for_healthz "$app_port"; then
    ui_msgbox "Instalasi Native Selesai" "Mecoptera Bare-Metal berhasil dibangun dan berjalan via systemd!\n\nURL Konsol Web : http://localhost:${app_port}\nBinary         : /usr/local/bin/mecoptera\nService        : mecoptera.service\n\nSilakan login sebagai Admin dan lengkapi model AI & Vault di Pipeline Studio."
  else
    ui_msgbox "Peringatan Startup" "Service telah dibuat, namun /healthz belum merespons.\nJalankan: sudo journalctl -u mecoptera -n 50"
  fi
}

# ---------- Health Check, Operations, Backup & Uninstall ----------

run_health_check() {
  local mode="${1:-tui}"
  local out=""
  out+="$(build_deps_report)\n"
  out+="--------------------------------------------------\n"

  if [[ -f "$ROOT_DIR/.env" ]]; then
    local perm port
    perm=$(stat -c '%a' "$ROOT_DIR/.env" 2>/dev/null || echo "?")
    port=$(read_env_val "$ROOT_DIR/.env" "APP_PORT" "8788")
    out+="$(printf ".env status        : ADA (izin: %s %s)" "$perm" "$([[ "$perm" == "600" ]] && echo 'OK' || echo 'DISARANKAN chmod 600')")\n"
    local hz
    hz=$(curl -fsS --max-time 3 "http://127.0.0.1:${port}/healthz" 2>/dev/null || true)
    if [[ -n "$hz" ]]; then
      out+="$(printf "Endpoint /healthz  : UP -> %s" "$hz")\n"
    else
      out+="$(printf "Endpoint /healthz  : DOWN (port %s tidak merespons)" "$port")\n"
    fi

    for key in A30_OLLAMA_URL ASOC_IRIS_BASE_URL SOC_IRIS_BASE_URL WAZUH_INDEXER_URL; do
      local url
      url=$(read_env_val "$ROOT_DIR/.env" "$key" "")
      if [[ -n "$url" ]]; then
        local code
        code=$(curl -k -s -o /dev/null -w '%{http_code}' --max-time 3 "$url" 2>/dev/null || echo "000")
        out+="$(printf "%-18s : %s (HTTP %s)" "$key" "$url" "$code")\n"
      fi
    done
  else
    out+=".env status        : BELUM ADA (jalankan menu Konfigurasi .env)\n"
  fi

  if [[ "$mode" == "cli" ]]; then
    printf "%b" "$out"
  else
    ui_msgbox "Health Check & Diagnostics" "$(printf "%b" "$out")"
  fi
}

manage_services() {
  cd "$ROOT_DIR" || return 1
  local action
  action=$(ui_menu "Kelola Layanan Mecoptera" "Pilih operasi layanan:" \
    "start"   "Jalankan layanan Mecoptera" \
    "stop"    "Hentikan layanan Mecoptera" \
    "restart" "Restart layanan Mecoptera" \
    "rebuild" "Update & Rebuild (git pull / build ulang)" \
    "logs"    "Lihat 60 baris log terbaru") || return 0

  local use_docker=0
  if [[ -f "$ROOT_DIR/docker-compose.yml" ]] && docker_compose_ok; then
    local dc_check
    dc_check=$(docker_compose_cmd)
    if [[ -n "$(run_priv $dc_check ps -q mecoptera 2>/dev/null || true)" ]]; then
      use_docker=1
    fi
  fi

  if [[ "$use_docker" -eq 1 ]]; then
    local dc
    dc=$(docker_compose_cmd)
    case "$action" in
      start)   run_priv $dc up -d ;;
      stop)    run_priv $dc stop ;;
      restart) run_priv $dc restart ;;
      rebuild) git pull --ff-only && run_priv $dc up -d --build ;;
      logs)
        local ltxt
        ltxt=$(run_priv $dc logs --tail=60 mecoptera 2>&1 || true)
        ui_msgbox "Log Docker Mecoptera" "$ltxt"
        ;;
    esac
  elif has_cmd systemctl && systemctl list-unit-files mecoptera.service >/dev/null 2>&1; then
    case "$action" in
      start)   run_priv systemctl start mecoptera.service ;;
      stop)    run_priv systemctl stop mecoptera.service ;;
      restart) run_priv systemctl restart mecoptera.service ;;
      rebuild)
        git pull --ff-only
        (cd "$ROOT_DIR/web" && npm ci && npm run build)
        go build -trimpath -ldflags="-s -w" -o /tmp/mecoptera-bin.$$ ./cmd/diptera
        run_priv install -m 0755 /tmp/mecoptera-bin.$$ /usr/local/bin/mecoptera
        rm -f /tmp/mecoptera-bin.$$
        run_priv systemctl restart mecoptera.service
        ;;
      logs)
        local jtxt
        jtxt=$(run_priv journalctl -u mecoptera.service -n 60 --no-pager 2>&1 || true)
        ui_msgbox "Log Systemd Mecoptera" "$jtxt"
        ;;
    esac
  else
    ui_msgbox "Layanan Belum Terpasang" "Tidak ditemukan container Docker maupun unit systemd mecoptera.service yang aktif."
  fi
}

backup_database() {
  cd "$ROOT_DIR" || return 1
  if [[ ! -f "$ROOT_DIR/.env" ]]; then
    ui_msgbox "Backup Gagal" "File .env belum ada."
    return 1
  fi
  local pg_db pg_user pg_pass backup_dir backup_file
  pg_db=$(read_env_val "$ROOT_DIR/.env" "POSTGRES_DB" "mecoptera")
  pg_user=$(read_env_val "$ROOT_DIR/.env" "POSTGRES_USER" "mecoptera")
  pg_pass=$(read_env_val "$ROOT_DIR/.env" "POSTGRES_PASSWORD" "")
  backup_dir="$ROOT_DIR/backups"
  mkdir -p "$backup_dir"
  chmod 700 "$backup_dir"
  backup_file="$backup_dir/mecoptera_$(date +%Y%m%d_%H%M%S).dump"

  if docker_compose_ok && [[ -n "$(run_priv $(docker_compose_cmd) ps -q postgres 2>/dev/null || true)" ]]; then
    local dc
    dc=$(docker_compose_cmd)
    run_priv $dc exec -T -e PGPASSWORD="$pg_pass" postgres pg_dump -U "$pg_user" -Fc "$pg_db" >"$backup_file"
  elif has_cmd pg_dump; then
    local pg_host pg_port
    pg_host=$(read_env_val "$ROOT_DIR/.env" "PGHOST" "127.0.0.1")
    pg_port=$(read_env_val "$ROOT_DIR/.env" "PGPORT" "5432")
    PGPASSWORD="$pg_pass" pg_dump -h "$pg_host" -p "$pg_port" -U "$pg_user" -Fc "$pg_db" >"$backup_file"
  else
    ui_msgbox "Backup Gagal" "Tidak ada container Postgres aktif maupun command pg_dump lokal."
    return 1
  fi
  chmod 600 "$backup_file"
  ui_msgbox "Backup Berhasil" "Backup terkompresi tersimpan aman di:\n\n  ${backup_file}\n\n(Izin file 0600; isi database tidak dicetak ke layar)."
}

uninstall_stack() {
  if ! ui_yesno "Konfirmasi Uninstall" "Hentikan dan hapus deployment Mecoptera dari host ini?" "yes"; then
    return 0
  fi
  local remove_volumes="no"
  if ui_yesno "Hapus Volume Data?" "PERINGATAN: Hapus juga volume database PostgreSQL (semua riwayat & Vault akan hilang)?" "yes"; then
    if ui_yesno "Konfirmasi Kedua" "Yakin 100% menghapus seluruh data database secara permanen?" "yes"; then
      remove_volumes="yes"
    fi
  fi

  cd "$ROOT_DIR" || return 1
  if docker_compose_ok && [[ -f "$ROOT_DIR/docker-compose.yml" ]]; then
    local dc
    dc=$(docker_compose_cmd)
    if [[ "$remove_volumes" == "yes" ]]; then
      run_priv $dc down -v || true
    else
      run_priv $dc down || true
    fi
  fi
  if has_cmd systemctl && systemctl list-unit-files mecoptera.service >/dev/null 2>&1; then
    run_priv systemctl disable --now mecoptera.service || true
    run_priv rm -f /etc/systemd/system/mecoptera.service
    run_priv systemctl daemon-reload || true
  fi
  run_priv rm -f /usr/local/bin/mecoptera
  ui_msgbox "Uninstall Selesai" "Layanan Mecoptera telah dihentikan & dibersihkan (file .env & backups tetap dipertahankan)."
}

# ---------- Interactive Menu Loop ----------

run_interactive_wizard() {
  detect_os
  offer_install_whiptail

  while true; do
    local choice
    choice=$(ui_menu "Mecoptera Setup Wizard" "Pilih aksi yang ingin dijalankan (OS: ${OS_ID}):" \
      "install-docker" "Install & Deploy Lengkap — Docker Stack (Recommended)" \
      "install-native" "Install & Deploy Lengkap — Native Bare-Metal (Go+Node+PG)" \
      "configure"      "Konfigurasi Environment (.env & Hash Admin)" \
      "health"         "Health Check & Cek Dependensi Sistem" \
      "manage"         "Kelola Layanan (Start / Stop / Restart / Rebuild / Logs)" \
      "backup"         "Backup Database PostgreSQL (pg_dump)" \
      "uninstall"      "Uninstall / Hentikan Stack" \
      "exit"           "Keluar") || break

    case "$choice" in
      install-docker) deploy_docker_stack || ui_msgbox "Gagal" "Instalasi Docker gagal. Periksa pesan di terminal." ;;
      install-native) deploy_native_baremetal || ui_msgbox "Gagal" "Instalasi Bare-Metal gagal. Periksa pesan di terminal." ;;
      configure)      wizard_configure_env "docker" || true ;;
      health)         run_health_check "tui" ;;
      manage)         manage_services ;;
      backup)         backup_database || true ;;
      uninstall)      uninstall_stack ;;
      exit)           break ;;
    esac
  done
}

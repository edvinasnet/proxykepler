#!/usr/bin/env bash
# proxykepler launcher: installs missing build dependencies, builds, runs.
#
#   ./start.sh            build (release) if needed and run
#   ./start.sh --debug    debug build (faster compile, slower app)
#   ./start.sh --yes      don't ask before installing anything
#   ./start.sh --check    only check/install dependencies, don't build or run
#   ./start.sh --keep-cache  don't trim the build cache (target/) before building
#   ./start.sh --headless [PORT]  proxy only, no window: traffic is logged to stdout
#
# macOS: uses Homebrew (installs rustup). Linux: rustup.rs installer + apt/dnf/pacman/zypper
# for GUI system libraries.

set -euo pipefail
cd "$(dirname "$0")"

PROFILE=release
ASSUME_YES=0
CHECK_ONLY=0
KEEP_CACHE=0
APP_ARGS=()
for a in "$@"; do
  case "$a" in
    --debug) PROFILE=debug ;;
    --yes|-y) ASSUME_YES=1 ;;
    --check) CHECK_ONLY=1 ;;
    --keep-cache) KEEP_CACHE=1 ;;
    -h|--help) sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) APP_ARGS+=("$a") ;;
  esac
done

bold() { printf '\033[1m%s\033[0m\n' "$*"; }
info() { printf '  \033[32m✓\033[0m %s\n' "$*"; }
warn() { printf '  \033[33m!\033[0m %s\n' "$*"; }
die()  { printf '  \033[31m✗\033[0m %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

confirm() {
  [ "$ASSUME_YES" = 1 ] && return 0
  [ -t 0 ] || die "$1 — re-run with --yes to allow installing non-interactively"
  read -r -p "  ? $1 [Y/n] " ans
  case "${ans:-y}" in [Yy]*) return 0 ;; *) return 1 ;; esac
}

OS="$(uname -s)"

# ---------------------------------------------------------------- Rust

# Add known cargo locations to PATH (brew's rustup is keg-only, so not linked).
for d in "$HOME/.cargo/bin" /opt/homebrew/opt/rustup/bin /usr/local/opt/rustup/bin; do
  [ -d "$d" ] && PATH="$d:$PATH"
done
export PATH

ensure_macos_toolchain() {
  if ! xcode-select -p >/dev/null 2>&1; then
    warn "Xcode Command Line Tools missing (needed for the linker)"
    xcode-select --install || true
    die "finish the Command Line Tools install dialog, then run ./start.sh again"
  fi
  info "Xcode Command Line Tools"

  if ! have brew; then
    warn "Homebrew not found"
    confirm "Install Homebrew (official installer, may ask for your password)?" || die "Homebrew required"
    /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
    for b in /opt/homebrew/bin/brew /usr/local/bin/brew; do
      [ -x "$b" ] && eval "$("$b" shellenv)"
    done
    have brew || die "Homebrew install failed"
  fi
  info "Homebrew"

  if ! have cargo; then
    warn "Rust not found"
    confirm "Install Rust via 'brew install rustup'?" || die "Rust required"
    brew install rustup
    PATH="$(brew --prefix rustup)/bin:$PATH"
  fi
}

ensure_linux_rust() {
  if ! have cargo; then
    warn "Rust not found"
    have curl || die "curl is required to install Rust"
    confirm "Install Rust via rustup.rs (user-local, no sudo)?" || die "Rust required"
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
    PATH="$HOME/.cargo/bin:$PATH"
  fi
}

ensure_linux_libs() {
  # Libraries needed to compile eframe (windowing, OpenGL, GTK file dialogs).
  local missing=0
  if have pkg-config; then
    for pc in gtk+-3.0 xkbcommon wayland-client x11; do
      pkg-config --exists "$pc" 2>/dev/null || { missing=1; break; }
    done
  else
    missing=1
  fi
  have cc || missing=1
  if [ "$missing" = 0 ]; then info "system libraries"; return; fi

  warn "some build libraries are missing"
  local cmd
  if have apt-get; then
    cmd="sudo apt-get update && sudo apt-get install -y build-essential pkg-config libgtk-3-dev libxkbcommon-dev libwayland-dev libx11-dev libxcursor-dev libxrandr-dev libxi-dev libgl1-mesa-dev"
  elif have dnf; then
    cmd="sudo dnf install -y gcc pkgconf-pkg-config gtk3-devel libxkbcommon-devel wayland-devel libX11-devel libXcursor-devel libXrandr-devel libXi-devel mesa-libGL-devel"
  elif have pacman; then
    cmd="sudo pacman -S --needed --noconfirm base-devel pkgconf gtk3 libxkbcommon wayland libx11 libxcursor libxrandr libxi mesa"
  elif have zypper; then
    cmd="sudo zypper install -y gcc pkg-config gtk3-devel libxkbcommon-devel wayland-devel libX11-devel libXcursor-devel libXrandr-devel libXi-devel Mesa-libGL-devel"
  else
    die "unknown package manager — install GTK3, xkbcommon, wayland, X11 and OpenGL dev packages manually (see README.md)"
  fi
  echo "    $cmd"
  confirm "Run the command above?" || die "system libraries required"
  bash -c "$cmd"
}

bold "proxykepler — checking dependencies"
case "$OS" in
  Darwin) ensure_macos_toolchain ;;
  Linux)  ensure_linux_rust; ensure_linux_libs ;;
  *)      have cargo || die "unsupported OS $OS — install Rust from https://rustup.rs" ;;
esac

# rustup installed but no toolchain selected yet (fresh brew install).
if have rustup && ! rustup show active-toolchain >/dev/null 2>&1; then
  rustup default stable
fi
have cargo || die "cargo still not found on PATH"
info "Rust $(rustc --version | awk '{print $2}')"


[ "$CHECK_ONLY" = 1 ] && { bold "all dependencies OK"; exit 0; }

# ---------------------------------------------------------------- build cache

# target/ is build cache only (no app data). It grows with every rebuild because cargo
# never deletes old artifacts, so trim it before building:
#   - release run: drop debug/test builds (target/debug) — not used to run the app;
#   - release output over RELEASE_MAX_GB: start it fresh (one full rebuild, a few minutes).
RELEASE_MAX_GB=5
size_kb() { [ -d "$1" ] && du -sk "$1" 2>/dev/null | awk '{print $1}' || echo 0; }
trim_cache() {
  local freed=0 kb
  if [ "$PROFILE" = release ] && [ -d target/debug ]; then
    kb=$(size_kb target/debug); rm -rf target/debug; freed=$((freed + kb))
  fi
  kb=$(size_kb "target/$PROFILE")
  if [ "$kb" -gt $((RELEASE_MAX_GB * 1024 * 1024)) ]; then
    rm -rf "target/$PROFILE"; freed=$((freed + kb))
    warn "build cache over ${RELEASE_MAX_GB} GB — full rebuild this time"
  fi
  [ "$freed" -gt 0 ] && info "build cache trimmed ($((freed / 1024)) MB freed)"
  return 0
}
[ "$KEEP_CACHE" = 1 ] || trim_cache

# ---------------------------------------------------------------- build & run

bold "building ($PROFILE)"
if [ "$PROFILE" = release ]; then
  cargo build --release --quiet
  BIN=target/release/proxykepler
else
  cargo build --quiet
  BIN=target/debug/proxykepler
fi

bold "starting proxykepler"
exec "$BIN" ${APP_ARGS[@]+"${APP_ARGS[@]}"}

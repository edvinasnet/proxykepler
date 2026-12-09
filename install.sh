#!/usr/bin/env bash
# proxykepler installer: builds a release binary and installs it as a desktop app.
# Running it again replaces the installed version (update).
#
#   ./install.sh              macOS: /Applications/proxykepler.app (~/Applications if not writable)
#                             Linux: ~/.local/bin/proxykepler + menu entry and icon
#   ./install.sh --update     git pull --ff-only first, then build and install
#   ./install.sh --yes        don't ask (install deps, quit the running app, replace)
#   ./install.sh --dir DIR    install there instead (macOS: folder for the .app; Linux: bin folder)
#   ./install.sh --uninstall  remove what a previous run installed (keeps settings + root CA)
#
# Dependencies are checked / installed like start.sh does (it calls `start.sh --check`).

set -euo pipefail
cd "$(dirname "$0")"

ASSUME_YES=0
UPDATE=0
UNINSTALL=0
DIR=""
while [ $# -gt 0 ]; do
  case "$1" in
    --yes|-y) ASSUME_YES=1 ;;
    --update) UPDATE=1 ;;
    --uninstall) UNINSTALL=1 ;;
    --dir) shift; DIR="${1:-}"; [ -n "$DIR" ] || { echo "--dir needs a folder"; exit 1; } ;;
    -h|--help) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option $1 (see --help)"; exit 1 ;;
  esac
  shift
done

bold() { printf '\033[1m%s\033[0m\n' "$*"; }
info() { printf '  \033[32m✓\033[0m %s\n' "$*"; }
warn() { printf '  \033[33m!\033[0m %s\n' "$*"; }
die()  { printf '  \033[31m✗\033[0m %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }
confirm() {
  [ "$ASSUME_YES" = 1 ] && return 0
  [ -t 0 ] || die "$1 — re-run with --yes to allow it non-interactively"
  read -r -p "  ? $1 [Y/n] " ans
  case "${ans:-y}" in [Yy]*) return 0 ;; *) return 1 ;; esac
}

OS="$(uname -s)"
VERSION=$(sed -n 's/^version = "\([0-9.]*\)"/\1/p' Cargo.toml | head -1)

# ---------------------------------------------------------------- uninstall

if [ "$UNINSTALL" = 1 ]; then
  case "$OS" in
    Darwin)
      for app in "${DIR:-/Applications}/proxykepler.app" "$HOME/Applications/proxykepler.app"; do
        [ -d "$app" ] && { rm -rf "$app"; info "removed $app"; }
      done ;;
    Linux)
      rm -f "${DIR:-$HOME/.local/bin}/proxykepler" "$HOME/.local/share/applications/proxykepler.desktop" \
            "$HOME/.local/share/icons/hicolor/256x256/apps/proxykepler.png"
      have update-desktop-database && update-desktop-database "$HOME/.local/share/applications" 2>/dev/null || true
      info "removed binary, menu entry and icon" ;;
  esac
  case "$OS" in
    Darwin) cfg="$HOME/Library/Application Support/proxykepler" ;;
    *)      cfg="${XDG_CONFIG_HOME:-$HOME/.config}/proxykepler" ;;
  esac
  warn "settings and the root CA were kept in $cfg; delete it by hand if you want it gone"
  warn "a trusted CA stays trusted: remove \"proxykepler CA\" in Keychain Access (macOS) or the system store"
  warn "(next time: ⚙ Settings › Data & privacy › Delete all data does both, before uninstalling)"
  exit 0
fi

# ---------------------------------------------------------------- update + build

if [ "$UPDATE" = 1 ]; then
  have git || die "git is required for --update"
  bold "updating sources"
  git pull --ff-only || die "git pull failed — commit or stash local changes first"
  VERSION=$(sed -n 's/^version = "\([0-9.]*\)"/\1/p' Cargo.toml | head -1)
fi

CHECK_ARGS=(--check)
[ "$ASSUME_YES" = 1 ] && CHECK_ARGS+=(--yes)
./start.sh "${CHECK_ARGS[@]}"

for d in "$HOME/.cargo/bin" /opt/homebrew/opt/rustup/bin /usr/local/opt/rustup/bin; do
  [ -d "$d" ] && PATH="$d:$PATH"
done
export PATH

bold "building proxykepler $VERSION (release)"
cargo build --release --quiet
BIN=target/release/proxykepler
[ -x "$BIN" ] || die "build produced no binary"

# ---------------------------------------------------------------- install

install_macos() {
  local app_dir="${DIR:-/Applications}"
  if [ -z "$DIR" ] && [ ! -w "$app_dir" ]; then
    app_dir="$HOME/Applications"
    warn "/Applications is not writable — installing to $app_dir"
  fi
  mkdir -p "$app_dir"
  local bundle="$app_dir/proxykepler.app"
  local stage
  stage="$(mktemp -d)"
  local app="$stage/proxykepler.app"
  mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
  cp "$BIN" "$app/Contents/MacOS/proxykepler"

  # Icon: the app draws its own mark; render it once and turn it into an .icns.
  local iconset="$stage/proxykepler.iconset"
  mkdir -p "$iconset"
  "$BIN" --write-icon "$stage/icon-1024.png" 1024
  for s in 16 32 128 256 512; do
    sips -z "$s" "$s" "$stage/icon-1024.png" --out "$iconset/icon_${s}x${s}.png" >/dev/null
    sips -z "$((s * 2))" "$((s * 2))" "$stage/icon-1024.png" --out "$iconset/icon_${s}x${s}@2x.png" >/dev/null
  done
  iconutil -c icns "$iconset" -o "$app/Contents/Resources/proxykepler.icns"

  cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>proxykepler</string>
  <key>CFBundleDisplayName</key><string>proxykepler</string>
  <key>CFBundleIdentifier</key><string>app.proxykepler.desktop</string>
  <key>CFBundleVersion</key><string>$VERSION</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleExecutable</key><string>proxykepler</string>
  <key>CFBundleIconFile</key><string>proxykepler</string>
  <key>LSMinimumSystemVersion</key><string>11.0</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>LSApplicationCategoryType</key><string>public.app-category.developer-tools</string>
  <key>NSHumanReadableCopyright</key><string>proxykepler</string>
</dict>
</plist>
PLIST
  # Ad-hoc signature: lets macOS start it without a "damaged" warning on Apple silicon.
  have codesign && codesign --force --sign - "$app" >/dev/null 2>&1 || true

  if pgrep -f "$bundle/Contents/MacOS/proxykepler" >/dev/null 2>&1; then
    confirm "proxykepler is running from $bundle — quit it now?" || die "quit proxykepler and run install.sh again"
    osascript -e 'tell application "proxykepler" to quit' >/dev/null 2>&1 || true
    sleep 1
  fi
  if [ -d "$bundle" ]; then
    local old
    old=$(defaults read "$bundle/Contents/Info.plist" CFBundleShortVersionString 2>/dev/null || echo "?")
    confirm "replace $bundle (version $old) with $VERSION?" || die "left as is"
    rm -rf "$bundle"
  fi
  cp -R "$app" "$bundle"
  rm -rf "$stage"
  info "installed $bundle"
  echo "    open -a proxykepler    (or Launchpad / Spotlight)"
  echo "    $bundle/Contents/MacOS/proxykepler --headless    runs the proxy without a window"
}

install_linux() {
  local bin_dir="${DIR:-$HOME/.local/bin}"
  mkdir -p "$bin_dir" "$HOME/.local/share/applications" "$HOME/.local/share/icons/hicolor/256x256/apps"
  if pgrep -x proxykepler >/dev/null 2>&1; then
    warn "proxykepler is running — the new version starts next time you open it"
  fi
  install -m 755 "$BIN" "$bin_dir/proxykepler"
  "$BIN" --write-icon "$HOME/.local/share/icons/hicolor/256x256/apps/proxykepler.png" 256
  cat > "$HOME/.local/share/applications/proxykepler.desktop" <<DESKTOP
[Desktop Entry]
Type=Application
Name=proxykepler
Comment=HTTP(S) debugging proxy
Exec=$bin_dir/proxykepler
Icon=proxykepler
Terminal=false
Categories=Development;Network;
Keywords=http;https;proxy;debug;network;
StartupWMClass=proxykepler
DESKTOP
  have update-desktop-database && update-desktop-database "$HOME/.local/share/applications" 2>/dev/null || true
  have gtk-update-icon-cache && gtk-update-icon-cache -q "$HOME/.local/share/icons/hicolor" 2>/dev/null || true
  info "installed $bin_dir/proxykepler + application menu entry"
  case ":$PATH:" in *":$bin_dir:"*) ;; *) warn "$bin_dir is not on your PATH (the menu entry works anyway)" ;; esac
}

bold "installing"
case "$OS" in
  Darwin) install_macos ;;
  Linux)  install_linux ;;
  *) die "install.sh supports macOS and Linux; on $OS use: cargo install --path ." ;;
esac

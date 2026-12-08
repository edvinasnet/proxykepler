#!/usr/bin/env bash
# Raise the app version in Cargo.toml (shown in the status bar).
#   scripts/bump-version.sh patch   # 0.2.0 -> 0.2.1  (fixes)
#   scripts/bump-version.sh minor   # 0.2.1 -> 0.3.0  (new features)
#   scripts/bump-version.sh major   # 0.3.0 -> 1.0.0  (big / breaking changes)
set -euo pipefail
cd "$(dirname "$0")/.."
part="${1:-patch}"
cur=$(sed -n 's/^version = "\([0-9]*\.[0-9]*\.[0-9]*\)"/\1/p' Cargo.toml | head -1)
IFS=. read -r ma mi pa <<<"$cur"
case "$part" in
  patch) pa=$((pa + 1)) ;;
  minor) mi=$((mi + 1)); pa=0 ;;
  major) ma=$((ma + 1)); mi=0; pa=0 ;;
  *) echo "usage: $0 patch|minor|major"; exit 1 ;;
esac
new="$ma.$mi.$pa"
# Only the [package] version line (first match).
awk -v new="$new" '!done && /^version = "/ { print "version = \"" new "\""; done=1; next } { print }' Cargo.toml > Cargo.toml.tmp
mv Cargo.toml.tmp Cargo.toml
cargo update -p proxykepler --quiet 2>/dev/null || true
echo "$cur -> $new"

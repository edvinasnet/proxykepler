#!/usr/bin/env bash
# Publish a release: raise the version, commit, tag vX.Y.Z and push.
# Everyone's app checks the tags and offers "⬆ Update to vX.Y.Z"; they update with ./update.sh.
#
#   scripts/release.sh patch      # 0.30.0 -> 0.30.1  (fixes)
#   scripts/release.sh minor      # 0.30.1 -> 0.31.0  (new features)
#   scripts/release.sh major      # 0.31.0 -> 1.0.0
#   scripts/release.sh --current  # tag the version already in Cargo.toml (no bump)
set -euo pipefail
cd "$(dirname "$0")/.."

part="${1:-}"
case "$part" in
  patch|minor|major|--current) ;;
  *) sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; exit 1 ;;
esac

die() { printf '  \033[31m✗\033[0m %s\n' "$*" >&2; exit 1; }
[ "$(git symbolic-ref --short -q HEAD)" = main ] || die "release from the main branch"
git diff --quiet && git diff --cached --quiet || die "commit or stash local changes first"
git pull --ff-only --quiet
git fetch --tags --quiet

if [ "$part" != --current ]; then
  scripts/bump-version.sh "$part"
fi
ver=$(sed -n 's/^version = "\([0-9.]*\)"/\1/p' Cargo.toml | head -1)
tag="v$ver"
git rev-parse -q --verify "refs/tags/$tag" >/dev/null && die "$tag already exists — use patch/minor/major"

if [ "$part" != --current ]; then
  git add Cargo.toml Cargo.lock
  git commit --quiet -m "Release $tag"
fi
git tag -a "$tag" -m "proxykepler $tag"
git push --quiet origin main "$tag"
echo "released $tag — colleagues' apps will offer the update (checked at start and every 6 h)"

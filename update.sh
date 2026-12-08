#!/usr/bin/env bash
# Update proxykepler to the newest code and reinstall the app.
#
#   ./update.sh           pull, rebuild, reinstall (quits a running proxykepler), open it again
#   ./update.sh --check   only show the installed / this folder's / latest released version
#
# Releases are git tags vX.Y.Z on the git remote; without tags it simply pulls the newest commit.

set -euo pipefail
cd "$(dirname "$0")"

CHECK=0
PAUSE=0
for a in "$@"; do
  case "$a" in
    --check) CHECK=1 ;;
    --pause) PAUSE=1 ;;   # keep the terminal window open at the end (used when the app starts us)
    -h|--help) sed -n '2,7p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option $a (see --help)"; exit 1 ;;
  esac
done

bold() { printf '\033[1m%s\033[0m\n' "$*"; }
info() { printf '  \033[32m✓\033[0m %s\n' "$*"; }
warn() { printf '  \033[33m!\033[0m %s\n' "$*"; }
finish() {
  local code=$?
  if [ "$PAUSE" = 1 ] && [ -t 0 ]; then
    echo
    read -r -p "Press Enter to close this window " _ || true
  fi
  exit "$code"
}
trap finish EXIT
die() { printf '  \033[31m✗\033[0m %s\n' "$*" >&2; exit 1; }

command -v git >/dev/null 2>&1 || die "git is required"
version_of() { sed -n 's/^version = "\([0-9.]*\)"/\1/p' "$1" | head -1; }

installed=""
if [ "$(uname -s)" = Darwin ]; then
  for app in /Applications/proxykepler.app "$HOME/Applications/proxykepler.app"; do
    if [ -d "$app" ]; then
      installed=$(defaults read "$app/Contents/Info.plist" CFBundleShortVersionString 2>/dev/null || true)
      break
    fi
  done
fi

bold "checking for updates"
git fetch --tags --quiet origin || warn "could not reach the git remote (offline? no access?)"
latest=$(git tag -l 'v[0-9]*' --sort=-v:refname | head -1)
echo "  installed app:   ${installed:-unknown}"
echo "  this folder:     $(version_of Cargo.toml)"
echo "  latest release:  ${latest:-none yet}"

if [ "$CHECK" = 1 ]; then
  have="${installed:-$(version_of Cargo.toml)}"
  if [ -n "$latest" ] && [ "${latest#v}" != "$have" ] && [ "$(printf '%s\n%s\n' "${latest#v}" "$have" | sort -V | tail -1)" != "$have" ]; then
    info "update available: run ./update.sh"
  else
    info "nothing newer released"
  fi
  exit 0
fi

if ! git diff --quiet || ! git diff --cached --quiet; then
  die "this folder has local changes — commit or stash them first (git status)"
fi
if ! git symbolic-ref -q HEAD >/dev/null; then
  warn "not on a branch — switching to main"
  git checkout --quiet main
fi

./install.sh --update --yes

if [ "$(uname -s)" = Darwin ]; then
  open -a proxykepler >/dev/null 2>&1 || true
fi
info "proxykepler is up to date ($(version_of Cargo.toml))"

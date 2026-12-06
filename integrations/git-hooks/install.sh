#!/bin/bash
# Install AIGENT-SECURITY pre-commit hook into current repo.
set -euo pipefail
REPO_ROOT="$(git rev-parse --show-toplevel)"
HOOK="$REPO_ROOT/.git/hooks/pre-commit"

if [ -e "$HOOK" ] && ! grep -qE "AIGENT-SECURITY|TSAR" "$HOOK"; then
  echo "ERROR: $HOOK exists and was not installed by AIGENT-SECURITY. Back up and remove first."
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cp "$SCRIPT_DIR/pre-commit" "$HOOK"
chmod +x "$HOOK"

if [ ! -d "$REPO_ROOT/.aigent-security" ] && [ ! -d "$REPO_ROOT/.tsar" ]; then
  git clone --depth 1 https://github.com/mohamedelghazali/AIGENT-SECURITY.git "$REPO_ROOT/.aigent-security"
fi

echo "AIGENT-SECURITY pre-commit hook installed"

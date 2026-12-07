#!/usr/bin/env bash
# Download the SigmaHQ rule set into ./sigma (only rules/windows is used).
set -euo pipefail
dest="${1:-sigma}"
if [ -d "$dest/.git" ]; then
  git -C "$dest" pull --ff-only
else
  git clone --depth 1 https://github.com/SigmaHQ/sigma.git "$dest"
fi
echo "Sigma rules: $dest/rules/windows"

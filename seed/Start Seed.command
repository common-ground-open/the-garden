#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
if command -v python3 >/dev/null 2>&1; then
  exec python3 start_seed.py
else
  echo "Python 3.9+ was not found on PATH. Install Python 3 and double-click again."
  read -r -p "Press Enter to close..."
  exit 1
fi

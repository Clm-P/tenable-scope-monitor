#!/usr/bin/env bash
# Wrapper: load config.env and run the scope monitor once.
# Usable directly or from a cron task.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONFIG="${SC_CONFIG:-$DIR/config.env}"

if [[ ! -f "$CONFIG" ]]; then
  echo "config not found: $CONFIG  (copy config.env.example -> config.env)" >&2
  exit 1
fi

# Load config without leaking it into the environment of other processes.
set -a
# shellcheck disable=SC1090
source "$CONFIG"
set +a

exec python3 "$DIR/sc_scope.py" "$@"

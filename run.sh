#!/bin/sh
# Build and start Dune locally: http://127.0.0.1:8099/
#
#   ./run.sh                     # build + serve
#   DUNE_DB=/path/x.db ./run.sh
#   PORT=8100 ./run.sh
#
# Stop with Ctrl+C (the server shuts down cleanly on SIGINT).
set -eu

cd "$(dirname "$0")"

PORT="${PORT:-8099}"
DEFAULT_DB="$HOME/.local/share/dune/p3.db"

if [ -z "${DUNE_DB:-}" ]; then
  DUNE_DB="$DEFAULT_DB"
fi
mkdir -p "$(dirname "$DUNE_DB")"

if lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1; then
  echo "error: 127.0.0.1:$PORT is already in use:" >&2
  lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >&2
  echo "Stop that process first (kill <PID>) or set PORT=..." >&2
  exit 1
fi

. ./dev.sh
mkdir -p .cache/bin
echo "building..."
go build -o .cache/bin/dune ./cmd/dune

# NVD API key from the macOS keychain (without it NVD runs at a much lower rate).
if NVD_API_KEY="$(security find-generic-password -s nvd-api-key -w 2>/dev/null)"; then
  export NVD_API_KEY
else
  echo "warning: no nvd-api-key in the keychain; NVD will run at the low rate." >&2
fi

export DUNE_DB
export DUNE_LISTEN="127.0.0.1:$PORT"
export DUNE_BASE_URL="http://127.0.0.1:$PORT"

echo "database: $DUNE_DB"
echo "address:  $DUNE_BASE_URL/"
exec .cache/bin/dune serve

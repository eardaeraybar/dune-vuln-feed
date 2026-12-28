# Source this before any go command:  . ./dev.sh
# Keeps the Go caches inside the workspace. With a vendor/ folder
# (`go mod vendor`) the toolchain also works offline.
export GOCACHE="$PWD/.cache/go-build"
export GOTMPDIR="$PWD/.cache/tmp"
if [ -d vendor ]; then
  export GOTOOLCHAIN=local GOFLAGS=-mod=vendor GOPROXY=off GOSUMDB=off
fi
mkdir -p "$GOCACHE" "$GOTMPDIR"

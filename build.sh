#!/bin/sh
# Tests, then builds for Windows, macOS and Linux (x64 + arm64) into dist/.
set -e
cd "$(dirname "$0")"
go vet ./...
go test ./...
rm -rf dist
mkdir dist
build() { GOOS=$1 GOARCH=$2 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o "dist/$3" ./cmd/dune; }
build windows amd64 dune.exe
build windows arm64 dune-arm64.exe
build darwin arm64 dune-mac
build darwin amd64 dune-mac-intel
build linux amd64 dune-linux
build linux arm64 dune-linux-arm64
cp LICENSE NOTICE THIRD_PARTY_NOTICES.txt dist/
ls -lh dist

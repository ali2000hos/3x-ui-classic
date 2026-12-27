#!/bin/sh
# Everything that must pass before a commit. Needs Docker only (Go is not required on the host).
set -eu
cd "$(dirname "$0")/.."
for f in x-ui.sh install.sh update.sh; do bash -n "$f"; done
# upstream releases are 3.x: nothing may fetch and run them
if grep -rniE 'mhsanaei/3x-ui/(main|master|raw)|repos/mhsanaei/3x-ui/releases' x-ui.sh web main.go; then echo 'FAIL: upstream fetch URL' >&2; exit 1; fi
docker run --rm -v "$PWD":/src:ro -v xui-gomod:/go/pkg/mod -v xui-gocache:/root/.cache/go-build -w /src golang:1.26 \
  sh -c 'test -z "$(gofmt -l .)" && go vet ./... && go test ./...'
echo OK

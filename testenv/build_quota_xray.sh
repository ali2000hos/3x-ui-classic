#!/bin/sh
# Use exactly the same verified source as the optional packaged binary.
set -eu
exec sh "$(dirname "$0")/../scripts/build-quota-xray.sh" "$@"

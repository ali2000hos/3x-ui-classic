#!/bin/bash
# Updates an installed panel. Takes what install.sh takes: a package file, a release tag,
# or nothing for the latest release of this fork.
exec bash "$(dirname "$(readlink -f "$0")")/install.sh" --update "$@"

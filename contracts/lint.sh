#!/usr/bin/env bash
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$here"

REDOCLY_VERSION="${REDOCLY_VERSION:-1.34.5}"

grn() { printf '\033[32m%s\033[0m\n' "$*"; }

echo "==> [1/3] buf lint"
( cd proto && buf lint )
grn "    buf lint: OK"

# The baseline `buf breaking` measures against: the last published release of
# this repository, not `main`. Against `main`, a push to `main` compared main
# with itself, and nothing measured a change against what was released. From the
# contract freeze (EC-6) until GA the baseline is the latest release candidate,
# so every change is measured against the frozen contract; at GA it moves to
# v2.0.0, and later to each new final release. It is fetched from GitHub, so
# consumers that run this script on their vendored copy check against the same
# tag.
BREAKING_BASELINE="v2.0.0-rc.1"
CONTRACTS_GIT="https://github.com/SessionLayer/Contracts.git"

echo "==> [2/3] buf breaking (against ${BREAKING_BASELINE})"
( cd proto && buf breaking --against "${CONTRACTS_GIT}#tag=${BREAKING_BASELINE},subdir=contracts/proto" )
grn "    buf breaking: OK (baseline ${BREAKING_BASELINE})"

echo "==> [3/3] redocly lint (OpenAPI 3.1)"
npx --yes "@redocly/cli@${REDOCLY_VERSION}" lint openapi/openapi.yaml
grn "    redocly lint: OK"

grn "==> contracts: all checks passed"

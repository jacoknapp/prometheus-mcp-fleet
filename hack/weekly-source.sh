#!/usr/bin/env bash
# Copyright The prometheus-mcp-fleet Authors.
# SPDX-License-Identifier: Apache-2.0
# Map the immutable original release to a pinned compatibility-only backport.
# Refuse unexpected ancestry or a moved tag; do not select floating branches.
set -euo pipefail
tag=${1:?release tag}
release=${2:?release commit}
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ && "$release" =~ ^[0-9a-f]{40}$ ]]
[[ "$(git rev-list -n 1 "refs/tags/$tag")" == "$release" ]]
case "$tag" in
  v0.1.0) original=34ad4caa7620eac834d9e42307ffe92511fb5b66; patched=9d6e969fa88d0f8af003a54933c1a607ef77e576 ;;
  v0.8.2) original=58e8d9c4fce294234dd317e4cbda676decae4fbb; patched=5595932d755705892ca7d707ff157cf1f6b63624 ;;
  v0.9.0) original=7eca572b1e5b9390bdb38e97cac07d959af35cf0; patched=0850a4043bc16a8e4e166b52246d5f2ae6be2122 ;;
  *) printf '%s\n' "$release"; exit 0 ;;
esac
[[ "$release" == "$original" ]]
[[ "$(git rev-list --parents -n 1 "$patched")" == "$patched $release" ]]
expected=$'internal/hubapi/public_test.go\ninternal/tunnel/grpctun/serveconn.go'
[[ "$(git diff --name-only "$release" "$patched")" == "$expected" ]]
printf '%s\n' "$patched"

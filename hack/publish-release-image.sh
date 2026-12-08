#!/usr/bin/env bash
# Copyright The prometheus-mcp-fleet Authors.
# SPDX-License-Identifier: Apache-2.0
# Promote the scanned OCI archive to a registry by digest, retaining all child
# manifests, BuildKit attestations and layers. Uses the runner's Docker login.
set -euo pipefail
candidate=${1:?directory containing image.tar and digest}
image=${2:?destination image repository}
digest=$(cat "$candidate/digest")
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]
source="oci-archive:$candidate/image.tar"
actual=$(skopeo inspect --raw "$source" | sha256sum)
[[ "${actual%% *}" == "${digest#sha256:}" ]]
ref="docker://$image@$digest"
skopeo copy --all --preserve-digests "$source" "$ref"
actual=$(skopeo inspect --raw "$ref" | sha256sum)
[[ "${actual%% *}" == "${digest#sha256:}" ]]
echo "Published $image@$digest"
if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
  printf 'digest=%s\n' "$digest" >> "$GITHUB_OUTPUT"
fi

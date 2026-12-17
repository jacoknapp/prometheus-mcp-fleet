#!/usr/bin/env bash
# Copyright The prometheus-mcp-fleet Authors.
# SPDX-License-Identifier: Apache-2.0
# Promote both signed indexes. Check both immutable tags before mutating either
# repository. --check-only performs this preflight before packaging charts.
set -euo pipefail
namespace=${1:?repository namespace}
version=${2:?full version or rebuild tag}
digests=${3:?downloaded digest artifact directory}
channels=${4:?true for stable, refresh for current, minor for prior lines, false for immutable only}
[[ "$channels" == true || "$channels" == false || "$channels" == refresh || "$channels" == minor ]]
[[ $# == 4 || ($# == 5 && "$5" == --check-only) ]]
if [[ "$channels" == refresh || "$channels" == minor ]]; then
  [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+-build\.[1-9][0-9]*$ ]]
elif [[ "$channels" == true ]]; then
  [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
fi
version_key() {
  if [[ "$1" == *-build.* ]]; then
    echo "${1/-build./.}"
  else
    echo "$1.0"
  fi
}
declare -A approved
lookup=$(mktemp -d)
trap 'rm -rf "$lookup"' EXIT
remote_digest() {
  local hash
  if skopeo inspect --raw "docker://$1" > "$lookup/manifest" 2> "$lookup/error"; then
    hash=$(sha256sum "$lookup/manifest")
    echo "sha256:${hash%% *}"
  elif ! grep -Eiq 'manifest unknown|name unknown|repository name not known to registry' "$lookup/error"; then
    cat "$lookup/error" >&2
    return 1
  fi
}
for component in hub spoke; do
  image="$namespace/$component"
  digest=$(cat "$digests/image-digest-$component/$component")
  [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]
  [[ "$(remote_digest "$image@$digest")" == "$digest" ]]
  approved[$component]=$digest
  existing=$(remote_digest "$image:$version")
  if [[ -n "$existing" && "$existing" != "$digest" ]]; then
    echo "::error::$image:$version already names $existing. Expected $digest."
    exit 1
  fi
done
if [[ ${5:-} == --check-only ]]; then exit 0; fi

for component in hub spoke; do
  image="$namespace/$component"
  digest=${approved[$component]}
  publish_tags=("$version")
  if [[ "$channels" == true ]]; then
    publish_tags+=("${version%.*}" latest)
  elif [[ "$channels" == refresh || "$channels" == minor ]]; then
    release="${version%-build.*}"
    publish_tags+=("${release%.*}")
    if [[ "$channels" == refresh ]]; then publish_tags+=(latest); fi
  fi
  for tag in "${publish_tags[@]}"; do
    existing=$(remote_digest "$image:$tag")
    if [[ "$existing" == "$digest" ]]; then continue; fi
    if [[ -n "$existing" ]]; then
      if [[ "$tag" == "$version" ]]; then echo "::error::$image:$tag changed during promotion"; exit 1; fi
      # A retry of an older release may follow a newer signed release.
      previous=$(skopeo --override-os linux --override-arch amd64 inspect --config "docker://$image@$existing" |
        jq -er '.config.Labels["org.opencontainers.image.version"]')
      # Treat an original release as build zero, then compare numeric fields.
      [[ "$previous" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-build\.[1-9][0-9]*)?$ ]]
      prior=$(version_key "$previous")
      next=$(version_key "$version")
      if [[ "$(printf '%s\n' "$prior" "$next" | sort -V | tail -1)" != "$next" ]]; then continue; fi
    fi
    skopeo copy --all --preserve-digests "docker://$image@$digest" "docker://$image:$tag"
    [[ "$(remote_digest "$image:$tag")" == "$digest" ]]
    echo "Published $image:$tag at $digest"
  done
done

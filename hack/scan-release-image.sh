#!/usr/bin/env bash
# Copyright The prometheus-mcp-fleet Authors.
# SPDX-License-Identifier: Apache-2.0
# Scan both exact platform manifests in a Buildx OCI export. The per-platform
# layouts remain available for Grype. Run from the scan report directory.
set -euo pipefail
mode=${1:?release or weekly}
component=${2:?hub or spoke}
archive=${3:?OCI archive}
digest=${4:?Buildx index digest}
work=${5:?fresh scan directory}
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]
[[ "$component" == hub || "$component" == spoke ]]
options=(--scanners vuln)
case "$mode" in
  release) options=(--scanners 'vuln,secret' --ignore-unfixed --exit-code 1) ;;
  weekly) ;;
  *) exit 2 ;;
esac
mkdir -p "$work/layout" "${TRIVY_CACHE:?Trivy cache directory}"
tar xf "$archive" -C "$work/layout"
index="$work/layout/blobs/sha256/${digest#sha256:}"
# Verify compressed layer, config, manifest and attestation bytes against their
# addresses before a scanner or a registry can reuse a cached blob.
for blob in "$work/layout/blobs/sha256/"*; do
  hex=${blob##*/}
  [[ "$hex" =~ ^[0-9a-f]{64}$ ]]
  printf '%s  %s\n' "$hex" "$blob"
done | sha256sum --check --strict --status
jq -e --arg digest "$digest" '.manifests | length == 1 and .[0].digest == $digest' \
  "$work/layout/index.json" >/dev/null

# Require exactly one runnable image for each supported architecture. BuildKit
# also emits attestation manifests, each bound to one of those image digests.
jq -e '
  .manifests as $manifests | [$manifests[] | select(.platform.os == "linux")] as $images
  | ($images | map(.platform.architecture) | sort) == ["amd64","arm64"]
    and all($images[]; .digest as $image |
      any($manifests[]; .annotations["vnd.docker.reference.digest"] == $image
        and .annotations["vnd.docker.reference.type"] == "attestation-manifest"))
    and all($manifests[];
      .mediaType == "application/vnd.oci.image.manifest.v1+json" and
      (.digest | test("^sha256:[0-9a-f]{64}$")) and
      (.platform.os == "linux" or
        (.platform == {"architecture":"unknown","os":"unknown"} and
         .annotations["vnd.docker.reference.type"] == "attestation-manifest" and
         (.annotations["vnd.docker.reference.digest"] as $ref | any($images[]; .digest == $ref)))))
' "$index" >/dev/null

for arch in amd64 arm64; do
  view="$work/$arch"
  mkdir "$view"
  cp "$work/layout/oci-layout" "$view/"
  ln -s ../layout/blobs "$view/blobs"
  jq --arg arch "$arch" '{schemaVersion, mediaType,
    manifests: [.manifests[] | select(.platform.os == "linux" and .platform.architecture == $arch)]}' \
    "$index" > "$view/index.json"
  child=$(jq -er '.manifests[0].digest' "$view/index.json")
  manifest="$view/blobs/sha256/${child#sha256:}"
  config=$(jq -er '.config.digest | select(test("^sha256:[0-9a-f]{64}$"))' "$manifest")
  input="/images/$arch"
  report="trivy-$component-$arch.json"
  echo "Scanning $component linux/$arch at $child (index $digest)"
  if ! docker run --rm -v "$work:/images:ro" -v "$TRIVY_CACHE:/root/.cache/trivy" \
    -e TRIVY_DB_REPOSITORY=ghcr.io/aquasecurity/trivy-db:2 \
    -e TRIVY_JAVA_DB_REPOSITORY=ghcr.io/aquasecurity/trivy-java-db:1 -e GITHUB_TOKEN \
    "${TRIVY_IMAGE:?pinned Trivy image}" image --skip-version-check --format json --list-all-pkgs \
    --severity HIGH,CRITICAL "${options[@]}" --input "$input" > "$report"; then
    # Print finding IDs and targets only. Secret scanner matches can be sensitive.
    jq -r '.Results[]? | .Target as $target |
      (.Vulnerabilities[]? | [$target,.Severity,.VulnerabilityID,.PkgName]),
      (.Secrets[]? | [$target,.Severity,.RuleID]) | @tsv' "$report" >&2
    echo "::error::Trivy rejected $component linux/$arch ($child)"
    exit 1
  fi
  # A clean inventory still includes the Debian base and the Go entrypoint.
  jq -es --arg input "$input" --arg config "$config" --arg arch "$arch" '
    def has_packages: .Packages | type == "array" and length > 0
      and all(.[]; type == "object" and (.Name | type == "string" and length > 0));
    def valid_findings:
      (has("Vulnerabilities") | not) or (.Vulnerabilities |
        type == "array" and all(.[];
          type == "object" and (.Severity == "HIGH" or .Severity == "CRITICAL")
          and ((has("FixedVersion") | not) or (.FixedVersion | type == "string"))));
    length == 1 and (.[0] |
      .SchemaVersion == 2 and .ArtifactType == "container_image" and .ArtifactName == $input
      and (.Metadata | .ImageID == $config and (.ImageConfig | .os == "linux" and .architecture == $arch))
      and (.Results | type == "array" and all(.[]; type == "object" and valid_findings)
        and any(.[]; .Class == "os-pkgs" and .Type == "debian" and has_packages)
        and any(.[]; .Class == "lang-pkgs" and .Type == "gobinary"
          and .Target == "usr/local/bin/app" and has_packages)))
  ' "$report" >/dev/null || { echo "::error::Incomplete or mismatched Trivy report for $component linux/$arch ($child)"; exit 1; }
done

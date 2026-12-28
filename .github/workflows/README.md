# Workflows

Everything CI does for `prometheus-mcp-fleet`, what it is allowed to touch, and
how to do it by hand when GitHub Actions is unavailable.

Four rules hold across every file here. If you are adding a workflow, they are
not negotiable:

1. **Every action is pinned by full 40-character commit SHA**, with a trailing
   `# vX.Y.Z` comment — `actions/*` included. Renovate refreshes both the SHA
   and the comment. A floating tag is a remote-code-execution primitive that
   updates itself.
2. **`permissions:` is `contents: read` at the workflow level**, and any job
   needing more declares exactly what it needs and nothing else.
3. **`step-security/harden-runner` is the first step of every job** —
   `egress-policy: audit` on CI, `block` with an explicit allow-list on anything
   that can publish or sign.
4. **Nothing privileged runs on a fork pull request.** There is no
   `pull_request_target` anywhere in this repository, and there is no reason to
   add one: a fork PR gets `contents: read` and no secrets.

---

## What runs when

| Workflow | Trigger | What it does | Permissions above the default | Secrets |
|---|---|---|---|---|
| [`ci.yml`](ci.yml) | `pull_request`, `push: main` | `golangci-lint` v2 + `gofmt` + `go vet`; `go test -race -covermode=atomic` with the coverage percentage in the step summary and a hard floor; cross-compile matrix (linux/darwin × amd64/arm64); `govulncheck`; `buf lint`/`format`/`breaking` vs `main`; `tidy-check`; `generate-check`; `arch` (layering + dependency budget, `test/arch`) | none | none |
| [`chart.yml`](chart.yml) | `pull_request`, `push: main` | Lints and renders every `ci/` fixture, runs Helm unit tests and template guard tests, validates against Kubernetes 1.28 / 1.31 / 1.34 with `kubeconform`, and checks chart versions and generated docs. Use `make e2e` for a live install. | none | none |
| [`mutation.yml`](mutation.yml) | Sunday 04:00 UTC, `workflow_dispatch` | Eight parallel shards report Gremlins efficacy against per-package floors. A manual run with an explicit package list uses one job. Each shard uploads its own log. | none | none |
| [`release.yml`](release.yml) | `push: tags v*` | GoReleaser (binaries, archives, checksums, SBOMs, source archive, GitHub Release); Trivy scans the exact amd64 and arm64 children of both OCI indexes. Once all scans pass, the workflow copies the indexes to GHCR by digest, attaches SLSA provenance, SBOM attestations and Cosign signatures, then publishes release tags after the binary and chart jobs succeed. Both charts package the release `appVersion` and the published image digests, then are pushed as OCI and Cosign-signed. Images are tagged `X.Y.Z`, `X.Y` and `latest`, with the last two reserved for non-prereleases. | `contents: write` (release only), `packages: write`, `id-token: write`, `attestations: write` | `GITHUB_TOKEN` only |
| [`weekly-rebuild.yml`](weekly-rebuild.yml) | `schedule: 0 6 * * 1`, `workflow_dispatch` | Rebuilds the selected release tag (or its pinned legacy compatibility commit) onto a signature-verified upstream runtime digest shared by both scans and publishes `X.Y.Z-build.N`, after scanning all four platform images with Trivy and Grype and signing and attesting both approved indexes, and opens or updates one tracking issue when a new unfixable HIGH/CRITICAL appears | `packages: write`, `id-token: write`, `attestations: write`, `issues: write` | `GITHUB_TOKEN` only |
| [`codeql.yml`](codeql.yml) | `pull_request`, `push: main`, weekly Tue `04:41 UTC` | CodeQL for Go with `security-extended` | `security-events: write`, `actions: read` | none |
| [`scorecard.yml`](scorecard.yml) | `push: main`, weekly Wed `05:23 UTC`, `workflow_dispatch` | OpenSSF Scorecard, SARIF uploaded to code scanning and published to the OpenSSF API | `security-events: write`, `id-token: write`, `actions: read`, `checks/issues/pull-requests: read` | none |
| [`stale.yml`](stale.yml) | daily `01:07 UTC`, `workflow_dispatch` | Conservative stale policy: issues 90d to stale / 30d to close, PRs 45d to stale and never auto-closed, generous exempt labels | `issues: write`, `pull-requests: write` | none |

**No workflow in this repository uses a PAT.** GHCR pushes authenticate with the
job's `GITHUB_TOKEN`; cosign and the attestation actions are keyless via the
job's OIDC token. If you find yourself wanting a PAT, you almost certainly want
a GitHub App token or a different job boundary instead.

---

## Required status checks

Point branch protection at the two aggregate jobs, not the individual ones, so
adding a job later does not mean editing the protection rule:

- `ci-required` (from `ci.yml`)
- `chart-required` (from `chart.yml`)

There is no end-to-end job. `test/e2e` still exists and `make e2e` still runs
it against a real kind cluster, but it is run by hand, not by any workflow, so
nothing in CI installs the charts into a live cluster.

---

## One-time repository setup

These are not in code and CI cannot create them:

1. **Dependabot security updates** — Settings → Code security → enable.
   `.github/dependabot.yml` disables Dependabot *version* updates for `gomod`
   and `docker` (Renovate owns those) but security updates are a separate
   switch and must be on.
2. **Private vulnerability reporting** — Settings → Code security → enable.
   `SECURITY.md` sends reporters there.
3. **Branch protection on `main`** — require the two checks above, require a
   Code Owner review, and require linear history.
4. **Actions permissions** — Settings → Actions → General → "Allow enterprise,
   and select non-enterprise, actions and reusable workflows", listing the
   action owners used here. Also set the default workflow token to read-only.
5. **GHCR package visibility** — the first push creates the packages as private.
   Make `prometheus-mcp-fleet/hub`, `prometheus-mcp-fleet/spoke` and both chart
   packages public, and link them to this repository so `GITHUB_TOKEN` retains
   write access.

---

## Cutting a release by hand

For when Actions is down, GitHub is degraded, or you need a release from a
machine you control. It needs `go`, `docker` with a multi-platform Buildx
builder, `skopeo`, `jq`, `yq`, `helm`, `cosign`, `syft`, `goreleaser` and `gh`.

Everything below assumes the tag already exists and is pushed.

### 0. Set the variables the workflow would have computed

```bash
export TAG=v1.2.3
export VERSION=${TAG#v}                          # charts use the v-less form
export COMMIT=$(git rev-list -n1 "$TAG")
export SOURCE_DATE_EPOCH=$(git log -1 --pretty=%ct "$TAG")
export REGISTRY=ghcr.io/jacoknapp/prometheus-mcp-fleet
export CHART_REGISTRY=ghcr.io/jacoknapp/charts

git checkout "$TAG"
git status --porcelain   # MUST be empty. A dirty tree means a lying build stamp.
```

`SOURCE_DATE_EPOCH` is the tagged commit's committer time and is what makes the
build reproducible — the weekly rebuild reuses the same value so the compiled
binary is byte-identical and only the base layer differs. Do not substitute
`date +%s` here; that quietly destroys the property.

### 1. Log in to GHCR

Use a token with `write:packages`, and prefer a short-lived one.

```bash
echo "$GHCR_TOKEN" | docker login ghcr.io -u jacoknapp --password-stdin
echo "$GHCR_TOKEN" | helm registry login ghcr.io --username jacoknapp --password-stdin
```

### 2. Binaries, checksums, SBOMs and the GitHub Release

```bash
export GITHUB_TOKEN=...        # repo scope, for creating the Release
goreleaser release --clean
```

Artifacts land in `dist/`. `checksums.txt` is cosign-signed by GoReleaser's
`signs:` block; that needs an interactive Sigstore browser flow when it is not
running under an OIDC-providing CI. If you cannot do the keyless flow, run
`goreleaser release --clean --skip=sign` and say so in the release notes rather
than pretending an unsigned artifact is signed.

### 3. Images

Keep the OCI archives and their approved digests until the release succeeds.
Use the scanner image pin from `release.yml`. Both scans must pass before the
first registry copy.

```bash
set -euo pipefail
work=$(mktemp -d)
export TRIVY_CACHE="$work/trivy-cache"
export TRIVY_IMAGE=$(yq -r '.jobs.scan.steps[] | select(.env.TRIVY_IMAGE) | .env.TRIVY_IMAGE' .github/workflows/release.yml)
for component in hub spoke; do
  candidate="$work/$component"
  mkdir -p "$candidate"
  docker buildx build --platform linux/amd64,linux/arm64 --pull \
    --output "type=oci,dest=$candidate/image.tar" --metadata-file "$candidate/build.json" \
    --provenance mode=max \
    --sbom generator=mirror.gcr.io/docker/buildkit-syft-scanner:stable-1@sha256:ae4f3b554449e7e25548e7d8ccc029d17357348e30c6e3df01b92bc93654d6a9 \
    --build-arg COMPONENT="$component" --build-arg VERSION="$VERSION" \
    --build-arg COMMIT="$COMMIT" --build-arg SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" .
  jq -er '."containerimage.digest"' "$candidate/build.json" > "$candidate/digest"
  (cd "$candidate" && "$OLDPWD/hack/scan-release-image.sh" release "$component" \
    "$candidate/image.tar" "$(cat digest)" "$candidate/scans")
done

for component in hub spoke; do
  candidate="$work/$component"
  digest=$(cat "$candidate/digest")
  image="$REGISTRY/$component"
  hack/publish-release-image.sh "$candidate" "$image"
  cosign sign --yes "$image@$digest"
  syft "$image@$digest" -o spdx-json > "$candidate/sbom.spdx.json"
  cosign attest --yes --predicate "$candidate/sbom.spdx.json" --type spdxjson "$image@$digest"
  mkdir -p "$work/digests/image-digest-$component"
  cp "$candidate/digest" "$work/digests/image-digest-$component/$component"
done
```

SLSA provenance from `actions/attest-build-provenance` is a CI-only artifact —
it attests *that GitHub Actions built it*, which by definition a laptop cannot.
A manual release will therefore have a cosign signature and an SBOM attestation
but no GitHub provenance. **Say this explicitly in the release notes**: an
operator who verifies provenance before deploying, as the README tells them to,
will reject the digest otherwise, and they should know that is expected.

### 4. Charts

Chart versions are the application's version — chart 0.10.2 is what `v0.10.2`
publishes — and they are immutable once published. If `helm show chart` finds
the version already in the registry and it was published for this same
version, it is this release's own earlier attempt and can be reused; anything
else means cutting the next version.

```bash
for chart in charts/prometheus-mcp-hub charts/prometheus-mcp-spoke; do
  name=$(basename "$chart")
  ver=$(helm show chart "$chart" | awk '$1=="version:"{print $2}')

  helm show chart "oci://$CHART_REGISTRY/$name" --version "$ver" >/dev/null 2>&1 \
    && { echo "$name $ver already published — bump Chart.yaml"; exit 1; }

  component=hub; [ "$name" = prometheus-mcp-spoke ] && component=spoke
  digest=$(cat "$work/digests/image-digest-$component/$component")

  yq -i ".image.tag = \"$VERSION\""     "$chart/values.yaml"
  yq -i ".image.digest = \"$digest\""   "$chart/values.yaml"

  helm package "$chart" --app-version "$VERSION" --destination dist-charts
  out=$(helm push "dist-charts/$name-$ver.tgz" "oci://$CHART_REGISTRY")
  echo "$out"
  cosign sign --yes "$CHART_REGISTRY/$name@$(echo "$out" | awk '/^Digest:/{print $2}')"
done

git checkout -- charts/   # the digest pin is a packaging step, not a commit
```

### 5. Attach release tags

After both images and charts have their signatures and attestations, tag the
approved image indexes. A prerelease receives only its full version tag.

```bash
channels=true
if [[ "$VERSION" == *-* ]]; then channels=false; fi
hack/tag-release-images.sh "$REGISTRY" "$VERSION" "$work/digests" "$channels"
```

In Actions, use **Re-run failed jobs** to reuse the approved archives for up
to seven days. The tag step can finish a partially tagged pair. An existing
full version tag must point to the approved digest. Release channels retain
a newer version if an older release is retried.

---

## Running a CVE rebuild on demand

Monday's 06:00 UTC job updates the current stable minor alias and latest.
The 08:00, 10:00 and 12:00 UTC jobs rebuild 0.9, 0.8 and 0.1 respectively
from each line's newest published patch. They can update only their own
minor alias and new build tag. Add a time slot when a new minor supersedes
the current stable series. Only the current stable rebuild can carry tested
module changes back to main, and only while its Go source is still equivalent.
Manual Go dependency edits take precedence.

Run the [weekly rebuild](weekly-rebuild.yml) with `workflow_dispatch`. Leave
`tag` empty to select the latest published release and `build_number` empty to
allocate the next `X.Y.Z-build.N` across both packages. The workflow uses the original release's `SOURCE_DATE_EPOCH` and selects
source through `hack/weekly-source.sh`. For v0.1.0, v0.8.2 and v0.9.0 the
selector pins a direct descendant containing only the existing Go lint and CRL
test compatibility backports. It validates exact release ancestry and the two
changed paths. Neither the immutable release tag nor chart files change.
Both scans and source tests use the same repaired commit and refreshed modules;
the original chart pair is checked separately. The image revision records the
actual repaired source, and the original release revision is retained in
`io.prometheus-mcp-fleet.release.revision`. All other releases use their tag
commit unchanged. The workflow uses one newly verified runtime base digest. Trivy and Grype scan the amd64 and arm64 images from each OCI archive.
After both components pass, each approved index is copied by digest with
its original BuildKit attestations. Both indexes receive their signatures and
attestations before the workflow attaches build tags.

Rerun failed jobs to retry an interrupted build. If the build tag already
points to the signed digest, the tagging step accepts it. If the tag points to
a different digest, dispatch a fresh rebuild with automatic numbering to
publish a new pair. GHCR tags the two packages independently, so an interrupted
run can still leave only one component tagged.

The Trivy gate requires a report for each architecture and image config digest,
including package inventories for its Debian base and Go entrypoint. A fixable
HIGH/CRITICAL finding in the Go binary requires a toolchain or module update and a new
release. A fixable finding in the runtime blocks the rebuild until the upstream
runtime is clean. Findings with no fix go to the tracking issue.

---

## Local equivalents

Most of CI is a Makefile target, on purpose — a check you cannot run locally is
a check you will learn to ignore.

| CI job | Local |
|---|---|
| `ci / lint` | `make fmt-check vet lint` |
| `ci / test` + coverage | `make cover` |
| `ci / build` | `GOOS=darwin GOARCH=arm64 make build` |
| `ci / govulncheck` | `make vuln` |
| `ci / buf` | `make proto` and `make proto-breaking` |
| `ci / tidy-check` | `make tidy && git diff --exit-code go.mod go.sum` |
| `ci / generate-check` | `make proto && git diff --exit-code internal/gen` |
| `ci / arch` | `go test ./test/arch/...` |
| `chart / lint` | `make helm-lint` and `make helm-template` |
| `chart / unittest` | `make helm-unittest` |
| `chart / helm-docs` | `make helm-docs` |
| `chart / ct` | `ct lint --config .github/ct.yaml --all` |
| `release / images` | `make images` |

`make check` is the pull-request gate in one command.

#!/bin/sh
# Publishes one tested image (specs/01-pq-proxy-images.md, "Release", steps 3 to 6).
# The release workflow calls it. tools/release/rehearse.sh calls it with two
# local registries.
#
# It joins the per-platform digests into one image with a tag, copies that
# image to the second registry, compares the digests, signs, attests the SBOM
# of each platform, and verifies all of it. It builds nothing.
#
# Environment:
#   GHCR_REPO   the first repository, for example ghcr.io/owner/pqtk-nginx
#   HUB_REPO    the second repository, for example docker.io/owner/pqtk-nginx
#   TAG         the release tag
#   DIGESTS     the per-platform digests in GHCR_REPO, with a space between them
#   OUT         a directory for digest.txt and the SBOM files
#   IDENTITY    the certificate identity of the workflow (keyless signing)
#   ISSUER      the OIDC issuer (keyless signing)
# For a rehearsal with a local key and local registries only:
#   COSIGN_KEY, COSIGN_PUB, COSIGN_SIGN_FLAGS, COSIGN_VERIFY_FLAGS, CRANE_FLAGS
set -eu

: "${GHCR_REPO:?}" "${HUB_REPO:?}" "${TAG:?}" "${DIGESTS:?}" "${OUT:?}"

case $TAG in
    latest | *[!A-Za-z0-9._-]*) echo "publish-image: not a release tag: $TAG" >&2; exit 1 ;;
    *-pqtk[1-9]*) ;;
    *) echo "publish-image: not a release tag: $TAG" >&2; exit 1 ;;
esac

if [ -n "${COSIGN_KEY:-}" ]; then
    sign_who="--key $COSIGN_KEY"
    verify_who="--key ${COSIGN_PUB:?}"
else
    sign_who=""
    verify_who="--certificate-identity ${IDENTITY:?} --certificate-oidc-issuer ${ISSUER:?}"
fi
# Word splitting of the flag variables is the intent.
# shellcheck disable=SC2086
sign() { cosign "$@" --yes $sign_who ${COSIGN_SIGN_FLAGS:-}; }
# shellcheck disable=SC2086
verify() { cosign "$@" $verify_who ${COSIGN_VERIFY_FLAGS:-}; }
# shellcheck disable=SC2086
crane_() { crane "$@" ${CRANE_FLAGS:-}; }

mkdir -p "$OUT"

sources=
for digest in $DIGESTS; do
    case $digest in
        sha256:*) sources="$sources $GHCR_REPO@$digest" ;;
        *) echo "publish-image: not a digest: $digest" >&2; exit 1 ;;
    esac
done

# Step 3: one multi-platform image, with the tag.
# shellcheck disable=SC2086
docker buildx imagetools create -t "$GHCR_REPO:$TAG" $sources
digest=$(crane_ digest "$GHCR_REPO:$TAG")

# Step 4: copy, never build again; the digests must be equal (IMG-R30).
crane_ copy "$GHCR_REPO@$digest" "$HUB_REPO:$TAG"
hub_digest=$(crane_ digest "$HUB_REPO:$TAG")
if [ "$digest" != "$hub_digest" ]; then
    echo "publish-image: the digests differ: $GHCR_REPO has $digest, $HUB_REPO has $hub_digest" >&2
    exit 1
fi

# The SBOM that BuildKit made for each platform. With one platform, the
# inspect output has one SBOM and no platform key.
platforms=$(docker buildx imagetools inspect "$GHCR_REPO@$digest" --format \
    '{{ range .Manifest.Manifests }}{{ if ne .Platform.OS "unknown" }}{{ .Platform.OS }}/{{ .Platform.Architecture }} {{ end }}{{ end }}')
if [ -z "$platforms" ]; then
    echo "publish-image: the image has no platform" >&2
    exit 1
fi
# shellcheck disable=SC2086
set -- $platforms
for platform in $platforms; do
    file="$OUT/sbom-$(echo "$platform" | tr / -).spdx.json"
    if [ $# -eq 1 ]; then
        format='{{ json .SBOM.SPDX }}'
    else
        format="{{ json (index .SBOM \"$platform\").SPDX }}"
    fi
    docker buildx imagetools inspect "$GHCR_REPO@$digest" --format "$format" >"$file"
    if ! grep -q '"spdxVersion"' "$file"; then
        echo "publish-image: the image has no SBOM for $platform" >&2
        exit 1
    fi
done

# Steps 5 and 6: sign and attest in each registry, then verify.
for repo in "$GHCR_REPO" "$HUB_REPO"; do
    sign sign --recursive "$repo@$digest"
    for file in "$OUT"/sbom-*.spdx.json; do
        sign attest --type spdxjson --predicate "$file" "$repo@$digest"
    done
    verify verify "$repo@$digest" >/dev/null
    verify verify-attestation --type spdxjson "$repo@$digest" >/dev/null
    echo "publish-image: signature and SBOM attestation verified: $repo@$digest" >&2
done

echo "$digest" >"$OUT/digest.txt"
echo "$digest"

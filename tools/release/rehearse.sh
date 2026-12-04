#!/bin/sh
# A release rehearsal that publishes nothing (plan M6.1).
# It starts two registries on this host, builds one image with provenance and
# an SBOM, pushes it by digest, and runs tools/release/publish-image.sh: join,
# copy, compare, sign, attest, verify. The key is a local key made for this run;
# no transparency log gets an entry. The real release signs keyless.
#   tools/release/rehearse.sh [proxy]        default: nginx
# Needs: docker with buildx, cosign, crane.
set -eu

proxy=${1:-nginx}
root=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=/dev/null
. "$root/images/_shared/versions.env"

work=$(mktemp -d)
builder=pqtk-rehearse
cleanup() {
    docker rm -f pqtk-rehearse-a pqtk-rehearse-b >/dev/null 2>&1 || true
    docker buildx rm "$builder" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT
cleanup
mkdir -p "$work"

docker run -d --name pqtk-rehearse-a -p 127.0.0.1:5001:5000 "$REGISTRY_IMAGE" >/dev/null
docker run -d --name pqtk-rehearse-b -p 127.0.0.1:5002:5000 "$REGISTRY_IMAGE" >/dev/null

cat >"$work/buildkitd.toml" <<'T'
[registry."localhost:5001"]
  http = true
T
docker buildx create --name "$builder" --driver docker-container \
    --driver-opt network=host --buildkitd-config "$work/buildkitd.toml" >/dev/null

a=localhost:5001/rehearsal/pqtk-$proxy
b=localhost:5002/rehearsal/pqtk-$proxy

docker buildx build --builder "$builder" -f "$root/images/Dockerfile" --target "$proxy" \
    --provenance=mode=max --sbom=true \
    --output "type=image,name=$a,push-by-digest=true,name-canonical=true,push=true" \
    --metadata-file "$work/metadata.json" "$root"
digest=$(sed -n 's/.*"containerimage.digest": *"\(sha256:[0-9a-f]*\)".*/\1/p' "$work/metadata.json")
echo "rehearse: pushed by digest: $digest" >&2

docker pull -q "$a@$digest" >/dev/null
tag=$(cd "$root" && uv run python -m pqtk_release image-tag --image "$a@$digest" --proxy "$proxy" --n 1)
echo "rehearse: the tag is $tag" >&2

COSIGN_PASSWORD='' cosign generate-key-pair --output-key-prefix "$work/rehearsal" >/dev/null 2>&1

# A signing config with no service: cosign 3 writes no transparency log entry.
cosign signing-config create --out "$work/signing.json" >/dev/null

GHCR_REPO=$a HUB_REPO=$b TAG=$tag DIGESTS=$digest OUT="$work/out" \
    COSIGN_KEY="$work/rehearsal.key" COSIGN_PUB="$work/rehearsal.pub" COSIGN_PASSWORD='' \
    COSIGN_SIGN_FLAGS="--allow-http-registry --signing-config $work/signing.json" \
    COSIGN_VERIFY_FLAGS="--allow-http-registry --insecure-ignore-tlog" \
    CRANE_FLAGS=--insecure \
    "$root/tools/release/publish-image.sh" >"$work/published"

published=$(cat "$work/published")
[ "$(crane digest --insecure "$a:$tag")" = "$published" ]
[ "$(crane digest --insecure "$b:$tag")" = "$published" ]

# A wrong key must fail: the verify step is a real check.
COSIGN_PASSWORD='' cosign generate-key-pair --output-key-prefix "$work/other" >/dev/null 2>&1
if cosign verify --key "$work/other.pub" --allow-http-registry --insecure-ignore-tlog \
    "$b@$published" >/dev/null 2>&1; then
    echo "rehearse: FAIL: a signature passed with the wrong key" >&2
    exit 1
fi

echo "rehearse: PASS: $tag $published is equal in both registries, signed, and attested"

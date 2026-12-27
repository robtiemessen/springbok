#!/usr/bin/env bash
# Deletes every version of $IMAGE that the given tags don't use.
#
# A multi-architecture tag is an index pointing at untagged images, so simply
# deleting "untagged" versions would break it. This keeps what the tags refer to.
set -euo pipefail

owner=${GITHUB_REPOSITORY%/*}
versions="/users/$owner/packages/container/${GITHUB_REPOSITORY#*/}/versions"

keep=()
for tag in "$@"; do
  keep+=("$(docker buildx imagetools inspect "$IMAGE:$tag" --format '{{.Manifest.Digest}}')")
  mapfile -t images < <(docker buildx imagetools inspect "$IMAGE:$tag" --raw | jq -r '.manifests[].digest')
  if [ "${#images[@]}" -lt 2 ]; then
    echo "$tag should have two architectures, found ${#images[@]}; deleting nothing" >&2
    exit 1
  fi
  keep+=("${images[@]}")
done
printf 'keep   %s\n' "${keep[@]}" | sort -u

all=$(gh api --paginate "$versions?per_page=100" --jq '.[] | "\(.id) \(.name)"')
while read -r id digest; do
  if ! printf '%s\n' "${keep[@]}" | grep -qxF "$digest"; then
    echo "delete $digest"
    gh api --method DELETE "$versions/$id"
  fi
done <<< "$all"

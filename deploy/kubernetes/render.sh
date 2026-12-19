#!/bin/bash
set -euo pipefail
image=${1:?usage: render.sh IMAGE KVM_GROUP_ID [CONFIG]}
group=${2:?provide the node /dev/kvm group id (stat -c %g /dev/kvm)}
[[ $group =~ ^[0-9]+$ ]] || { echo "KVM group must be numeric" >&2; exit 1; }
repo=$(cd "$(dirname "$0")" && pwd)
kubectl create --dry-run=client --validate=false -f "$repo/daemonset.yaml" -o json \
  | python3 "$repo/render.py" "$image" "$group" "${3:-}"

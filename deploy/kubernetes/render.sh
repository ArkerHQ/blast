#!/bin/bash
set -euo pipefail
image=${1:?usage: render.sh IMAGE KVM_GROUP_ID}
group=${2:?provide the node /dev/kvm group id (stat -c %g /dev/kvm)}
[[ $group =~ ^[0-9]+$ ]] || { echo "KVM group must be numeric" >&2; exit 1; }
repo=$(cd "$(dirname "$0")" && pwd)
kubectl create --dry-run=client --validate=false -f "$repo/daemonset.yaml" -o json \
  | python3 -c '
import json,sys
raw=sys.stdin.read()
objects=[]
while raw.strip():
    item,end=json.JSONDecoder().raw_decode(raw.lstrip())
    objects.extend(item["items"] if item.get("kind") == "List" else [item])
    raw=raw.lstrip()[end:]
for item in objects:
    if item["kind"] == "DaemonSet":
        spec=item["spec"]["template"]["spec"]
        spec["securityContext"]["supplementalGroups"]=[int(sys.argv[2])]
        for container in spec["initContainers"] + spec["containers"]:
            container["image"]=sys.argv[1]
json.dump({"apiVersion":"v1","kind":"List","items":objects},sys.stdout)
' "$image" "$group"

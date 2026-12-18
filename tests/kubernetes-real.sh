#!/bin/bash
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
image=${1:?usage: kubernetes-real.sh IMAGE}
: "${KVM_GROUP_ID:?set the node KVM device group id}"
namespace=blast-real-smoke
tmp=$(mktemp -d)
cleanup() {
  [[ ! -f $tmp/forward.pid ]] || kill "$(cat "$tmp/forward.pid")" 2>/dev/null || true
  kubectl -n "$namespace" logs -l app.kubernetes.io/name=blast --tail=30 || true
  kubectl delete namespace "$namespace" --wait=true --timeout=120s || true
  rm -rf "$tmp"
}
trap cleanup EXIT
"$repo/deploy/kubernetes/render.sh" "$image" "$KVM_GROUP_ID" \
  | python3 -c '
import json,sys
decoder=json.JSONDecoder()
raw=sys.stdin.read()
objects=[]
while raw.strip():
    item, end=decoder.raw_decode(raw.lstrip())
    objects.extend(item["items"] if item.get("kind") == "List" else [item])
    raw=raw.lstrip()[end:]
for item in objects:
    if item["kind"] == "Namespace":
        item["metadata"]["name"] = sys.argv[1]
    else:
        item["metadata"]["namespace"] = sys.argv[1]
    if item["kind"] == "ConfigMap":
        item["data"]["blast.toml"] = """port = 7240
data_dir = "/var/lib/blast"
[backend]
kind = "smolvm"
[resources]
vcpu = 2
memory_mib = 3072
disk_mib = 16384
[lifecycle]
pause_ttl_secs = 3600
suspend_ttl_secs = 3600
[worker]
network_key_file = "/run/blast-network/key"
"""
    if item["kind"] == "DaemonSet":
        spec=item["spec"]["template"]["spec"]
        for container in spec["initContainers"] + spec["containers"]:
            container["image"]=sys.argv[2]
            container["imagePullPolicy"]="Never"
        container=spec["containers"][0]
        container["resources"]["requests"]={"cpu":"2","memory":"4Gi"}
        container["resources"]["limits"]={"cpu":"2","memory":"4Gi","devices.kubevirt.io/kvm":"1"}
        for volume in spec["volumes"]:
            if volume["name"] == "data":
                volume["hostPath"]["path"]="/var/lib/blast-real-smoke-" + sys.argv[4]
json.dump({"apiVersion":"v1","kind":"List","items":objects},sys.stdout)
' "$namespace" "$image" "$KVM_GROUP_ID" "${tmp##*/}" | kubectl apply -f -
kubectl -n "$namespace" create secret generic blast-pool --from-literal=join-key=unused --from-literal=local-api-token=validation-only
python3 -c 'import secrets,sys; open(sys.argv[1], "w").write(secrets.token_hex(32))' "$tmp/network-key"
chmod 600 "$tmp/network-key"
kubectl -n "$namespace" create secret generic blast-network-key --from-file=network-key="$tmp/network-key"
cat > "$tmp/restart" <<EOF2
#!/bin/bash
set -euo pipefail
if [[ -f '$tmp/forward.pid' ]]; then
  kill "\$(cat '$tmp/forward.pid')" 2>/dev/null || true
  kubectl -n '$namespace' delete pod -l app.kubernetes.io/name=blast --wait=true
fi
kubectl -n '$namespace' rollout status ds/blast --timeout=180s
pod=\$(kubectl -n '$namespace' get pod -l app.kubernetes.io/name=blast -o jsonpath='{.items[0].metadata.name}')
kubectl -n '$namespace' port-forward "pod/\$pod" 17341:7240 >'$tmp/forward.log' 2>&1 &
echo \$! >'$tmp/forward.pid'
for _ in \$(seq 1 100); do
  if curl -fsS http://127.0.0.1:17341/v1/live >/dev/null 2>&1; then exit 0; fi
  sleep .1
done
cat '$tmp/forward.log' >&2
exit 1
EOF2
chmod +x "$tmp/restart"
"$tmp/restart"
BLAST_TEST_TOKEN=validation-only python3 "$repo/tests/worker-smoke.py" http://127.0.0.1:17341 "$tmp/restart"
echo "Kubernetes real SmolVM restart smoke passed"

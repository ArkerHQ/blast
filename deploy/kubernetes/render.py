import hashlib
import json
import pathlib
import sys
import tomllib

image, group, config_path = sys.argv[1:]
config = pathlib.Path(config_path).read_text() if config_path else None
settings = tomllib.loads(config) if config is not None else None
if settings is not None:
    if settings.get("backend", {}).get("kind", "smolvm") != "smolvm":
        sys.exit("the Kubernetes image requires the smolvm backend")
    if settings.get("worker", {}).get("api_key") or settings.get("api", {}).get("token"):
        sys.exit("keep API credentials in the blast-pool Secret, outside the ConfigMap")
    resources = settings.get("resources", {})
    for field in ("vcpu", "memory_mib", "disk_mib"):
        if type(resources.get(field)) is not int or resources[field] <= 0:
            sys.exit(f"config requires a positive resources.{field}")

raw = sys.stdin.read()
objects = []
while raw.strip():
    item, end = json.JSONDecoder().raw_decode(raw.lstrip())
    objects.extend(item["items"] if item.get("kind") == "List" else [item])
    raw = raw.lstrip()[end:]
for item in objects:
    if item["kind"] == "ConfigMap" and config is not None:
        item["data"]["blast.toml"] = config
    if item["kind"] == "DaemonSet":
        template = item["spec"]["template"]
        spec = template["spec"]
        spec["securityContext"]["supplementalGroups"] = [int(group)]
        for container in spec["initContainers"] + spec["containers"]:
            container["image"] = image
        if settings is not None:
            template["metadata"]["annotations"]["blastproject.org/config-sha256"] = hashlib.sha256(config.encode()).hexdigest()
            container = spec["containers"][0]
            container["env"].extend([
                {"name": "BLAST__DATA_DIR", "value": "/var/lib/blast"},
                {"name": "BLAST__BACKEND__BINARY", "value": "/usr/local/bin/smolvm"},
                {"name": "BLAST__WORKER__NETWORK_KEY_FILE", "value": "/run/blast-network/key"},
            ])
            memory = f'{resources["memory_mib"] + 512}Mi'
            for bound in ("requests", "limits"):
                container["resources"][bound].update(cpu=str(resources["vcpu"]), memory=memory)
            port = settings.get("port", 7240)
            container["ports"][0]["containerPort"] = port
            # Keep Kubernetes' termination window longer than a configured drain.
            drain = settings.get("worker", {}).get("drain_timeout_secs", 600)
            spec["terminationGracePeriodSeconds"] = max(900, drain + 300)
json.dump({"apiVersion": "v1", "kind": "List", "items": objects}, sys.stdout)

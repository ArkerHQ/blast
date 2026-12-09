"""Write src/network/policy.schema.json, the JSON Schema BLAST's policy types
are generated from: the control plane API's `PolicyRule` and every schema it refers
to, taken from the public contract.

    python3 scripts/policy-schema.py <sdk>/openapi.json
"""

import json
import pathlib
import re
import sys

REF = "#/components/schemas/"
openapi = json.loads(pathlib.Path(sys.argv[1]).read_text())
schemas = openapi["components"]["schemas"]


def projected(node):
    """`node` with its references into `$defs`, its times as plain strings
    (BLAST keeps them as written), and each optional list that may not be
    empty nullable, so an absent one (any value) is told from an empty one
    (refused)."""
    if isinstance(node, dict):
        node = {
            key: projected(value).replace(REF, "#/$defs/") if key == "$ref" else projected(value)
            for key, value in node.items()
            if not (key == "format" and value == "date-time")
        }
        for name, field in node.get("properties", {}).items():
            if field.get("type") == "array" and "minItems" in field and name not in node.get("required", []):
                field["type"] = ["array", "null"]
        return node
    if isinstance(node, list):
        return [projected(item) for item in node]
    return node


defs, todo = {}, ["PolicyRule"]
while todo:
    name = todo.pop()
    if name not in defs:
        defs[name] = projected(schemas[name])
        todo += re.findall(re.escape(REF) + r"(\w+)", json.dumps(schemas[name]))

out = pathlib.Path(__file__).resolve().parent.parent / "src/network/policy.schema.json"
out.write_text(json.dumps({"$defs": dict(sorted(defs.items()))}, indent=2) + "\n")

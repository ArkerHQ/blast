#!/usr/bin/env bash
# BLAST's public protocol and source stay vendor-neutral.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

pattern='[a]rker'
# The exceptions: this repository's own URL, so the docs can say where to
# install from, and the network policy format's own values, which BLAST takes
# as the control plane writes them: the `"arker"` auth value, its generated
# Rust name, the `arker_api_key` template variable, and the generated schema.
own_repository='github\.com/[A]rkerHQ/blast'
policy_values='"[a]rker"|PolicyRuleAuth::[A]rker|[a]rker_api_key'
policy_schema=':!src/network/policy.schema.json'
status=0

if git ls-files | grep -i -e "$pattern"; then
  echo "error: tracked file names above contain a vendor name" >&2
  status=1
fi

if git grep -n -i -a -e "$pattern" -- . "$policy_schema" | sed -E "s#$own_repository##g; s#$policy_values##g" | grep -i -e "$pattern"; then
  echo "error: tracked files above contain a vendor name" >&2
  status=1
fi

exit "$status"

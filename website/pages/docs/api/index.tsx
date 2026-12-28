import Head from "next/head";
import { DocsLayout, type TocItem } from "@/components/docs/DocsLayout";
import { Endpoint } from "@/components/docs/Endpoint";
import { CodeBlock } from "@/components/docs/CodeBlock";
import { highlightBlocks } from "@/lib/docs/highlight";

const toc: TocItem[] = [
  { id: "get-started", text: "Get started" },
  { id: "operations", text: "Operations" },
  { id: "authentication", text: "Authentication" },
  { id: "errors", text: "Errors" },
  { id: "refused-operations", text: "Refused operations" },
];

const BLOCKS = [
  {
    lang: "bash",
    code: `curl -X POST localhost:7240/v1/fork \\
  -H "Content-Type: application/json" \\
  -d '{"image":"ubuntu:24.04"}'`,
  },
  {
    lang: "json",
    code: `{
  "error": {
    "code": "not_found",
    "message": "The vm was not found.",
    "details": { "resource": "vm" },
    "timestamp": "2026-10-12T12:00:00Z",
    "request_id": "req_01J...",
    "request": { "kind": "matched", "operation_id": "getVm" }
  }
}`,
  },
];

export async function getStaticProps() {
  return { props: { highlighted: await highlightBlocks(BLOCKS) } };
}

// BLAST's actual scope: fork, run, sync, sessions, and the automatic
// lifecycle, not multi-tenant orgs, billing, GPUs, filesystems, or policies.
export default function ApiOverviewPage({ highlighted }: { highlighted: string[] }) {
  return (
    <>
      <Head>
        <title>API overview | BLAST Documentation</title>
      </Head>
      <DocsLayout toc={toc}>
        <h1>API</h1>
        <p>
          The BLAST API is a small set of operations over VMs: fork one, run
          commands inside it, sync files in and out, and manage sessions.
          It&apos;s a plain REST API served directly by the{" "}
          <code>blast</code> binary, with no separate CLI, web console, or
          client SDK.
        </p>

        <h2 id="get-started">Get started</h2>
        <p>
          Call the API against the port BLAST is listening on (
          <code>7240</code> by default):
        </p>
        <CodeBlock lang="bash" code={BLOCKS[0].code} html={highlighted[0]} />

        <h2 id="operations">Operations</h2>
        <Endpoint
          as="div"
          method="POST"
          path="/v1/fork"
          note="fork a VM"
          href="/docs/api/fork"
        />
        <Endpoint
          as="div"
          method="GET"
          path="/v1/vms"
          note="list VMs"
          href="/docs/api/vms#get-v1-vms"
        />
        <Endpoint
          as="div"
          method="GET"
          path="/v1/vms/{id}"
          note="get a VM"
          href="/docs/api/vms#get-v1-vms-id"
        />
        <Endpoint
          as="div"
          method="PATCH"
          path="/v1/vms/{id}"
          note="update a VM (refused)"
          href="/docs/api/vms#patch-v1-vms-id"
        />
        <Endpoint
          as="div"
          method="DELETE"
          path="/v1/vms/{id}"
          note="delete a VM"
          href="/docs/api/vms#delete-v1-vms-id"
        />
        <Endpoint
          as="div"
          method="POST"
          path="/v1/vms/{id}/runs"
          note="run a command"
          href="/docs/api/runs#post-v1-vms-id-runs"
        />
        <Endpoint
          as="div"
          method="GET"
          path="/v1/vms/{id}/runs"
          note="list runs"
          href="/docs/api/runs#get-v1-vms-id-runs"
        />
        <Endpoint
          as="div"
          method="GET"
          path="/v1/vms/{id}/runs/{run_id}"
          note="poll a run"
          href="/docs/api/runs#get-v1-vms-id-runs-run-id"
        />
        <Endpoint
          as="div"
          method="DELETE"
          path="/v1/vms/{id}/runs/{run_id}"
          note="cancel a run"
          href="/docs/api/runs#delete-v1-vms-id-runs-run-id"
        />
        <Endpoint
          as="div"
          method="GET"
          path="/v1/vms/{id}/sessions"
          note="list sessions"
          href="/docs/api/sessions#get-v1-vms-id-sessions"
        />
        <Endpoint
          as="div"
          method="POST"
          path="/v1/vms/{id}/sessions"
          note="create a session"
          href="/docs/api/sessions#post-v1-vms-id-sessions"
        />
        <Endpoint
          as="div"
          method="GET"
          path="/v1/vms/{id}/sessions/{sid}"
          note="get a session"
          href="/docs/api/sessions#get-v1-vms-id-sessions-session-id"
        />
        <Endpoint
          as="div"
          method="DELETE"
          path="/v1/vms/{id}/sessions/{sid}"
          note="delete a session"
          href="/docs/api/sessions#delete-v1-vms-id-sessions-session-id"
        />
        <Endpoint
          as="div"
          method="POST"
          path="/v1/vms/{id}/sync"
          note="read or write files"
          href="/docs/api/sync"
        />
        <Endpoint
          as="div"
          method="GET"
          path="/v1/vms/{id}/network"
          note="read a VM's network rules"
          href="/docs/api/network"
        />
        <Endpoint
          as="div"
          method="PUT"
          path="/v1/vms/{id}/network"
          note="replace a VM's network rules"
          href="/docs/api/network"
        />
        <Endpoint
          as="div"
          method="GET"
          path="/v1/regions"
          note="this worker's region and platform"
          href="#service-endpoints"
        />
        <Endpoint
          as="div"
          method="GET"
          path="/v1/live"
          note="liveness"
          href="#service-endpoints"
        />
        <Endpoint
          as="div"
          method="GET"
          path="/metrics"
          note="Prometheus pool metrics"
          href="#service-endpoints"
        />
        <p id="service-endpoints">
          <code>/v1/regions</code> reports this server&apos;s platform and
          resources, and <code>/metrics</code> its pool utilization.
        </p>

        <h2 id="authentication">Authentication</h2>
        <p>
          Set <code>token</code> under <code>[api]</code> in{" "}
          <code>blast.toml</code> to require{" "}
          <code>Authorization: Bearer &lt;token&gt;</code> on every request
          except <code>/v1/live</code>, answering 401{" "}
          <code>unauthorized</code> otherwise. Without it a standalone
          BLAST&apos;s API is
          unauthenticated and listens on every interface, so keep it behind
          your own network boundary. The <code>api_key</code> under{" "}
          <code>[worker]</code> is used outbound only, to join a control
          plane&apos;s pool; requests the control plane sends over the
          worker&apos;s tunnel are not checked
          against <code>[api] token</code>.
        </p>

        <h2 id="errors">Errors</h2>
        <p>An error response carries the HTTP status and a JSON body:</p>
        <CodeBlock lang="json" code={BLOCKS[1].code} html={highlighted[1]} />
        <p>
          This is the API&apos;s error envelope: <code>code</code> is a stable
          name with one HTTP status (<code>bad_request</code> 400,{" "}
          <code>unauthorized</code> 401, <code>not_found</code> 404,{" "}
          <code>already_exists</code> 409,{" "}
          <code>unsupported_operation</code> 422,{" "}
          <code>capacity_unavailable</code> 503, <code>internal</code> 500,
          ...), <code>message</code> is human-readable, and{" "}
          <code>details</code> names what the error is about.
        </p>

        <h2 id="refused-operations">Refused operations</h2>
        <p>
          What the API defines and BLAST does not do is refused with 422{" "}
          <code>unsupported_operation</code> and the feature&apos;s name in{" "}
          <code>details.feature</code>: network policy rules that use what
          BLAST does not enforce (see <a href="/docs/api/network" className="link">network rules</a>), VM metrics, shared
          filesystems, terminal tickets, updating a VM other than its
          policy, resizing one, signals,
          durable VMs, filesystem-only forks, presigned and manifest sync, and
          forking a VM while its runs are in flight or a terminal&apos;s shell
          runs in it.
        </p>
      </DocsLayout>
    </>
  );
}

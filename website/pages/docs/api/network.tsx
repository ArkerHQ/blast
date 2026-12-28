import Head from "next/head";
import { DocsLayout, type TocItem } from "@/components/docs/DocsLayout";
import { Endpoint } from "@/components/docs/Endpoint";
import { Fields, Field } from "@/components/docs/Fields";
import { CodeBlock } from "@/components/docs/CodeBlock";
import { highlightBlocks } from "@/lib/docs/highlight";

const toc: TocItem[] = [
  { id: "rules", text: "Rules" },
  { id: "egress", text: "Outbound" },
  { id: "inbound", text: "Inbound" },
  { id: "schedule", text: "Schedule" },
  { id: "writes", text: "Writes and forks" },
  { id: "upgrading", text: "Upgrading from 0.1" },
  { id: "example", text: "Example" },
];

const BLOCKS = [
  {
    lang: "json",
    code: `{
  "rules": {
    "gateway": {
      "type": "outbound", "priority": 300,
      "match": { "hosts": ["api.example.com"], "paths": ["/v1/*"] },
      "action": { "rewrite": { "headers": { "authorization": "Bearer \${secret:API_KEY}" } } }
    },
    "packages": { "type": "outbound", "priority": 200, "match": { "hosts": ["*.example.org"] }, "action": "allow" },
    "db": { "type": "outbound", "priority": 100, "match": { "ips": ["10.1.0.0/16"], "ports": [5432] }, "action": "allow" },
    "preview": { "type": "inbound", "priority": 100, "match": { "ports": [8080] }, "action": "allow" },
    "no-idle": { "type": "inbound", "priority": 200, "match": { "vm_state": "idle" }, "action": "deny" }
  },
  "secrets": { "API_KEY": "sk-..." },
  "schedule": [{ "id": "nightly", "action": "suspend", "after_last_running_start": 3600 }]
}`,
  },
  {
    lang: "bash",
    code: `curl -X PUT localhost:7240/v1/vms/$VM/network \\
  -H "Content-Type: application/json" -H "If-Match: 3" \\
  -d @network.json`,
  },
];

export async function getStaticProps() {
  return { props: { highlighted: await highlightBlocks(BLOCKS) } };
}

// Cross-referenced against src/network/spec.rs (the rules and what they
// decide) and src/api/network.rs (writes, forks and inbound refusals).
export default function ApiNetworkPage({ highlighted }: { highlighted: string[] }) {
  return (
    <>
      <Head>
        <title>Network | BLAST Documentation</title>
      </Head>
      <DocsLayout toc={toc}>
        <Endpoint method="GET" path="/v1/vms/{id}/network" />
        <Endpoint method="PUT" path="/v1/vms/{id}/network" />
        <p>
          A VM&apos;s network rules, applied outside the guest with nothing
          installed in it. A write replaces them whole and decides every new
          connection and request of the running VM at once; a connection it
          already allowed stays open.
        </p>

        <h2 id="rules">Rules</h2>
        <p>
          <code>rules</code> and <code>secrets</code> are a network
          policy, in the control plane API&apos;s own shape (its{" "}
          <code>PolicyRule</code>), keyed by rule id. Rules are evaluated
          highest <code>priority</code> first and the first that matches
          decides; the fields a <code>match</code> names must all match, and
          a list matches any of its items. A header value may name{" "}
          <code>{"${secret:NAME}"}</code>. A rule using a field BLAST does not
          enforce (<code>gate</code>, <code>query_params</code>,{" "}
          <code>body_contains</code>, rewrites other than of headers, token{" "}
          <code>auth</code>, <code>expires_at</code> and the like) is refused
          with 422 naming the field, never kept unenforced.
        </p>
        <Fields>
          <Field name="reading" type="{ exact, any_depth_wildcards }">
            How hosts and paths match; both default to <code>true</code>.
            With <code>exact</code>, a host or path takes in only itself;
            without it, also every name or path below it.{" "}
            <code>*.x</code> takes in every name under <code>x</code> with{" "}
            <code>any_depth_wildcards</code>, the names one label under it
            without; <code>/x/*</code> every path below <code>/x/</code>.
          </Field>
          <Field name="resolvable" type="[String]">
            When set, the only names the guest may look up: a name, or{" "}
            <code>*.</code> and every name below one.
          </Field>
        </Fields>

        <h2 id="egress">Outbound</h2>
        <p>
          With <code>mediated_egress = true</code> under{" "}
          <code>[backend]</code>, every outbound TCP connection of a SmolVM
          machine is put to BLAST before it is dialed (SmolVM&apos;s mediated
          egress); without it, outbound rules are refused. A VM without
          rules has its connections dialed directly. Once an outbound rule
          allows, whatever no rule matches is refused. Link-local (cloud
          metadata), loopback, unspecified and multicast destinations are
          always refused, and outbound UDP other than DNS is not carried.
        </p>
        <p>
          A host is matched by the TLS server name or the HTTP{" "}
          <code>Host</code>, and by the addresses it resolves to otherwise;
          a deny also refuses every connection to its hosts&apos; addresses.
          A rule on <code>methods</code>, <code>paths</code> or{" "}
          <code>headers</code>, or one that rewrites headers, decides each
          request on ports 80 and 443: those connections are terminated with
          a certificate the VM&apos;s own CA signs, which BLAST adds to the
          guest&apos;s system trust bundle, and the requests they allow go on
          to the address the guest dialed, over TLS verified for the name it
          asked for. A refused request is answered 403.
        </p>

        <h2 id="inbound">Inbound</h2>
        <p>
          Requests to the VM&apos;s ports (see{" "}
          <a href="/docs/orchestration" className="link">
            Orchestration
          </a>
          ), decided before the VM is started for them. A request to a VM
          without rules that has no <code>blast-caller</code> header is let
          through. Otherwise a request is from the VM&apos;s owner, another
          caller or an anonymous one, as the control plane says in the{" "}
          <code>blast-caller</code> header; one without it is anonymous. With no inbound <code>allow</code>, only the owner
          reaches a port; otherwise only the ports an <code>allow</code>{" "}
          names, open to anyone unless its <code>auth</code> is{" "}
          <code>"arker"</code>. Rules then match on <code>ports</code>, the
          caller&apos;s address (<code>ips</code>), <code>headers</code> and{" "}
          <code>vm_state</code> (<code>idle</code> or <code>running</code>{" "}
          when the request arrives). A request a deny on{" "}
          <code>vm_state</code> refuses is answered 409{" "}
          <code>{'{"code":"invalid_state","requirement":"running"}'}</code>,
          an anonymous caller kept from an owner&apos;s port 401, another
          caller 404, and any other refusal 403{" "}
          <code>{'{"code":"forbidden"}'}</code>, each with the header{" "}
          <code>blast-refusal: 1</code>, which no answer from the guest
          carries.
        </p>

        <h2 id="schedule">Schedule</h2>
        <p>
          Each rule names one clock, <code>at</code> (RFC 3339),{" "}
          <code>after_created</code> or <code>after_last_running_start</code>{" "}
          (seconds, again each time the VM starts running), and an action:{" "}
          <code>suspend</code> suspends a running VM once it has no run in
          flight, and <code>delete</code> deletes the VM.
        </p>

        <h2 id="writes">Writes and forks</h2>
        <p>
          A read returns the rules with their <code>revision</code>, and the
          secrets and header values as stored, which the policy routes below
          mask as <code>***</code>; a write
          with <code>If-Match: &lt;revision&gt;</code> is refused with 412{" "}
          <code>precondition_failed</code> if another write came in between.
          A fork takes its rules from <code>network</code> in the fork
          request, or else from its source, whose CA its guest already
          trusts. The control plane API&apos;s own policy routes (<code>policies</code>{" "}
          on a fork or <code>PATCH /v1/vms/{"{id}"}</code>, and{" "}
          <code>/v1/vms/{"{id}"}/policies</code>) change the same rules.
        </p>

        <h2 id="upgrading">Upgrading from 0.1</h2>
        <p>
          0.2 reads a network 0.1 stored as one that refuses every outbound
          connection and admits only the VM&apos;s owner, and logs a warning
          naming the VM, until its network is written again. 0.1 cannot read
          a network 0.2 stored: once 0.2 has written one, the worker cannot go
          back to 0.1.
        </p>

        <h2 id="example">Example</h2>
        <CodeBlock lang="json" code={BLOCKS[0].code} html={highlighted[0]} />
        <CodeBlock lang="bash" code={BLOCKS[1].code} html={highlighted[1]} />
      </DocsLayout>
    </>
  );
}

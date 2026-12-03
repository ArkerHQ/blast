import Head from "next/head";
import { DocsLayout, type TocItem } from "@/components/docs/DocsLayout";
import { Endpoint } from "@/components/docs/Endpoint";
import { Fields, Field } from "@/components/docs/Fields";
import { CodeBlock } from "@/components/docs/CodeBlock";
import { highlightBlocks } from "@/lib/docs/highlight";

const toc: TocItem[] = [
  { id: "the-session-object", text: "The Session object" },
  { id: "post-v1-vms-id-sessions", text: "Create a session" },
  { id: "get-v1-vms-id-sessions", text: "List sessions" },
  { id: "get-v1-vms-id-sessions-session-id", text: "Get a session" },
  { id: "delete-v1-vms-id-sessions-session-id", text: "Delete a session" },
  { id: "terminals", text: "Terminals" },
];

const BLOCKS = [
  {
    lang: "bash",
    code: `curl -X POST localhost:7240/v1/vms/$VM/sessions \\
  -H "Content-Type: application/json" \\
  -d '{"cwd":"/app"}'`,
  },
  { lang: "bash", code: `curl localhost:7240/v1/vms/$VM/sessions` },
  { lang: "bash", code: `curl localhost:7240/v1/vms/$VM/sessions/$SESSION_ID` },
  {
    lang: "bash",
    code: `curl -X DELETE localhost:7240/v1/vms/$VM/sessions/$SESSION_ID`,
  },
];

export async function getStaticProps() {
  return { props: { highlighted: await highlightBlocks(BLOCKS) } };
}

// Cross-referenced against src/api/types.rs (CreateSessionRequest,
// Session, ListSessionsResponse) and src/api/runs.rs
// (post_session, list_sessions, get_session, delete_session) and src/api/terminal.rs.
export default function ApiSessionsPage({ highlighted }: { highlighted: string[] }) {
  return (
    <>
      <Head>
        <title>Sessions | BLAST Documentation</title>
      </Head>
      <DocsLayout toc={toc}>
        <h1>Sessions</h1>
        <p>
          A session is a starting directory and an environment inside a
          VM, not a shell: every run is a shell of its own, started in its
          session&apos;s directory with its environment, and runs do not wait
          for each other. Every VM has session <code>0</code>, which a run
          uses when it names none.
        </p>

        <Endpoint
          as="div"
          method="POST"
          path="/v1/vms/{id}/sessions"
          note="create a session"
          href="#post-v1-vms-id-sessions"
        />
        <Endpoint
          as="div"
          method="GET"
          path="/v1/vms/{id}/sessions"
          note="list sessions"
          href="#get-v1-vms-id-sessions"
        />
        <Endpoint
          as="div"
          method="GET"
          path="/v1/vms/{id}/sessions/{session_id}"
          note="get a session"
          href="#get-v1-vms-id-sessions-session-id"
        />
        <Endpoint
          as="div"
          method="DELETE"
          path="/v1/vms/{id}/sessions/{session_id}"
          note="delete a session"
          href="#delete-v1-vms-id-sessions-session-id"
        />

        <h2 id="the-session-object">The Session object</h2>
        <Fields>
          <Field name="session_id" type="String">
            The session&apos;s id. Pass this as <code>session_id</code> on{" "}
            <a href="/docs/api/runs" className="link">
              runs
            </a>{" "}
            to execute inside this session.
          </Field>
          <Field name="session_idx" type="Int">
            Zero-based index reflecting creation order within the VM.
          </Field>
          <Field name="state" type='"idle" | "running"'>
            Whether a run is currently executing in this session.
          </Field>
          <Field name="cwd" type="String">
            The session&apos;s working directory.
          </Field>
          <Field name="env" type="Object">
            Environment variables set on this session, if any.
          </Field>
        </Fields>

        <Endpoint
          as="h2"
          method="POST"
          path="/v1/vms/{id}/sessions"
          title="Create a session"
        />
        <h3>Request</h3>
        <Fields>
          <Field name="cwd" type="String">
            Starting working directory for this session.
          </Field>
          <Field name="env" type="Object">
            Environment variables for this session.
          </Field>
        </Fields>
        <h3>Response</h3>
        <p>
          Returns a{" "}
          <a href="#the-session-object" className="link">
            Session object
          </a>
          .
        </p>
        <h3>Example</h3>
        <CodeBlock lang="bash" code={BLOCKS[0].code} html={highlighted[0]} />

        <Endpoint
          as="h2"
          method="GET"
          path="/v1/vms/{id}/sessions"
          title="List sessions"
        />
        <h3>Response</h3>
        <Fields>
          <Field name="sessions" type="Array">
            A list of{" "}
            <a href="#the-session-object" className="link">
              Session objects
            </a>
            .
          </Field>
        </Fields>
        <h3>Example</h3>
        <CodeBlock lang="bash" code={BLOCKS[1].code} html={highlighted[1]} />

        <Endpoint
          as="h2"
          method="GET"
          path="/v1/vms/{id}/sessions/{session_id}"
          title="Get a session"
        />
        <p>
          Returns a{" "}
          <a href="#the-session-object" className="link">
            Session object
          </a>
          . A 404 if it doesn&apos;t exist.
        </p>
        <h3>Example</h3>
        <CodeBlock lang="bash" code={BLOCKS[2].code} html={highlighted[2]} />

        <Endpoint
          as="h2"
          method="DELETE"
          path="/v1/vms/{id}/sessions/{session_id}"
          title="Delete a session"
        />
        <p>Removes the session. A 404 if it doesn&apos;t exist.</p>
        <h3>Example</h3>
        <CodeBlock lang="bash" code={BLOCKS[3].code} html={highlighted[3]} />

        <h2 id="terminals">Terminals</h2>
        <p>
          <code>GET /v1/vms/{"{id}"}/sessions/{"{session_id}"}/pty</code>{" "}
          upgrades to a WebSocket carrying an interactive terminal in the VM,
          started at <code>cols</code> by <code>rows</code> (else the size the
          session was last given, else 80 by 24) running <code>command</code>{" "}
          (a single executable path; <code>/bin/bash</code> by default) in the
          session&apos;s directory with its environment. Binary server frames
          are the terminal&apos;s output; binary client frames are its input,
          control bytes included (<code>0x03</code> interrupts). Text client
          frames are JSON controls:{" "}
          <code>{`{"type":"resize","cols":N,"rows":M}`}</code>,{" "}
          <code>{`{"type":"kill"}`}</code> and{" "}
          <code>{`{"type":"ping"}`}</code>. Nothing is installed in the guest:
          the shell runs through the backend&apos;s own interactive client.
        </p>
        <p>
          With <code>persist</code> (the default), closing the socket leaves
          the shell running, and the next attach to the session reaches it
          and first receives its most recent output. <code>kill</code>, an{" "}
          <code>idle_timeout</code> of that many seconds without input or
          output (<code>cancel_ttl_secs</code> is its deprecated name), or
          the shell&apos;s exit end it; an exit closes the socket with 1000{" "}
          <code>pty exited</code>. A detached shell also ends after an hour
          without output, and with its VM&apos;s machine when the VM is
          suspended or deleted. A session takes one client at a time (409{" "}
          <code>resource_busy</code>), a VM four (429{" "}
          <code>quota_exceeded</code>). An attached terminal keeps its VM
          running. <code>PATCH /v1/vms/{"{id}"}/sessions/{"{session_id}"}</code>{" "}
          with <code>cols</code> and <code>rows</code> resizes the
          session&apos;s terminal and sets the size the next one opens at.{" "}
          <code>POST .../pty-ticket</code> is refused: a worker of its own
          takes its API token on the attach.
        </p>
      </DocsLayout>
    </>
  );
}

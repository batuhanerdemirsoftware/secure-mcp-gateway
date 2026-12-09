# Architecture

The gateway is the only component that holds both an agent's identity and a route to the tools. Agents never talk to an MCP server directly, and servers never see an agent's token.

## Components

```mermaid
flowchart LR
  subgraph Agents["LangGraph team (one Keycloak client each)"]
    C[coordinator<br/>no scopes]
    S[support]
    R[research]
    P[reporting]
  end
  KC[(Keycloak<br/>realm "agents")]
  subgraph GW["Gateway :8700"]
    M[MCP endpoint<br/>bearer auth]
    CORE[call pipeline]
    D[dashboard<br/>OIDC + PKCE]
  end
  OPA[OPA<br/>gateway.rego]
  DB[(PostgreSQL<br/>gw: pins, approvals, audit)]
  subgraph Servers["MCP servers (verify gateway call tokens)"]
    H[helpdesk / CRM<br/>RLS per tenant]
    K[knowledge base<br/>RLS, read-only]
    F[file store<br/>path-confined, sandboxed parser]
    X[partner<br/>third party]
  end
  OT[OTel collector → Jaeger]

  C & S & R & P -- client credentials --> KC
  C & S & R & P -- MCP + access token --> M
  M --> CORE
  CORE -- decision --> OPA
  CORE -- audit, pins, approvals --> DB
  CORE -- MCP + per-call EdDSA token --> H & K & F & X
  H & K --> DB
  D -- sign-in --> KC
  D --> DB
  Agents & GW & Servers -. spans .-> OT
```

Compose puts each concern on its own internal network (`agents`, `idp`, `idp-db`, `policy`, `mcp`, `backend`, `telemetry`, `agent-telemetry`). The agents reach Keycloak, the gateway and the trace collector, never the MCP servers or the database; the MCP servers cannot reach Keycloak or OPA; Keycloak reaches only its own database. The gateway, Keycloak and Jaeger also sit on the `published` network, an ordinary bridge that Docker needs to publish their 127.0.0.1 ports; it gives those three outbound access too. The agents have an egress network of their own for the optional Gemini planner. Even on a shared network a direct call to a server would fail: the servers accept only the gateway's per-call tokens. OPA's REST API accepts only the two decision queries and its health check (`policies/system/authz.rego`); policy and data uploads are refused.

## One tool call

```mermaid
sequenceDiagram
  autonumber
  participant A as Agent
  participant G as Gateway
  participant O as OPA
  participant DB as PostgreSQL
  participant U as MCP server
  A->>G: tools/call files.write_file + Bearer (Keycloak)
  G->>G: verify token (signature, iss, aud, age, tenant)
  G->>G: rate limit per agent
  G->>G: catalog fresh? pin matches? arguments match the pinned schema?
  G->>DB: approval presented? bound to agent, tenant, tool, args hash?
  G->>O: decide(agent, tool, arguments, context: tainted, approval)
  O-->>G: allow / deny / approval_required + reasons
  alt approval required
    G->>DB: open (or reuse) a pending approval; audit
    G-->>A: "Waiting for a person", approval id
  else denied
    G->>DB: audit with reasons
    G-->>A: error with reasons
  else allowed
    G->>DB: consume the approval (conditional update)
    G->>U: tools/call + EdDSA token (aud=server, tool, args digest, 60 s, jti)
    U->>U: verify token, jti first use, tenant from the token
    U-->>G: result
    G->>G: size cap, injection signals, taint, wrap as untrusted data
    G->>DB: audit (hash-chained)
    G-->>A: labelled result
  end
```

The agent re-presents a held call with the approval id in the request's `_meta` (`io.secure-mcp-gateway/approval`) once a person has approved it. Polling a still-pending approval is not audited again; the first request and the decision are.

## Decisions and trade-offs

| Decision | Why | Cost |
|---|---|---|
| **A gateway, not a library in each agent** | One place to enforce and audit, whatever framework or model the agent uses; agents cannot skip it because they have no route to the servers. | An extra hop (a few milliseconds per call in the demo traces) and a component that must be highly available in production. |
| **Token exchange to per-call EdDSA tokens** instead of forwarding the agent's token | A server only ever sees a token for itself, one tool and the exact arguments, valid for 60 s and once. A stolen agent token is useless at the servers; a stolen call token is useless for anything else. | The gateway holds a signing key (generated on first start, mode 0600, in its own volume); the servers must trust its JWKS. |
| **OPA / Rego** instead of rules in Python | The policy is data and code a security reviewer can read and test on its own (`opa test`, 15 tests), deploy without touching the gateway, and reuse elsewhere. | One more service; the gateway treats an unreachable OPA as deny, so OPA's availability is the gateway's. |
| **Pin definitions, quarantine on change** | Tool descriptions are prompts; a server that changes them changes the agent's instructions. Pinning makes that a reviewed event. | Every legitimate upstream release needs a person to re-pin. `config/pins.json` ships the reviewed fingerprints of the bundled servers. |
| **Approval bound to an argument hash, single use** | "Approve the agent" is too broad; the approver sees exactly what will run and nothing else can ride on it. | An agent that changes one character needs a new approval. Agents wait by polling (every 2 s, up to a deadline). |
| **Label and scan output, but rely on privileges** | Pattern scans miss paraphrased injections. Least privilege, approvals and the taint rule hold even when the model obeys the injection, which the gullible demo planner always does. | The tripwire flags some harmless text; it only adds a label and the taint, it never blocks by itself. |
| **Least visibility** | Agents only list tools they could ever be allowed to call; the coordinator sees none. Fewer tools means fewer chances for a confused model. | Visibility follows scopes and role, not the moment's context; a visible tool can still be denied. |
| **Row-level security in PostgreSQL** for tenant data | Isolation holds even if a server's query forgets the tenant filter; the tenant comes from the gateway's signed token, not from the agent's arguments. | Each server sets `app.tenant` per transaction; the roles own no tables and cannot bypass RLS. |
| **Hash-chained audit, append-only by grant and trigger** | An edited, deleted or reordered row in the middle breaks the chain at that point; the dashboard verifies the whole chain on each view. Removing the newest rows is not detected without an external copy of the head hash. | Writers serialize on an advisory lock; verification reads every row (fine for a demo, would need checkpoints at scale). |
| **In-memory rate limit, taint and replay caches** | Simple and fast for one process. | Not shared across replicas (see Limitations in the README). |
| **The MCP SDK's own tracing plus W3C context in `_meta`** | Agent, gateway and server spans join one trace without custom propagation code. | Trace volume grows with every MCP message; the collector would sample in production. |

## Data

- `gw.audit`: `seq`, time, agent, tenant, tool, outcome, reasons, argument hash, trace id, detail, `prev_hash`, `hash`. The gateway role may only insert and select; triggers reject update, delete and truncate.
- `gw.tool_pins`: server, tool, pinned and seen fingerprints, status (`pinned`, `new`, `changed`), the seen definition, who pinned it.
- `gw.approvals`: id, agent, tenant, tool, arguments, argument hash, reasons, status, expiry, decided by and when, used at. The gateway role may only update the status columns.
- `helpdesk.*` and `kb.articles`: fictional tickets, customers, comments and articles, with row-level security on `app.tenant`. The knowledge base is read-only for its server.
- Files: one folder per tenant in the `files` volume, seeded from `seed/files`.

## Where things run

| Service | Image | Notes |
|---|---|---|
| gateway | this repo (`gateway serve`) | MCP endpoint, dashboard, JWKS, health; signing key in the `gateway-keys` volume |
| helpdesk, kb, files, partner | this repo | one Streamable HTTP MCP server each, non-root, read-only root, no capabilities |
| agents | this repo (profile `demo`) | the LangGraph team; scripted planner by default |
| keycloak | Keycloak 26 (production mode, plain HTTP on localhost) | realm imported from `keycloak/agents-realm.json` |
| opa | OPA 1.x | policies mounted read-only |
| db | PostgreSQL 17 | roles from `docker/db/init-db.sh`, schema from `migrations/` |
| otel-collector, jaeger | OpenTelemetry Collector, Jaeger v2 | traces only |
| tests, security-tests | this repo (profile `test`) | unit/integration and the attack suite |
| capture | Playwright image (profile `media`) | README media; can reach only the gateway, Keycloak and Jaeger |

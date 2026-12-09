# Threat model (STRIDE)

## Scope and assumptions

- **What we protect:** tenants' data in the helpdesk, knowledge base and file store; the ability to write (comments, status changes, files); the integrity of the tool definitions agents receive; the audit trail; the availability of the servers behind the gateway.
- **Who might attack:** text inside tool output (a customer's ticket, a knowledge-base article, a partner's response) written to steer an agent; a third-party MCP server that changes its behaviour after it was trusted; an agent or agent credential that is compromised or simply wrong; someone on the network between components; a dashboard user with fewer rights than they want.
- **Trusted:** Keycloak and its signing keys, OPA and the policy files, PostgreSQL and its superuser, the gateway process and its signing key, the host and Docker. A compromise of any of these is out of scope, except where noted.
- **The model is not trusted.** The demo's planner obeys every instruction it reads, on purpose. Controls must hold when the model is fully steered.

## Trust boundaries

```mermaid
flowchart LR
  subgraph U["untrusted content"]
    T[tickets, articles, files, partner responses]
  end
  subgraph A["agent (model + tools client)"]
    AG[agent]
  end
  subgraph G["enforcement"]
    GW[gateway] --- OPA[OPA]
    GW --- DB[(audit, pins, approvals)]
  end
  subgraph S["MCP servers"]
    H[helpdesk / kb / files]
    X[partner: third party]
  end
  P[approver] -- dashboard --> GW
  AG -- (1) token + call --> GW
  GW -- (2) per-call token --> H & X
  H & X -- (3) results --> GW
  GW -- (4) labelled results --> AG
  T -.-> H & X
```

Boundary crossings: (1) agent to gateway, authenticated with a Keycloak token; (2) gateway to server, with a per-call EdDSA token; (3) results from servers, untrusted; (4) results to the agent, labelled. People cross into the gateway through the dashboard with a Keycloak session.

## STRIDE

| # | Threat | Where | Control | Verified by |
|---|---|---|---|---|
| S1 | An agent presents a forged, expired or other-audience token | (1) | signature against Keycloak's JWKS, issuer, audience `mcp-gateway`, expiry, maximum age 15 min, tenant claim required; refused with 401 before any tool code | SEC-06, `test_identity.py`, `test_gateway_mcp.py` |
| S2 | A stolen call token is replayed, or sent to another server, tool or argument set | (2) | per-call EdDSA token with `aud` = server, tool, argument digest, 60 s expiry, `jti` accepted once | SEC-07, `test_tokens.py` |
| S3 | Someone calls an MCP server directly, skipping the gateway | (2) | servers accept only the gateway's tokens; agents have no network route to the servers | SEC-07, compose networks |
| S4 | A person signs in to the dashboard as someone else, forges a session, or a session is fixed | dashboard | Keycloak authorization code + PKCE (S256), `state` and `nonce`, ID token verified; signed `SameSite=Strict` session cookie, cleared at sign-in; a short or placeholder signing secret is never used (one is generated instead) | `test_web.py` |
| T1 | Instructions in tool output steer the agent (indirect prompt injection) | (3)→(4) | output wrapped as untrusted data with a note (the data cannot close the wrapper: its tags are escaped); injection signals logged and the agent tainted for 10 min; the policy holds personal-data reads after taint and every write; link allow-list on comment and file bodies | SEC-01, SEC-02, `test_guards.py`, `gateway_test.rego` |
| T2 | A server changes a tool's description or schema after it was trusted (rug pull, schema swap, tool poisoning) | (3) | definitions fingerprinted and compared on every catalog refresh (at most 30 s old); a changed tool is quarantined and audited until an approver reviews and re-pins it; re-pinning names the fingerprint the approver saw, so a second swap in between is refused; new tools start unpinned | SEC-08, `test_core.py` |
| T3 | An agent smuggles extra or out-of-range arguments | (1) | arguments validated against the pinned input schema, unknown keys refused; Rego limits (`limit`, comment length, path prefixes, links) | SEC-11, `test_core.py`, `gateway_test.rego` |
| T4 | Path traversal into another tenant's files | (2) | role path prefixes in the policy; the server treats every path as relative to the tenant's folder and refuses `..`, hidden names and symlinks | SEC-04, `test_files_server.py` |
| T5 | Audit rows are edited or deleted to hide an action | DB | the gateway role may only insert and select `gw.audit`; triggers reject update, delete and truncate even for the owner; every row includes the previous row's hash, verified on each audit view | SEC-13, `test_store.py` |
| T6 | An approval is reused, or applied to other arguments | (1) | approval bound to agent, tenant, tool and argument hash; consumed once by a conditional update; 15 min expiry | SEC-12, `test_core.py`, `test_store.py` |
| R1 | An agent or person denies having made a call or a decision | all | every decision (allowed, denied, held, approved, rejected, quarantined, upstream error, output blocked) is audited with agent, tenant, tool, argument hash, reasons and trace id; approvals record who decided and when | SEC-13, dashboard |
| I1 | One tenant reads another tenant's data | (2) | the tenant comes from the signed token, never from arguments; PostgreSQL row-level security on `app.tenant`; per-tenant folders | SEC-03, `test_tenant_servers.py` |
| I2 | A tool returns more data than the agent should hold (bulk export) | (3) | output size cap (16 KiB) blocks and audits the result; file reads capped at 64 KiB; list limits capped by policy | SEC-09 |
| I3 | Secrets leak through logs, URLs or the repository | all | log redaction of values under sensitive keys (tokens, secrets, passwords, cookies) and of credentials in URLs; Gemini key in a header; `.env` git-ignored; gitleaks in pre-commit and CI | `test_logging.py`, CI `security` |
| I4 | The coordinator is used as a confused deputy to reach data it should not | (1) | the coordinator has no tool scopes and sees no tools; specialists act under their own identity and scopes; the policy checks scope and role on every call | SEC-05, `test_agents.py` |
| D1 | One agent floods the gateway or a server, or bearer tokens with random key ids make it hammer Keycloak | (1) | per-agent rate limit (30 calls / 60 s); per-call upstream timeout (10 s); read retries only on connection failure; one catalog refresh at a time; an unknown key id triggers at most one JWKS lookup per 10 s | SEC-10, `test_guards.py`, `test_upstream.py` |
| D2 | A malicious file exhausts the parser | files | CSV parsing in an isolated interpreter: 2 s CPU, 256 MiB memory, no file writes, 16 descriptors, 5 s wall clock | `test_files_server.py` |
| D3 | A server or OPA is down | (2) | upstream errors become an audited `upstream_error`; OPA unavailable means deny; `/health` answers 503 | `test_core.py`, `test_policy_client.py`, `test_web.py` |
| E1 | An agent uses a tool outside its role, or changes the policy | (1), OPA | scope and role checked by the policy on every call; least visibility in `tools/list`; OPA's API accepts only decision queries (no policy or data uploads) | SEC-01, SEC-02, `gateway_test.rego` |
| E2 | A viewer approves a held call, or a cross-site request does | dashboard | approver role from the Keycloak token required; CSRF token on every form; `SameSite=Strict` | SEC-12, `test_web.py` |
| E3 | Code in a file runs with the server's rights | files | only a fixed parser runs; the file is passed as stdin; the interpreter runs isolated (`-I -S`, empty environment, `/` as working directory) | `test_files_server.py` |

## Residual risks

- **Steered but permitted actions.** If an injection asks for something the agent is legitimately allowed to do without approval (a read inside its own tenant and scope), the gateway allows it. Taint only changes the decision for personal-data reads and writes.
- **Approver fatigue.** Approvals are only as good as the reading. The dashboard shows exact arguments and reasons, but nothing forces a second approver.
- **First-pin trust.** A tool malicious from its first version is pinned on review like any other.
- **Superuser and host compromise.** A database superuser can rewrite the audit chain consistently; anchoring hashes outside the database is not implemented. The gateway's signing key sits in a Docker volume.
- **In-memory state.** The rate limiter, taint tracker and `jti` replay caches reset on restart and are per process; a restart within a token's 60 s lifetime would accept one replay.
- **Demo identity provider.** Keycloak runs over plain HTTP on localhost with demo client secrets, and the two security-test clients are imported into the same realm.
- **Taint does not cross agents.** Text that research reads and the coordinator hands to support does not taint support; tainting by run or trace id would close that.
- **Steering through scheme-less links.** The allow-list only matches `http(s)://` links; a bare host name or an e-mail address in a comment passes the policy and relies on the approver.
- **Memory pressure from a hostile server.** The size cap applies after the response is buffered; the 10 s timeout bounds it.

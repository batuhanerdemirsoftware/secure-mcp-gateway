# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.1.0] - 2026-12-09

### Added

- Gateway with one MCP endpoint (Streamable HTTP) for agents in front of several MCP servers; tools exposed as `<server>.<tool>`, filtered to what each agent could ever use.
- Agent identity through Keycloak (one client per agent, client-credentials grant); token checks for signature, issuer, audience, age and tenant.
- Per-call EdDSA tokens for the servers, bound to server, tool and argument digest, valid 60 s, accepted once; JWKS endpoint.
- OPA / Rego policy with scopes, roles, path prefixes, limits, link allow-list, approval rules and least visibility; OPA's own API limited to decision queries; 17 Rego tests.
- Human approval: held calls, an approval queue in the dashboard, approvals bound to agent, tenant, tool and argument hash, single use, 15 min expiry.
- Tool pinning: fingerprints of descriptions, schemas and annotations; quarantine on change; review and re-pin in the dashboard; `gateway pins export`.
- Output guards: untrusted-data labelling, injection signals, taint, size cap, per-agent rate limit.
- Hash-chained, append-only audit log with chain verification; OpenTelemetry traces across agents, gateway and servers (collector and Jaeger in compose).
- Dashboard ("Switchyard"): control plane with a switchboard of agent-server routes, live decisions, approval queue, tool pins, audit log; Keycloak sign-in with PKCE; approver and viewer roles.
- Bundled MCP servers: helpdesk/CRM and knowledge base on PostgreSQL with row-level security, a path-confined file store with a sandboxed CSV parser, and a third-party partner server that can swap its tool description.
- LangGraph multi-agent demo: a coordinator without scopes and three specialists; a deliberately gullible scripted planner, a `--careful` mode and an optional Gemini planner; `--wait-for-approval`.
- Attack suite (`security-tests/`, 13 attacks) with a Markdown and JSON report; THREAT-MODEL.md (STRIDE), SECURITY.md, ARCHITECTURE.md.
- CI: ruff, mypy strict, Rego tests and strict check, unit and integration tests with a coverage gate, gitleaks, pip-audit, and a compose smoke test that runs the demo and the attack suite.

### Fixed during development

- Tool errors from the bundled servers were hidden behind a generic message; they now raise the SDK's `ToolError`, so agents and the audit log see the reason.
- A tool that named itself in its own error text was flagged as "tool steering"; a tool's own name is now excluded from that signal.
- An agent waiting for an approval wrote an "approval required" audit entry on every poll; re-presenting a still-pending, correctly bound approval is now logged but not audited again.
- On narrow screens the dashboard tables pushed the page wider than the viewport; decisions and pins now collapse into cards.

### Security (fixed after the independent review)

- The dashboard no longer signs sessions with a short or placeholder secret (the one in `.env.example` would have let anyone forge an approver's cookie); it generates one into the keys volume instead.
- Tool output can no longer close its `<untrusted-data>` wrapper: wrapper tags inside the data are escaped and flagged as "wrapper escape".
- `files.list_files` without a `folder` argument is checked as the tenant root, so it no longer skips the role's path prefixes.
- Re-pinning names the fingerprint the approver reviewed; a definition swapped again in between, or an unknown tool, is refused with 409. Pin events are audited as the gateway, with the approver in the detail.
- OPA runs with API authorization: decision queries and health only.
- Keycloak has its own database network (the MCP servers can no longer reach it); agents and their traces have their own networks.
- The audit log also refuses TRUNCATE, even for the owner.
- An unknown key id in an agent token triggers at most one JWKS lookup per 10 s; one catalog refresh runs at a time.
- The CSV parser sets its own resource limits instead of using `preexec_fn`, which is unsafe in a threaded server.
- SEC-12 now presents the approval from an agent with the same scopes but another identity and tenant; SEC-13 now tries to update, delete and truncate the audit log with the gateway's own database login; a database test races eight consumers for one approval.

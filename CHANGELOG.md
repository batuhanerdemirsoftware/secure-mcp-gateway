# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.1.0] - 2026-12-09

### Added

- Gateway with one MCP endpoint (Streamable HTTP) for agents in front of several MCP servers; tools exposed as `<server>.<tool>`, filtered to what each agent could ever use.
- Agent identity through Keycloak (one client per agent, client-credentials grant); token checks for signature, issuer, audience, age and tenant.
- Per-call EdDSA tokens for the servers, bound to server, tool and argument digest, valid 60 s, accepted once; JWKS endpoint.
- OPA / Rego policy with scopes, roles, path prefixes, limits, link allow-list, approval rules and least visibility; 15 Rego tests.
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

# Security

This project is a reference implementation of a security control for AI agents. It ships with demo secrets, a development-mode identity provider and deliberately poisoned demo data. Run it on localhost; do not expose it to a network as it is.

## Reporting a vulnerability

Please open a private security advisory on the GitHub repository (Security → Report a vulnerability) instead of a public issue.

## Threat model

The STRIDE analysis, the trust boundaries and the residual risks are in [THREAT-MODEL.md](THREAT-MODEL.md). Every threat in it names the control and the test that checks it; the attack suite in [security-tests/](security-tests/) runs the thirteen end-to-end attacks against the running stack in CI.

## Hardening in this repository

- **Secrets:** only in `.env` (git-ignored; `.env.example` holds placeholders); gitleaks in pre-commit and CI over the full history; logs redact values under sensitive keys and credentials in URLs; the Gemini key travels in a header, never in a URL.
- **OPA:** its REST API runs with `--authorization=basic`; `policies/system/authz.rego` allows the two decision queries and the health check only, so nothing on the policy network can upload a policy or data.
- **Containers:** the gateway, the MCP servers and the agents run as a non-root user with a read-only root file system, all capabilities dropped and `no-new-privileges` (OPA, the collector and Jaeger drop capabilities too); third-party images pinned by digest; internal networks per concern; published ports bound to 127.0.0.1.
- **Database:** one role per component with only the grants it needs (the gateway cannot update or delete audit rows and can only change the status columns of approvals; the helpdesk and knowledge-base roles own no tables and are subject to row-level security; the knowledge base is read-only); migrations run as a separate owner role.
- **Dashboard:** Keycloak sign-in with PKCE, `state` and `nonce`; signed `SameSite=Strict` session cookie; CSRF token on every form; approver role required to decide; strict Content-Security-Policy, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`; templates auto-escape (tool arguments and outputs are attacker-controlled text).
- **Supply chain:** dependencies locked with hashes (`uv.lock`), `pip-audit` on the locked runtime set in CI, GitHub Actions pinned by commit SHA with minimal `permissions`.

## Known gaps

- **Demo configuration.** Keycloak runs in production mode but over plain HTTP, with an imported realm, demo passwords and client secrets, and the two security-test clients (`security-probe-*`) in the same realm; `GATEWAY_SECURE_COOKIE` is off because there is no TLS. Production needs TLS on every hop, real secrets from a secret manager, and Keycloak's production mode.
- **Sessions are signed cookies.** The signing secret is generated into the keys volume unless you set a strong one; a value shorter than 32 characters or containing `change-me` is refused. Signing out clears the dashboard cookie but cannot revoke a copied one before it expires, and it does not end the Keycloak session. Delete the generated `session-secret` (or rotate `GATEWAY_SESSION_SECRET`) to end every dashboard session.
- **The gateway's signing key** is generated on first start into a Docker volume (mode 0600). There is no rotation schedule; servers fetch the JWKS, so a new key takes effect when they refresh it.
- **In-memory rate limiting, taint and replay caches** do not survive a restart and are not shared between replicas.
- **The capture image** (Playwright, for README media) pins a version by digest but is not covered by `pip-audit`; it is never part of the default stack.

# Security Policy

## Supported Versions

Security updates are maintained for the active `1.x` release line:

| Version | Supported |
| :--- | :---: |
| `1.0.x` | Yes |
| `< 1.0.0` | No |

## Reporting a Vulnerability

Please **do not** disclose security vulnerabilities publicly in GitHub Issues, Discussions, or Pull Requests before coordinated triage is complete.

Report vulnerabilities privately through either channel:

1. **GitHub Private Vulnerability Reporting (Preferred):**
   [https://github.com/NGrey9/eu-compliance-agentic-web/security/advisories/new](https://github.com/NGrey9/eu-compliance-agentic-web/security/advisories/new)
2. **Direct Maintainer Security Email:**
   `nguyennhanqng123@gmail.com` (subject prefix: `[EUComplianceMesh Security]`)

Please include:
- Affected component (`docs/invoice-node/`, `docs/cra-peer/`, `runtime.js`, `site-actions.js`, `bridge/bridge.js`, `agent-manifest.json`, `networks/*.network.json`, or `server/serve-mesh.mjs`) and commit SHA.
- Minimal sanitized reproduction payload (never send live BYOK API keys, real IBANs/invoices, or active zero-day PoCs) and observed vs. expected behavior.
- Potential security impact (e.g., BYOK key exfiltration, `P4` confirmation dialog bypass, `P5` peer consent or `peer_policy` bypass, `sly_data` private context leakage, cross-origin bridge escalation, or DOM XSS).

## Response & Remediation SLA

We follow coordinated vulnerability disclosure practices aligned with OpenSSF guidelines:

- **Initial Acknowledgement:** Within **48 hours** of report receipt.
- **Triage & Severity Classification:** Within **5 business days**, confirming reproducibility and remediation target.
- **Critical Key Isolation (`P6`), Gate Bypass (`P4`/`P5`), `sly_data` Leak, or XSS Bugs:** Prioritized for emergency patch release and regression tests within **24–72 hours** of verification.
- **Standard Coordinated Disclosure Window:** **90 calendar days** from initial report, or earlier upon mutual agreement once a verified patch is published.
- **Credit:** Reporters are credited in release notes and GitHub Security Advisories unless anonymity is requested.

## Security Architecture & Tested Invariants

`EUComplianceMesh` enforces the following Open Agentic Web MVP Profile 0.3 security invariants continuously verified by `tests/conformance-and-domain.test.mjs` and `tests/playwright-audit.py`:

1. **Strict BYOK Key Isolation (`P6`, `F1`):** Visitor LLM API keys stay strictly in tab memory and are transmitted exclusively in the `Authorization: Bearer` header to the visitor-selected LLM router (`https://api.otari.ai/api/v1` by default). Keys are never sent to peer origins (`credentials: "omit"`), never written to URLs, cookies, prompts, receipts, or logs, and zero secrets exist in any published file.
2. **Human-Owned Irreversible Action Gates (`P4`):** `issue_credit_note_draft` and `lock_advisory_dossier` are declared irreversible in both `agent-manifest.json` and `site-actions.js`, requiring explicit approval on a native `<dialog>` displaying destination origin and exact arguments before execution.
3. **Closed Peer Policy & Consent Cards (`M5`, `P5`):** Both nodes declare `peer_policy.mode: "closed"` with `allowed_peers: ["https://ngrey9.github.io"]` and require visitor approval on a native `<dialog>` Consent Card before any cross-origin manifest or network fetch leaves the browser.
4. **Deny-by-Default `sly_data` Firewall (`N11`, §5):** Only explicitly named non-sensitive fields cross agent or peer boundaries (wildcards `"*"` and boolean `true` are rejected by both static validation and `filterSlyData`). Sensitive ERP tokens, IBANs, tax IDs, and zero-day PoCs stay tab-local.
5. **Read-Only Cross-Origin Action Bridges:** `bridge/action-bridge.html` and `bridge/bridge.js` expose strictly read-only capabilities; irreversible actions are never exposed across origins.
6. **Strict CSP & Zero-`innerHTML` Hygiene:** Every HTML page enforces a Strict Content-Security-Policy with zero `unsafe-inline`, zero `unsafe-eval`, zero external CDNs, and zero `innerHTML`/`outerHTML`/`eval` sinks, verified by active Playwright XSS probes (`window.__xss === undefined`).

# Contributing to EUComplianceMesh

Thank you for contributing to **EUComplianceMesh** — an Apache-2.0 federated peer-to-peer **Open Agentic Web (MVP Profile 0.3)** system solving EU 2027 compliance mandates (**EN 16931 / XRechnung 3.0.2** & **EU Cyber Resilience Act / ENISA 24h**).

- **Repository:** [https://github.com/NGrey9/eu-compliance-agentic-web](https://github.com/NGrey9/eu-compliance-agentic-web)
- **Live Portal (GitHub Pages):** [https://ngrey9.github.io/eu-compliance-agentic-web/](https://ngrey9.github.io/eu-compliance-agentic-web/)
- **Site 1 (EUFlow XRechnung 3.0.2):** [https://ngrey9.github.io/eu-compliance-agentic-web/invoice-node/](https://ngrey9.github.io/eu-compliance-agentic-web/invoice-node/)
- **Site 2 (CRAGuard ENISA 24h Peer):** [https://ngrey9.github.io/eu-compliance-agentic-web/cra-peer/](https://ngrey9.github.io/eu-compliance-agentic-web/cra-peer/)

## Prerequisites

- **Node.js `>= 20.0.0`** (tested on Node 24 LTS; zero runtime npm dependencies)
- **Git**
- *(For Browser Subpath & XSS Audit)* **Python `>= 3.10`** with **Playwright** (`pip install playwright && python -m playwright install chromium`)

## Core Engineering Principles

1. **GitHub Pages `docs/` Parity:** All published static assets live under `docs/` (`docs/index.html`, `docs/invoice-node/`, `docs/cra-peer/`, `docs/.nojekyll`). Keep every internal asset link relative (`./...` or `../...`) so both sites operate cleanly under subpath `/eu-compliance-agentic-web/` and standalone local origins.
2. **Open Agentic Web MVP Profile 0.3 Conformance (`S1–P6`, `N1–N12`, `F1`, `R1`):**
   - Keep `networks/*.network.json` strictly data-only (no `${...}` substitutions, no local paths, `front_man` first in `tools[]`, named `sly_data` allowlists only — never `true` or `"*"`).
   - Keep `docs/invoice-node/runtime.js` and `docs/cra-peer/runtime.js` byte-for-byte identical.
   - Keep `docs/*/.well-known/nsdeploy.json` synchronized with `agent-manifest.json`'s `linking` block.
   - Keep irreversible actions (`issue_credit_note_draft`, `lock_advisory_dossier`) gated behind native `<dialog>` confirmation (`P4`) and excluded from cross-origin action bridges.
3. **Strict CSP, Zero-`innerHTML`, Zero-CDN:** Preserve the Strict Content-Security-Policy (no `unsafe-inline`, no `unsafe-eval`), zero external CDN URLs, and zero `innerHTML`/`outerHTML`/`document.write`/`eval` sinks.
4. **Zero Secrets or GH013 Literals (`F1`):** Never commit live API keys, Bearer tokens, private keys, real customer invoices/IBANs, or contiguous secret patterns. Assemble synthetic test tokens dynamically at runtime in tests.
5. **AI-Assisted Contributions:** AI-assisted pull requests are welcome provided you have reviewed every line, verified all conformance and browser security tests locally, and noted material AI assistance in the PR description.

## Local Verification Workflow

Run all checks locally before opening a pull request:

```bash
# 1. Verify Node.js conformance, domain math, sly_data, P4/P5/P6, and F1/GH013 tests
node --test tests/conformance-and-domain.test.mjs

# 2. Verify GitHub Pages subpath (/eu-compliance-agentic-web/), layout, gates, and XSS probes
python tests/playwright-audit.py

# 3. Serve both federated sites locally with CORS *
node server/serve-mesh.mjs
```

## Pull Request Process

1. Fork [https://github.com/NGrey9/eu-compliance-agentic-web](https://github.com/NGrey9/eu-compliance-agentic-web) and create a focused branch from `main`.
2. Add or update tests in `tests/conformance-and-domain.test.mjs` and `tests/playwright-audit.py` for behavioral or security changes.
3. Ensure GitHub Actions CI passes on both `ubuntu-latest` and `windows-latest`.
4. Update `README.md` or `SUBMISSION_CHECKLIST.md` when user-visible behavior changes.

## Licensing

By contributing to `EUComplianceMesh`, you agree that your contributions will be licensed under the [Apache License 2.0](./LICENSE).

## Security Issues

Please follow [SECURITY.md](./SECURITY.md) for private vulnerability disclosures rather than opening public issues.

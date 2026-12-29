# EUComplianceMesh — Federated Peer-to-Peer Open Agentic Web (MVP Profile 0.3)

**Open Agentic Web Challenge Submission** (Cognizant AI Labs × MIT NANDA × Mozilla Otari × AWS) · **Apache-2.0**

- **GitHub Repository:** [https://github.com/NGrey9/eu-compliance-agentic-web](https://github.com/NGrey9/eu-compliance-agentic-web)
- **Live Portal (GitHub Pages `main /docs`):** [https://ngrey9.github.io/eu-compliance-agentic-web/](https://ngrey9.github.io/eu-compliance-agentic-web/)
- **Site 1 — EUFlow XRechnung 3.0.2 Node:** [https://ngrey9.github.io/eu-compliance-agentic-web/invoice-node/](https://ngrey9.github.io/eu-compliance-agentic-web/invoice-node/)
- **Site 2 — CRAGuard ENISA 24h Peer Node:** [https://ngrey9.github.io/eu-compliance-agentic-web/cra-peer/](https://ngrey9.github.io/eu-compliance-agentic-web/cra-peer/)

`EUComplianceMesh` is a production-grade, federated peer-to-peer **Open Agentic Web (MVP Profile 0.3)** system composed of **two independently published, CORS-enabled, browser-native Agentic Websites** solving Europe's paired 2027 B2B compliance mandates:

1. **Site 1 — `docs/invoice-node/` (`EUFlow XRechnung 3.0.2 Compliance Node`)**
   - Audits German **EN 16931 / XRechnung 3.0.2** UBL 2.1 & UN/CEFACT CII XML e-invoices against 10 deterministic KoSIT business rules (`BR-01` through `BR-CO-15`).
   - Validates German public-sector **Leitweg-IDs** (`BR-DE-15`) including Bundesland decoding and mathematical **ISO 7064 Mod 97-10** check-digit verification.
   - Issues **TypeCode 381 corrective credit note drafts** (`issue_credit_note_draft`) strictly gated behind a native `<dialog>` confirmation prompt (`P4 page.asks`) displaying the destination origin and exact arguments before execution.
   - Delegates vendor cybersecurity checks to the federated CRAGuard peer (`consult_cra_peer`) strictly gated behind a native `<dialog>` Consent Card (`P5 page.partner`) before any network request leaves the browser.

2. **Site 2 — `docs/cra-peer/` (`CRAGuard ENISA 24h Peer Node`)**
   - Scores **CycloneDX 1.5/1.6** & **SPDX 2.3** JSON SBOMs against 8 deterministic **EU Cyber Resilience Act (Regulation (EU) 2024/2847) Annex I** readiness controls.
   - Computes exact UTC statutory **ENISA Article 14(2)** reporting deadlines (**24-hour early warning**, **72-hour vulnerability notification**, **14-day final report**) and national CSIRT routing (`BSI CERT-Bund`, `ANSSI CERT-FR`, `NCSC-NL`, etc.).
   - Locks immutable **ENISA Article 14 advisory dossiers** (`lock_advisory_dossier`) strictly gated behind a native `<dialog>` confirmation prompt (`P4 page.asks`).
   - Consults the federated EUFlow peer (`consult_invoice_peer`) behind a mandatory Consent Card (`P5 page.partner`).

---

## Architecture & Interoperability Guarantees

| Tenet / Check | Implementation in `EUComplianceMesh` |
|---|---|
| **Tenet 1 — Portable Data-Only Networks (`N1–N12`)** | Resolved JSON networks (`invoice_compliance.network.json`, `cra_triage.network.json`) with 2 specialized agents each, unique names, `front_man` placed first (`R1` reference runtime PASS), zero `${...}` substitutions, zero local paths, explicit named `sly_data` allowlists (no `true` or `"*"`). |
| **Tenet 2 — Browser Execution & Federated P2P (`P1–P5`)** | Self-contained, pure ES module browser runtime (`runtime.js`) executing the published multi-agent graph directly in the visitor's browser with zero server-side agent relay, native `<dialog>` confirmation gates (`P4`), native `<dialog>` peer consent cards (`P5`), and read-only cross-origin action bridges (`bridge/action-bridge.html`). |
| **Tenet 3 — Pluggable BYOK Inference (`M4`, `P6`, `F1`)** | Default router `https://api.otari.ai/api/v1` (`alibaba/qwen3.8-flash`) with `deployment.direct_byok: true`, auto-detecting all 13 `ManifestRules.KEYED_PROVIDERS` (Mozilla Otari US/EU, OpenAI, OpenRouter, Gemini, Anthropic, Groq, Mistral, DeepSeek, xAI, Together, Fireworks, Hugging Face). Visitor keys are sent **exclusively** in `Authorization: Bearer` headers to the selected LLM router — never to peer sites, URLs, prompts, traces, or cookies. Zero API keys in any published file (`F1`). |
| **Security & Zero-Key Accessibility** | Strict Content-Security-Policy (no `unsafe-inline`, no `unsafe-eval`), **zero `innerHTML` / `outerHTML` / `eval`**, zero external CDNs, deny-by-default `sly_data` firewall (withholding IBANs, tax IDs, ERP tokens, zero-day PoCs), Web Crypto SHA-256 tamper-evident receipts, plus a built-in **Zero-Key Local Simulator** so judges without an API key can test every action and gate immediately. |

---

## Repository & GitHub Pages Layout (`docs/` Root)

GitHub Pages serves `https://ngrey9.github.io/eu-compliance-agentic-web/` directly from `docs/` on branch `main` (with `docs/.nojekyll` disabling Jekyll so `.well-known/nsdeploy.json` and JSON manifests serve verbatim):

```text
eu-compliance-agentic-web/
├── LICENSE                                                 # Apache License 2.0
├── SECURITY.md                                             # Vulnerability disclosure & security invariants
├── CONTRIBUTING.md                                         # Contribution & verification guide
├── SUBMISSION_CHECKLIST.md                                 # Judge conformance matrix + 1-line PR diff
├── package.json                                            # Zero runtime dependencies (Node >= 20)
├── docs/                                                   # GitHub Pages root (main /docs)
│   ├── .nojekyll                                           # Preserves .well-known/ & static JSON paths
│   ├── _headers                                            # CORS * headers for Netlify / Cloudflare mirrors
│   ├── index.html                                          # Federated EUComplianceMesh Portal
│   ├── portal.css                                          # Zero-CDN portal styles
│   ├── invoice-node/                                       # SITE 1 -> /eu-compliance-agentic-web/invoice-node/
│   │   ├── index.html
│   │   ├── styles.css
│   │   ├── agent-manifest.json
│   │   ├── links.json
│   │   ├── networks/invoice_compliance.network.json
│   │   ├── site-actions.js
│   │   ├── runtime.js
│   │   ├── app.js
│   │   ├── bridge/{action-bridge.html,bridge.js}
│   │   └── .well-known/nsdeploy.json
│   └── cra-peer/                                           # SITE 2 -> /eu-compliance-agentic-web/cra-peer/
│       ├── index.html
│       ├── styles.css
│       ├── agent-manifest.json
│       ├── links.json
│       ├── networks/cra_triage.network.json
│       ├── site-actions.js
│       ├── runtime.js
│       ├── app.js
│       ├── bridge/{action-bridge.html,bridge.js}
│       └── .well-known/nsdeploy.json
├── server/serve-mesh.mjs                                   # Local CORS-enabled HTTP server (supports --base-path)
└── tests/
    ├── conformance-and-domain.test.mjs                     # 31 Node.js conformance, domain & security tests
    └── playwright-audit.py                                 # GitHub Pages subpath (/eu-compliance-agentic-web/) & XSS audit
```

---

## Quickstart & Local Verification

### 1. Serve Both Federated Sites Locally (with `Access-Control-Allow-Origin: *`)

```bash
node server/serve-mesh.mjs
```

- Portal (`docs/`): `http://127.0.0.1:8090/`
- Site 1 (`docs/invoice-node/` — EUFlow XRechnung 3.0.2): `http://127.0.0.1:8091/`
- Site 2 (`docs/cra-peer/` — CRAGuard ENISA 24h Peer): `http://localhost:8092/`

Or mirror the exact GitHub Pages subpath locally:

```bash
node server/serve-mesh.mjs --root docs --base-path /eu-compliance-agentic-web --host 127.0.0.1 --port 8090
```

> To test live local cross-origin P2P federation between `127.0.0.1:8091` and `localhost:8092` before publishing to HTTPS GitHub Pages, paste `http://localhost:8092/cra_triage` into Site 1's **Browser-Local Peer Override** field (or `http://127.0.0.1:8091/invoice_compliance` on Site 2). The published `links.json` files remain untouched and point to production HTTPS GitHub Pages URLs (`https://ngrey9.github.io/eu-compliance-agentic-web/...`).

### 2. Run the Official Judge Conformance Checker (`cognizant-ai-labs/agentic-web`)

```bash
# Against local Site 1 (EUFlow XRechnung 3.0.2):
node ../agentic-web/conformance/check_site.mjs http://127.0.0.1:8091/ --local-site --scripted-only

# Against local Site 2 (CRAGuard ENISA 24h Peer):
node ../agentic-web/conformance/check_site.mjs http://localhost:8092/ --local-site --scripted-only

# Against live GitHub Pages HTTPS URLs with a Mozilla Otari key (also verifies S2 & P2 live):
# Set CONFORMANCE_OTARI_API_KEY in your shell environment first, then run:
node ../agentic-web/conformance/check_site.mjs https://ngrey9.github.io/eu-compliance-agentic-web/invoice-node/
node ../agentic-web/conformance/check_site.mjs https://ngrey9.github.io/eu-compliance-agentic-web/cra-peer/
```

### 3. Run Unit / Conformance Suite & Playwright Subpath XSS Audit

```bash
node --test tests/conformance-and-domain.test.mjs
python tests/playwright-audit.py
```

---

## Privacy & Inference Disclosure

- In **Zero-Key Local Simulator** mode, 100% of XML auditing, Leitweg-ID check-digit validation, SBOM scoring, ENISA deadline math, and SHA-256 receipt generation run locally inside your browser tab with zero outbound requests.
- In **BYOK Live** mode, visitor messages and grounded tool results are sent directly from your browser to the LLM provider you select (default: `https://api.otari.ai/api/v1`). Your API key is held in tab memory only (never stored in cookies, URLs, or server logs) and can be cleared anytime via **Clear Key** or closing the tab.
- Cross-origin peer delegation runs the peer's declarative `.network.json` locally in your browser on your chosen LLM router and only after you approve the Consent Card; peer sites never receive your API key or blocked `sly_data` fields.

## Standalone Production Toolkits & Commercial Pro Packs (VeriStack Studio)

Want to deploy either compliance node standalone in CI/CD, ERP pipelines, or self-hosted security ops? Explore the full MIT open-core repositories and optional one-time **Polar.sh Pro Packs** powering `EUComplianceMesh`:

- **EUFlow E-Invoice (`v1.1.1` — Germany 2027 XRechnung 3.0.2, ZUGFeRD 2.3 PDF/A-3B, GoBD WAL & DATEV EXTF):**
  [Live Browser Workbench](https://ngrey9.github.io/euflow-einvoice/) · [GitHub Repo (MIT)](https://github.com/NGrey9/euflow-einvoice) · [Solo Pro (`$49`)](https://buy.polar.sh/polar_cl_Ecg7jBMaMuCuO8c88FbUi8gv3fRfF7Ih168TK2LUhVG) · [Team & ERP (`$149`)](https://buy.polar.sh/polar_cl_hSkScguYzT1T7E9G771Du2MqtoK9DiWVBnffI1geyzY)
- **CRAGuard (`v1.1.1` — Zero-Dependency Rust CLI, CycloneDX 1.6 / OpenVEX v0.2.0 & 24h ENISA Hub):**
  [Live Browser Studio](https://ngrey9.github.io/craguard/) · [GitHub Repo (MIT)](https://github.com/NGrey9/craguard) · [Indie Pro (`$49`)](https://buy.polar.sh/polar_cl_rkZydixJXerDisAccHGmJJnWnSppFGsuSI5vt4eA1JU) · [Team CI (`$149`)](https://buy.polar.sh/polar_cl_EspE4Y0w5jDkROFKunZtbQCoq6T9cqrluxIjs0kPsHI)
- **VeriStack Studio Catalog & Fixed-Price EU Compliance Sprints:** [https://ngrey9.github.io/veristack-studio/](https://ngrey9.github.io/veristack-studio/)

## License

Licensed under the [Apache License, Version 2.0](./LICENSE) — Copyright 2026 Nguyen Thanh Nhan / VeriStack Studio (NGrey9).

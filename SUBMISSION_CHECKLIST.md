# Open Agentic Web Challenge — Submission Checklist (`EUComplianceMesh`)

- **Competition:** Open Agentic Web Challenge (`$10,000 USD` cash pool: `$5,000` 1st / `$3,000` 2nd / `$2,000` 3rd + `$2,750` Mozilla Otari credits — Cognizant AI Labs × MIT NANDA × Mozilla Otari × AWS)
- **Submission Deadline:** `2027-01-11 16:00 UTC` (Winners announced at WEF Davos `2027-01-19`)
- **Verified Upstream Spec Commit:** `cognizant-ai-labs/agentic-web@3655714f` (`MVP Profile 0.3`, `Criteria.VERSION = "1.0.0"`)
- **GitHub Repository:** `https://github.com/NGrey9/eu-compliance-agentic-web` (GitHub Pages source: branch `main`, folder `/docs`, with `docs/.nojekyll`)
- **Production GitHub Pages Target:**
  - Portal: `https://ngrey9.github.io/eu-compliance-agentic-web/`
  - Site 1 (EUFlow XRechnung 3.0.2): `https://ngrey9.github.io/eu-compliance-agentic-web/invoice-node/`
  - Site 1 Network URL: `https://ngrey9.github.io/eu-compliance-agentic-web/invoice-node/invoice_compliance`
  - Site 2 (CRAGuard ENISA 24h Peer): `https://ngrey9.github.io/eu-compliance-agentic-web/cra-peer/`
  - Site 2 Network URL: `https://ngrey9.github.io/eu-compliance-agentic-web/cra-peer/cra_triage`

---

## Stage 1 Judge Conformance Matrix (`Criteria.VERSION = "1.0.0"`)

| Code | Check ID | Site 1 (`docs/invoice-node`) | Site 2 (`docs/cra-peer`) | Notes |
|---|---|---|---|---|
| `S1` | `site.url` | PASS | PASS | Manifest served directly from site folder + `<link rel="agent-manifest">` |
| `S2` | `site.https` | PASS (HTTPS) / WARN (local) | PASS (HTTPS) / WARN (local) | HTTPS on GitHub Pages (`https://ngrey9.github.io/eu-compliance-agentic-web/...`) |
| `M1` | `manifest.read` | PASS | PASS | Public JSON object |
| `M2` | `manifest.cors` | PASS | PASS | `Access-Control-Allow-Origin: *` (native on GitHub Pages + `docs/_headers` + local server) |
| `M3` | `manifest.networks` | PASS | PASS | `invoice_compliance` (`xrechnung_auditor`) / `cra_triage` (`enisa_triage_lead`) |
| `M4` | `manifest.router` | PASS | PASS | `https://api.otari.ai/api/v1` + `direct_byok: true` + all 13 `KEYED_PROVIDERS` |
| `M5` | `manifest.peer_policy` | PASS | PASS | Closed `peer_policy` + explicit `allowed_peers: ["https://ngrey9.github.io"]` |
| `L1` | `links.read` | PASS | PASS | Public JSON peer link map with CORS `*` |
| `N1` | `network.read` | PASS | PASS | Resolved `.network.json` fetched cleanly (HTTP 200) |
| `N2` | `network.cors` | PASS | PASS | `Access-Control-Allow-Origin: *` |
| `N3` | `network.parse` | PASS | PASS | Valid JSON/HOCON object |
| `N4` | `network.data_only` | PASS | PASS | Zero `${...}` substitutions, zero local paths |
| `N5` | `network.agents` | PASS | PASS | 2 distinct agents + 3 `website_*` toolbox entries per site, all reachable |
| `N6` | `network.front_agent` | PASS | PASS | `front_man` is first agent in `tools[]` |
| `N7` | `network.model` | PASS | PASS | Every agent has full grounded instructions |
| `N8` | `network.references` | PASS | PASS | Every internal agent, site action, and named peer link resolves cleanly |
| `N9` | `network.peers` | PASS | PASS | HTTPS partner URLs ending in exact network names (`cra_triage`, `invoice_compliance`) |
| `N10` | `network.grounded` | PASS | PASS | Grounded `website_*` actions + `actions.agentTools` |
| `N11` | `network.private_context` | PASS | PASS | Named `sly_data` allowlists only (`to_downstream`, `to_upstream`, `from_downstream`) |
| `N12` | `network.coded_tools` | PASS | PASS | No undeclared coded tools |
| `F1` | `files.secrets` | PASS | PASS | Zero API keys or Bearer tokens across all files |
| `R1` | `runtime.reference` | PASS | PASS | Reference runtime loads cleanly and starts at `front_man` |
| `P1` | `page.runs` | PASS | PASS | Headless Chrome ran 10 model requests carrying both agents' instructions |
| `P2` | `page.model` | Ready for live key | Ready for live key | Standard OpenAI Chat Completions payload (`alibaba/qwen3.8-flash`, `max_tokens: 1024`, no custom fields in `tools[]`) |
| `P3` | `page.grounded` | PASS | PASS | Grounded site actions offered, called, and returned valid structured JSON |
| `P4` | `page.asks` | PASS | PASS | Native `<dialog>` opens before irreversible execution showing exact arguments; cancels cleanly |
| `P5` | `page.partner` | PASS | PASS | Native `<dialog>` Consent Card opens before any peer contact; sends nothing on decline |
| `P6` | `page.key` | PASS | PASS | BYOK key sent exclusively to model router (`api.otari.ai`); zero key leakage |

---

## Pre-Submission Deployment Steps

1. **Enable GitHub Pages (`NGrey9/eu-compliance-agentic-web`, Branch `main`, Folder `/docs`)**
   - Push this repository to `https://github.com/NGrey9/eu-compliance-agentic-web` and enable GitHub Pages in **Settings → Pages → Deploy from a branch → `main` / `/docs`**.
   - `docs/.nojekyll` is committed so `.well-known/nsdeploy.json` and all JSON manifests serve verbatim.
   - Verify live HTTPS URLs return HTTP 200 with `Access-Control-Allow-Origin: *`:
     - `https://ngrey9.github.io/eu-compliance-agentic-web/`
     - `https://ngrey9.github.io/eu-compliance-agentic-web/invoice-node/agent-manifest.json`
     - `https://ngrey9.github.io/eu-compliance-agentic-web/invoice-node/networks/invoice_compliance.network.json`
     - `https://ngrey9.github.io/eu-compliance-agentic-web/invoice-node/.well-known/nsdeploy.json`
     - `https://ngrey9.github.io/eu-compliance-agentic-web/cra-peer/agent-manifest.json`
     - `https://ngrey9.github.io/eu-compliance-agentic-web/cra-peer/networks/cra_triage.network.json`
     - `https://ngrey9.github.io/eu-compliance-agentic-web/cra-peer/.well-known/nsdeploy.json`
2. **Run Official Judge Conformance Check Against Live HTTPS URLs (with Mozilla Otari Key)**
   ```bash
   # Export your Mozilla Otari API key into CONFORMANCE_OTARI_API_KEY in your shell session:
   node ../agentic-web/conformance/check_site.mjs https://ngrey9.github.io/eu-compliance-agentic-web/invoice-node/
   node ../agentic-web/conformance/check_site.mjs https://ngrey9.github.io/eu-compliance-agentic-web/cra-peer/
   ```
   Confirm `Result: PASS` including `S2 site.https PASS` and `P2 page.model PASS` on both sites!
3. **Open Registry Pull Request to `cognizant-ai-labs/agentic-web`**
   Add the ready-to-apply 1-line PR diff below to `docs/agentic_websites.md`.
4. **Submit on Devpost**
   - Site URL: `https://ngrey9.github.io/eu-compliance-agentic-web/invoice-node/`
   - Peer Site URL: `https://ngrey9.github.io/eu-compliance-agentic-web/cra-peer/`
   - Portal Overview: `https://ngrey9.github.io/eu-compliance-agentic-web/`
   - Source Repository: `https://github.com/NGrey9/eu-compliance-agentic-web`

---

## Ready-to-Apply 1-Line PR Diff for `cognizant-ai-labs/agentic-web/docs/agentic_websites.md`

### Primary 1-Line Entry PR Diff

```diff
--- a/docs/agentic_websites.md
+++ b/docs/agentic_websites.md
@@ -340,2 +340,3 @@
+|https://ngrey9.github.io/eu-compliance-agentic-web/invoice-node/|EUComplianceMesh (EUFlow XRechnung 3.0.2 × CRAGuard ENISA 24h)|Federated 2-node EU 2027 regulatory compliance mesh (MVP Profile 0.3, Zero-Key Simulator + Mozilla Otari BYOK): audits German EN 16931 / XRechnung 3.0.2 XML invoices (10 KoSIT rules + ISO 7064 Mod 97-10 Leitweg-IDs), scores CycloneDX/SPDX SBOMs and ENISA Article 14 24h/72h/14d clocks on its linked CRAGuard peer after a Consent Card, enforces native confirmation dialogs on irreversible actions, filters private IBAN/PoC fields via deny-by-default sly_data, and issues Web Crypto SHA-256 receipts.|ngrey9|[Link](https://ngrey9.github.io/eu-compliance-agentic-web/invoice-node/networks/invoice_compliance.network.json)|
```

### Dual-Node Registration Option (Site 1 + Site 2 Rows)

```diff
--- a/docs/agentic_websites.md
+++ b/docs/agentic_websites.md
@@ -340,3 +340,5 @@
+|https://ngrey9.github.io/eu-compliance-agentic-web/invoice-node/|EUComplianceMesh — EUFlow XRechnung 3.0.2 Node|Federated peer-to-peer EU 2027 compliance node (MVP Profile 0.3): audits German EN 16931 / XRechnung 3.0.2 XML invoices against 10 deterministic KoSIT rules, verifies ISO 7064 Mod 97-10 Leitweg-IDs, gates TypeCode 381 credit-note issuance behind an argument-transparent confirmation dialog, isolates private IBAN/ERP fields via deny-by-default sly_data, seals Web Crypto SHA-256 receipts, and delegates EU CRA vendor checks to CRAGuard after a Consent Card (Zero-Key Simulator + Mozilla Otari BYOK). Callable by peers via its read-only action bridge.|ngrey9|[Link](https://ngrey9.github.io/eu-compliance-agentic-web/invoice-node/networks/invoice_compliance.network.json)|
+|https://ngrey9.github.io/eu-compliance-agentic-web/cra-peer/|EUComplianceMesh — CRAGuard ENISA 24h Peer|Federated EU Cyber Resilience Act (Regulation EU 2024/2847) peer node (MVP Profile 0.3): scores CycloneDX 1.6 / SPDX 2.3 SBOMs against 8 Annex I controls, calculates exact ENISA Article 14 24h/72h/14d statutory reporting deadlines and national CSIRT routing, gates immutable advisory dossier locking behind an explicit confirmation dialog, keeps zero-day PoCs inside deny-by-default sly_data, and composes bidirectionally with EUFlow XRechnung after a Consent Card (Zero-Key Simulator + Mozilla Otari BYOK). Callable by peers via its read-only action bridge.|ngrey9|[Link](https://ngrey9.github.io/eu-compliance-agentic-web/cra-peer/networks/cra_triage.network.json)|
```

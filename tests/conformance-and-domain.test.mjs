// Comprehensive 31-test suite for EUComplianceMesh (Open Agentic Web Challenge).
// Verifies GitHub Pages docs/ root structure (.nojekyll + subpath /eu-compliance-agentic-web/),
// MVP Profile 0.3 conformance (S1..F1, R1, P4, P5, P6), domain compliance math,
// sly_data deny-by-default isolation, strict CSP / zero-innerHTML hygiene, GH013/local-path hygiene,
// and live P2P federation.

import assert from "node:assert/strict";
import { access, readdir, readFile } from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { startServer } from "../server/serve-mesh.mjs";
import {
  ActionRegistry,
  AgenticMeshRuntime,
  PROVIDERS,
  checkPeerPolicy,
  detectProviderForKey,
  filterSlyData,
  validatePublishedNetwork,
} from "../docs/invoice-node/runtime.js";
import {
  SAMPLE_XRECHNUNG_XML,
  auditXRechnungXml,
  computeLeitwegCheckDigits,
  createInvoiceSiteState,
  registerActions as registerInvoiceActions,
  validateLeitwegId,
} from "../docs/invoice-node/site-actions.js";
import {
  SAMPLE_CYCLONEDX_SBOM,
  computeEnisaDeadlines,
  createCraSiteState,
  registerActions as registerCraActions,
  scoreSbomReadiness,
} from "../docs/cra-peer/site-actions.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "..");
const DOCS_DIR = path.join(ROOT, "docs");
const INVOICE_DIR = path.join(DOCS_DIR, "invoice-node");
const CRA_DIR = path.join(DOCS_DIR, "cra-peer");

const KEYED_PROVIDERS = [
  "api.openai.com",
  "api.otari.ai",
  "eu.api.otari.ai",
  "openrouter.ai",
  "generativelanguage.googleapis.com",
  "api.anthropic.com",
  "api.groq.com",
  "api.mistral.ai",
  "api.deepseek.com",
  "api.x.ai",
  "api.together.xyz",
  "api.fireworks.ai",
  "router.huggingface.co",
];

// Matches SecretScan.PATTERNS from cognizant-ai-labs/agentic-web/conformance/secret_scan.mjs
// plus GH013 vendor secret / private-key guards (assembled dynamically so test source stays 0-hit).
const SECRET_PATTERNS = [
  new RegExp("\\b" + "sk-ant-" + "[A-Za-z0-9_-]{20,}", "g"),
  new RegExp("\\b" + "sk-or-v1-" + "[A-Za-z0-9]{32,}", "g"),
  new RegExp("\\b" + "sk-" + "(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}", "g"),
  new RegExp("\\b" + "sk-" + "[A-Za-z0-9]{32,}\\b", "g"),
  new RegExp("\\b" + "sk_" + "(?:live|test)_[A-Za-z0-9]{16,}\\b", "g"),
  new RegExp("\\b" + "AI" + "za[0-9A-Za-z_-]{35}\\b", "g"),
  new RegExp("\\b" + "AQ\\." + "[A-Za-z0-9_-]{30,}", "g"),
  new RegExp("\\b" + "gsk_" + "[A-Za-z0-9]{40,}", "g"),
  new RegExp("\\b" + "otk_" + "[A-Za-z0-9_]{20,}", "g"),
  new RegExp("\\b" + "hf_" + "[A-Za-z0-9]{30,}", "g"),
  new RegExp("\\b" + "xai-" + "[A-Za-z0-9]{40,}", "g"),
  new RegExp("\\b" + "gh" + "[pousr]_[A-Za-z0-9]{36,}", "g"),
  new RegExp("\\b" + "AK" + "IA[0-9A-Z]{16}\\b", "g"),
  new RegExp("\\b" + "xox" + "[baprs]-[0-9A-Za-z-]{16,}\\b", "g"),
  new RegExp("-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE " + "KEY-----", "g"),
  /(?<="authorization"\s*:\s*"Bearer )[A-Za-z0-9._~+\/-]{20,}=*(?=")/gi,
];

async function readJson(filePath) {
  return JSON.parse(await readFile(filePath, "utf8"));
}

async function listFilesRecursive(dir) {
  const out = [];
  const entries = await readdir(dir, { withFileTypes: true });
  for (const entry of entries) {
    if (entry.name === "node_modules" || entry.name === ".git") continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...(await listFilesRecursive(full)));
    } else {
      out.push(full);
    }
  }
  return out;
}

// ---------- 1. Manifests, Links & Network Definitions (M1..M5, L1, N1..N12) ----------

test("M1/M3/M4/M5: Site 1 (docs/invoice-node) agent-manifest.json satisfies MVP Profile 0.3", async () => {
  const m = await readJson(path.join(INVOICE_DIR, "agent-manifest.json"));
  assert.equal(Array.isArray(m.networks), true);
  assert.equal(m.networks.length, 1);
  assert.equal(m.networks[0].name, "invoice_compliance");
  assert.equal(m.networks[0].front_man, "xrechnung_auditor");
  assert.equal(m.networks[0].hocon, "./networks/invoice_compliance.network.json");
  assert.equal(m.llm_router.base_url, "https://api.otari.ai/api/v1");
  assert.equal(m.llm_router.byok_router, "https://api.otari.ai/api/v1");
  assert.equal(m.llm_router.mock, false);
  assert.equal(m.deployment.direct_byok, true);
  assert.equal(m.peer_policy.mode, "closed");
  assert.deepEqual(m.allowed_peers, ["https://ngrey9.github.io"]);
  assert.deepEqual(m.actions.agentTools, ["audit_xrechnung_xml", "check_leitweg_id", "issue_credit_note_draft"]);
  assert.deepEqual(m.actions.effects.irreversible, ["issue_credit_note_draft"]);
});

test("M1/M3/M4/M5: Site 2 (docs/cra-peer) agent-manifest.json satisfies MVP Profile 0.3", async () => {
  const m = await readJson(path.join(CRA_DIR, "agent-manifest.json"));
  assert.equal(Array.isArray(m.networks), true);
  assert.equal(m.networks.length, 1);
  assert.equal(m.networks[0].name, "cra_triage");
  assert.equal(m.networks[0].front_man, "enisa_triage_lead");
  assert.equal(m.networks[0].hocon, "./networks/cra_triage.network.json");
  assert.equal(m.llm_router.base_url, "https://api.otari.ai/api/v1");
  assert.equal(m.llm_router.byok_router, "https://api.otari.ai/api/v1");
  assert.equal(m.llm_router.mock, false);
  assert.equal(m.deployment.direct_byok, true);
  assert.equal(m.peer_policy.mode, "closed");
  assert.deepEqual(m.allowed_peers, ["https://ngrey9.github.io"]);
  assert.deepEqual(m.actions.agentTools, ["score_sbom_readiness", "compute_enisa_deadlines", "lock_advisory_dossier"]);
  assert.deepEqual(m.actions.effects.irreversible, ["lock_advisory_dossier"]);
});

test("M4: Runtime provider catalog covers all 13 ManifestRules.KEYED_PROVIDERS", () => {
  const hosts = new Set(PROVIDERS.map((p) => p.host));
  for (const requiredHost of KEYED_PROVIDERS) {
    assert.equal(hosts.has(requiredHost), true, `Missing provider host ${requiredHost}`);
  }
});

test("N3..N12: Site 1 invoice_compliance.network.json is resolved data-only with valid multi-agent graph", async () => {
  const m = await readJson(path.join(INVOICE_DIR, "agent-manifest.json"));
  const net = await readJson(path.join(INVOICE_DIR, "networks", "invoice_compliance.network.json"));
  assert.deepEqual(validatePublishedNetwork(net, m.networks[0].front_man), []);
  assert.equal(net.tools[0].name, m.networks[0].front_man);
  const agents = net.tools.filter((t) => !t.class && !t.toolbox);
  assert.equal(agents.length, 2);
  for (const a of agents) {
    assert.ok(a.function?.description?.length > 20);
    assert.ok(a.instructions?.length > 150);
  }
  assert.ok(net.link_slots?.consult_cra_peer);
  assert.equal(net.tools.some((t) => Boolean(t.class)), false);
});

test("N3..N12: Site 2 cra_triage.network.json is resolved data-only with valid multi-agent graph", async () => {
  const m = await readJson(path.join(CRA_DIR, "agent-manifest.json"));
  const net = await readJson(path.join(CRA_DIR, "networks", "cra_triage.network.json"));
  assert.deepEqual(validatePublishedNetwork(net, m.networks[0].front_man), []);
  assert.equal(net.tools[0].name, m.networks[0].front_man);
  const agents = net.tools.filter((t) => !t.class && !t.toolbox);
  assert.equal(agents.length, 2);
  for (const a of agents) {
    assert.ok(a.function?.description?.length > 20);
    assert.ok(a.instructions?.length > 150);
  }
  assert.ok(net.link_slots?.consult_invoice_peer);
  assert.equal(net.tools.some((t) => Boolean(t.class)), false);
});

test("L1/N9: Bidirectional HTTPS peer links end cleanly in exact network names (no slash or .json)", async () => {
  const l1 = await readJson(path.join(INVOICE_DIR, "links.json"));
  const l2 = await readJson(path.join(CRA_DIR, "links.json"));
  const urlToCra = l1.networks.invoice_compliance.consult_cra_peer;
  const urlToInv = l2.networks.cra_triage.consult_invoice_peer;

  for (const [label, u] of [
    ["Site 1 -> Site 2", urlToCra],
    ["Site 2 -> Site 1", urlToInv],
  ]) {
    const parsed = new URL(u);
    assert.equal(parsed.protocol, "https:", `${label} must use HTTPS`);
    assert.equal(parsed.pathname.endsWith("/"), false, `${label} must not end with /`);
    assert.equal(/\.(json|hocon)$/i.test(parsed.pathname), false, `${label} must end in network name`);
  }
  assert.equal(urlToCra, "https://ngrey9.github.io/eu-compliance-agentic-web/cra-peer/cra_triage");
  assert.equal(urlToInv, "https://ngrey9.github.io/eu-compliance-agentic-web/invoice-node/invoice_compliance");
});

test("N11: validatePublishedNetwork rejects wildcard '*' and boolean true in sly_data allow rules", () => {
  const badWildcard = {
    tools: [
      {
        name: "front",
        instructions: "Test",
        allow: { to_downstream: { sly_data: ["*"] } },
      },
    ],
  };
  const badBool = {
    tools: [
      {
        name: "front",
        instructions: "Test",
        allow: { to_upstream: { sly_data: true } },
      },
    ],
  };
  assert.ok(validatePublishedNetwork(badWildcard, "front").some((e) => e.includes("*")));
  assert.ok(validatePublishedNetwork(badBool, "front").some((e) => e.includes("true")));
});

test("N4: validatePublishedNetwork rejects unresolved ${ENV} substitutions", () => {
  const badSub = {
    tools: [{ name: "front", instructions: "Use ${SECRET_MODEL}" }],
  };
  assert.ok(validatePublishedNetwork(badSub, "front").some((e) => e.includes("${...}")));
});

// ---------- 2. CORS, GitHub Pages docs/ Subpath & HTTP Publication Checks (M2, N1, N2) ----------

test("M2/N1/N2: Local CORS server serves both sites' manifests, links, and networks with Access-Control-Allow-Origin: *", async () => {
  const s1 = await startServer(INVOICE_DIR, "127.0.0.1", 0);
  const s2 = await startServer(CRA_DIR, "127.0.0.1", 0);
  try {
    const urls = [
      `${s1.url}agent-manifest.json`,
      `${s1.url}links.json`,
      `${s1.url}networks/invoice_compliance.network.json`,
      `${s1.url}.well-known/nsdeploy.json`,
      `${s2.url}agent-manifest.json`,
      `${s2.url}links.json`,
      `${s2.url}networks/cra_triage.network.json`,
      `${s2.url}.well-known/nsdeploy.json`,
    ];
    for (const url of urls) {
      const res = await fetch(url, { headers: { Origin: "https://caller.example" } });
      assert.equal(res.status, 200, `Expected 200 for ${url}`);
      assert.equal(res.headers.get("access-control-allow-origin"), "*", `Missing CORS * for ${url}`);
      const json = await res.json();
      assert.equal(typeof json, "object");
    }
  } finally {
    await s1.close();
    await s2.close();
  }
});

test("GitHub Pages Subpath: docs/.nojekyll exists and docs/ serves cleanly at /eu-compliance-agentic-web/ with CORS *", async () => {
  await access(path.join(DOCS_DIR, ".nojekyll"));
  const pagesServer = await startServer(DOCS_DIR, "127.0.0.1", 0, { basePath: "/eu-compliance-agentic-web" });
  try {
    // Requests outside /eu-compliance-agentic-web/ must 404 (prevents root-relative asset leaks)
    const outside = await fetch(`http://127.0.0.1:${pagesServer.port}/index.html`);
    assert.equal(outside.status, 404);

    // Portal & both nodes + all Open Agentic Web JSON artifacts serve 200 with CORS *
    const htmlUrls = [
      `${pagesServer.url}`,
      `${pagesServer.url}invoice-node/`,
      `${pagesServer.url}cra-peer/`,
    ];
    for (const url of htmlUrls) {
      const res = await fetch(url);
      assert.equal(res.status, 200, `Expected 200 for ${url}`);
      const text = await res.text();
      assert.ok(text.includes("<!DOCTYPE html>"));
    }

    const jsonUrls = [
      `${pagesServer.url}invoice-node/agent-manifest.json`,
      `${pagesServer.url}invoice-node/links.json`,
      `${pagesServer.url}invoice-node/networks/invoice_compliance.network.json`,
      `${pagesServer.url}invoice-node/.well-known/nsdeploy.json`,
      `${pagesServer.url}cra-peer/agent-manifest.json`,
      `${pagesServer.url}cra-peer/links.json`,
      `${pagesServer.url}cra-peer/networks/cra_triage.network.json`,
      `${pagesServer.url}cra-peer/.well-known/nsdeploy.json`,
    ];
    for (const url of jsonUrls) {
      const res = await fetch(url, { headers: { Origin: "https://judge.example" } });
      assert.equal(res.status, 200, `Expected 200 for ${url}`);
      assert.equal(res.headers.get("access-control-allow-origin"), "*", `Missing CORS * for ${url}`);
      assert.equal(typeof (await res.json()), "object");
    }
  } finally {
    await pagesServer.close();
  }
});

// ---------- 3. F1 Secrets, GH013, Local Path & Zero-innerHTML / Zero-CDN / Strict-CSP Hygiene ----------

test("F1/GH013: Zero API keys, Bearer tokens, private keys, local paths, or prohibited archive references across repo", async () => {
  const files = await listFilesRecursive(ROOT);
  const hits = [];
  const localPathRe = new RegExp(
    "(?:[A-Za-z]:\\\\(?:" +
      ["Users", "projects", "Program " + "Files"].join("|") +
      ")|/" +
      "Users/|/" +
      "home/|" +
      ["tracks", "open-agentic-web-10k"].join("/") +
      "|" +
      "Make" +
      "Moneyv2|" +
      "pro-" +
      "pack/)",
    "i"
  );
  for (const f of files) {
    const rel = path.relative(ROOT, f);
    const text = await readFile(f, "utf8");
    for (const pattern of SECRET_PATTERNS) {
      pattern.lastIndex = 0;
      const found = text.match(pattern);
      if (found) {
        hits.push({ file: rel, kind: "secret", count: found.length });
      }
    }
    if (localPathRe.test(text)) {
      hits.push({ file: rel, kind: "local_path_or_internal_ref" });
    }
    assert.equal(rel.toLowerCase().endsWith(".zip"), false, `Unexpected .zip archive in repo: ${rel}`);
  }
  assert.deepEqual(hits, [], `Unexpected secret/hygiene hits found: ${JSON.stringify(hits)}`);
});

test("Security Hygiene: Zero innerHTML, outerHTML, insertAdjacentHTML, document.write, eval, or external CDNs", async () => {
  const files = await listFilesRecursive(ROOT);
  const banned = [
    { name: "innerHTML", re: /\.innerHTML\b/ },
    { name: "outerHTML", re: /\.outerHTML\b/ },
    { name: "insertAdjacentHTML", re: /\.insertAdjacentHTML\b/ },
    { name: "document.write", re: /document\.write\s*\(/ },
    { name: "eval", re: /\beval\s*\(/ },
    { name: "new Function", re: /\bnew\s+Function\s*\(/ },
    { name: "external CDN", re: /https?:\/\/(?:cdn\.jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com|fonts\.googleapis\.com)/i },
  ];
  const violations = [];
  for (const f of files) {
    if (!/\.(html|js|mjs|css)$/i.test(f) || f.endsWith(".test.mjs")) continue;
    const text = await readFile(f, "utf8");
    for (const check of banned) {
      if (check.re.test(text)) {
        violations.push(`${path.relative(ROOT, f)} matched ${check.name}`);
      }
    }
  }
  assert.deepEqual(violations, []);
});

test("Strict CSP: All HTML pages under docs/ enforce Content-Security-Policy without unsafe-inline or unsafe-eval", async () => {
  const htmlFiles = [
    path.join(DOCS_DIR, "index.html"),
    path.join(INVOICE_DIR, "index.html"),
    path.join(INVOICE_DIR, "bridge", "action-bridge.html"),
    path.join(CRA_DIR, "index.html"),
    path.join(CRA_DIR, "bridge", "action-bridge.html"),
  ];
  for (const f of htmlFiles) {
    const html = await readFile(f, "utf8");
    assert.ok(html.includes('http-equiv="Content-Security-Policy"'), `Missing CSP in ${f}`);
    assert.equal(/unsafe-inline|unsafe-eval/i.test(html), false, `Unsafe CSP directive in ${f}`);
    assert.equal(/frame-ancestors/i.test(html), false, `frame-ancestors must not be inside <meta> CSP in ${f}`);
  }
});

// ---------- 4. Grounded Domain Logic: EUFlow XRechnung 3.0.2 ----------

test("Domain (Site 1): audit_xrechnung_xml passes 10/10 KoSIT EN 16931 rules on sample XML", async () => {
  const res = await auditXRechnungXml(SAMPLE_XRECHNUNG_XML);
  assert.equal(res.ok, true);
  assert.equal(res.verdict, "CONFORMANT");
  assert.equal(res.passedRules, 10);
  assert.equal(res.totalRules, 10);
  assert.equal(res.complianceScore, 100);
  assert.equal(res.invoiceId, "INV-2027-0412");
  assert.equal(res.payableAmount, 2856);
  assert.match(res.invoiceHash, /^[0-9a-f]{64}$/);
});

test("Domain (Site 1): audit_xrechnung_xml catches math error (BR-CO-15) and invalid VAT (BR-S-08)", async () => {
  const broken = SAMPLE_XRECHNUNG_XML
    .replace("<cbc:TaxInclusiveAmount currencyID=\"EUR\">2856.00</cbc:TaxInclusiveAmount>", "<cbc:TaxInclusiveAmount currencyID=\"EUR\">2999.00</cbc:TaxInclusiveAmount>")
    .replace("<cbc:Percent>19</cbc:Percent>", "<cbc:Percent>23</cbc:Percent>");
  const res = await auditXRechnungXml(broken);
  assert.equal(res.verdict, "NON_CONFORMANT");
  assert.ok(res.failedRules.some((r) => r.startsWith("BR-CO-15")));
  assert.ok(res.failedRules.some((r) => r.startsWith("BR-S-08")));
  assert.equal(res.passedRules, 8);
});

test("Domain (Site 1): check_leitweg_id verifies ISO 7064 Mod 97-10 check digits and decodes Bundesland", () => {
  assert.equal(computeLeitwegCheckDigits("04011000", "1234512345"), "06");
  const valid = validateLeitwegId("04011000-1234512345-06");
  assert.equal(valid.valid, true);
  assert.equal(valid.bundeslandCode, "04");
  assert.match(valid.bundesland, /Bremen/);

  const federalCheck = computeLeitwegCheckDigits("991", "123456");
  const federal = validateLeitwegId(`991-123456-${federalCheck}`);
  assert.equal(federal.valid, true);
  assert.match(federal.bundesland, /Federal/);

  const badCheck = validateLeitwegId("04011000-1234512345-99");
  assert.equal(badCheck.valid, false);
  assert.equal(badCheck.expectedCheckDigits, "06");

  const badFormat = validateLeitwegId("INVALID_ID");
  assert.equal(badFormat.ok, false);
  assert.equal(badFormat.errorCode, "BR-DE-15-FORMAT");
});

// ---------- 5. Grounded Domain Logic: CRAGuard ENISA 24h ----------

test("Domain (Site 2): score_sbom_readiness passes 8/8 EU CRA Annex I controls on CycloneDX 1.6 SBOM", async () => {
  const res = await scoreSbomReadiness(SAMPLE_CYCLONEDX_SBOM, "important-class-i");
  assert.equal(res.ok, true);
  assert.equal(res.verdict, "CRA_READY");
  assert.equal(res.readinessScore, 100);
  assert.equal(res.passedControls, 8);
  assert.equal(res.componentCount, 3);
  assert.match(res.sbomSha256, /^[0-9a-f]{64}$/);
});

test("Domain (Site 2): score_sbom_readiness flags missing hashes/PURLs/dependencies and fails closed on bad JSON", async () => {
  const sparse = JSON.stringify({ bomFormat: "CycloneDX", specVersion: "1.6", components: [{ name: "foo" }] });
  const res = await scoreSbomReadiness(sparse, "critical");
  assert.equal(res.ok, true);
  assert.equal(res.verdict, "NON_COMPLIANT");
  assert.ok(res.gaps.some((g) => g.includes("CRA-ANNEX-I-SBOM-04")));
  assert.ok(res.gaps.some((g) => g.includes("CRA-ANNEX-I-SBOM-05")));

  const invalid = await scoreSbomReadiness("{not-json");
  assert.equal(invalid.ok, false);
  assert.equal(invalid.verdict, "INVALID_SBOM");
});

test("Domain (Site 2): compute_enisa_deadlines computes exact +24h, +72h, and +14d UTC deadlines", () => {
  const res = computeEnisaDeadlines({
    awarenessUtc: "2027-01-08T08:00:00Z",
    cveId: "CVE-2026-41902",
    severity: "CRITICAL",
    activelyExploited: true,
    memberState: "DE",
  });
  assert.equal(res.ok, true);
  assert.equal(res.csirtCoordinator, "BSI CERT-Bund");
  assert.equal(res.enisaWindowStatus, "MANDATORY_24H_CLOCK_ACTIVE");
  assert.equal(res.deadlines.stage1_early_warning_24h_utc, "2027-01-09T08:00:00.000Z");
  assert.equal(res.deadlines.stage2_vulnerability_notification_72h_utc, "2027-01-11T08:00:00.000Z");
  assert.equal(res.deadlines.stage3_final_report_14d_utc, "2027-01-22T08:00:00.000Z");

  const fr = computeEnisaDeadlines({ awarenessUtc: "2027-01-08T08:00:00Z", cveId: "CVE-2027-0001", activelyExploited: false, memberState: "FR" });
  assert.equal(fr.csirtCoordinator, "ANSSI CERT-FR");
  assert.equal(fr.enisaWindowStatus, "VOLUNTARY_PRECAUTIONARY_TRACKING");
});

// ---------- 6. Private Context (sly_data), P4 Confirmation Gates, P5 Peer Consent, P6 Key Isolation ----------

test("N11/§5: filterSlyData strictly enforces named allowlists and drops sensitive PII & wildcards", () => {
  const sensitive = {
    invoice_hash: "abc123",
    leitweg_prefix: "04",
    buyer_iban: "DE89370400440532013000",
    tax_id_ustid: "DE298471625",
    internal_erp_token: "secret-token",
  };
  const { passed, blocked } = filterSlyData(sensitive, ["invoice_hash", "leitweg_prefix", "*"]);
  assert.deepEqual(passed, { invoice_hash: "abc123", leitweg_prefix: "04" });
  assert.deepEqual(blocked.sort(), ["buyer_iban", "internal_erp_token", "tax_id_ustid"]);
  assert.equal("buyer_iban" in passed, false);
});

test("P4 (Site 1): issue_credit_note_draft asks confirmation BEFORE execution and mutates nothing when declined", async () => {
  const s1 = await startServer(INVOICE_DIR, "127.0.0.1", 0);
  try {
    const state = createInvoiceSiteState();
    const registry = new ActionRegistry();
    registerInvoiceActions(registry, state);
    const seenDialogs = [];

    const rt = new AgenticMeshRuntime({
      baseUrl: s1.url.replace(/\/$/, ""),
      registry,
      onConfirmIrreversible: async (info) => {
        seenDialogs.push(info);
        return false;
      },
    });
    await rt.init();

    const args = {
      invoiceId: "INV-2027-0412",
      buyerLeitwegId: "04011000-1234512345-06",
      creditAmountEur: 240,
      reasonCode: "VAT_RECALCULATION",
      issueDate: "2027-01-08",
    };
    const res = await rt.executeActionWithGate(registry.getByName("issue_credit_note_draft"), args, rt.slyData);
    assert.equal(seenDialogs.length, 1);
    assert.equal(seenDialogs[0].actionName, "issue_credit_note_draft");
    assert.deepEqual(seenDialogs[0].arguments, args);
    assert.equal(res.status, "cancelled");
    assert.equal(res.ok, false);
    assert.equal(state.issuedCreditNotes.length, 0);

    rt.onConfirmIrreversible = async () => true;
    const approvedRes = await rt.executeActionWithGate(registry.getByName("issue_credit_note_draft"), args, rt.slyData);
    assert.equal(approvedRes.status, "succeeded");
    assert.equal(approvedRes.typeCode, "381");
    assert.match(approvedRes.receiptSha256, /^[0-9a-f]{64}$/);
    assert.equal(state.issuedCreditNotes.length, 1);
  } finally {
    await s1.close();
  }
});

test("P4 (Site 2): lock_advisory_dossier asks confirmation BEFORE locking and seals SHA-256 only when approved", async () => {
  const s2 = await startServer(CRA_DIR, "127.0.0.1", 0);
  try {
    const state = createCraSiteState();
    const registry = new ActionRegistry();
    registerCraActions(registry, state);
    const seenDialogs = [];

    const rt = new AgenticMeshRuntime({
      baseUrl: s2.url.replace(/\/$/, ""),
      registry,
      onConfirmIrreversible: async (info) => {
        seenDialogs.push(info);
        return false;
      },
    });
    await rt.init();

    const args = {
      advisoryId: "ENISA-CRA-2027-001",
      cveId: "CVE-2026-41902",
      productName: "nordwerk-xrechnung-gateway",
      enisaStage: "STAGE_1_EARLY_WARNING_24H",
      mitigationSummary: "Deploy hotfix 3.2.2.",
    };
    const declined = await rt.executeActionWithGate(registry.getByName("lock_advisory_dossier"), args, rt.slyData);
    assert.equal(seenDialogs.length, 1);
    assert.equal(seenDialogs[0].actionName, "lock_advisory_dossier");
    assert.equal(declined.status, "cancelled");
    assert.equal(state.lockedDossiers.length, 0);

    rt.onConfirmIrreversible = async () => true;
    const locked = await rt.executeActionWithGate(registry.getByName("lock_advisory_dossier"), args, rt.slyData);
    assert.equal(locked.status, "succeeded");
    assert.equal(locked.immutable, true);
    assert.match(locked.advisoryDigest, /^[0-9a-f]{64}$/);
    assert.equal(state.lockedDossiers.length, 1);
  } finally {
    await s2.close();
  }
});

test("P5: Peer consent gate blocks ALL peer network requests when declined, and closed peer_policy blocks unlisted origins", async () => {
  const s1 = await startServer(INVOICE_DIR, "127.0.0.1", 0);
  try {
    const requestedUrls = [];
    const spyingFetch = async (url, opts) => {
      requestedUrls.push(String(url));
      return fetch(url, opts);
    };
    const registry = new ActionRegistry();
    registerInvoiceActions(registry, createInvoiceSiteState());

    const consentPrompts = [];
    const rt = new AgenticMeshRuntime({
      baseUrl: s1.url.replace(/\/$/, ""),
      registry,
      fetch: spyingFetch,
      onConsentPeer: async (info) => {
        consentPrompts.push(info);
        return false;
      },
    });
    await rt.init();
    requestedUrls.length = 0;

    const frontAgent = rt.network.tools[0];
    const partner = rt.resolvePartnerBinding("consult_cra_peer");
    const declined = await rt.executePartnerCall(
      { kind: "partner", ref: "consult_cra_peer", partner },
      "Check CRA SBOM status",
      frontAgent,
      { invoice_hash: "abc", buyer_iban: "DE89..." },
      { agentCalls: 1, remoteCalls: 0, depth: 0 }
    );
    assert.equal(consentPrompts.length, 1);
    assert.equal(consentPrompts[0].peerOrigin, "https://ngrey9.github.io");
    assert.deepEqual(consentPrompts[0].allowedSlyFields, ["invoice_hash"]);
    assert.deepEqual(consentPrompts[0].blockedSlyFields, ["buyer_iban"]);
    assert.equal(declined.status, "cancelled");
    assert.deepEqual(requestedUrls, [], "No network fetch may occur when visitor declines peer consent");

    const policyDenied = checkPeerPolicy("https://evil-unlisted.example/rogue", rt.manifest);
    assert.equal(policyDenied.allowed, false);
  } finally {
    await s1.close();
  }
});

test("P6: BYOK provider auto-detection & strict key isolation during live federated P2P delegation", async () => {
  // Synthetic test keys assembled dynamically so zero contiguous secret literals exist in source
  assert.equal(detectProviderForKey(["otk", "test", "us", "123456"].join("_")).id, "otari-us");
  assert.equal(detectProviderForKey(["otk", "v1", "eu", "test123456"].join("_")).id, "otari-eu");
  assert.equal(detectProviderForKey(["sk", "or", "v1", "test123456"].join("-")).id, "openrouter");
  assert.equal(detectProviderForKey(["sk", "ant", "test123456"].join("-")).id, "anthropic");
  assert.equal(detectProviderForKey(["sk", "proj", "test123456"].join("-")).id, "openai");
  assert.equal(detectProviderForKey(["AI", "zaTestKey123456"].join("")).id, "gemini");
  assert.equal(detectProviderForKey(["gsk", "TestKey123456"].join("_")).id, "groq");
  assert.equal(detectProviderForKey(["xai", "TestKey123456"].join("-")).id, "xai");
  assert.equal(detectProviderForKey(["hf", "TestKey123456"].join("_")).id, "huggingface");

  const s1 = await startServer(INVOICE_DIR, "127.0.0.1", 0);
  const s2 = await startServer(CRA_DIR, "127.0.0.1", 0);
  try {
    const FAKE_BYOK_KEY = ["otk", "CaseSensitiveTestKey", "9876543210"].join("_");
    const routerCalls = [];
    const peerRequests = [];

    const interceptedFetch = async (url, opts = {}) => {
      const target = String(url);
      if (target.startsWith("https://api.otari.ai/")) {
        routerCalls.push({ url: target, headers: opts.headers || {}, body: opts.body || "" });
        const body = JSON.parse(opts.body);
        const sys = body.messages[0]?.content || "";
        if (sys.includes("xrechnung_auditor") && !body.messages.some((m) => m.role === "tool")) {
          return new Response(
            JSON.stringify({
              choices: [
                {
                  message: {
                    role: "assistant",
                    content: null,
                    tool_calls: [
                      {
                        id: "call_peer_1",
                        type: "function",
                        function: { name: "consult_cra_peer", arguments: JSON.stringify({ request: "Check ENISA 24h status" }) },
                      },
                    ],
                  },
                },
              ],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          );
        }
        if (sys.includes("enisa_triage_lead")) {
          return new Response(
            JSON.stringify({
              choices: [{ message: { role: "assistant", content: "CRAGuard peer confirmed ENISA 24h readiness." } }],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          );
        }
        return new Response(
          JSON.stringify({
            choices: [{ message: { role: "assistant", content: "Combined EUFlow + CRAGuard verification complete." } }],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (target.startsWith(s2.url)) {
        peerRequests.push({ url: target, headers: opts.headers || {}, credentials: opts.credentials });
      }
      return fetch(url, opts);
    };

    const registry = new ActionRegistry();
    registerInvoiceActions(registry, createInvoiceSiteState());
    const rt = new AgenticMeshRuntime({
      baseUrl: s1.url.replace(/\/$/, ""),
      registry,
      fetch: interceptedFetch,
      onConsentPeer: async () => true,
    });
    await rt.init();
    rt.setPrivateContext({ invoice_hash: "h123", buyer_iban: "DE89_PRIVATE_IBAN" });
    rt.setLocalPeerOverride("consult_cra_peer", `${s2.url}cra_triage`);
    rt.setByokConfig({ apiKey: FAKE_BYOK_KEY });

    const out = await rt.runTurn("Consult CRAGuard peer for our billing gateway.");
    assert.match(out.text, /EUFlow \+ CRAGuard/);
    assert.equal(routerCalls.length, 3);
    assert.equal(peerRequests.length, 2, "Peer manifest + peer network JSON fetched after consent");

    for (const rc of routerCalls) {
      assert.equal(rc.headers.Authorization, `Bearer ${FAKE_BYOK_KEY}`);
      assert.equal(rc.url.includes(FAKE_BYOK_KEY), false);
      assert.equal(rc.body.includes(FAKE_BYOK_KEY), false);
    }
    for (const pr of peerRequests) {
      assert.equal(pr.credentials, "omit");
      assert.equal(JSON.stringify(pr.headers).includes(FAKE_BYOK_KEY), false);
      assert.equal(pr.url.includes(FAKE_BYOK_KEY), false);
    }
    assert.equal(JSON.stringify(out.receipt).includes(FAKE_BYOK_KEY), false);
  } finally {
    await s1.close();
    await s2.close();
  }
});

test("Full Agentic Loop (P1/P3/P4): Multi-agent hand-off from xrechnung_auditor to credit_note_specialist triggers P4 gate", async () => {
  const s1 = await startServer(INVOICE_DIR, "127.0.0.1", 0);
  try {
    let step = 0;
    const mockFetch = async (url, opts) => {
      if (String(url).startsWith("https://api.otari.ai/")) {
        step += 1;
        const body = JSON.parse(opts.body);
        const sys = body.messages[0]?.content || "";
        if (sys.includes("xrechnung_auditor") && step === 1) {
          return new Response(
            JSON.stringify({
              choices: [
                {
                  message: {
                    role: "assistant",
                    content: null,
                    tool_calls: [
                      {
                        id: "c1",
                        type: "function",
                        function: { name: "credit_note_specialist", arguments: JSON.stringify({ request: "Issue credit note for INV-2027-0412" }) },
                      },
                    ],
                  },
                },
              ],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          );
        }
        if (sys.includes("credit_note_specialist") && !body.messages.some((m) => m.role === "tool")) {
          return new Response(
            JSON.stringify({
              choices: [
                {
                  message: {
                    role: "assistant",
                    content: null,
                    tool_calls: [
                      {
                        id: "c2",
                        type: "function",
                        function: {
                          name: "website_issue_credit_note_draft",
                          arguments: JSON.stringify({
                            invoiceId: "INV-2027-0412",
                            buyerLeitwegId: "04011000-1234512345-06",
                            creditAmountEur: 120,
                            reasonCode: "VAT_RECALCULATION",
                            issueDate: "2027-01-08",
                          }),
                        },
                      },
                    ],
                  },
                },
              ],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          );
        }
        return new Response(
          JSON.stringify({ choices: [{ message: { role: "assistant", content: "Credit note flow completed safely." } }] }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      return fetch(url, opts);
    };

    const state = createInvoiceSiteState();
    const registry = new ActionRegistry();
    registerInvoiceActions(registry, state);
    const confirmCalls = [];
    const slyEvents = [];

    const rt = new AgenticMeshRuntime({
      baseUrl: s1.url.replace(/\/$/, ""),
      registry,
      fetch: mockFetch,
      onConfirmIrreversible: async (info) => {
        confirmCalls.push(info);
        return false;
      },
      onEvent: (e) => {
        if (e.type === "sly_data_filtered") slyEvents.push(e.detail);
      },
    });
    await rt.init();
    rt.setPrivateContext({ invoice_hash: "sha1", compliance_profile: "xrechnung_3.0.2", buyer_iban: "DE89SECRET" });
    rt.setByokConfig({ apiKey: ["otk", "mock", "handoff", "key", "1234567890"].join("_") });

    const out = await rt.runTurn("Issue a credit note draft.");
    assert.equal(confirmCalls.length, 1);
    assert.equal(confirmCalls[0].actionName, "issue_credit_note_draft");
    assert.equal(state.issuedCreditNotes.length, 0);
    assert.equal(slyEvents.length, 1);
    assert.deepEqual(slyEvents[0].blockedKeys, ["buyer_iban"]);
    assert.match(out.text, /completed safely/);
  } finally {
    await s1.close();
  }
});

test("Bridge Files: Both action-bridge.html files exist and expose only read-only actions", async () => {
  const b1 = await readFile(path.join(INVOICE_DIR, "bridge", "bridge.js"), "utf8");
  const b2 = await readFile(path.join(CRA_DIR, "bridge", "bridge.js"), "utf8");
  const m1 = await readJson(path.join(INVOICE_DIR, "bridge", "agent-manifest.json"));
  const m2 = await readJson(path.join(CRA_DIR, "bridge", "agent-manifest.json"));
  const sr1 = await readFile(path.join(INVOICE_DIR, "shared-reads.js"), "utf8");
  const sr2 = await readFile(path.join(CRA_DIR, "shared-reads.js"), "utf8");

  assert.equal(m1.networks[0].name, "invoice_compliance");
  assert.equal(m1.actions.version, 1);
  assert.equal(m1.actions.module, "./bridge.js");
  assert.equal(m2.networks[0].name, "cra_triage");
  assert.equal(m2.actions.version, 1);
  assert.equal(m2.actions.module, "./bridge.js");

  assert.ok(b1.includes("nsdeploy-actions-v1"));
  assert.ok(b1.includes('type: "ready"'));
  assert.ok(b1.includes("audit_xrechnung_xml"));
  assert.ok(b1.includes("check_leitweg_id"));
  assert.equal(/issue_credit_note_draft\s*:/.test(b1), false);
  assert.equal(/effect["']?\s*:\s*["'](?:write|irreversible)["']/.test(b1 + sr1), false);

  assert.ok(b2.includes("nsdeploy-actions-v1"));
  assert.ok(b2.includes('type: "ready"'));
  assert.ok(b2.includes("score_sbom_readiness"));
  assert.ok(b2.includes("compute_enisa_deadlines"));
  assert.equal(/lock_advisory_dossier\s*:/.test(b2), false);
  assert.equal(/effect["']?\s*:\s*["'](?:write|irreversible)["']/.test(b2 + sr2), false);
});

test("Bridge Registration & Grounding Limits: Both nodes export standard bridge registerActions and honest cannot-do grounding rules", async () => {
  const mod1 = await import("../docs/invoice-node/bridge/bridge.js");
  const mod2 = await import("../docs/cra-peer/bridge/bridge.js");

  assert.equal(mod1.BRIDGE_PROTOCOL, "nsdeploy-actions-v1");
  assert.equal(mod2.BRIDGE_PROTOCOL, "nsdeploy-actions-v1");

  const reg1 = [];
  mod1.registerActions({ register: (d) => reg1.push(d) });
  assert.deepEqual(
    reg1.map((d) => d.name),
    ["audit_xrechnung_xml", "check_leitweg_id"]
  );
  for (const d of reg1) {
    assert.equal(d.effect, "read");
    assert.equal(d.availability, "bridge");
    assert.ok(d.callerOrigins.includes("*"));
  }

  const reg2 = [];
  mod2.registerActions({ register: (d) => reg2.push(d) });
  assert.deepEqual(
    reg2.map((d) => d.name),
    ["score_sbom_readiness", "compute_enisa_deadlines"]
  );
  for (const d of reg2) {
    assert.equal(d.effect, "read");
    assert.equal(d.availability, "bridge");
    assert.ok(d.callerOrigins.includes("*"));
  }

  // Verify honest grounding limits (cannot / does not) in commondefs.replacement_strings.grounding_rules
  const net1 = await readJson(path.join(INVOICE_DIR, "networks", "invoice_compliance.network.json"));
  const net2 = await readJson(path.join(CRA_DIR, "networks", "cra_triage.network.json"));
  for (const [label, net] of [
    ["invoice_compliance", net1],
    ["cra_triage", net2],
  ]) {
    const rules = net.commondefs?.replacement_strings?.grounding_rules;
    assert.equal(typeof rules, "string", `${label} must publish commondefs.replacement_strings.grounding_rules`);
    assert.match(rules, /\bcannot\b/i, `${label} grounding_rules must explicitly state what the agent cannot do`);
    assert.match(rules, /\bdoes not\b/i, `${label} grounding_rules must explicitly state scope limits`);
  }
});

test("Discovery Files: .well-known/nsdeploy.json matches manifest linking metadata for both nodes", async () => {
  const m1 = await readJson(path.join(INVOICE_DIR, "agent-manifest.json"));
  const w1 = await readJson(path.join(INVOICE_DIR, ".well-known", "nsdeploy.json"));
  assert.deepEqual(w1, m1.linking);

  const m2 = await readJson(path.join(CRA_DIR, "agent-manifest.json"));
  const w2 = await readJson(path.join(CRA_DIR, ".well-known", "nsdeploy.json"));
  assert.deepEqual(w2, m2.linking);
});

test("Runtime Parity: Both self-contained nodes ship identical MVP 0.3 runtime engines", async () => {
  const r1 = await readFile(path.join(INVOICE_DIR, "runtime.js"), "utf8");
  const r2 = await readFile(path.join(CRA_DIR, "runtime.js"), "utf8");
  assert.equal(r1, r2);
});

test("Portal & Headers: docs/index.html links both nodes and docs/_headers exports CORS * on all agent artifacts", async () => {
  const portal = await readFile(path.join(DOCS_DIR, "index.html"), "utf8");
  assert.ok(portal.includes("./invoice-node/index.html"));
  assert.ok(portal.includes("./cra-peer/index.html"));
  const headers = await readFile(path.join(DOCS_DIR, "_headers"), "utf8");
  assert.ok(headers.includes("/invoice-node/agent-manifest.json"));
  assert.ok(headers.includes("/cra-peer/agent-manifest.json"));
  assert.ok(headers.includes("Access-Control-Allow-Origin: *"));
});

test("Governance & Submission Kit: LICENSE, SECURITY.md, CONTRIBUTING.md, README.md, and SUBMISSION_CHECKLIST.md are complete", async () => {
  const license = await readFile(path.join(ROOT, "LICENSE"), "utf8");
  const security = await readFile(path.join(ROOT, "SECURITY.md"), "utf8");
  const contributing = await readFile(path.join(ROOT, "CONTRIBUTING.md"), "utf8");
  const readme = await readFile(path.join(ROOT, "README.md"), "utf8");
  const checklist = await readFile(path.join(ROOT, "SUBMISSION_CHECKLIST.md"), "utf8");

  assert.ok(license.includes("Apache License"));
  assert.ok(license.includes("Nguyen Thanh Nhan / VeriStack Studio"));
  assert.ok(security.includes("eu-compliance-agentic-web"));
  assert.ok(contributing.includes("eu-compliance-agentic-web"));
  assert.ok(readme.includes("EUComplianceMesh"));
  assert.ok(readme.includes("https://api.otari.ai/api/v1"));
  assert.ok(readme.includes("https://ngrey9.github.io/eu-compliance-agentic-web/"));
  assert.ok(checklist.includes("docs/agentic_websites.md"));
  assert.ok(checklist.includes("https://ngrey9.github.io/eu-compliance-agentic-web/invoice-node/"));
  assert.ok(checklist.includes("https://ngrey9.github.io/eu-compliance-agentic-web/cra-peer/"));
  assert.ok(checklist.includes("```diff"));
});

test("OpenAI Wire Format (P2): buildOpenAiTools emits strict standard function tool schemas with no non-standard fields", async () => {
  const s1 = await startServer(INVOICE_DIR, "127.0.0.1", 0);
  try {
    const registry = new ActionRegistry();
    registerInvoiceActions(registry, createInvoiceSiteState());
    const rt = new AgenticMeshRuntime({ baseUrl: s1.url.replace(/\/$/, ""), registry });
    await rt.init();
    const front = rt.network.tools[0];
    const { tools } = rt.buildOpenAiTools(front, rt.network, rt.links, true);
    assert.equal(tools.length, 4);
    for (const tool of tools) {
      assert.deepEqual(Object.keys(tool).sort(), ["function", "type"]);
      assert.equal(tool.type, "function");
      assert.deepEqual(Object.keys(tool.function).sort(), ["description", "name", "parameters"]);
    }
    const partnerTool = tools.find((t) => t.function.name === "consult_cra_peer");
    assert.ok(partnerTool);
    assert.ok(partnerTool.function.description.startsWith("Hand off to the "));
  } finally {
    await s1.close();
  }
});

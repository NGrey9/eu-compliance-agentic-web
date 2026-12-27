// Grounded site actions for Site 2: CRAGuard ENISA 24h Peer Node.
// Pure ES module, zero external dependencies, zero innerHTML, works in browser & Node.

const CSIRT_DIRECTORY = Object.freeze({
  DE: { authority: "BSI CERT-Bund", country: "Germany", platform: "ENISA Single Reporting Platform (SRP) + BSI" },
  FR: { authority: "ANSSI CERT-FR", country: "France", platform: "ENISA SRP + ANSSI" },
  NL: { authority: "NCSC-NL", country: "Netherlands", platform: "ENISA SRP + NCSC-NL" },
  ES: { authority: "INCIBE-CERT / CCN-CERT", country: "Spain", platform: "ENISA SRP + INCIBE" },
  IT: { authority: "CSIRT Italia (ACN)", country: "Italy", platform: "ENISA SRP + ACN" },
  IE: { authority: "NCSC Ireland", country: "Ireland", platform: "ENISA SRP + NCSC-IE" },
  SE: { authority: "CERT-SE", country: "Sweden", platform: "ENISA SRP + MSB" },
  EU: { authority: "ENISA EU CSIRT Network", country: "European Union", platform: "ENISA Single Reporting Platform (SRP)" },
});

const CONFORMITY_PATHS = Object.freeze({
  default: "Module A — Internal Self-Assessment (EU CRA Art. 32(1))",
  "important-class-i": "Harmonised Standard Self-Assessment or EU-Type Exam (EU CRA Annex III Class I)",
  "important-class-ii": "Mandatory Third-Party Conformity Assessment via Notified Body (EU CRA Annex III Class II)",
  critical: "EU Cybersecurity Certification Scheme (EUCC) / Notified Body (EU CRA Annex IV Critical)",
});

export const SAMPLE_CYCLONEDX_SBOM = JSON.stringify(
  {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: "urn:uuid:7c61f841-9d2a-4b4e-8c1e-2027euflow01",
    version: 1,
    metadata: {
      timestamp: "2027-01-07T09:30:00Z",
      supplier: {
        name: "NordWerk Industrial Automation GmbH",
        contact: [{ email: "security@nordwerk-demo.invalid" }],
      },
      component: {
        type: "application",
        name: "nordwerk-xrechnung-gateway",
        version: "3.2.1",
        purl: "pkg:generic/nordwerk/xrechnung-gateway@3.2.1",
      },
    },
    components: [
      {
        type: "library",
        name: "xmlsec-verifier",
        version: "2.4.0",
        purl: "pkg:npm/xmlsec-verifier@2.4.0",
        licenses: [{ license: { id: "Apache-2.0" } }],
        hashes: [{ alg: "SHA-256", content: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" }],
      },
      {
        type: "library",
        name: "kosit-schematron-rules",
        version: "3.0.2",
        purl: "pkg:maven/de.xeinkauf/xrechnung-schematron@3.0.2",
        licenses: [{ license: { id: "Apache-2.0" } }],
        hashes: [{ alg: "SHA-256", content: "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae" }],
      },
      {
        type: "library",
        name: "tls-pkcs11-bridge",
        version: "1.8.4",
        purl: "pkg:cargo/tls-pkcs11-bridge@1.8.4",
        licenses: [{ license: { id: "MIT" } }],
        hashes: [{ alg: "SHA-256", content: "4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce" }],
      },
    ],
    dependencies: [
      {
        ref: "pkg:generic/nordwerk/xrechnung-gateway@3.2.1",
        dependsOn: [
          "pkg:npm/xmlsec-verifier@2.4.0",
          "pkg:maven/de.xeinkauf/xrechnung-schematron@3.0.2",
          "pkg:cargo/tls-pkcs11-bridge@1.8.4",
        ],
      },
    ],
    vulnerabilities: [
      {
        id: "CVE-2026-41902",
        analysis: { state: "in_triage", detail: "Evaluating active exploitation telemetry for ENISA Article 14(2)." },
      },
    ],
  },
  null,
  2
);

export async function sha256Hex(input) {
  const bytes = new TextEncoder().encode(typeof input === "string" ? input : JSON.stringify(input));
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("Web Crypto subtle.digest is unavailable in this environment.");
  }
  const digest = await subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function scoreSbomReadiness(sbomInput, productClass = "important-class-i") {
  const rawText = typeof sbomInput === "string" && sbomInput.trim() ? sbomInput.trim() : SAMPLE_CYCLONEDX_SBOM;
  const normalizedClass = Object.hasOwn(CONFORMITY_PATHS, productClass) ? productClass : "important-class-i";
  let parsed = null;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return {
      ok: false,
      status: "error",
      reason: "SBOM payload is not valid JSON. Provide CycloneDX 1.5/1.6 or SPDX 2.3 JSON.",
      readinessScore: 0,
      verdict: "INVALID_SBOM",
    };
  }

  const isCycloneDx = parsed?.bomFormat === "CycloneDX";
  const isSpdx = typeof parsed?.spdxVersion === "string" && parsed.spdxVersion.startsWith("SPDX-");
  const format = isCycloneDx
    ? `CycloneDX ${parsed.specVersion || "unknown"}`
    : isSpdx
      ? parsed.spdxVersion
      : "Unrecognized SBOM schema";

  const components = isCycloneDx
    ? Array.isArray(parsed.components)
      ? parsed.components
      : []
    : isSpdx && Array.isArray(parsed.packages)
      ? parsed.packages
      : [];

  const withPurl = components.filter((c) => Boolean(c?.purl || c?.externalRefs?.some((r) => r?.referenceType === "purl"))).length;
  const withHashes = components.filter(
    (c) => (Array.isArray(c?.hashes) && c.hashes.some((h) => /SHA-?(256|512)/i.test(String(h?.alg || "")))) || (Array.isArray(c?.checksums) && c.checksums.length > 0)
  ).length;
  const withLicense = components.filter(
    (c) => (Array.isArray(c?.licenses) && c.licenses.length > 0) || Boolean(c?.licenseConcluded && c.licenseConcluded !== "NOASSERTION")
  ).length;
  const hasDependencies =
    (Array.isArray(parsed?.dependencies) && parsed.dependencies.length > 0) ||
    (Array.isArray(parsed?.relationships) && parsed.relationships.length > 0);
  const hasTimestamp = Boolean(parsed?.metadata?.timestamp || parsed?.creationInfo?.created);
  const hasSupplier = Boolean(parsed?.metadata?.supplier?.name || parsed?.creationInfo?.creators?.length);
  const hasSecurityContact = Boolean(
    parsed?.metadata?.supplier?.contact?.length ||
      parsed?.metadata?.manufacturer?.contact?.length ||
      parsed?.vulnerabilities?.length
  );

  const controls = [
    {
      control: "CRA-ANNEX-I-SBOM-01",
      name: "Machine-Readable Standard Format (CycloneDX >=1.5 / SPDX >=2.3)",
      passed: isCycloneDx || isSpdx,
      detail: format,
    },
    {
      control: "CRA-ANNEX-I-SBOM-02",
      name: "Authoring Timestamp & Supplier Provenance",
      passed: hasTimestamp && hasSupplier,
      detail: hasTimestamp && hasSupplier ? `${parsed?.metadata?.supplier?.name || "SPDX creator"} @ ${parsed?.metadata?.timestamp || parsed?.creationInfo?.created}` : "Missing timestamp or supplier",
    },
    {
      control: "CRA-ANNEX-I-SBOM-03",
      name: "Top-Level Component Inventory Present",
      passed: components.length > 0,
      detail: `${components.length} components indexed`,
    },
    {
      control: "CRA-ANNEX-I-SBOM-04",
      name: "Package URL (PURL) Coverage 100%",
      passed: components.length > 0 && withPurl === components.length,
      detail: `${withPurl}/${components.length} components carry canonical PURLs`,
    },
    {
      control: "CRA-ANNEX-I-SBOM-05",
      name: "Cryptographic Integrity Digests (SHA-256 / SHA-512)",
      passed: components.length > 0 && withHashes === components.length,
      detail: `${withHashes}/${components.length} components pinned by SHA-256/512`,
    },
    {
      control: "CRA-ANNEX-I-SBOM-06",
      name: "SPDX License Declaration Completeness",
      passed: components.length > 0 && withLicense === components.length,
      detail: `${withLicense}/${components.length} components declare explicit licenses`,
    },
    {
      control: "CRA-ANNEX-I-SBOM-07",
      name: "Directed Dependency Graph Declared",
      passed: hasDependencies,
      detail: hasDependencies ? "Dependency relationships present" : "Missing dependencies/relationships graph",
    },
    {
      control: "CRA-ANNEX-I-SBOM-08",
      name: "Vulnerability / VEX Disclosure Metadata",
      passed: hasSecurityContact,
      detail: hasSecurityContact ? "Security contact or VEX vulnerability record included" : "Missing security contact and VEX block",
    },
  ];

  const passedCount = controls.filter((c) => c.passed).length;
  const readinessScore = Math.round((passedCount / controls.length) * 100);
  const sbomSha256 = await sha256Hex(rawText);

  return {
    ok: true,
    status: "succeeded",
    regulation: "Regulation (EU) 2024/2847 (Cyber Resilience Act)",
    format,
    productClass: normalizedClass,
    conformityAssessmentPath: CONFORMITY_PATHS[normalizedClass],
    componentCount: components.length,
    readinessScore,
    verdict: readinessScore >= 85 ? "CRA_READY" : readinessScore >= 60 ? "REMEDIATION_NEEDED" : "NON_COMPLIANT",
    passedControls: passedCount,
    totalControls: controls.length,
    gaps: controls.filter((c) => !c.passed).map((c) => `${c.control}: ${c.name}`),
    controls,
    sbomSha256,
    slyDataUpdates: {
      sbom_sha256: sbomSha256,
      cra_product_class: normalizedClass,
    },
  };
}

export function computeEnisaDeadlines({
  awarenessUtc,
  cveId = "CVE-2026-41902",
  severity = "HIGH",
  activelyExploited = true,
  memberState = "DE",
} = {}) {
  const parsedDate = awarenessUtc ? new Date(awarenessUtc) : new Date("2027-01-08T08:00:00Z");
  const baseMs = Number.isFinite(parsedDate.getTime()) ? parsedDate.getTime() : Date.parse("2027-01-08T08:00:00Z");
  const baseIso = new Date(baseMs).toISOString();
  const earlyWarningIso = new Date(baseMs + 24 * 3600 * 1000).toISOString();
  const notificationIso = new Date(baseMs + 72 * 3600 * 1000).toISOString();
  const finalReportIso = new Date(baseMs + 14 * 24 * 3600 * 1000).toISOString();

  const stateKey = String(memberState || "DE").trim().toUpperCase().slice(0, 2);
  const csirt = CSIRT_DIRECTORY[stateKey] || CSIRT_DIRECTORY.EU;
  const mandatoryReporting = Boolean(activelyExploited);

  return {
    ok: true,
    status: "succeeded",
    regulation: "Regulation (EU) 2024/2847 — Article 14",
    cveId: String(cveId || "CVE-2026-41902"),
    severity: String(severity || "HIGH").toUpperCase(),
    activelyExploited: mandatoryReporting,
    awarenessUtc: baseIso,
    csirtCoordinator: csirt.authority,
    memberState: csirt.country,
    reportingChannel: csirt.platform,
    enisaWindowStatus: mandatoryReporting ? "MANDATORY_24H_CLOCK_ACTIVE" : "VOLUNTARY_PRECAUTIONARY_TRACKING",
    deadlines: {
      stage1_early_warning_24h_utc: earlyWarningIso,
      stage2_vulnerability_notification_72h_utc: notificationIso,
      stage3_final_report_14d_utc: finalReportIso,
    },
    statutorySummary: mandatoryReporting
      ? `Actively exploited vulnerability ${cveId}: submit Stage 1 Early Warning to ${csirt.authority} via ENISA SRP by ${earlyWarningIso} (24h), Stage 2 Notification by ${notificationIso} (72h), and Stage 3 Final Report by ${finalReportIso} (14d).`
      : `Non-actively-exploited finding ${cveId}: Art. 14 mandatory 24h clock not triggered; voluntary disclosure track prepared for ${csirt.authority}.`,
    slyDataUpdates: {
      cve_id: String(cveId || "CVE-2026-41902"),
      enisa_window_status: mandatoryReporting ? "MANDATORY_24H_CLOCK_ACTIVE" : "VOLUNTARY_PRECAUTIONARY_TRACKING",
    },
  };
}

export function createCraSiteState() {
  return {
    activeSbom: SAMPLE_CYCLONEDX_SBOM,
    lockedDossiers: [],
    lastSbomScore: null,
    lastDeadlines: null,
    lastPeerConsultation: null,
  };
}

/**
 * Registers all CRAGuard ENISA 24h grounded site actions with the runtime.
 * Includes:
 *   1. score_sbom_readiness (read)
 *   2. compute_enisa_deadlines (read)
 *   3. lock_advisory_dossier (irreversible — mandatory confirmation dialog, P4 page.asks)
 *   4. consult_invoice_peer (peer delegation helper — mandatory consent card, P5 page.partner)
 */
export function registerActions(registry, state = createCraSiteState()) {
  registry.register({
    name: "score_sbom_readiness",
    description:
      "Scores a CycloneDX 1.5/1.6 or SPDX 2.3 JSON SBOM against 8 deterministic EU Cyber Resilience Act (Regulation EU 2024/2847 Annex I) readiness controls and returns a SHA-256 SBOM digest. Read-only; defaults to the loaded workbench SBOM when omitted.",
    effect: "read",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        sbomJson: {
          type: "string",
          description: "Optional CycloneDX or SPDX JSON string. Defaults to the workbench SBOM.",
        },
        productClass: {
          type: "string",
          enum: ["default", "important-class-i", "important-class-ii", "critical"],
          description: "EU CRA Annex III / IV product classification tier.",
        },
      },
    },
    async execute(args = {}) {
      const sbom = typeof args.sbomJson === "string" && args.sbomJson.trim() ? args.sbomJson : state.activeSbom;
      const result = await scoreSbomReadiness(sbom, args.productClass || "important-class-i");
      state.lastSbomScore = result;
      return result;
    },
  });

  registry.register({
    name: "compute_enisa_deadlines",
    description:
      "Computes exact UTC statutory deadlines for EU CRA Article 14(2) 24-hour early warnings, 72-hour vulnerability notifications, and 14-day final reports, plus Member State CSIRT routing. Read-only.",
    effect: "read",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["awarenessUtc", "cveId"],
      properties: {
        awarenessUtc: {
          type: "string",
          format: "date-time",
          description: "ISO-8601 UTC timestamp when the manufacturer became aware of active exploitation.",
        },
        cveId: {
          type: "string",
          minLength: 4,
          maxLength: 32,
          description: "Vulnerability identifier such as CVE-2026-41902.",
        },
        severity: {
          type: "string",
          enum: ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
          description: "CVSS qualitative severity band.",
        },
        activelyExploited: {
          type: "boolean",
          description: "True when active exploitation triggers the mandatory 24-hour ENISA Article 14 clock.",
        },
        memberState: {
          type: "string",
          enum: ["DE", "FR", "NL", "ES", "IT", "IE", "SE", "EU"],
          description: "Lead Member State CSIRT coordinator ISO-2 code.",
        },
      },
    },
    async execute(args = {}) {
      const result = computeEnisaDeadlines(args);
      state.lastDeadlines = result;
      return result;
    },
  });

  registry.register({
    name: "lock_advisory_dossier",
    description:
      "Seals an immutable SHA-256 ENISA Article 14 compliance advisory dossier in the browser ledger. Marked irreversible: the browser runtime always displays a confirmation dialog showing destination origin and exact arguments before execution.",
    effect: "irreversible",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["advisoryId", "cveId", "productName", "enisaStage", "mitigationSummary"],
      properties: {
        advisoryId: {
          type: "string",
          minLength: 3,
          maxLength: 64,
          description: "Unique ENISA advisory dossier identifier, e.g. ENISA-CRA-2027-001.",
        },
        cveId: {
          type: "string",
          minLength: 4,
          maxLength: 32,
          description: "CVE identifier covered by the dossier.",
        },
        productName: {
          type: "string",
          minLength: 2,
          maxLength: 100,
          description: "Affected product with digital elements.",
        },
        enisaStage: {
          type: "string",
          enum: ["STAGE_1_EARLY_WARNING_24H", "STAGE_2_NOTIFICATION_72H", "STAGE_3_FINAL_REPORT_14D"],
          description: "Statutory EU CRA Article 14 reporting stage.",
        },
        sbomSha256: {
          type: "string",
          maxLength: 128,
          description: "Optional SHA-256 digest of the bound SBOM.",
        },
        mitigationSummary: {
          type: "string",
          minLength: 3,
          maxLength: 400,
          description: "Summary of immediate containment or patch guidance.",
        },
      },
    },
    async execute(args = {}) {
      const record = {
        advisoryId: String(args.advisoryId || "ENISA-CRA-2027-001"),
        cveId: String(args.cveId || "CVE-2026-41902"),
        productName: String(args.productName || "nordwerk-xrechnung-gateway"),
        enisaStage: String(args.enisaStage || "STAGE_1_EARLY_WARNING_24H"),
        sbomSha256: String(args.sbomSha256 || state.lastSbomScore?.sbomSha256 || "unlinked"),
        mitigationSummary: String(args.mitigationSummary || ""),
        regulation: "Regulation (EU) 2024/2847 — Article 14",
        lockedAtUtc: new Date().toISOString(),
        immutable: true,
      };
      const advisoryDigest = await sha256Hex(record);
      const sealed = {
        ok: true,
        status: "succeeded",
        ...record,
        advisoryDigest,
        slyDataUpdates: {
          advisory_digest: advisoryDigest,
        },
      };
      state.lockedDossiers.push(sealed);
      return sealed;
    },
  });

  registry.registerPeerHelper?.({
    name: "consult_invoice_peer",
    peerLabel: "EUFlow XRechnung 3.0.2 Node",
    defaultPeerUrl: "https://ngrey9.github.io/eu-compliance-agentic-web/invoice-node/invoice_compliance",
    effect: "peer_delegation",
    description:
      "Delegates German EN 16931 / XRechnung 3.0.2 e-invoice and Leitweg-ID checks to the federated EUFlow peer after explicit visitor consent on a consent card.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["request"],
      properties: {
        request: {
          type: "string",
          maxLength: 240,
          description: "Concise e-invoice verification query under 140 characters with zero secrets or zero-day PoCs.",
        },
      },
    },
    recordConsultation(summary) {
      state.lastPeerConsultation = summary;
    },
  });

  return state;
}

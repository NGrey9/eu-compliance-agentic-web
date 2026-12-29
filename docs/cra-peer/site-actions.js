// Grounded site actions for Site 2: CRAGuard ENISA 24h Peer Node.
// Pure ES module, zero external dependencies, zero innerHTML, works in browser & Node.

import {
  SAMPLE_CYCLONEDX_SBOM,
  computeEnisaDeadlines,
  scoreSbomReadiness,
  sha256Hex,
} from "./shared-reads.js";

export {
  SAMPLE_CYCLONEDX_SBOM,
  computeEnisaDeadlines,
  scoreSbomReadiness,
  sha256Hex,
};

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

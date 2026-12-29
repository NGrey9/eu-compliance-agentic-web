// Grounded site actions for Site 1: EUFlow XRechnung 3.0.2 Compliance Node.
// Pure ES module, zero external dependencies, zero innerHTML, works in browser & Node.

import {
  SAMPLE_XRECHNUNG_XML,
  auditXRechnungXml,
  computeLeitwegCheckDigits,
  sha256Hex,
  validateLeitwegId,
} from "./shared-reads.js";

export {
  SAMPLE_XRECHNUNG_XML,
  auditXRechnungXml,
  computeLeitwegCheckDigits,
  sha256Hex,
  validateLeitwegId,
};

export function createInvoiceSiteState() {
  return {
    activeXml: SAMPLE_XRECHNUNG_XML,
    issuedCreditNotes: [],
    lastAudit: null,
    lastLeitwegCheck: null,
    lastPeerConsultation: null,
  };
}

/**
 * Registers all EUFlow XRechnung 3.0.2 grounded site actions with the runtime.
 * Includes:
 *   1. audit_xrechnung_xml (read)
 *   2. check_leitweg_id (read)
 *   3. issue_credit_note_draft (irreversible — mandatory confirmation dialog, P4 page.asks)
 *   4. consult_cra_peer (peer delegation helper — mandatory consent card, P5 page.partner)
 */
export function registerActions(registry, state = createInvoiceSiteState()) {
  registry.register({
    name: "audit_xrechnung_xml",
    description:
      "Audits a German EN 16931 / XRechnung 3.0.2 UBL 2.1 or CII XML e-invoice against 10 deterministic KoSIT business rules (BR-01 through BR-CO-15) and returns a SHA-256 invoice digest. Read-only; if xml is omitted, audits the invoice currently loaded in the workbench.",
    effect: "read",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        xml: {
          type: "string",
          description: "Optional raw XRechnung 3.0.2 XML payload. Defaults to the currently loaded workbench invoice.",
        },
        profile: {
          type: "string",
          enum: ["xrechnung_3.0.2", "en16931_peppol_bis_3"],
          description: "Target European e-invoicing profile.",
        },
      },
    },
    async execute(args = {}) {
      const xml = typeof args.xml === "string" && args.xml.trim() ? args.xml : state.activeXml;
      const result = await auditXRechnungXml(xml, args.profile || "xrechnung_3.0.2");
      state.lastAudit = result;
      return result;
    },
  });

  registry.register({
    name: "check_leitweg_id",
    description:
      "Validates a German public-sector Leitweg-ID against KoSIT BR-DE-15 syntax, decodes its Bundesland authority prefix, and verifies its ISO 7064 Mod 97-10 check digits. Read-only.",
    effect: "read",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["leitwegId"],
      properties: {
        leitwegId: {
          type: "string",
          minLength: 5,
          maxLength: 48,
          description: "German public-sector Leitweg-ID such as 04011000-1234512345-06.",
        },
      },
    },
    async execute(args = {}) {
      const result = validateLeitwegId(args.leitwegId);
      state.lastLeitwegCheck = result;
      return {
        status: "succeeded",
        ...result,
      };
    },
  });

  registry.register({
    name: "issue_credit_note_draft",
    description:
      "Issues and seals an EN 16931 TypeCode 381 corrective credit-note draft with a SHA-256 ledger receipt. Marked irreversible: the browser runtime always displays a confirmation dialog showing destination origin and exact arguments before execution.",
    effect: "irreversible",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["invoiceId", "buyerLeitwegId", "creditAmountEur", "reasonCode", "issueDate"],
      properties: {
        invoiceId: {
          type: "string",
          minLength: 2,
          maxLength: 64,
          description: "Original XRechnung invoice identifier (BT-1), e.g. INV-2027-0412.",
        },
        buyerLeitwegId: {
          type: "string",
          minLength: 3,
          maxLength: 48,
          description: "Buyer Leitweg-ID (BT-10) receiving the corrective credit note.",
        },
        creditAmountEur: {
          type: "number",
          minimum: 0.01,
          maximum: 10000000,
          description: "Gross corrective credit amount in EUR.",
        },
        reasonCode: {
          type: "string",
          enum: ["VAT_RECALCULATION", "QUANTITY_DISCREPANCY", "LEITWEG_CORRECTION", "DUPLICATE_BILLING"],
          description: "EN 16931 reason code for issuing TypeCode 381 credit note.",
        },
        issueDate: {
          type: "string",
          format: "date",
          description: "Credit note issue date in YYYY-MM-DD format.",
        },
        notes: {
          type: "string",
          maxLength: 300,
          description: "Optional audit explanation included in the credit note record.",
        },
      },
    },
    async execute(args = {}) {
      const sequence = state.issuedCreditNotes.length + 1;
      const creditNoteId = `CN-381-${String(args.issueDate || "2027-01-08").replace(/-/g, "")}-${String(sequence).padStart(4, "0")}`;
      const record = {
        creditNoteId,
        typeCode: "381",
        standard: "EN 16931 / XRechnung 3.0.2",
        originalInvoiceId: String(args.invoiceId || ""),
        buyerLeitwegId: String(args.buyerLeitwegId || ""),
        creditAmountEur: Number(Number(args.creditAmountEur || 0).toFixed(2)),
        currency: "EUR",
        reasonCode: String(args.reasonCode || "VAT_RECALCULATION"),
        issueDate: String(args.issueDate || "2027-01-08"),
        notes: String(args.notes || ""),
        sealedAtUtc: new Date().toISOString(),
      };
      const receiptSha256 = await sha256Hex(record);
      const sealed = {
        ok: true,
        status: "succeeded",
        ...record,
        receiptSha256,
        slyDataUpdates: {
          credit_note_receipt_sha256: receiptSha256,
        },
      };
      state.issuedCreditNotes.push(sealed);
      return sealed;
    },
  });

  // Also register peer-delegation metadata handler for direct/simulator access.
  // In the live agent network, consult_cra_peer is invoked as a §3.2/§3.3 federated partner link
  // gated by the mandatory runtime Consent Card dialog before any peer fetch.
  registry.registerPeerHelper?.({
    name: "consult_cra_peer",
    peerLabel: "CRAGuard ENISA 24h Peer",
    defaultPeerUrl: "https://ngrey9.github.io/eu-compliance-agentic-web/cra-peer/cra_triage",
    effect: "peer_delegation",
    description:
      "Delegates EU Cyber Resilience Act (CRA) SBOM readiness and ENISA 24-hour reporting checks to the federated CRAGuard peer after explicit visitor consent on a consent card.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["request"],
      properties: {
        request: {
          type: "string",
          maxLength: 240,
          description: "Concise CRA compliance query under 140 characters with zero PII, IBANs, tax IDs, or API keys.",
        },
      },
    },
    recordConsultation(summary) {
      state.lastPeerConsultation = summary;
    },
  });

  return state;
}

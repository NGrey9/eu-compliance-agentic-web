// Grounded site actions for Site 1: EUFlow XRechnung 3.0.2 Compliance Node.
// Pure ES module, zero external dependencies, zero innerHTML, works in browser & Node.

const BUNDESLAND_CODES = Object.freeze({
  "01": "Schleswig-Holstein",
  "02": "Freie und Hansestadt Hamburg",
  "03": "Niedersachsen",
  "04": "Freie Hansestadt Bremen",
  "05": "Nordrhein-Westfalen",
  "06": "Hessen",
  "07": "Rheinland-Pfalz",
  "08": "Baden-Wuerttemberg",
  "09": "Freistaat Bayern",
  "10": "Saarland",
  "11": "Berlin",
  "12": "Brandenburg",
  "13": "Mecklenburg-Vorpommern",
  "14": "Freistaat Sachsen",
  "15": "Sachsen-Anhalt",
  "16": "Freistaat Thueringen",
  "99": "Bund (German Federal Administration)",
});

const VALID_DE_VAT_RATES = new Set([0, 7, 19]);
const VALID_INVOICE_TYPE_CODES = new Set(["380", "381", "384", "389", "326"]);

export const SAMPLE_XRECHNUNG_XML = `<?xml version="1.0" encoding="UTF-8"?>
<ubl:Invoice xmlns:ubl="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"
             xmlns:cac="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2"
             xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2">
  <cbc:CustomizationID>urn:cen.eu:en16931:2017#compliant#urn:xeinkauf.de:kosit:xrechnung_3.0</cbc:CustomizationID>
  <cbc:ProfileID>urn:fdc:peppol.eu:2017:poacc:billing:01:1.0</cbc:ProfileID>
  <cbc:ID>INV-2027-0412</cbc:ID>
  <cbc:IssueDate>2027-01-08</cbc:IssueDate>
  <cbc:DueDate>2027-02-07</cbc:DueDate>
  <cbc:InvoiceTypeCode>380</cbc:InvoiceTypeCode>
  <cbc:DocumentCurrencyCode>EUR</cbc:DocumentCurrencyCode>
  <cbc:BuyerReference>04011000-1234512345-06</cbc:BuyerReference>
  <cac:AccountingSupplierParty>
    <cac:Party>
      <cac:PartyName><cbc:Name>NordWerk Industrial Automation GmbH</cbc:Name></cac:PartyName>
      <cac:Contact>
        <cbc:Name>Compliance Billing Desk</cbc:Name>
        <cbc:Telephone>+49 30 55501920</cbc:Telephone>
        <cbc:ElectronicMail>billing@nordwerk-demo.invalid</cbc:ElectronicMail>
      </cac:Contact>
    </cac:Party>
  </cac:AccountingSupplierParty>
  <cac:AccountingCustomerParty>
    <cac:Party>
      <cac:PartyName><cbc:Name>Freie Hansestadt Bremen Beschaffungsamt</cbc:Name></cac:PartyName>
    </cac:Party>
  </cac:AccountingCustomerParty>
  <cac:PaymentMeans>
    <cbc:PaymentMeansCode>58</cbc:PaymentMeansCode>
    <cac:PayeeFinancialAccount>
      <cbc:ID>DE89370400440532013000</cbc:ID>
    </cac:PayeeFinancialAccount>
  </cac:PaymentMeans>
  <cac:TaxTotal>
    <cbc:TaxAmount currencyID="EUR">456.00</cbc:TaxAmount>
    <cac:TaxSubtotal>
      <cbc:TaxableAmount currencyID="EUR">2400.00</cbc:TaxableAmount>
      <cbc:TaxAmount currencyID="EUR">456.00</cbc:TaxAmount>
      <cac:TaxCategory>
        <cbc:ID>S</cbc:ID>
        <cbc:Percent>19</cbc:Percent>
      </cac:TaxCategory>
    </cac:TaxSubtotal>
  </cac:TaxTotal>
  <cac:LegalMonetaryTotal>
    <cbc:LineExtensionAmount currencyID="EUR">2400.00</cbc:LineExtensionAmount>
    <cbc:TaxExclusiveAmount currencyID="EUR">2400.00</cbc:TaxExclusiveAmount>
    <cbc:TaxInclusiveAmount currencyID="EUR">2856.00</cbc:TaxInclusiveAmount>
    <cbc:PayableAmount currencyID="EUR">2856.00</cbc:PayableAmount>
  </cac:LegalMonetaryTotal>
</ubl:Invoice>`;

export async function sha256Hex(input) {
  const bytes = new TextEncoder().encode(typeof input === "string" ? input : JSON.stringify(input));
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("Web Crypto subtle.digest is unavailable in this environment.");
  }
  const digest = await subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * ISO 7064 Mod 97-10 check digit calculation for KoSIT German Leitweg-IDs.
 * Alphanumeric characters A-Z map to 10-35 before computing (98 - (num * 100 mod 97)).
 */
export function computeLeitwegCheckDigits(grob, fein) {
  const raw = `${String(grob)}${String(fein)}`.toUpperCase();
  let expanded = "";
  for (const ch of raw) {
    if (ch >= "0" && ch <= "9") {
      expanded += ch;
    } else if (ch >= "A" && ch <= "Z") {
      expanded += String(ch.charCodeAt(0) - 55);
    } else {
      return null;
    }
  }
  expanded += "00";
  let remainder = 0;
  for (let i = 0; i < expanded.length; i += 1) {
    remainder = (remainder * 10 + Number(expanded[i])) % 97;
  }
  const check = 98 - remainder;
  return String(check).padStart(2, "0");
}

export function validateLeitwegId(rawId) {
  const leitwegId = String(rawId || "").trim().toUpperCase();
  const syntaxPattern = /^([0-9]{2,12})(?:-([0-9A-Z]{1,30}))?-([0-9]{2})$/;
  const match = syntaxPattern.exec(leitwegId);
  if (!match) {
    return {
      ok: false,
      valid: false,
      leitwegId,
      errorCode: "BR-DE-15-FORMAT",
      reason: "Leitweg-ID must match <Grob:2-12 digits>[-<Fein:1-30 alnum>]-<Check:2 digits>, e.g. 04011000-1234512345-06.",
      bundesland: null,
      expectedCheckDigits: null,
    };
  }
  const grob = match[1];
  const fein = match[2] || "";
  const suppliedCheck = match[3];
  const expectedCheck = computeLeitwegCheckDigits(grob, fein);
  const stateCode = grob.slice(0, 2);
  const bundesland = BUNDESLAND_CODES[stateCode] || `Regional Authority Prefix (${stateCode})`;
  const checksumValid = expectedCheck === suppliedCheck;
  return {
    ok: true,
    valid: checksumValid,
    leitwegId,
    grobAddress: grob,
    feinAddress: fein || "(none)",
    bundeslandCode: stateCode,
    bundesland,
    suppliedCheckDigits: suppliedCheck,
    expectedCheckDigits: expectedCheck,
    checksumAlgorithm: "ISO 7064 Mod 97-10",
    rule: "BR-DE-15",
    summary: checksumValid
      ? `Valid German Leitweg-ID for ${bundesland} (ISO 7064 Mod 97-10 check digits ${suppliedCheck} verified).`
      : `Leitweg-ID syntax matches ${bundesland}, but ISO 7064 check digits mismatch: supplied ${suppliedCheck}, expected ${expectedCheck}.`,
  };
}

function extractXmlTag(xml, localName) {
  const re = new RegExp(`<(?:[A-Za-z0-9_-]+:)?${localName}\\b[^>]*>([\\s\\S]*?)<\\/(?:[A-Za-z0-9_-]+:)?${localName}>`, "i");
  const match = re.exec(xml);
  return match ? match[1].trim() : null;
}

function extractNestedTag(xml, parentLocal, childLocal) {
  const parentRe = new RegExp(`<(?:[A-Za-z0-9_-]+:)?${parentLocal}\\b[^>]*>([\\s\\S]*?)<\\/(?:[A-Za-z0-9_-]+:)?${parentLocal}>`, "i");
  const parentMatch = parentRe.exec(xml);
  if (!parentMatch) {
    return null;
  }
  return extractXmlTag(parentMatch[1], childLocal);
}

export async function auditXRechnungXml(xmlInput, profile = "xrechnung_3.0.2") {
  const xml = typeof xmlInput === "string" && xmlInput.trim() ? xmlInput.trim() : SAMPLE_XRECHNUNG_XML;
  const isUbl = /<(?:\w+:)?Invoice\b/i.test(xml) || /<(?:\w+:)?CreditNote\b/i.test(xml);
  const isCii = /CrossIndustryInvoice/i.test(xml);
  const syntax = isUbl ? "UBL 2.1" : isCii ? "UN/CEFACT CII" : "Unknown XML";

  const customizationId = extractXmlTag(xml, "CustomizationID") || extractXmlTag(xml, "ID");
  const invoiceId = extractXmlTag(xml, "ID");
  const issueDate = extractXmlTag(xml, "IssueDate");
  const typeCode = extractXmlTag(xml, "InvoiceTypeCode") || extractXmlTag(xml, "CreditNoteTypeCode");
  const currency = extractXmlTag(xml, "DocumentCurrencyCode");
  const buyerReference = extractXmlTag(xml, "BuyerReference");
  const supplierEmail = extractNestedTag(xml, "AccountingSupplierParty", "ElectronicMail");
  const supplierPhone = extractNestedTag(xml, "AccountingSupplierParty", "Telephone");
  const paymentMeansCode = extractNestedTag(xml, "PaymentMeans", "PaymentMeansCode");
  const iban = extractNestedTag(xml, "PayeeFinancialAccount", "ID");
  const lineExtension = Number.parseFloat(extractNestedTag(xml, "LegalMonetaryTotal", "LineExtensionAmount") ?? "");
  const taxAmount = Number.parseFloat(extractNestedTag(xml, "TaxTotal", "TaxAmount") ?? "");
  const taxInclusive = Number.parseFloat(extractNestedTag(xml, "LegalMonetaryTotal", "TaxInclusiveAmount") ?? "");
  const payable = Number.parseFloat(extractNestedTag(xml, "LegalMonetaryTotal", "PayableAmount") ?? "");
  const vatPercent = Number.parseFloat(extractNestedTag(xml, "TaxCategory", "Percent") ?? "");

  const leitwegCheck = buyerReference ? validateLeitwegId(buyerReference) : { valid: false, summary: "Missing BuyerReference" };

  const checks = [
    {
      rule: "BR-01",
      name: "Specification Identifier (XRechnung 3.0)",
      passed: Boolean(customizationId && /xrechnung_3\.0/i.test(customizationId)),
      detail: customizationId || "Missing cbc:CustomizationID",
    },
    {
      rule: "BR-02",
      name: "Invoice Identifier (BT-1)",
      passed: Boolean(invoiceId && invoiceId.length >= 2),
      detail: invoiceId || "Missing cbc:ID",
    },
    {
      rule: "BR-03",
      name: "Issue Date ISO-8601 (BT-2)",
      passed: Boolean(issueDate && /^\d{4}-\d{2}-\d{2}$/.test(issueDate)),
      detail: issueDate || "Missing or invalid cbc:IssueDate",
    },
    {
      rule: "BR-05",
      name: "Invoice Currency Code ISO 4217 (BT-5)",
      passed: Boolean(currency && /^[A-Z]{3}$/.test(currency)),
      detail: currency || "Missing cbc:DocumentCurrencyCode",
    },
    {
      rule: "BR-DE-17",
      name: "Valid Invoice TypeCode (BT-3)",
      passed: Boolean(typeCode && VALID_INVOICE_TYPE_CODES.has(typeCode)),
      detail: typeCode ? `TypeCode ${typeCode}` : "Missing cbc:InvoiceTypeCode",
    },
    {
      rule: "BR-DE-15",
      name: "Buyer Reference / Leitweg-ID (BT-10)",
      passed: Boolean(buyerReference && leitwegCheck.valid),
      detail: buyerReference ? `${buyerReference} (${leitwegCheck.valid ? leitwegCheck.bundesland : "checksum/format failed"})` : "Missing cbc:BuyerReference",
    },
    {
      rule: "BR-DE-2",
      name: "Seller Electronic Contact (BG-6)",
      passed: Boolean(supplierEmail && supplierPhone),
      detail: supplierEmail ? `${supplierEmail} / ${supplierPhone || "no phone"}` : "Missing seller contact",
    },
    {
      rule: "BR-DE-1",
      name: "Payment Instructions (BG-16)",
      passed: Boolean(paymentMeansCode && iban && iban.length >= 15),
      detail: paymentMeansCode ? `PaymentMeansCode ${paymentMeansCode} (IBAN redacted from peer context)` : "Missing PaymentMeans",
    },
    {
      rule: "BR-S-08",
      name: "German VAT Rate Category (BT-119)",
      passed: Number.isFinite(vatPercent) && VALID_DE_VAT_RATES.has(vatPercent),
      detail: Number.isFinite(vatPercent) ? `${vatPercent}% VAT` : "Missing TaxCategory Percent",
    },
    {
      rule: "BR-CO-15",
      name: "Monetary Math Reconciliation (BT-106 + BT-110 = BT-112)",
      passed:
        Number.isFinite(lineExtension) &&
        Number.isFinite(taxAmount) &&
        Number.isFinite(taxInclusive) &&
        Math.abs(lineExtension + taxAmount - taxInclusive) < 0.015,
      detail:
        Number.isFinite(lineExtension) && Number.isFinite(taxAmount) && Number.isFinite(taxInclusive)
          ? `${lineExtension.toFixed(2)} + ${taxAmount.toFixed(2)} = ${taxInclusive.toFixed(2)} ${currency || "EUR"} (Payable: ${Number.isFinite(payable) ? payable.toFixed(2) : "n/a"})`
          : "Incomplete LegalMonetaryTotal amounts",
    },
  ];

  const passedCount = checks.filter((c) => c.passed).length;
  const score = Math.round((passedCount / checks.length) * 100);
  const invoiceHash = await sha256Hex(xml);

  return {
    ok: true,
    status: "succeeded",
    profile,
    syntax,
    invoiceId: invoiceId || "UNKNOWN",
    issueDate: issueDate || "UNKNOWN",
    currency: currency || "EUR",
    payableAmount: Number.isFinite(payable) ? Number(payable.toFixed(2)) : null,
    buyerLeitwegId: buyerReference || null,
    leitwegPrefix: buyerReference ? buyerReference.slice(0, 2) : null,
    complianceScore: score,
    verdict: passedCount === checks.length ? "CONFORMANT" : "NON_CONFORMANT",
    passedRules: passedCount,
    totalRules: checks.length,
    failedRules: checks.filter((c) => !c.passed).map((c) => `${c.rule}: ${c.name}`),
    checks,
    invoiceHash,
    slyDataUpdates: {
      invoice_hash: invoiceHash,
      leitweg_prefix: buyerReference ? buyerReference.slice(0, 2) : "00",
      compliance_profile: profile,
      audit_receipt_sha256: invoiceHash,
    },
  };
}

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

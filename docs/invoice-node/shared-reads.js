// Pure read-only domain checks for Site 1: EUFlow XRechnung 3.0.2 Compliance Node.
// Shared between site-actions.js and bridge/bridge.js so the cross-origin bridge never imports
// local-only irreversible actions. Pure ES module, zero external dependencies, zero innerHTML.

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

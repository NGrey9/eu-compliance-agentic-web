// UI Controller for Site 1: EUFlow XRechnung 3.0.2 Compliance Node.
// Strictly zero innerHTML, zero outerHTML, zero eval, strict CSP compliant.

import {
  ActionRegistry,
  AgenticMeshRuntime,
  PROVIDERS,
  canonicalSha256,
  detectProviderForKey,
  filterSlyData,
  findProviderById,
} from "./runtime.js";
import {
  SAMPLE_XRECHNUNG_XML,
  createInvoiceSiteState,
  registerActions,
} from "./site-actions.js";

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function clearAndAppend(parent, ...children) {
  parent.replaceChildren(...children);
}

const state = createInvoiceSiteState();
const registry = new ActionRegistry();
registerActions(registry, state);

// Populate realistic demo browser-local sly_data:
// Some fields are explicitly allowed downstream (invoice_hash, leitweg_prefix, compliance_profile),
// while sensitive ERP/financial fields (buyer_iban, tax_id_ustid, internal_erp_token) are strictly BLOCKED.
const INITIAL_SLY_DATA = {
  invoice_hash: "pending-audit",
  leitweg_prefix: "04",
  compliance_profile: "xrechnung_3.0.2",
  buyer_iban: "DE89370400440532013000",
  tax_id_ustid: "DE298471625",
  internal_erp_token: "erp-session-local-only-never-leaves-tab",
};

const dom = {
  modeBadge: document.getElementById("mode-badge"),
  providerSelect: document.getElementById("byok-provider"),
  keyInput: document.getElementById("byok-key"),
  routerInput: document.getElementById("byok-router-url"),
  modelInput: document.getElementById("byok-model"),
  byokForm: document.getElementById("byok-form"),
  byokSaveBtn: document.getElementById("byok-save"),
  byokClearBtn: document.getElementById("byok-clear"),
  byokStatus: document.getElementById("byok-status"),
  chatMessages: document.getElementById("chat-messages"),
  chatInput: document.getElementById("chat-input"),
  chatSendBtn: document.getElementById("chat-send"),
  sampleBtns: document.querySelectorAll("[data-sample-prompt]"),
  xmlInput: document.getElementById("xml-input"),
  leitwegInput: document.getElementById("leitweg-input"),
  peerOverrideInput: document.getElementById("peer-override-url"),
  peerOverrideSaveBtn: document.getElementById("peer-override-save"),
  wbAuditBtn: document.getElementById("wb-audit-xml"),
  wbLeitwegBtn: document.getElementById("wb-check-leitweg"),
  wbCreditBtn: document.getElementById("wb-issue-credit"),
  wbPeerBtn: document.getElementById("wb-consult-peer"),
  wbOutput: document.getElementById("wb-output"),
  slyAllowedList: document.getElementById("sly-allowed-list"),
  slyBlockedList: document.getElementById("sly-blocked-list"),
  telemetryLog: document.getElementById("telemetry-log"),
  receiptList: document.getElementById("receipt-list"),
  exportReceiptsBtn: document.getElementById("export-receipts"),
  confirmDialog: document.getElementById("confirm-dialog"),
  confirmTitle: document.getElementById("confirm-title"),
  confirmSubtitle: document.getElementById("confirm-subtitle"),
  confirmOrigin: document.getElementById("confirm-origin"),
  confirmArgs: document.getElementById("confirm-args"),
  confirmCancelBtn: document.getElementById("confirm-cancel"),
  confirmApproveBtn: document.getElementById("confirm-approve"),
  consentDialog: document.getElementById("consent-dialog"),
  consentTitle: document.getElementById("consent-title"),
  consentOrigin: document.getElementById("consent-origin"),
  consentNetwork: document.getElementById("consent-network"),
  consentRequest: document.getElementById("consent-request"),
  consentSlyAllowed: document.getElementById("consent-sly-allowed"),
  consentSlyBlocked: document.getElementById("consent-sly-blocked"),
  consentDeclineBtn: document.getElementById("consent-decline"),
  consentAllowBtn: document.getElementById("consent-allow"),
};

function appendMessage(role, author, text, metaText) {
  const card = el("article", `msg msg-${role}`);
  const header = el("div", "msg-header");
  header.append(el("span", "msg-author", author));
  if (metaText) {
    header.append(el("span", "msg-meta", metaText));
  }
  const body = el("div", "msg-body", text);
  card.append(header, body);
  dom.chatMessages.append(card);
  dom.chatMessages.scrollTop = dom.chatMessages.scrollHeight;
}

function appendTelemetry(label, detail) {
  const row = el("li", "telemetry-item");
  const ts = new Date().toISOString().slice(11, 19);
  row.append(
    el("span", "telemetry-time", `${ts}Z`),
    el("span", "telemetry-tag", label),
    el("span", "telemetry-text", detail)
  );
  dom.telemetryLog.prepend(row);
  while (dom.telemetryLog.children.length > 25) {
    dom.telemetryLog.lastElementChild.remove();
  }
}

function renderSlyDataInspector() {
  const allowRule = runtime.network?.tools?.[0]?.allow?.to_downstream?.sly_data || [
    "invoice_hash",
    "leitweg_prefix",
    "compliance_profile",
  ];
  const { passed, blocked } = filterSlyData(runtime.slyData, allowRule);

  const allowedNodes = Object.entries(passed).map(([k, v]) => {
    const li = el("li", "sly-pill sly-pass");
    li.append(el("code", "", k), el("span", "sly-val", String(v).slice(0, 28)));
    return li;
  });
  const blockedNodes = blocked.map((k) => {
    const li = el("li", "sly-pill sly-block");
    li.append(el("code", "", k), el("span", "sly-val", "REDACTED / LOCAL-ONLY"));
    return li;
  });
  clearAndAppend(dom.slyAllowedList, ...(allowedNodes.length ? allowedNodes : [el("li", "muted", "None")]));
  clearAndAppend(dom.slyBlockedList, ...(blockedNodes.length ? blockedNodes : [el("li", "muted", "None")]));
}

function renderReceipts() {
  if (!runtime.receipts.length) {
    clearAndAppend(dom.receiptList, el("li", "muted", "No sealed receipts yet. Run an audit or agent turn."));
    return;
  }
  const items = runtime.receipts.slice(0, 8).map((r) => {
    const li = el("li", "receipt-item");
    const top = el("div", "receipt-top");
    top.append(el("strong", "", r.network || "invoice_compliance"), el("span", "receipt-ts", r.timestampUtc));
    const mid = el("div", "receipt-meta", `Router: ${r.routerHost} | Model: ${r.model} | Calls: ${r.toolCalls.length}`);
    const hash = el("code", "receipt-hash", `SHA-256: ${r.sha256}`);
    li.append(top, mid, hash);
    return li;
  });
  clearAndAppend(dom.receiptList, ...items);
}

function renderWorkbenchOutput(title, payload) {
  const wrap = el("div", "wb-result");
  wrap.append(el("h4", "wb-result-title", title));
  const pre = el("pre", "wb-json", typeof payload === "string" ? payload : JSON.stringify(payload, null, 2));
  wrap.append(pre);
  clearAndAppend(dom.wbOutput, wrap);
}

// Accessible native <dialog> Confirmation Gate for Irreversible Actions (P4 page.asks).
function openConfirmDialog({ actionName, origin, description, arguments: args }) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (decision) => {
      if (settled) return;
      settled = true;
      dom.confirmCancelBtn.removeEventListener("click", onCancel);
      dom.confirmApproveBtn.removeEventListener("click", onApprove);
      dom.confirmDialog.removeEventListener("cancel", onDialogCancel);
      if (dom.confirmDialog.open) {
        dom.confirmDialog.close();
      }
      resolve(decision);
    };
    const onCancel = () => finish(false);
    const onApprove = () => finish(true);
    const onDialogCancel = (ev) => {
      ev.preventDefault();
      finish(false);
    };

    dom.confirmTitle.textContent = `Confirm Irreversible Action: ${actionName}`;
    dom.confirmSubtitle.textContent = description || "Review the exact destination and arguments before proceeding.";
    dom.confirmOrigin.textContent = origin;

    const entries = Object.entries(args || {});
    const dlNodes = [];
    if (!entries.length) {
      dlNodes.push(el("dt", "", "arguments"), el("dd", "", "(none)"));
    } else {
      for (const [k, v] of entries) {
        dlNodes.push(el("dt", "", k));
        dlNodes.push(el("dd", "", typeof v === "object" && v !== null ? JSON.stringify(v) : String(v)));
      }
    }
    clearAndAppend(dom.confirmArgs, ...dlNodes);

    dom.confirmCancelBtn.addEventListener("click", onCancel);
    dom.confirmApproveBtn.addEventListener("click", onApprove);
    dom.confirmDialog.addEventListener("cancel", onDialogCancel);
    dom.confirmDialog.showModal();
  });
}

// Accessible native <dialog> Consent Card for Federated Peer Contact (P5 page.partner).
function openConsentDialog({ peerLabel, peerOrigin, peerUrl, peerNetworkName, requestText, allowedSlyFields, blockedSlyFields }) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (decision) => {
      if (settled) return;
      settled = true;
      dom.consentDeclineBtn.removeEventListener("click", onDecline);
      dom.consentAllowBtn.removeEventListener("click", onAllow);
      dom.consentDialog.removeEventListener("cancel", onDialogCancel);
      if (dom.consentDialog.open) {
        dom.consentDialog.close();
      }
      resolve(decision);
    };
    const onDecline = () => finish(false);
    const onAllow = () => finish(true);
    const onDialogCancel = (ev) => {
      ev.preventDefault();
      finish(false);
    };

    dom.consentTitle.textContent = `Consent Required: Contact ${peerLabel}`;
    dom.consentOrigin.textContent = peerOrigin;
    dom.consentNetwork.textContent = `${peerNetworkName} (${peerUrl})`;
    dom.consentRequest.textContent = requestText || "(no request text)";
    dom.consentSlyAllowed.textContent = allowedSlyFields.length ? allowedSlyFields.join(", ") : "(none)";
    dom.consentSlyBlocked.textContent =
      (blockedSlyFields.length ? blockedSlyFields.join(", ") + ", " : "") + "BYOK API Key (NEVER sent to peer)";

    dom.consentDeclineBtn.addEventListener("click", onDecline);
    dom.consentAllowBtn.addEventListener("click", onAllow);
    dom.consentDialog.addEventListener("cancel", onDialogCancel);
    dom.consentDialog.showModal();
  });
}

const runtime = new AgenticMeshRuntime({
  registry,
  onConfirmIrreversible: openConfirmDialog,
  onConsentPeer: openConsentDialog,
  onEvent(evt) {
    if (evt.type === "ready") {
      appendTelemetry("BOOT", `Loaded ${evt.detail.network} (front_man: ${evt.detail.frontMan})`);
      renderSlyDataInspector();
    } else if (evt.type === "byok_updated") {
      appendTelemetry("BYOK", `Router ${evt.detail.routerHost} | Model ${evt.detail.model}`);
    } else if (evt.type === "action_executed") {
      appendTelemetry("ACTION", `${evt.detail.action} [${evt.detail.effect}]`);
      renderSlyDataInspector();
    } else if (evt.type === "confirm_requested") {
      appendTelemetry("GATE-P4", `Opened confirmation dialog for ${evt.detail.action}`);
    } else if (evt.type === "confirm_decided") {
      appendTelemetry("GATE-P4", `${evt.detail.action}: ${evt.detail.approved ? "APPROVED" : "DECLINED"}`);
    } else if (evt.type === "peer_consent_requested") {
      appendTelemetry("GATE-P5", `Consent card opened for ${evt.detail.peerOrigin}`);
    } else if (evt.type === "peer_consent_decided") {
      appendTelemetry("GATE-P5", `${evt.detail.peerOrigin}: ${evt.detail.allowed ? "ALLOWED" : "DECLINED"}`);
    } else if (evt.type === "sly_data_filtered") {
      appendTelemetry(
        "SLY_DATA",
        `${evt.detail.from} -> ${evt.detail.to}: passed [${evt.detail.passedKeys.join(", ")}], blocked [${evt.detail.blockedKeys.join(", ")}]`
      );
    } else if (evt.type === "receipt_created") {
      renderReceipts();
    }
  },
});

// Deterministic Zero-Key Local Simulator so human judges without an API key can test every flow immediately.
async function runZeroKeySimulator(userText) {
  const lower = userText.toLowerCase();
  const toolCalls = [];

  if (lower.includes("peer") || lower.includes("cra") || lower.includes("enisa") || lower.includes("sbom")) {
    const frontAgent = runtime.network.tools[0];
    const partner = runtime.resolvePartnerBinding("consult_cra_peer");
    const peerResult = await runtime.executePartnerCall(
      { kind: "partner", ref: "consult_cra_peer", partner },
      userText.slice(0, 140),
      frontAgent,
      runtime.slyData,
      { agentCalls: 1, remoteCalls: 0, depth: 0 }
    );
    toolCalls.push({ agent: "xrechnung_auditor", tool: "consult_cra_peer", status: peerResult.status });
    const replyText =
      peerResult.status === "cancelled"
        ? peerResult.text
        : peerResult.ok
          ? `CRAGuard peer (${peerResult.peerOrigin}) loaded and verified network "${peerResult.peerNetwork}". Forwarded sly_data: [${peerResult.forwardedSlyKeys.join(", ")}]; blocked private fields: [${peerResult.blockedSlyKeys.join(", ")}].`
          : `${peerResult.text} (Tip: if running locally, set the Local Peer Override URL to http://localhost:8092/cra_triage.)`;
    appendMessage("assistant", "xrechnung_auditor", replyText, "Zero-Key Simulator");
  } else if (lower.includes("credit") || lower.includes("381") || lower.includes("issue")) {
    const action = registry.getByName("issue_credit_note_draft");
    const res = await runtime.executeActionWithGate(
      action,
      {
        invoiceId: state.lastAudit?.invoiceId || "INV-2027-0412",
        buyerLeitwegId: dom.leitwegInput.value.trim() || "04011000-1234512345-06",
        creditAmountEur: 240.0,
        reasonCode: "VAT_RECALCULATION",
        issueDate: "2027-01-08",
        notes: "Simulated TypeCode 381 credit note draft.",
      },
      runtime.slyData
    );
    toolCalls.push({ agent: "credit_note_specialist", tool: "website_issue_credit_note_draft", status: res.status });
    if (res.status === "cancelled") {
      appendMessage("assistant", "credit_note_specialist", res.reason, "Zero-Key Simulator | P4 Declined");
    } else {
      renderWorkbenchOutput("Sealed Credit Note Draft (TypeCode 381)", res);
      appendMessage(
        "assistant",
        "credit_note_specialist",
        `Issued credit note draft ${res.creditNoteId} for ${res.originalInvoiceId} (${res.creditAmountEur.toFixed(2)} EUR). Receipt SHA-256: ${res.receiptSha256}`,
        "Zero-Key Simulator | P4 Confirmed"
      );
    }
  } else if (lower.includes("leitweg")) {
    const match = /\b\d{2,12}(?:-[0-9A-Za-z]{1,30})?-\d{2}\b/.exec(userText);
    const id = match ? match[0] : dom.leitwegInput.value.trim() || "04011000-1234512345-06";
    const res = await runtime.executeActionWithGate(registry.getByName("check_leitweg_id"), { leitwegId: id }, runtime.slyData);
    toolCalls.push({ agent: "xrechnung_auditor", tool: "website_check_leitweg_id", status: res.status });
    renderWorkbenchOutput(`Leitweg-ID Validation: ${id}`, res);
    appendMessage("assistant", "xrechnung_auditor", res.summary || res.reason, "Zero-Key Simulator");
  } else {
    state.activeXml = dom.xmlInput.value;
    const res = await runtime.executeActionWithGate(
      registry.getByName("audit_xrechnung_xml"),
      { xml: state.activeXml, profile: "xrechnung_3.0.2" },
      runtime.slyData
    );
    toolCalls.push({ agent: "xrechnung_auditor", tool: "website_audit_xrechnung_xml", status: res.status });
    renderWorkbenchOutput(`XRechnung 3.0.2 Audit: ${res.invoiceId}`, res);
    appendMessage(
      "assistant",
      "xrechnung_auditor",
      `Audit complete for ${res.invoiceId} (${res.syntax}): ${res.verdict} (${res.passedRules}/${res.totalRules} KoSIT EN 16931 rules passed, score ${res.complianceScore}/100). Payable: ${res.payableAmount} ${res.currency}. SHA-256: ${res.invoiceHash.slice(0, 16)}...`,
      "Zero-Key Simulator"
    );
  }

  const receiptPayload = {
    network: "invoice_compliance",
    frontMan: "xrechnung_auditor",
    routerHost: "local-zero-key-simulator",
    model: "deterministic-kosit-engine",
    toolCalls,
    contactedOrigins: Array.from(runtime.contactedOrigins).sort(),
    timestampUtc: new Date().toISOString(),
  };
  const sha256 = await canonicalSha256(receiptPayload);
  runtime.receipts.unshift({ ...receiptPayload, sha256 });
  renderReceipts();
}

let busy = false;
async function handleSend() {
  const text = dom.chatInput.value.trim();
  if (!text || busy) return;
  busy = true;
  dom.chatInput.value = "";
  dom.chatSendBtn.disabled = true;
  state.activeXml = dom.xmlInput.value;
  appendMessage("user", "Visitor", text);

  try {
    if (runtime.byok.apiKey) {
      const result = await runtime.runTurn(text);
      const reply = result.text || "Completed agent turn.";
      appendMessage(
        "assistant",
        runtime.networkEntry?.front_man || "xrechnung_auditor",
        reply,
        `BYOK Live (${new URL(runtime.byok.baseUrl).host})`
      );
    } else {
      await runZeroKeySimulator(text);
    }
  } catch (err) {
    appendMessage("error", "Runtime", err instanceof Error ? err.message : String(err), "Fail-Closed");
    appendTelemetry("ERROR", err instanceof Error ? err.message : String(err));
  } finally {
    busy = false;
    dom.chatSendBtn.disabled = false;
  }
}

function updateModeBadge() {
  if (runtime.byok.apiKey) {
    const host = new URL(runtime.byok.baseUrl).host;
    dom.modeBadge.textContent = `BYOK Live: ${host} (${runtime.byok.model})`;
    dom.modeBadge.className = "badge badge-live";
    dom.byokStatus.textContent = `Active key routed strictly to ${host}. Zero key leakage to peers or traces.`;
  } else {
    dom.modeBadge.textContent = "Zero-Key Local Simulator (Paste BYOK key for live LLM)";
    dom.modeBadge.className = "badge badge-sim";
    dom.byokStatus.textContent = "No API key set. Paste a Mozilla Otari / OpenAI / OpenRouter key to run live LLM inference, or test directly with the Zero-Key Simulator.";
  }
}

function populateProviders() {
  const options = PROVIDERS.map((p) => {
    const opt = document.createElement("option");
    opt.value = p.id;
    opt.textContent = `${p.label} (${p.host})`;
    return opt;
  });
  clearAndAppend(dom.providerSelect, ...options);
  dom.providerSelect.value = "otari-us";
  dom.routerInput.value = PROVIDERS[0].baseUrl;
  dom.modelInput.value = PROVIDERS[0].defaultModel;
}

dom.providerSelect.addEventListener("change", () => {
  const prov = findProviderById(dom.providerSelect.value);
  dom.routerInput.value = prov.baseUrl;
  dom.modelInput.value = prov.defaultModel;
});

dom.keyInput.addEventListener("input", () => {
  const detected = detectProviderForKey(dom.keyInput.value);
  if (detected) {
    dom.providerSelect.value = detected.id;
    dom.routerInput.value = detected.baseUrl;
    dom.modelInput.value = detected.defaultModel;
  }
});

dom.byokForm.addEventListener("submit", (ev) => {
  ev.preventDefault();
  const cfg = runtime.setByokConfig({
    apiKey: dom.keyInput.value,
    providerId: dom.providerSelect.value,
    baseUrl: dom.routerInput.value,
    model: dom.modelInput.value,
  });
  dom.providerSelect.value = cfg.providerId;
  dom.routerInput.value = cfg.baseUrl;
  dom.modelInput.value = cfg.model;
  updateModeBadge();
});

dom.byokClearBtn.addEventListener("click", () => {
  dom.keyInput.value = "";
  runtime.clearByokKey();
  updateModeBadge();
});

dom.chatSendBtn.addEventListener("click", handleSend);
dom.chatInput.addEventListener("keydown", (ev) => {
  if (ev.key === "Enter" && !ev.shiftKey) {
    ev.preventDefault();
    void handleSend();
  }
});

for (const btn of dom.sampleBtns) {
  btn.addEventListener("click", () => {
    dom.chatInput.value = btn.getAttribute("data-sample-prompt") || "";
    void handleSend();
  });
}

dom.peerOverrideSaveBtn.addEventListener("click", () => {
  const val = dom.peerOverrideInput.value.trim();
  try {
    runtime.setLocalPeerOverride("consult_cra_peer", val);
    appendTelemetry("PEER-MAP", val ? `Browser-local override set to ${val}` : "Restored published links.json URL");
  } catch (err) {
    appendTelemetry("ERROR", err instanceof Error ? err.message : String(err));
  }
});

dom.wbAuditBtn.addEventListener("click", async () => {
  state.activeXml = dom.xmlInput.value;
  const res = await runtime.executeActionWithGate(registry.getByName("audit_xrechnung_xml"), { xml: state.activeXml }, runtime.slyData);
  renderWorkbenchOutput(`XRechnung 3.0.2 Audit (${res.verdict})`, res);
});

dom.wbLeitwegBtn.addEventListener("click", async () => {
  const res = await runtime.executeActionWithGate(
    registry.getByName("check_leitweg_id"),
    { leitwegId: dom.leitwegInput.value.trim() },
    runtime.slyData
  );
  renderWorkbenchOutput(`Leitweg-ID Check (${res.valid ? "VALID" : "INVALID"})`, res);
});

dom.wbCreditBtn.addEventListener("click", async () => {
  const res = await runtime.executeActionWithGate(
    registry.getByName("issue_credit_note_draft"),
    {
      invoiceId: state.lastAudit?.invoiceId || "INV-2027-0412",
      buyerLeitwegId: dom.leitwegInput.value.trim() || "04011000-1234512345-06",
      creditAmountEur: 240.0,
      reasonCode: "VAT_RECALCULATION",
      issueDate: "2027-01-08",
      notes: "Initiated from interactive workbench.",
    },
    runtime.slyData
  );
  renderWorkbenchOutput(res.status === "cancelled" ? "Credit Note Cancelled (P4 Gate)" : "Credit Note Draft Sealed", res);
});

dom.wbPeerBtn.addEventListener("click", async () => {
  const frontAgent = runtime.network?.tools?.[0] || { allow: { to_downstream: { sly_data: ["invoice_hash", "leitweg_prefix", "compliance_profile"] } } };
  const partner = runtime.resolvePartnerBinding("consult_cra_peer");
  const res = await runtime.executePartnerCall(
    { kind: "partner", ref: "consult_cra_peer", partner },
    "Check EU CRA SBOM readiness and ENISA 24h deadlines for invoice gateway v3.2.1.",
    frontAgent,
    runtime.slyData,
    { agentCalls: 1, remoteCalls: 0, depth: 0 }
  );
  renderWorkbenchOutput(res.status === "cancelled" ? "Peer Consultation Declined (P5 Gate)" : "CRAGuard Peer Consultation", res);
});

dom.exportReceiptsBtn.addEventListener("click", () => {
  const blob = new Blob([JSON.stringify(runtime.receipts, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "euflow-xrechnung-receipts.json";
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});

async function boot() {
  populateProviders();
  dom.xmlInput.value = SAMPLE_XRECHNUNG_XML;
  dom.leitwegInput.value = "04011000-1234512345-06";
  runtime.setPrivateContext(INITIAL_SLY_DATA);
  updateModeBadge();
  try {
    await runtime.init();
    renderSlyDataInspector();
    renderReceipts();
    appendMessage(
      "assistant",
      "xrechnung_auditor",
      "Ready. I audit German EN 16931 / XRechnung 3.0.2 XML invoices, verify KoSIT Leitweg-IDs, issue visitor-confirmed TypeCode 381 credit notes, and consult the federated CRAGuard ENISA peer after consent. Paste an Otari/BYOK API key above or run the Zero-Key Simulator now.",
      "MVP Profile 0.3"
    );
  } catch (err) {
    appendMessage("error", "Boot Error", err instanceof Error ? err.message : String(err));
  }
}

void boot();

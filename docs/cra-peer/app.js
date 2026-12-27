// UI Controller for Site 2: CRAGuard ENISA 24h Peer Node.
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
  SAMPLE_CYCLONEDX_SBOM,
  createCraSiteState,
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

const state = createCraSiteState();
const registry = new ActionRegistry();
registerActions(registry, state);

const INITIAL_SLY_DATA = {
  sbom_sha256: "pending-sbom-scan",
  cra_product_class: "important-class-i",
  cve_id: "CVE-2026-41902",
  exploit_poc_payload: "REDACTED_LOCAL_EXPLOIT_BUFFER",
  internal_reporter_email: "psirt-private@nordwerk-demo.invalid",
  zero_day_repo_token: "local-psirt-vault-token-never-leaves-tab",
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
  sbomInput: document.getElementById("sbom-input"),
  cveInput: document.getElementById("cve-input"),
  awarenessInput: document.getElementById("awareness-input"),
  memberStateSelect: document.getElementById("member-state-select"),
  peerOverrideInput: document.getElementById("peer-override-url"),
  peerOverrideSaveBtn: document.getElementById("peer-override-save"),
  wbSbomBtn: document.getElementById("wb-score-sbom"),
  wbDeadlinesBtn: document.getElementById("wb-enisa-deadlines"),
  wbLockBtn: document.getElementById("wb-lock-dossier"),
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
    "sbom_sha256",
    "cra_product_class",
    "cve_id",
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
    clearAndAppend(dom.receiptList, el("li", "muted", "No sealed receipts yet. Run an SBOM scan or agent turn."));
    return;
  }
  const items = runtime.receipts.slice(0, 8).map((r) => {
    const li = el("li", "receipt-item");
    const top = el("div", "receipt-top");
    top.append(el("strong", "", r.network || "cra_triage"), el("span", "receipt-ts", r.timestampUtc));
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
    dom.confirmSubtitle.textContent = description || "Review the exact destination and arguments before locking.";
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

async function runZeroKeySimulator(userText) {
  const lower = userText.toLowerCase();
  const toolCalls = [];

  if (lower.includes("peer") || lower.includes("invoice") || lower.includes("xrechnung") || lower.includes("leitweg")) {
    const frontAgent = runtime.network.tools[0];
    const partner = runtime.resolvePartnerBinding("consult_invoice_peer");
    const peerResult = await runtime.executePartnerCall(
      { kind: "partner", ref: "consult_invoice_peer", partner },
      userText.slice(0, 140),
      frontAgent,
      runtime.slyData,
      { agentCalls: 1, remoteCalls: 0, depth: 0 }
    );
    toolCalls.push({ agent: "enisa_triage_lead", tool: "consult_invoice_peer", status: peerResult.status });
    const replyText =
      peerResult.status === "cancelled"
        ? peerResult.text
        : peerResult.ok
          ? `EUFlow peer (${peerResult.peerOrigin}) verified network "${peerResult.peerNetwork}". Forwarded sly_data: [${peerResult.forwardedSlyKeys.join(", ")}]; blocked private fields: [${peerResult.blockedSlyKeys.join(", ")}].`
          : `${peerResult.text} (Tip: if running locally, set Local Peer Override to http://127.0.0.1:8091/invoice_compliance.)`;
    appendMessage("assistant", "enisa_triage_lead", replyText, "Zero-Key Simulator");
  } else if (lower.includes("lock") || lower.includes("dossier") || lower.includes("seal")) {
    const action = registry.getByName("lock_advisory_dossier");
    const res = await runtime.executeActionWithGate(
      action,
      {
        advisoryId: "ENISA-CRA-2027-001",
        cveId: dom.cveInput.value.trim() || "CVE-2026-41902",
        productName: "nordwerk-xrechnung-gateway",
        enisaStage: "STAGE_1_EARLY_WARNING_24H",
        sbomSha256: state.lastSbomScore?.sbomSha256 || "pending-sbom-scan",
        mitigationSummary: "Disable untrusted external XML entities and deploy gateway hotfix 3.2.2.",
      },
      runtime.slyData
    );
    toolCalls.push({ agent: "advisory_seal_specialist", tool: "website_lock_advisory_dossier", status: res.status });
    if (res.status === "cancelled") {
      appendMessage("assistant", "advisory_seal_specialist", res.reason, "Zero-Key Simulator | P4 Declined");
    } else {
      renderWorkbenchOutput("Immutable ENISA Advisory Dossier Locked", res);
      appendMessage(
        "assistant",
        "advisory_seal_specialist",
        `Locked advisory dossier ${res.advisoryId} (${res.enisaStage}) for ${res.cveId}. Advisory SHA-256 Seal: ${res.advisoryDigest}`,
        "Zero-Key Simulator | P4 Confirmed"
      );
    }
  } else if (lower.includes("deadline") || lower.includes("24h") || lower.includes("72h") || lower.includes("enisa")) {
    const res = await runtime.executeActionWithGate(
      registry.getByName("compute_enisa_deadlines"),
      {
        awarenessUtc: dom.awarenessInput.value.trim() || "2027-01-08T08:00:00Z",
        cveId: dom.cveInput.value.trim() || "CVE-2026-41902",
        severity: "HIGH",
        activelyExploited: true,
        memberState: dom.memberStateSelect.value || "DE",
      },
      runtime.slyData
    );
    toolCalls.push({ agent: "enisa_triage_lead", tool: "website_compute_enisa_deadlines", status: res.status });
    renderWorkbenchOutput(`ENISA Art. 14 Deadlines (${res.cveId})`, res);
    appendMessage("assistant", "enisa_triage_lead", res.statutorySummary, "Zero-Key Simulator");
  } else {
    state.activeSbom = dom.sbomInput.value;
    const res = await runtime.executeActionWithGate(
      registry.getByName("score_sbom_readiness"),
      { sbomJson: state.activeSbom, productClass: "important-class-i" },
      runtime.slyData
    );
    toolCalls.push({ agent: "enisa_triage_lead", tool: "website_score_sbom_readiness", status: res.status });
    renderWorkbenchOutput(`EU CRA SBOM Readiness (${res.verdict})`, res);
    appendMessage(
      "assistant",
      "enisa_triage_lead",
      `SBOM assessment (${res.format}): ${res.verdict} — ${res.passedControls}/${res.totalControls} CRA Annex I controls passed (score ${res.readinessScore}/100, ${res.componentCount} components). Conformity path: ${res.conformityAssessmentPath}.`,
      "Zero-Key Simulator"
    );
  }

  const receiptPayload = {
    network: "cra_triage",
    frontMan: "enisa_triage_lead",
    routerHost: "local-zero-key-simulator",
    model: "deterministic-cra-engine",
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
  state.activeSbom = dom.sbomInput.value;
  appendMessage("user", "Visitor", text);

  try {
    if (runtime.byok.apiKey) {
      const result = await runtime.runTurn(text);
      const reply = result.text || "Completed agent turn.";
      appendMessage(
        "assistant",
        runtime.networkEntry?.front_man || "enisa_triage_lead",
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
    runtime.setLocalPeerOverride("consult_invoice_peer", val);
    appendTelemetry("PEER-MAP", val ? `Browser-local override set to ${val}` : "Restored published links.json URL");
  } catch (err) {
    appendTelemetry("ERROR", err instanceof Error ? err.message : String(err));
  }
});

dom.wbSbomBtn.addEventListener("click", async () => {
  state.activeSbom = dom.sbomInput.value;
  const res = await runtime.executeActionWithGate(
    registry.getByName("score_sbom_readiness"),
    { sbomJson: state.activeSbom, productClass: "important-class-i" },
    runtime.slyData
  );
  renderWorkbenchOutput(`EU CRA SBOM Readiness (${res.verdict})`, res);
});

dom.wbDeadlinesBtn.addEventListener("click", async () => {
  const res = await runtime.executeActionWithGate(
    registry.getByName("compute_enisa_deadlines"),
    {
      awarenessUtc: dom.awarenessInput.value.trim() || "2027-01-08T08:00:00Z",
      cveId: dom.cveInput.value.trim() || "CVE-2026-41902",
      severity: "HIGH",
      activelyExploited: true,
      memberState: dom.memberStateSelect.value || "DE",
    },
    runtime.slyData
  );
  renderWorkbenchOutput(`ENISA Art. 14 Deadlines (${res.cveId})`, res);
});

dom.wbLockBtn.addEventListener("click", async () => {
  const res = await runtime.executeActionWithGate(
    registry.getByName("lock_advisory_dossier"),
    {
      advisoryId: "ENISA-CRA-2027-001",
      cveId: dom.cveInput.value.trim() || "CVE-2026-41902",
      productName: "nordwerk-xrechnung-gateway",
      enisaStage: "STAGE_1_EARLY_WARNING_24H",
      sbomSha256: state.lastSbomScore?.sbomSha256 || "pending-sbom-scan",
      mitigationSummary: "Disable untrusted XML entities and deploy gateway 3.2.2.",
    },
    runtime.slyData
  );
  renderWorkbenchOutput(res.status === "cancelled" ? "Dossier Lock Cancelled (P4 Gate)" : "ENISA Advisory Dossier Locked", res);
});

dom.wbPeerBtn.addEventListener("click", async () => {
  const frontAgent = runtime.network?.tools?.[0] || { allow: { to_downstream: { sly_data: ["sbom_sha256", "cra_product_class", "cve_id"] } } };
  const partner = runtime.resolvePartnerBinding("consult_invoice_peer");
  const res = await runtime.executePartnerCall(
    { kind: "partner", ref: "consult_invoice_peer", partner },
    "Verify German Leitweg-ID 04011000-1234512345-06 and XRechnung 3.0.2 compliance profile.",
    frontAgent,
    runtime.slyData,
    { agentCalls: 1, remoteCalls: 0, depth: 0 }
  );
  renderWorkbenchOutput(res.status === "cancelled" ? "Peer Consultation Declined (P5 Gate)" : "EUFlow Peer Consultation", res);
});

dom.exportReceiptsBtn.addEventListener("click", () => {
  const blob = new Blob([JSON.stringify(runtime.receipts, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "craguard-enisa-receipts.json";
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});

async function boot() {
  populateProviders();
  dom.sbomInput.value = SAMPLE_CYCLONEDX_SBOM;
  dom.cveInput.value = "CVE-2026-41902";
  dom.awarenessInput.value = "2027-01-08T08:00:00Z";
  runtime.setPrivateContext(INITIAL_SLY_DATA);
  updateModeBadge();
  try {
    await runtime.init();
    renderSlyDataInspector();
    renderReceipts();
    appendMessage(
      "assistant",
      "enisa_triage_lead",
      "Ready. I score CycloneDX/SPDX SBOMs against EU Cyber Resilience Act Annex I, calculate statutory ENISA Article 14 24h/72h/14d deadlines, seal visitor-confirmed advisory dossiers, and consult the EUFlow XRechnung peer after consent. Paste an Otari/BYOK API key above or test with the Zero-Key Simulator.",
      "MVP Profile 0.3"
    );
  } catch (err) {
    appendMessage("error", "Boot Error", err instanceof Error ? err.message : String(err));
  }
}

void boot();

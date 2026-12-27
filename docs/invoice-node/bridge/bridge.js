// Cross-origin read-only action bridge for Site 1 (EUFlow XRechnung 3.0.2).
// Exposes ONLY read-only capabilities to calling agentic peers via postMessage.
// Irreversible actions (issue_credit_note_draft) are NEVER exposed across origins.

import { auditXRechnungXml, validateLeitwegId } from "../site-actions.js";

const BRIDGE_ACTIONS = Object.freeze({
  audit_xrechnung_xml: {
    name: "audit_xrechnung_xml",
    effect: "read",
    availability: "bridge",
    callerOrigins: ["*"],
    async execute(args = {}) {
      return auditXRechnungXml(args.xml, args.profile || "xrechnung_3.0.2");
    },
  },
  check_leitweg_id: {
    name: "check_leitweg_id",
    effect: "read",
    availability: "bridge",
    callerOrigins: ["*"],
    async execute(args = {}) {
      return validateLeitwegId(args.leitwegId);
    },
  },
});

window.addEventListener("message", async (event) => {
  const msg = event.data;
  if (!msg || typeof msg !== "object" || msg.protocol !== "eucompliancemesh-bridge/v1") {
    return;
  }
  const replyTarget = event.source;
  const replyOrigin = event.origin && event.origin !== "null" ? event.origin : "*";
  if (!replyTarget || typeof replyTarget.postMessage !== "function") {
    return;
  }
  if (msg.type === "list") {
    replyTarget.postMessage(
      {
        protocol: "eucompliancemesh-bridge/v1",
        id: msg.id,
        ok: true,
        actions: Object.values(BRIDGE_ACTIONS).map(({ name, effect, availability }) => ({ name, effect, availability })),
      },
      replyOrigin
    );
    return;
  }
  if (msg.type === "invoke") {
    const action = BRIDGE_ACTIONS[msg.action];
    if (!action) {
      replyTarget.postMessage(
        {
          protocol: "eucompliancemesh-bridge/v1",
          id: msg.id,
          ok: false,
          error: `Action "${String(msg.action)}" is not exposed via the read-only bridge.`,
        },
        replyOrigin
      );
      return;
    }
    try {
      const result = await action.execute(msg.arguments || {});
      replyTarget.postMessage({ protocol: "eucompliancemesh-bridge/v1", id: msg.id, ok: true, result }, replyOrigin);
    } catch (err) {
      replyTarget.postMessage(
        { protocol: "eucompliancemesh-bridge/v1", id: msg.id, ok: false, error: err instanceof Error ? err.message : String(err) },
        replyOrigin
      );
    }
  }
});

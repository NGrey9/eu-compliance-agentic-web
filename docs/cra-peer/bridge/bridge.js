// Cross-origin read-only action bridge for Site 2 (CRAGuard ENISA 24h Peer).
// Exposes ONLY read-only capabilities to calling agentic peers via postMessage.
// Irreversible actions (lock_advisory_dossier) are NEVER exposed across origins.

import { computeEnisaDeadlines, scoreSbomReadiness } from "../site-actions.js";

const BRIDGE_ACTIONS = Object.freeze({
  score_sbom_readiness: {
    name: "score_sbom_readiness",
    effect: "read",
    availability: "bridge",
    callerOrigins: ["*"],
    async execute(args = {}) {
      return scoreSbomReadiness(args.sbomJson, args.productClass || "important-class-i");
    },
  },
  compute_enisa_deadlines: {
    name: "compute_enisa_deadlines",
    effect: "read",
    availability: "bridge",
    callerOrigins: ["*"],
    async execute(args = {}) {
      return computeEnisaDeadlines(args);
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

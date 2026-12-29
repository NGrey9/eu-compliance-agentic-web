// Cross-origin read-only action bridge for Site 2 (CRAGuard ENISA 24h Peer).
// Speaks the standard Open Agentic Web `nsdeploy-actions-v1` MessageChannel protocol
// (announcing `{ protocol: "nsdeploy-actions-v1", type: "ready" }` immediately on load)
// AND preserves backward-compatible `eucompliancemesh-bridge/v1` postMessage support.
// Exposes ONLY read-only public compliance checks; local-only actions are never imported here.

import { computeEnisaDeadlines, scoreSbomReadiness } from "../shared-reads.js";

export const BRIDGE_PROTOCOL = "nsdeploy-actions-v1";
export const LEGACY_BRIDGE_PROTOCOL = "eucompliancemesh-bridge/v1";

const EVERY_SITE = ["*"];

export const BRIDGE_ACTIONS = Object.freeze({
  score_sbom_readiness: {
    name: "score_sbom_readiness",
    description:
      "Scores a CycloneDX 1.5/1.6 or SPDX 2.3 JSON SBOM against 8 deterministic EU Cyber Resilience Act Annex I readiness controls and returns a SHA-256 digest. Read-only.",
    effect: "read",
    availability: "bridge",
    callerOrigins: EVERY_SITE,
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        sbomJson: {
          type: "string",
          description: "Optional CycloneDX or SPDX JSON string. Defaults to the sample SBOM.",
        },
        productClass: {
          type: "string",
          enum: ["default", "important-class-i", "important-class-ii", "critical"],
          description: "EU CRA Annex III / IV product classification tier.",
        },
      },
    },
    slyData: { reads: [], writes: [] },
    async execute(args = {}) {
      return scoreSbomReadiness(args.sbomJson, args.productClass || "important-class-i");
    },
  },
  compute_enisa_deadlines: {
    name: "compute_enisa_deadlines",
    description:
      "Computes exact UTC statutory deadlines for EU CRA Article 14(2) 24-hour early warnings, 72-hour notifications, and 14-day final reports, plus Member State CSIRT routing. Read-only.",
    effect: "read",
    availability: "bridge",
    callerOrigins: EVERY_SITE,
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
    slyData: { reads: [], writes: [] },
    async execute(args = {}) {
      return computeEnisaDeadlines(args);
    },
  },
});

export function registerActions(actions) {
  for (const definition of Object.values(BRIDGE_ACTIONS)) {
    actions.register(definition);
  }
}

function allowedForOrigin(callerOrigin) {
  return Object.values(BRIDGE_ACTIONS).filter(
    (entry) =>
      entry.effect === "read" &&
      entry.availability === "bridge" &&
      (entry.callerOrigins.includes(callerOrigin) || entry.callerOrigins.includes("*"))
  );
}

function serializeCatalogEntry(entry) {
  return {
    name: entry.name,
    description: entry.description,
    inputSchema: entry.inputSchema,
    effect: entry.effect,
    availability: entry.availability,
    slyData: entry.slyData,
  };
}

function clonePlain(value) {
  return value === undefined ? undefined : JSON.parse(JSON.stringify(value));
}

export function serveDualActionBridge() {
  if (typeof window === "undefined") {
    return () => {};
  }

  const peer = window.opener || (window.parent !== window ? window.parent : null);
  let connected = false;
  let intervalId = null;

  const announceReady = () => {
    if (!connected && peer && typeof peer.postMessage === "function") {
      peer.postMessage({ protocol: BRIDGE_PROTOCOL, type: "ready" }, "*");
    }
  };

  if (peer) {
    intervalId = window.setInterval(announceReady, 250);
    announceReady();
    window.addEventListener("pagehide", () => {
      if (intervalId !== null) window.clearInterval(intervalId);
    }, { once: true });
  }

  const handleMessage = async (event) => {
    const msg = event.data;
    if (!msg || typeof msg !== "object") {
      return;
    }

    // 1. Standard Open Agentic Web `nsdeploy-actions-v1` handshake over MessageChannel
    if (msg.protocol === BRIDGE_PROTOCOL && msg.type === "connect") {
      if (connected || event.source !== peer || !event.origin || event.origin === "null" || !event.ports || event.ports.length !== 1) {
        return;
      }
      connected = true;
      if (intervalId !== null) {
        window.clearInterval(intervalId);
        intervalId = null;
      }
      const caller = event.origin;
      const allowed = allowedForOrigin(caller);
      const port = event.ports[0];
      const seen = new Set();
      let busy = false;

      port.onmessage = async ({ data }) => {
        const id = data?.id;
        if (!Number.isSafeInteger(id)) {
          return;
        }
        try {
          const request = clonePlain(data);
          if (request.type === "catalog") {
            port.postMessage({ id, ok: true, value: allowed.map(serializeCatalogEntry) });
            return;
          }
          if (request.type !== "execute" || busy) {
            throw new Error("Invalid or concurrent action request.");
          }
          const entry = allowed.find((e) => e.name === request.name);
          if (!entry) {
            throw new Error("Action is not exposed to this caller.");
          }
          if (typeof request.requestId !== "string" || !request.requestId || request.requestId.length > 200 || seen.has(request.requestId)) {
            throw new Error("Invalid or repeated request ID.");
          }
          busy = true;
          try {
            seen.add(request.requestId);
            const value = clonePlain(await entry.execute(request.args || {}, { requestId: request.requestId, callerOrigin: caller, slyData: {} }));
            port.postMessage({ id, ok: true, value });
          } finally {
            busy = false;
          }
        } catch (err) {
          port.postMessage({ id, ok: false, error: String(err instanceof Error ? err.message : err) });
        }
      };
      port.start();
      return;
    }

    // 2. Backward-compatible `eucompliancemesh-bridge/v1` direct postMessage transport
    if (msg.protocol !== LEGACY_BRIDGE_PROTOCOL) {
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
          protocol: LEGACY_BRIDGE_PROTOCOL,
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
            protocol: LEGACY_BRIDGE_PROTOCOL,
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
        replyTarget.postMessage({ protocol: LEGACY_BRIDGE_PROTOCOL, id: msg.id, ok: true, result }, replyOrigin);
      } catch (err) {
        replyTarget.postMessage(
          { protocol: LEGACY_BRIDGE_PROTOCOL, id: msg.id, ok: false, error: err instanceof Error ? err.message : String(err) },
          replyOrigin
        );
      }
    }
  };

  window.addEventListener("message", handleMessage);
  return () => {
    if (intervalId !== null) window.clearInterval(intervalId);
    window.removeEventListener("message", handleMessage);
  };
}

if (typeof window !== "undefined") {
  serveDualActionBridge();
}

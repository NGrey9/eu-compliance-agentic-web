// Cross-origin read-only action bridge for Site 1 (EUFlow XRechnung 3.0.2).
// Speaks the standard Open Agentic Web `nsdeploy-actions-v1` MessageChannel protocol
// (announcing `{ protocol: "nsdeploy-actions-v1", type: "ready" }` immediately on load)
// AND preserves backward-compatible `eucompliancemesh-bridge/v1` postMessage support.
// Exposes ONLY read-only public compliance checks; local-only actions are never imported here.

import { auditXRechnungXml, validateLeitwegId } from "../shared-reads.js";

export const BRIDGE_PROTOCOL = "nsdeploy-actions-v1";
export const LEGACY_BRIDGE_PROTOCOL = "eucompliancemesh-bridge/v1";

const EVERY_SITE = ["*"];

export const BRIDGE_ACTIONS = Object.freeze({
  audit_xrechnung_xml: {
    name: "audit_xrechnung_xml",
    description:
      "Audits a German EN 16931 / XRechnung 3.0.2 UBL 2.1 or CII XML e-invoice against 10 deterministic KoSIT rules (BR-01 through BR-CO-15) and returns a SHA-256 digest. Read-only.",
    effect: "read",
    availability: "bridge",
    callerOrigins: EVERY_SITE,
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        xml: {
          type: "string",
          description: "Optional raw XRechnung 3.0.2 XML payload. Defaults to the sample invoice.",
        },
        profile: {
          type: "string",
          enum: ["xrechnung_3.0.2", "en16931_peppol_bis_3"],
          description: "Target European e-invoicing profile.",
        },
      },
    },
    slyData: { reads: [], writes: [] },
    async execute(args = {}) {
      return auditXRechnungXml(args.xml, args.profile || "xrechnung_3.0.2");
    },
  },
  check_leitweg_id: {
    name: "check_leitweg_id",
    description:
      "Validates a German public-sector Leitweg-ID against KoSIT syntax, decodes its Bundesland authority prefix, and verifies its ISO 7064 Mod 97-10 check digits. Read-only.",
    effect: "read",
    availability: "bridge",
    callerOrigins: EVERY_SITE,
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
    slyData: { reads: [], writes: [] },
    async execute(args = {}) {
      return { status: "succeeded", ...validateLeitwegId(args.leitwegId) };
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

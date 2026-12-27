// EUComplianceMesh Open Agentic Web MVP Profile 0.3 Browser Runtime.
// Pure ES module, zero external CDN dependencies, zero innerHTML, strict BYOK key isolation,
// deny-by-default sly_data filtering, mandatory confirmation dialogs (P4) & peer consent cards (P5).

export const PROVIDERS = Object.freeze([
  {
    id: "otari-us",
    label: "Mozilla Otari (US)",
    host: "api.otari.ai",
    baseUrl: "https://api.otari.ai/api/v1",
    defaultModel: "alibaba/qwen3.8-flash",
    keyPrefixes: ["otk_"],
  },
  {
    id: "otari-eu",
    label: "Mozilla Otari (EU)",
    host: "eu.api.otari.ai",
    baseUrl: "https://eu.api.otari.ai/api/v1",
    defaultModel: "alibaba/qwen3.8-flash",
    keyPrefixes: ["otk_v1_eu_"],
  },
  {
    id: "openai",
    label: "OpenAI",
    host: "api.openai.com",
    baseUrl: "https://api.openai.com/v1",
    defaultModel: "gpt-4.1-mini",
    keyPrefixes: ["sk-proj-", "sk-svcacct-", "sk-"],
  },
  {
    id: "openrouter",
    label: "OpenRouter",
    host: "openrouter.ai",
    baseUrl: "https://openrouter.ai/api/v1",
    defaultModel: "openai/gpt-4.1-mini",
    keyPrefixes: ["sk-or-"],
  },
  {
    id: "gemini",
    label: "Google Gemini (OpenAI-compat)",
    host: "generativelanguage.googleapis.com",
    baseUrl: "https://generativelanguage.googleapis.com/v1beta/openai",
    defaultModel: "gemini-2.5-flash",
    keyPrefixes: ["AIza"],
  },
  {
    id: "anthropic",
    label: "Anthropic (OpenAI-compat)",
    host: "api.anthropic.com",
    baseUrl: "https://api.anthropic.com/v1",
    defaultModel: "claude-haiku-4-5",
    keyPrefixes: ["sk-ant-"],
    extraHeaders: { "anthropic-dangerous-direct-browser-access": "true" },
  },
  {
    id: "groq",
    label: "Groq",
    host: "api.groq.com",
    baseUrl: "https://api.groq.com/openai/v1",
    defaultModel: "llama-3.3-70b-versatile",
    keyPrefixes: ["gsk_"],
  },
  {
    id: "mistral",
    label: "Mistral",
    host: "api.mistral.ai",
    baseUrl: "https://api.mistral.ai/v1",
    defaultModel: "mistral-small-latest",
    keyPrefixes: [],
  },
  {
    id: "deepseek",
    label: "DeepSeek",
    host: "api.deepseek.com",
    baseUrl: "https://api.deepseek.com/v1",
    defaultModel: "deepseek-chat",
    keyPrefixes: [],
  },
  {
    id: "xai",
    label: "xAI",
    host: "api.x.ai",
    baseUrl: "https://api.x.ai/v1",
    defaultModel: "grok-3-mini",
    keyPrefixes: ["xai-"],
  },
  {
    id: "together",
    label: "Together AI",
    host: "api.together.xyz",
    baseUrl: "https://api.together.xyz/v1",
    defaultModel: "meta-llama/Meta-Llama-3.1-70B-Instruct-Turbo",
    keyPrefixes: [],
  },
  {
    id: "fireworks",
    label: "Fireworks AI",
    host: "api.fireworks.ai",
    baseUrl: "https://api.fireworks.ai/inference/v1",
    defaultModel: "accounts/fireworks/models/llama-v3p3-70b-instruct",
    keyPrefixes: [],
  },
  {
    id: "huggingface",
    label: "Hugging Face Router",
    host: "router.huggingface.co",
    baseUrl: "https://router.huggingface.co/v1",
    defaultModel: "Qwen/Qwen2.5-72B-Instruct",
    keyPrefixes: ["hf_"],
  },
]);

export function detectProviderForKey(apiKey) {
  const key = String(apiKey || "");
  // Match longest/most specific prefixes first (otk_v1_eu_ before otk_, sk-ant- and sk-or- before sk-).
  if (key.startsWith("otk_v1_eu_")) return PROVIDERS.find((p) => p.id === "otari-eu");
  if (key.startsWith("otk_")) return PROVIDERS.find((p) => p.id === "otari-us");
  if (key.startsWith("sk-or-")) return PROVIDERS.find((p) => p.id === "openrouter");
  if (key.startsWith("sk-ant-")) return PROVIDERS.find((p) => p.id === "anthropic");
  if (key.startsWith("sk-")) return PROVIDERS.find((p) => p.id === "openai");
  if (key.startsWith("AIza")) return PROVIDERS.find((p) => p.id === "gemini");
  if (key.startsWith("gsk_")) return PROVIDERS.find((p) => p.id === "groq");
  if (key.startsWith("xai-")) return PROVIDERS.find((p) => p.id === "xai");
  if (key.startsWith("hf_")) return PROVIDERS.find((p) => p.id === "huggingface");
  return null;
}

export function findProviderById(id) {
  return PROVIDERS.find((p) => p.id === id) || PROVIDERS[0];
}

export function safeToolName(name) {
  return String(name || "").replace(/[^A-Za-z0-9_]/g, "_").replace(/^_+/, "").slice(0, 60) || "tool";
}

/**
 * Deny-by-default private context (sly_data) filter implementing MVP 0.3 §2.1 & §5.
 * Wildcards ("*") and boolean true are explicitly rejected to enforce named-field allowlists.
 */
export function filterSlyData(slyData, allowRule) {
  const source = slyData && typeof slyData === "object" ? slyData : {};
  const passed = {};
  const blocked = [];

  let allowedMap = new Map();
  if (Array.isArray(allowRule)) {
    for (const item of allowRule) {
      if (typeof item === "string" && item.trim() && item !== "*") {
        allowedMap.set(item, item);
      }
    }
  } else if (allowRule && typeof allowRule === "object") {
    for (const [key, val] of Object.entries(allowRule)) {
      if (key === "*") continue;
      if (val === true) allowedMap.set(key, key);
      else if (typeof val === "string" && val.trim()) allowedMap.set(key, val.trim());
    }
  }

  for (const [key, val] of Object.entries(source)) {
    if (val === null || val === undefined) continue;
    if (allowedMap.has(key)) {
      passed[allowedMap.get(key)] = val;
    } else {
      blocked.push(key);
    }
  }
  return { passed, blocked };
}

export function validatePublishedNetwork(network, frontMan) {
  const errors = [];
  if (!network || typeof network !== "object" || !Array.isArray(network.tools) || !network.tools.length) {
    errors.push("Network must declare a non-empty tools list.");
    return errors;
  }
  const seen = new Set();
  const agents = [];
  for (const entry of network.tools) {
    if (!entry || typeof entry !== "object" || typeof entry.name !== "string" || !entry.name.trim()) {
      errors.push("Every entry in tools must be an object with a non-empty name.");
      continue;
    }
    if (seen.has(entry.name)) {
      errors.push(`Duplicate agent/tool name "${entry.name}".`);
    }
    seen.add(entry.name);
    if (!entry.class && !entry.toolbox) {
      agents.push(entry);
    }
    if (entry.allow && typeof entry.allow === "object") {
      for (const dir of ["to_downstream", "to_upstream", "from_downstream"]) {
        const rule = entry.allow[dir]?.sly_data;
        if (rule === true) {
          errors.push(`${entry.name}.allow.${dir}.sly_data must not be true.`);
        } else if (Array.isArray(rule) && rule.includes("*")) {
          errors.push(`${entry.name}.allow.${dir}.sly_data must not use wildcard "*".`);
        }
      }
    }
  }
  if (!agents.some((a) => a.name === frontMan)) {
    errors.push(`front_man "${frontMan}" is not an agent in the network.`);
  }
  const serialized = JSON.stringify(network);
  if (/\$\{\??[^}]+\}/.test(serialized)) {
    errors.push("Network contains unresolved ${...} substitution.");
  }
  return errors;
}

export function checkPeerPolicy(peerUrl, manifest, localOverrides = new Set()) {
  let parsed;
  try {
    parsed = new URL(peerUrl);
  } catch {
    return { allowed: false, reason: `Invalid peer URL "${peerUrl}".` };
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return { allowed: false, reason: `Unsupported peer protocol "${parsed.protocol}".` };
  }
  const origin = parsed.origin;
  const policy = manifest?.peer_policy || {};
  const deny = Array.isArray(policy.deny_origins) ? policy.deny_origins : [];
  if (deny.includes(origin)) {
    return { allowed: false, reason: `Origin ${origin} is explicitly denied by peer_policy.deny_origins.` };
  }
  if (localOverrides.has(origin)) {
    return { allowed: true, origin, reason: "Visitor-approved browser-local peer override." };
  }
  if (policy.mode === "open") {
    return { allowed: true, origin, reason: "Permitted under open peer_policy (consent required)." };
  }
  const allowedPeers = Array.isArray(manifest?.allowed_peers) ? manifest.allowed_peers : [];
  if (allowedPeers.includes(origin)) {
    return { allowed: true, origin, reason: "Origin listed in manifest.allowed_peers." };
  }
  return {
    allowed: false,
    origin,
    reason: `Origin ${origin} is not listed in manifest.allowed_peers under closed peer_policy.`,
  };
}

export class ActionRegistry {
  constructor() {
    this.actions = new Map();
    this.peerHelpers = new Map();
  }

  register(def) {
    if (!def || typeof def.name !== "string" || !def.name.trim()) {
      throw new Error("Action definition requires a non-empty name.");
    }
    this.actions.set(def.name, {
      name: def.name,
      toolName: `website_${def.name}`,
      description: String(def.description || ""),
      effect: def.effect || "read",
      inputSchema: def.inputSchema || { type: "object", properties: {} },
      execute: def.execute,
    });
  }

  registerPeerHelper(def) {
    if (def?.name) {
      this.peerHelpers.set(def.name, def);
    }
  }

  getByName(name) {
    return this.actions.get(name) || null;
  }

  getByToolName(toolName) {
    if (this.actions.has(toolName)) return this.actions.get(toolName);
    if (typeof toolName === "string" && toolName.startsWith("website_")) {
      return this.actions.get(toolName.slice("website_".length)) || null;
    }
    return null;
  }

  list() {
    return Array.from(this.actions.values());
  }
}

export async function canonicalSha256(value) {
  const sortKeys = (item) => {
    if (Array.isArray(item)) return item.map(sortKeys);
    if (item && typeof item === "object") {
      const out = {};
      for (const k of Object.keys(item).sort()) out[k] = sortKeys(item[k]);
      return out;
    }
    return item;
  };
  const payload = JSON.stringify(sortKeys(value));
  const bytes = new TextEncoder().encode(payload);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Browser-native Open Agentic Web MVP 0.3 Engine.
 * Executes declarative Neuro SAN JSON networks locally in the browser against
 * the visitor's selected LLM router (BYOK) with zero key leakage to peers.
 */
export class AgenticMeshRuntime {
  constructor(options = {}) {
    this.baseUrl = options.baseUrl || new URL("./", globalThis.location?.href || "https://example.invalid/").href.replace(/\/$/, "");
    this.registry = options.registry || new ActionRegistry();
    this.fetchImpl = options.fetch || globalThis.fetch.bind(globalThis);
    this.onConfirmIrreversible = options.onConfirmIrreversible || (async () => false);
    this.onConsentPeer = options.onConsentPeer || (async () => false);
    this.onEvent = options.onEvent || (() => {});

    this.manifest = null;
    this.links = {};
    this.network = null;
    this.networkEntry = null;
    this.agentMap = new Map();
    this.localLinkOverrides = new Map();
    this.localOverrideOrigins = new Set();

    // BYOK Inference State (in-memory only by default; never persisted to cookies or URLs)
    this.byok = {
      apiKey: "",
      providerId: "otari-us",
      baseUrl: "https://api.otari.ai/api/v1",
      model: "alibaba/qwen3.8-flash",
      extraHeaders: {},
    };

    // Private context (sly_data) held inside the caller tab; deny-by-default across boundaries.
    this.slyData = {};
    this.receipts = [];
    this.contactedOrigins = new Set();
    this.conversationHistory = [];
  }

  async init() {
    const manifestUrl = `${this.baseUrl}/agent-manifest.json`;
    const mRes = await this.fetchImpl(manifestUrl, { headers: { Accept: "application/json" } });
    if (!mRes.ok) {
      throw new Error(`Failed to load agent-manifest.json (${mRes.status}).`);
    }
    this.manifest = await mRes.json();
    const entry = Array.isArray(this.manifest.networks) ? this.manifest.networks[0] : null;
    if (!entry) {
      throw new Error("Manifest defines no agent networks.");
    }
    this.networkEntry = entry;

    // Load published links.json (optional per §3.3)
    try {
      const lRes = await this.fetchImpl(`${this.baseUrl}/links.json`, { headers: { Accept: "application/json" } });
      if (lRes.ok) {
        const linksJson = await lRes.json();
        this.links = linksJson?.networks?.[entry.name] || {};
      }
    } catch {
      this.links = {};
    }

    const netUrl = new URL(entry.hocon, `${this.baseUrl}/`).href;
    const nRes = await this.fetchImpl(netUrl, { headers: { Accept: "application/json" } });
    if (!nRes.ok) {
      throw new Error(`Failed to load network definition ${entry.hocon} (${nRes.status}).`);
    }
    this.network = await nRes.json();
    const validationErrors = validatePublishedNetwork(this.network, entry.front_man);
    if (validationErrors.length) {
      throw new Error(`Invalid published network: ${validationErrors.join(" ")}`);
    }
    this.agentMap.clear();
    for (const item of this.network.tools) {
      this.agentMap.set(item.name, item);
    }

    if (this.manifest.llm_router?.base_url) {
      this.byok.baseUrl = this.manifest.llm_router.base_url;
    }
    if (this.network.llm_config?.model_name) {
      this.byok.model = this.network.llm_config.model_name;
    }
    this.emit("ready", {
      network: entry.name,
      frontMan: entry.front_man,
      agents: this.network.tools.filter((t) => !t.class && !t.toolbox).map((t) => t.name),
      actions: this.registry.list().map((a) => ({ name: a.name, effect: a.effect })),
    });
    return this;
  }

  emit(type, detail) {
    try {
      this.onEvent({ type, timestamp: new Date().toISOString(), detail });
    } catch {
      // Telemetry listeners must never disrupt agent execution.
    }
  }

  setByokConfig({ apiKey, providerId, baseUrl, model } = {}) {
    const rawKey = typeof apiKey === "string" ? apiKey : this.byok.apiKey;
    const detected = rawKey ? detectProviderForKey(rawKey) : null;
    const selected = detected || (providerId ? findProviderById(providerId) : findProviderById(this.byok.providerId));

    const cleanBase =
      typeof baseUrl === "string" && baseUrl.trim() && (!detected || baseUrl.trim() === selected.baseUrl)
        ? baseUrl.trim().replace(/\/+$/, "")
        : selected.baseUrl;
    const cleanModel =
      typeof model === "string" && model.trim() && (!detected || model.trim() === selected.defaultModel)
        ? model.trim()
        : selected.defaultModel;

    this.byok = {
      apiKey: rawKey,
      providerId: selected.id,
      baseUrl: cleanBase,
      model: cleanModel,
      extraHeaders: selected.extraHeaders ? { ...selected.extraHeaders } : {},
    };
    this.emit("byok_updated", {
      providerId: this.byok.providerId,
      routerHost: new URL(this.byok.baseUrl).host,
      model: this.byok.model,
      hasKey: Boolean(this.byok.apiKey),
    });
    return {
      providerId: this.byok.providerId,
      baseUrl: this.byok.baseUrl,
      model: this.byok.model,
      hasKey: Boolean(this.byok.apiKey),
    };
  }

  clearByokKey() {
    this.byok.apiKey = "";
    this.emit("byok_cleared", { hasKey: false });
  }

  setLocalPeerOverride(slotName, url) {
    if (!url || !url.trim()) {
      this.localLinkOverrides.delete(slotName);
      this.localOverrideOrigins.clear();
      for (const u of this.localLinkOverrides.values()) {
        try {
          this.localOverrideOrigins.add(new URL(u).origin);
        } catch {
          // ignore
        }
      }
      return;
    }
    const parsed = new URL(url.trim());
    this.localLinkOverrides.set(slotName, parsed.href);
    this.localOverrideOrigins.add(parsed.origin);
    this.emit("peer_override_set", { slotName, targetUrl: parsed.href });
  }

  setPrivateContext(fields) {
    this.slyData = { ...this.slyData, ...(fields || {}) };
    this.emit("sly_data_updated", { keys: Object.keys(this.slyData) });
  }

  isIrreversibleAction(actionName) {
    const action = this.registry.getByToolName(actionName);
    if (action?.effect === "irreversible") return true;
    const manifestIrrev = this.manifest?.actions?.effects?.irreversible;
    if (Array.isArray(manifestIrrev)) {
      const bare = String(actionName || "").replace(/^website_/, "");
      if (manifestIrrev.includes(bare) || manifestIrrev.includes(actionName)) return true;
    }
    return false;
  }

  resolvePartnerBinding(ref, network = this.network, links = this.links) {
    if (this.localLinkOverrides.has(ref)) {
      const url = this.localLinkOverrides.get(ref);
      return {
        slot: ref,
        url,
        label: network?.link_labels?.[ref] || network?.link_labels?.[url] || ref,
      };
    }
    if (Object.hasOwn(links || {}, ref) && typeof links[ref] === "string") {
      const url = links[ref];
      return {
        slot: ref,
        url,
        label: network?.link_labels?.[ref] || network?.link_labels?.[url] || ref,
      };
    }
    if (/^https?:\/\//i.test(ref)) {
      return {
        slot: safeToolName(new URL(ref).pathname.replace(/^\//, "")),
        url: ref,
        label: network?.link_labels?.[ref] || ref,
      };
    }
    return null;
  }

  buildOpenAiTools(agentSpec, network, links, allowLocalActions) {
    const tools = [];
    const dispatchMap = new Map();
    const list = Array.isArray(agentSpec.tools) ? agentSpec.tools : [];

    for (const ref of list) {
      if (typeof ref !== "string") continue;

      // 1. Registered site action (toolbox entry website_<name> or direct name)
      const entry = network.tools.find((t) => t.name === ref);
      const actionDef = allowLocalActions ? this.registry.getByToolName(entry?.toolbox || ref) : null;
      if (actionDef) {
        const fnName = actionDef.toolName;
        tools.push({
          type: "function",
          function: {
            name: fnName,
            description: actionDef.description,
            parameters: actionDef.inputSchema,
          },
        });
        dispatchMap.set(fnName, { kind: "action", action: actionDef });
        continue;
      }

      // 2. Internal sub-agent in the same network
      if (entry && !entry.class && !entry.toolbox) {
        const fnName = safeToolName(entry.name);
        tools.push({
          type: "function",
          function: {
            name: fnName,
            description: entry.function?.description || `Delegate to ${entry.name}`,
            parameters: entry.function?.parameters || {
              type: "object",
              properties: { request: { type: "string", description: "Delegated request text." } },
              required: ["request"],
            },
          },
        });
        dispatchMap.set(fnName, { kind: "agent", agent: entry });
        continue;
      }

      // 3. Federated partner link (in links.json, link_slots, or full URL)
      const partner = this.resolvePartnerBinding(ref, network, links);
      if (partner || network?.link_slots?.[ref]) {
        const label = partner?.label || network?.link_labels?.[ref] || ref;
        const slotDesc = network?.link_slots?.[ref]?.description || `Consult ${label}.`;
        const fnName = safeToolName(ref);
        // Starts with "Hand off to the " per MVP 0.3 reference convention so callers & checkers classify it as a partner tool.
        tools.push({
          type: "function",
          function: {
            name: fnName,
            description: `Hand off to the ${label} network. ${slotDesc}`,
            parameters: {
              type: "object",
              properties: {
                request: {
                  type: "string",
                  description: "Short compliance request (under 140 characters). Never include IBANs, tax IDs, emails, or API keys.",
                },
              },
              required: ["request"],
            },
          },
        });
        dispatchMap.set(fnName, { kind: "partner", ref, partner });
      }
    }

    return { tools, dispatchMap };
  }

  async callModel(messages, tools) {
    if (!this.byok.apiKey) {
      throw new Error(
        "No BYOK API key configured. Enter an Otari or OpenAI-compatible API key in AI Model Settings, or use the Local Zero-Key Simulator."
      );
    }
    const endpoint = `${this.byok.baseUrl.replace(/\/+$/, "")}/chat/completions`;
    const routerOrigin = new URL(endpoint).origin;
    this.contactedOrigins.add(routerOrigin);

    const headers = {
      "Content-Type": "application/json",
      Authorization: `Bearer ${this.byok.apiKey}`,
      ...this.byok.extraHeaders,
    };

    const payload = {
      model: this.byok.model,
      messages,
      max_tokens: 1024,
      stream: false,
    };
    if (tools.length) {
      payload.tools = tools;
      payload.tool_choice = "auto";
    }

    const res = await this.fetchImpl(endpoint, {
      method: "POST",
      headers,
      body: JSON.stringify(payload),
    });

    const raw = await res.text();
    let parsed = null;
    try {
      parsed = JSON.parse(raw);
    } catch {
      parsed = null;
    }

    if (!res.ok) {
      const detail = parsed?.error?.message || raw.slice(0, 220) || `HTTP ${res.status}`;
      throw new Error(`Model router ${new URL(endpoint).host} answered HTTP ${res.status}: ${detail}`);
    }
    if (!parsed || !Array.isArray(parsed.choices) || !parsed.choices.length) {
      throw new Error(`Model router ${new URL(endpoint).host} returned an unexpected empty response.`);
    }
    return parsed.choices[0].message;
  }

  async executeActionWithGate(actionDef, args, slyData) {
    const irreversible = this.isIrreversibleAction(actionDef.name);
    if (irreversible) {
      this.emit("confirm_requested", { action: actionDef.name, arguments: args });
      const approved = await this.onConfirmIrreversible({
        actionName: actionDef.name,
        toolName: actionDef.toolName,
        origin: globalThis.location?.origin || new URL(this.baseUrl).origin,
        description: actionDef.description,
        effect: "irreversible",
        arguments: args,
      });
      this.emit("confirm_decided", { action: actionDef.name, approved: Boolean(approved) });
      if (!approved) {
        return {
          ok: false,
          status: "cancelled",
          reason: `The user declined to execute irreversible action ${actionDef.name}. Nothing was changed.`,
        };
      }
    }

    const result = await actionDef.execute(args, { slyData });
    if (result?.slyDataUpdates && typeof result.slyDataUpdates === "object") {
      Object.assign(this.slyData, result.slyDataUpdates);
    }
    this.emit("action_executed", {
      action: actionDef.name,
      effect: irreversible ? "irreversible" : actionDef.effect,
      ok: result?.ok !== false,
    });
    return result;
  }

  async executePartnerCall(dispatch, requestText, parentAgent, parentSly, budget) {
    const targetUrl = dispatch.partner?.url;
    const label = dispatch.partner?.label || dispatch.ref;
    if (!targetUrl) {
      return {
        ok: false,
        status: "error",
        text: `Error from tool '${dispatch.ref}': No partner network URL bound.`,
      };
    }

    const policyCheck = checkPeerPolicy(targetUrl, this.manifest, this.localOverrideOrigins);
    if (!policyCheck.allowed) {
      this.emit("peer_blocked_policy", { slot: dispatch.ref, targetUrl, reason: policyCheck.reason });
      return {
        ok: false,
        status: "denied",
        text: `Error from tool '${dispatch.ref}': Blocked by peer_policy — ${policyCheck.reason}`,
      };
    }

    const parsedTarget = new URL(targetUrl);
    const segments = parsedTarget.pathname.split("/").filter(Boolean);
    const peerNetworkName = segments[segments.length - 1] || "";
    const peerBase = targetUrl.slice(0, targetUrl.lastIndexOf("/"));

    const { passed: forwardedSly, blocked: blockedSly } = filterSlyData(
      parentSly,
      parentAgent.allow?.to_downstream?.sly_data
    );

    const preview = String(requestText || "").slice(0, 140);
    this.emit("peer_consent_requested", {
      slot: dispatch.ref,
      peerLabel: label,
      peerOrigin: parsedTarget.origin,
      peerNetworkName,
      preview,
      forwardedSlyKeys: Object.keys(forwardedSly),
      blockedSlyKeys: blockedSly,
    });

    // Mandatory visitor consent BEFORE ANY network contact with peer origin (§3.2, P5 page.partner).
    const allowed = await this.onConsentPeer({
      slotName: dispatch.ref,
      peerLabel: label,
      peerOrigin: parsedTarget.origin,
      peerUrl: targetUrl,
      peerNetworkName,
      requestText: preview,
      allowedSlyFields: Object.keys(forwardedSly),
      blockedSlyFields: blockedSly,
    });

    this.emit("peer_consent_decided", { slot: dispatch.ref, peerOrigin: parsedTarget.origin, allowed: Boolean(allowed) });

    if (!allowed) {
      return {
        ok: false,
        status: "cancelled",
        text: `The user declined to contact ${parsedTarget.origin} (${label}). No network request was sent.`,
      };
    }

    if (budget.remoteCalls >= 4 || budget.depth >= 4) {
      return {
        ok: false,
        status: "skipped",
        text: `Skipped ${label}: execution budget limit reached.`,
      };
    }
    budget.remoteCalls += 1;

    // Fetch peer manifest and network with ZERO credentials and ZERO BYOK API key (§4, P6).
    this.contactedOrigins.add(parsedTarget.origin);
    const mRes = await this.fetchImpl(`${peerBase}/agent-manifest.json`, {
      method: "GET",
      credentials: "omit",
      headers: { Accept: "application/json" },
    });
    if (!mRes.ok) {
      return {
        ok: false,
        status: "error",
        text: `Error from tool '${dispatch.ref}': Failed to fetch peer manifest (${mRes.status}).`,
      };
    }
    const peerManifest = await mRes.json();
    const peerEntry = Array.isArray(peerManifest.networks)
      ? peerManifest.networks.find((n) => n.name === peerNetworkName)
      : null;
    if (!peerEntry) {
      return {
        ok: false,
        status: "error",
        text: `Error from tool '${dispatch.ref}': Peer manifest does not list exact network "${peerNetworkName}" (§3.2).`,
      };
    }

    const peerNetUrl = new URL(peerEntry.hocon, `${peerBase}/`).href;
    const nRes = await this.fetchImpl(peerNetUrl, {
      method: "GET",
      credentials: "omit",
      headers: { Accept: "application/json" },
    });
    if (!nRes.ok) {
      return {
        ok: false,
        status: "error",
        text: `Error from tool '${dispatch.ref}': Failed to fetch peer network definition (${nRes.status}).`,
      };
    }
    const peerNetwork = await nRes.json();
    const peerErrors = validatePublishedNetwork(peerNetwork, peerEntry.front_man);
    if (peerErrors.length) {
      return {
        ok: false,
        status: "error",
        text: `Error from tool '${dispatch.ref}': Peer network failed validation — ${peerErrors.join(" ")}`,
      };
    }

    // Run peer network locally in caller's browser on caller's active LLM router (never sends key to peer!).
    const peerResult = await this.runNetworkAgent({
      network: peerNetwork,
      links: {},
      agentName: peerEntry.front_man,
      userText: requestText,
      slyData: forwardedSly,
      allowLocalActions: false,
      budget: { ...budget, depth: budget.depth + 1 },
    });

    return {
      ok: true,
      status: "succeeded",
      peerOrigin: parsedTarget.origin,
      peerNetwork: peerNetworkName,
      peerFrontMan: peerEntry.front_man,
      forwardedSlyKeys: Object.keys(forwardedSly),
      blockedSlyKeys: blockedSly,
      text: peerResult.text,
    };
  }

  async runNetworkAgent({ network, links, agentName, userText, slyData, allowLocalActions, budget, history = [] }) {
    if (budget.agentCalls >= 24 || budget.depth > 4) {
      return { text: "Execution budget limit reached; stopping safely.", toolEvents: [] };
    }
    budget.agentCalls += 1;

    const agentSpec = network.tools.find((t) => t.name === agentName);
    if (!agentSpec || agentSpec.class || agentSpec.toolbox) {
      throw new Error(`Agent "${agentName}" not found in network.`);
    }

    const maxSteps = Number.isInteger(agentSpec.max_steps)
      ? agentSpec.max_steps
      : Number.isInteger(network.max_steps)
        ? network.max_steps
        : 12;

    const { tools, dispatchMap } = this.buildOpenAiTools(agentSpec, network, links, allowLocalActions);
    const messages = [
      { role: "system", content: agentSpec.instructions },
      ...history,
      { role: "user", content: userText },
    ];

    const toolEvents = [];
    this.emit("agent_start", { agent: agentName, toolCount: tools.length, depth: budget.depth });

    for (let step = 0; step < maxSteps; step += 1) {
      const assistantMsg = await this.callModel(messages, tools);
      const toolCalls = Array.isArray(assistantMsg.tool_calls) ? assistantMsg.tool_calls : [];

      if (!toolCalls.length) {
        const finalText = typeof assistantMsg.content === "string" ? assistantMsg.content : "";
        this.emit("agent_finish", { agent: agentName, steps: step + 1 });
        return { text: finalText, toolEvents };
      }

      messages.push({
        role: "assistant",
        content: assistantMsg.content || null,
        tool_calls: toolCalls,
      });

      for (const tc of toolCalls) {
        const fnName = tc.function?.name || "";
        let parsedArgs = {};
        try {
          parsedArgs =
            typeof tc.function?.arguments === "string" && tc.function.arguments.trim()
              ? JSON.parse(tc.function.arguments)
              : tc.function?.arguments || {};
        } catch {
          parsedArgs = {};
        }

        const dispatch = dispatchMap.get(fnName);
        let toolOutput;

        if (!dispatch) {
          toolOutput = { status: "error", error: `unknown tool '${fnName}'` };
        } else if (dispatch.kind === "action") {
          toolOutput = await this.executeActionWithGate(dispatch.action, parsedArgs, slyData);
        } else if (dispatch.kind === "agent") {
          const { passed, blocked } = filterSlyData(slyData, agentSpec.allow?.to_downstream?.sly_data);
          this.emit("sly_data_filtered", {
            from: agentName,
            to: dispatch.agent.name,
            passedKeys: Object.keys(passed),
            blockedKeys: blocked,
          });
          const sub = await this.runNetworkAgent({
            network,
            links,
            agentName: dispatch.agent.name,
            userText: String(parsedArgs.request || userText),
            slyData: passed,
            allowLocalActions,
            budget: { ...budget, depth: budget.depth + 1 },
          });
          toolEvents.push(...sub.toolEvents);
          toolOutput = { status: "succeeded", agent: dispatch.agent.name, text: sub.text };
        } else if (dispatch.kind === "partner") {
          toolOutput = await this.executePartnerCall(
            dispatch,
            String(parsedArgs.request || userText),
            agentSpec,
            slyData,
            budget
          );
        }

        toolEvents.push({ agent: agentName, tool: fnName, args: parsedArgs, output: toolOutput });
        messages.push({
          role: "tool",
          tool_call_id: tc.id || `call_${step}`,
          content: typeof toolOutput === "string" ? toolOutput : JSON.stringify(toolOutput),
        });
      }
    }

    return { text: "Completed maximum agent steps without a final text message.", toolEvents };
  }

  async runTurn(userText) {
    if (!this.network || !this.networkEntry) {
      await this.init();
    }
    const budget = { agentCalls: 0, remoteCalls: 0, depth: 0 };
    const recentHistory = this.conversationHistory.slice(-6);
    const result = await this.runNetworkAgent({
      network: this.network,
      links: this.links,
      agentName: this.networkEntry.front_man,
      userText,
      slyData: this.slyData,
      allowLocalActions: true,
      budget,
      history: recentHistory,
    });

    this.conversationHistory.push({ role: "user", content: userText });
    this.conversationHistory.push({ role: "assistant", content: result.text });

    const receiptPayload = {
      network: this.networkEntry.name,
      frontMan: this.networkEntry.front_man,
      routerHost: new URL(this.byok.baseUrl).host,
      model: this.byok.model,
      toolCalls: result.toolEvents.map((e) => ({ agent: e.agent, tool: e.tool, status: e.output?.status || "ok" })),
      contactedOrigins: Array.from(this.contactedOrigins).sort(),
      timestampUtc: new Date().toISOString(),
    };
    const sha256 = await canonicalSha256(receiptPayload);
    const receipt = { ...receiptPayload, sha256 };
    this.receipts.unshift(receipt);
    this.emit("receipt_created", receipt);

    return { ...result, receipt };
  }
}

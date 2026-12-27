const crypto = require("node:crypto");
const express = require("express");

const app = express();
const PORT = Number(process.env.PORT || 8080);
const HOST = process.env.HOST || "0.0.0.0";
const DEFAULT_MODEL = "vpn-chat-gateway";

const COUNTRIES = [
  { code: "US", name: "United States", flag: "🇺🇸", region: "North America" },
  { code: "DE", name: "Germany", flag: "🇩🇪", region: "Europe" },
  { code: "GB", name: "United Kingdom", flag: "🇬🇧", region: "Europe" },
  { code: "NL", name: "Netherlands", flag: "🇳🇱", region: "Europe" },
  { code: "JP", name: "Japan", flag: "🇯🇵", region: "Asia-Pacific" },
  { code: "SG", name: "Singapore", flag: "🇸🇬", region: "Asia-Pacific" },
  { code: "CA", name: "Canada", flag: "🇨🇦", region: "North America" },
  { code: "FR", name: "France", flag: "🇫🇷", region: "Europe" },
  { code: "CH", name: "Switzerland", flag: "🇨🇭", region: "Europe" },
  { code: "MD", name: "Moldova", flag: "🇲🇩", region: "Europe" }
];

const SUPPORTED_CODES = COUNTRIES.map((c) => c.code);
const COUNTRY_MAP = new Map(COUNTRIES.map((c) => [c.code, c]));
const OCTET_BASE = {
  US: [104, 28],
  DE: [185, 220],
  GB: [178, 62],
  NL: [145, 131],
  JP: [153, 127],
  SG: [128, 199],
  CA: [192, 99],
  FR: [163, 172],
  CH: [193, 134],
  MD: [185, 182]
};

const sessions = new Map();
const ipPools = new Map();
const chats = new Map();
const models = new Map([
  [
    DEFAULT_MODEL,
    {
      name: DEFAULT_MODEL,
      downloaded: false,
      digest: null,
      pulledAt: null
    }
  ]
]);

function randomOctet(min, max) {
  return crypto.randomInt(min, max + 1);
}

function generateIps(code, count = 10) {
  const [b0, b1] = OCTET_BASE[code] || [10, 200];
  const existing = ipPools.get(code) || [];
  const pool = [...existing];
  const seen = new Set(pool.map((entry) => entry.ip));
  let attempts = 0;

  while (pool.length < existing.length + count && attempts < count * 25) {
    attempts++;
    const b2 = randomOctet(1, 254);
    const b3 = randomOctet(1, 254);
    const ip = `${b0}.${b1}.${b2}.${b3}`;
    if (!seen.has(ip)) {
      seen.add(ip);
      pool.push({
        ip,
        cidr: `${ip}/32`,
        countryCode: code,
        allocatedAt: new Date().toISOString()
      });
    }
  }

  return pool.slice(-Math.max(count, existing.length));
}

for (const code of SUPPORTED_CODES) {
  sessions.set(code, {
    countryCode: code,
    exists: false,
    state: "none",
    sessionId: null,
    assignedIp: null,
    connectMessage: null,
    message: null,
    updatedAt: new Date().toISOString()
  });
  ipPools.set(code, generateIps(code, 10));
}

function sha256Short(input, len = 12) {
  return crypto.createHash("sha256").update(input).digest("hex").slice(0, len);
}

function getModelRecord(modelName = DEFAULT_MODEL) {
  const name = typeof modelName === "string" && modelName.trim() ? modelName.trim() : DEFAULT_MODEL;
  if (!models.has(name)) {
    models.set(name, { name, downloaded: false, digest: null, pulledAt: null });
  }
  return models.get(name);
}

function requireModel(modelName = DEFAULT_MODEL) {
  const record = getModelRecord(modelName);
  if (!record.downloaded) {
    const err = new Error(`Model "${record.name}" is not downloaded`);
    err.statusCode = 404;
    err.code = "MODEL_NOT_DOWNLOADED";
    err.model = record.name;
    throw err;
  }
  return record;
}

function requireModelMiddleware(resolveModel = (req) => req.body?.model || req.query?.model || DEFAULT_MODEL) {
  return (req, res, next) => {
    const modelName = resolveModel(req);
    try {
      req.modelRecord = requireModel(modelName);
      next();
    } catch (err) {
      res.status(err.statusCode || 404).json({
        error: err.message,
        code: err.code || "MODEL_NOT_DOWNLOADED",
        model: err.model || modelName
      });
    }
  };
}

function requireModelForAction(req, res, next) {
  const action = typeof req.body?.action === "string" ? req.body.action.trim() : "";
  if (action !== "chat") {
    return next();
  }
  return requireModelMiddleware()(req, res, next);
}

function pullModel(modelName = DEFAULT_MODEL) {
  const record = getModelRecord(modelName);
  const digest = crypto.createHash("sha256").update(`${record.name}:${Date.now()}`).digest("hex");
  record.downloaded = true;
  record.digest = `sha256:${digest}`;
  record.pulledAt = new Date().toISOString();
  return record;
}

function buildChatPrompt({ countryCode, session, message, history }) {
  const country = COUNTRY_MAP.get(countryCode) || { code: countryCode, name: countryCode };
  const recentTurns = (history || [])
    .slice(-6)
    .map((m) => `${m.role.toUpperCase()}: ${m.content}`)
    .join("\n");

  return [
    `model=${DEFAULT_MODEL}`,
    `vpn_country=${country.code} (${country.name})`,
    `vpn_state=${session ? session.state : "none"}`,
    `vpn_session_id=${session && session.sessionId ? session.sessionId : "none"}`,
    `vpn_exit_ip=${session && session.assignedIp ? session.assignedIp : "unassigned"}`,
    session && session.connectMessage ? `vpn_connect_message=${session.connectMessage}` : "vpn_connect_message=none",
    recentTurns ? `recent_history:\n${recentTurns}` : "recent_history: none",
    `user_message: ${message}`
  ].join("\n");
}

function generateChatResponse(chat, prompt, userMessage, modelRecord, commandResult = null) {
  const digest = sha256Short(`${chat.id}:${chat.messages.length}:${prompt}`);
  const session = sessions.get(chat.countryCode);
  const ipLabel = session && session.assignedIp ? session.assignedIp : "unassigned";
  const stateLabel = session ? session.state : "none";

  let content = `[${modelRecord.name} | ${chat.countryCode} ${stateLabel} @ ${ipLabel} | #${digest}] Routed response: "${userMessage}"`;
  if (commandResult) {
    const body = commandResult.body || {};
    if (body.summary) {
      content = `[cmd:${commandResult.action}] Countries (${body.count}):\n${body.summary}`;
    } else if (Array.isArray(body.ips)) {
      content = `[cmd:${commandResult.action}] Generated ${body.count} IPs for ${body.countryCode}: ${body.ips.slice(0, 5).join(", ")}${body.ips.length > 5 ? "..." : ""}`;
    } else if (typeof body.sleptMs === "number") {
      content = `[cmd:${commandResult.action}] Slept ${body.sleptMs}ms`;
    } else if (body.state) {
      content = `[cmd:${commandResult.action}] ${body.countryCode} state=${body.state} ip=${body.assignedIp || "none"}${body.connectMessage ? ` msg="${body.connectMessage}"` : ""}`;
    }
  }

  return {
    id: `msg_${crypto.randomUUID().slice(0, 8)}`,
    role: "assistant",
    model: modelRecord.name,
    digest,
    countryCode: chat.countryCode,
    command: commandResult ? commandResult.action : null,
    commandResult: commandResult ? commandResult.body : null,
    vpnContext: {
      state: stateLabel,
      sessionId: session ? session.sessionId : null,
      assignedIp: ipLabel,
      connectMessage: session ? session.connectMessage : null
    },
    content,
    createdAt: new Date().toISOString()
  };
}

function createChatRecord(countryCode = "US", title = "New VPN Chat", modelName = DEFAULT_MODEL) {
  const normalized =
    typeof countryCode === "string" && COUNTRY_MAP.has(countryCode.trim().toUpperCase())
      ? countryCode.trim().toUpperCase()
      : "US";
  const id = `chat_${crypto.randomUUID()}`;
  const now = new Date().toISOString();
  const record = {
    id,
    title: String(title || "New VPN Chat").trim() || "New VPN Chat",
    model: typeof modelName === "string" && modelName.trim() ? modelName.trim() : DEFAULT_MODEL,
    countryCode: normalized,
    createdAt: now,
    updatedAt: now,
    messages: []
  };
  chats.set(id, record);
  return record;
}

app.use(express.json());
app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Accept");
  if (req.method === "OPTIONS") {
    return res.sendStatus(204);
  }
  next();
});

function requireValidCountry(req, res, next) {
  const rawCode = typeof req.query.countryCode === "string" ? req.query.countryCode : "";
  const normalized = rawCode.trim().toUpperCase();
  if (!normalized || !COUNTRY_MAP.has(normalized)) {
    return res.status(400).json({
      error: `countryCode must be one of the supported ISO codes: ${SUPPORTED_CODES.join(", ")}`,
      provided: rawCode || null,
      supportedCodes: SUPPORTED_CODES
    });
  }
  req.countryCode = normalized;
  next();
}

function applySessionAction(action, code, rawCountryQuery, connectMessage = null) {
  const current = sessions.get(code);
  const pool = ipPools.get(code) || generateIps(code, 10);
  const pickedIp = current.assignedIp || (pool[0] && pool[0].ip) || "10.0.0.1";
  let nextState = current.state;
  let exists = current.exists;
  let sessionId = current.sessionId;
  let message = "";
  let nextConnectMessage = current.connectMessage;

  if (action === "create") {
    exists = true;
    nextState = "created";
    sessionId = sessionId || `sess_${code.toLowerCase()}_${crypto.randomBytes(3).toString("hex")}`;
    message = `VPN session created for ${code}`;
  } else if (action === "connect") {
    exists = true;
    nextState = "connected";
    sessionId = sessionId || `sess_${code.toLowerCase()}_${crypto.randomBytes(3).toString("hex")}`;
    nextConnectMessage =
      typeof connectMessage === "string" && connectMessage.trim()
        ? connectMessage.trim()
        : `Connected to ${code} (${pickedIp})`;
    message = nextConnectMessage;
  } else if (action === "disconnect") {
    nextState = "disconnected";
    message = `VPN disconnected for ${code}`;
  }

  const updated = {
    countryCode: code,
    country: COUNTRY_MAP.get(code),
    query: { countryCode: rawCountryQuery },
    action,
    exists,
    state: nextState,
    sessionId,
    assignedIp: pickedIp,
    connectMessage: nextConnectMessage,
    message,
    updatedAt: new Date().toISOString()
  };
  sessions.set(code, updated);
  return updated;
}

function parseCommandMessage(rawText) {
  const text = String(rawText || "").trim();
  const lower = text.toLowerCase();

  if (/^(list|show|get)\s+countries$/.test(lower)) {
    return { action: "countries", payload: {} };
  }

  const createMatch = text.match(/^(?:create\s+(?:vpn\s+)?session)\s+([a-z]{2})$/i);
  if (createMatch) {
    return { action: "create", payload: { countryCode: createMatch[1].toUpperCase() } };
  }

  const connectMatch = text.match(/^connect(?:\s+([a-z]{2}))?(?:\s+(.+))?$/i);
  if (connectMatch) {
    return {
      action: "connect",
      payload: {
        countryCode: (connectMatch[1] || "US").toUpperCase(),
        connectMessage: connectMatch[2] || null
      }
    };
  }

  const statusMatch = text.match(/^status(?:\s+([a-z]{2}))?$/i);
  if (statusMatch) {
    return { action: "status", payload: { countryCode: (statusMatch[1] || "US").toUpperCase() } };
  }

  const disconnectMatch = text.match(/^disconnect(?:\s+([a-z]{2}))?$/i);
  if (disconnectMatch) {
    return { action: "disconnect", payload: { countryCode: (disconnectMatch[1] || "US").toUpperCase() } };
  }

  const sleepMatch = text.match(/^(?:test\s+sleep|sleep)\s+(\d+)$/i);
  if (sleepMatch) {
    return { action: "test_sleep", payload: { ms: Number(sleepMatch[1]) } };
  }

  const ipMatch = text.match(/^(?:generate\s+(?:vpn\s+)?ip|ip)\s+([a-z]{2})(?:\s+(\d+))?$/i);
  if (ipMatch) {
    return {
      action: "ip",
      payload: {
        countryCode: ipMatch[1].toUpperCase(),
        count: ipMatch[2] ? Number(ipMatch[2]) : 10
      }
    };
  }

  return null;
}

async function executeGatewayAction(action, payload = {}, modelRecord = null) {
  const normalizedAction = action === "create_session" ? "create" : action === "generate_ip" ? "ip" : action;
  const code =
    payload.countryCode && COUNTRY_MAP.has(String(payload.countryCode).trim().toUpperCase())
      ? String(payload.countryCode).trim().toUpperCase()
      : "US";

  if (normalizedAction === "healthz") {
    return {
      statusCode: 200,
      body: {
        status: "ok",
        service: "vpn-gateway-manager",
        defaultModel: DEFAULT_MODEL,
        models: Array.from(models.values()),
        uptimeSeconds: Math.floor(process.uptime()),
        timestamp: new Date().toISOString()
      }
    };
  }

  if (normalizedAction === "countries" || normalizedAction === "list_countries") {
    return {
      statusCode: 200,
      body: {
        count: COUNTRIES.length,
        countries: COUNTRIES,
        summary: COUNTRIES.map((c) => `${c.code}: ${c.name} (${c.region})`).join("\n")
      }
    };
  }

  if (normalizedAction === "create" || normalizedAction === "connect" || normalizedAction === "disconnect") {
    const connectMsg = payload.connectMessage ?? payload.message ?? null;
    return {
      statusCode: 200,
      body: applySessionAction(normalizedAction, code, payload.countryCode ?? code, connectMsg)
    };
  }

  if (normalizedAction === "status") {
    const current = sessions.get(code);
    return {
      statusCode: 200,
      body: {
        ...current,
        country: COUNTRY_MAP.get(code),
        query: { countryCode: payload.countryCode ?? code },
        poolSize: (ipPools.get(code) || []).length
      }
    };
  }

  if (normalizedAction === "test_sleep") {
    const parsedMs = Number(payload.ms ?? 100);
    const clampedMs = Number.isFinite(parsedMs) ? Math.max(0, Math.min(10000, Math.floor(parsedMs))) : 100;
    await new Promise((resolve) => setTimeout(resolve, clampedMs));
    return {
      statusCode: 200,
      body: {
        ok: true,
        query: { ms: payload.ms ?? null },
        requestedMs: String(payload.ms ?? 100),
        sleptMs: clampedMs,
        timestamp: new Date().toISOString()
      }
    };
  }

  if (normalizedAction === "ip") {
    const parsedCount = Number(payload.count ?? 10);
    const count = Number.isFinite(parsedCount) ? Math.max(1, Math.min(100, Math.floor(parsedCount))) : 10;
    const generated = generateIps(code, count);
    ipPools.set(code, generated);
    return {
      statusCode: 200,
      body: {
        countryCode: code,
        country: COUNTRY_MAP.get(code),
        query: { countryCode: payload.countryCode ?? code, count: payload.count ?? null },
        requestedCount: count,
        count: generated.length,
        ips: generated.map((item) => item.ip),
        pool: generated
      }
    };
  }

  if (normalizedAction === "pull_model") {
    const modelName = payload.model || DEFAULT_MODEL;
    const record = pullModel(modelName);
    return { statusCode: 200, body: { pulled: true, model: record } };
  }

  if (normalizedAction === "chat") {
    const activeModel = modelRecord || requireModel(payload.model || DEFAULT_MODEL);
    const rawMessage = typeof payload.message === "string" ? payload.message.trim() : "";
    if (!rawMessage) {
      return { statusCode: 400, body: { error: "message is required" } };
    }

    let chat = payload.chatId ? chats.get(payload.chatId) : null;
    if (!chat) {
      chat = createChatRecord(code, payload.title || "Gateway Chat", activeModel.name);
    }
    chat.countryCode = code;
    chat.model = activeModel.name;

    const session = sessions.get(code);
    const prompt = buildChatPrompt({
      countryCode: code,
      session,
      message: rawMessage,
      history: chat.messages
    });

    chat.messages.push({
      id: `msg_${crypto.randomUUID().slice(0, 8)}`,
      role: "user",
      countryCode: code,
      content: rawMessage,
      createdAt: new Date().toISOString()
    });

    const parsedCommand = parseCommandMessage(rawMessage);
    let commandResult = null;
    if (parsedCommand) {
      const cmdCode = parsedCommand.payload.countryCode || code;
      chat.countryCode = cmdCode;
      commandResult = await executeGatewayAction(
        parsedCommand.action,
        { ...parsedCommand.payload, countryCode: cmdCode },
        activeModel
      );
      commandResult.action = parsedCommand.action;
    }

    const assistantMsg = generateChatResponse(chat, prompt, rawMessage, activeModel, commandResult);
    chat.messages.push(assistantMsg);
    chat.updatedAt = new Date().toISOString();

    return {
      statusCode: 200,
      body: {
        model: activeModel.name,
        chatId: chat.id,
        prompt,
        commandExecuted: commandResult ? { action: commandResult.action, body: commandResult.body } : null,
        reply: assistantMsg,
        chat
      }
    };
  }

  return { statusCode: 400, body: { error: "Unsupported action", action } };
}

function renderDashboardHtml() {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>VPN Gateway Manager Dashboard</title>
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&family=JetBrains+Mono:wght@400;600&display=swap" rel="stylesheet" />
  <style>
    :root { --bg: #0b1020; --panel: #131b2e; --panel-2: #19243d; --text: #e6edf7; --muted: #93a4c3; --accent: #38bdf8; --ok: #22c55e; --border: #263554; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: "Inter", system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); padding: 24px; }
    .wrap { max-width: 1120px; margin: 0 auto; }
    header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 20px; }
    h1 { margin: 0; font-size: 1.5rem; font-weight: 700; }
    .sub { color: var(--muted); font-size: 0.9rem; }
    .badge { display: inline-flex; align-items: center; gap: 8px; background: var(--panel); border: 1px solid var(--border); padding: 6px 12px; border-radius: 999px; font-size: 0.85rem; }
    .dot { width: 9px; height: 9px; border-radius: 50%; background: var(--ok); }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 16px; margin-bottom: 20px; }
    .card { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 16px; }
    .card h2 { margin: 0 0 12px; font-size: 1.05rem; }
    .row { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 10px; align-items: center; }
    select, input, button { background: var(--panel-2); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 8px 12px; font-size: 0.9rem; font-family: inherit; }
    button { cursor: pointer; font-weight: 600; }
    button:hover { background: #223254; }
    button.primary { background: #0284c7; border-color: #0ea5e9; }
    button.primary:hover { background: #0369a1; }
    button.connect { background: #15803d; border-color: #22c55e; }
    button.connect:hover { background: #166534; }
    button.disconnect { background: #991b1b; border-color: #ef4444; }
    button.disconnect:hover { background: #7f1d1d; }
    .countries { display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr)); gap: 10px; }
    .country-card { background: var(--panel-2); border: 1px solid var(--border); border-radius: 10px; padding: 12px; display: flex; flex-direction: column; gap: 8px; }
    .country-head { display: flex; justify-content: space-between; align-items: center; cursor: pointer; }
    .country-actions { display: flex; gap: 6px; }
    .country-actions button { padding: 5px 9px; font-size: 0.78rem; }
    .flag { font-size: 1.25rem; margin-right: 8px; }
    .state-pill { font-size: 0.75rem; padding: 2px 7px; border-radius: 999px; background: #0f172a; border: 1px solid var(--border); color: var(--muted); }
    .state-connected { color: #4ade80; border-color: #16a34a; }
    .state-disconnected { color: #fca5a5; border-color: #dc2626; }
    .state-created { color: #7dd3fc; border-color: #0284c7; }
    .chat-log { background: #070b16; border: 1px solid var(--border); border-radius: 10px; padding: 12px; min-height: 150px; max-height: 260px; overflow: auto; margin-bottom: 10px; font-size: 0.88rem; }
    .msg { margin-bottom: 8px; padding: 8px 10px; border-radius: 8px; background: var(--panel-2); }
    .msg.assistant { border-left: 3px solid var(--accent); }
    .msg-meta { font-size: 0.75rem; color: var(--muted); margin-bottom: 3px; font-family: "JetBrains Mono", monospace; }
    pre { font-family: "JetBrains Mono", ui-monospace, monospace; background: #070b16; border: 1px solid var(--border); border-radius: 10px; padding: 14px; overflow: auto; max-height: 360px; font-size: 0.85rem; line-height: 1.45; margin: 0; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>VPN Gateway Manager</h1>
        <div class="sub">Express Gateway API, Session Control &amp; ${DEFAULT_MODEL}</div>
      </div>
      <div class="badge"><span class="dot"></span><span id="healthStatus">Checking /api/healthz...</span></div>
    </header>
    <div class="grid">
      <div class="card">
        <h2>Session &amp; Gateway Actions</h2>
        <div class="row">
          <label for="countrySelect">Country:</label>
          <select id="countrySelect"></select>
          <input id="connectMsg" type="text" placeholder="Connect message (optional)" style="flex: 1; min-width: 160px;" />
        </div>
        <div class="row">
          <button class="primary" onclick="runAction('create')">Create Session</button>
          <button class="connect" onclick="runAction('connect')">Connect VPN</button>
          <button class="disconnect" onclick="runAction('disconnect')">Disconnect VPN</button>
          <button onclick="runStatus()">Status</button>
        </div>
      </div>
      <div class="card">
        <h2>IP Pool, Model &amp; Delay Test</h2>
        <div class="row">
          <label for="ipCount">IP Count:</label>
          <input id="ipCount" type="number" min="1" max="100" value="10" style="width: 84px;" />
          <button class="primary" onclick="generateIpPool()">Generate IPs</button>
          <button onclick="pullModel()">Pull ${DEFAULT_MODEL}</button>
        </div>
        <div class="row">
          <label for="sleepMs">Sleep (ms):</label>
          <input id="sleepMs" type="number" min="0" max="10000" value="100" style="width: 96px;" />
          <button onclick="testSleep()">Test Delay</button>
          <button onclick="checkHealth()">Healthz</button>
        </div>
      </div>
    </div>
    <div class="card" style="margin-bottom: 20px;">
      <h2>Chat (${DEFAULT_MODEL})</h2>
      <div class="row">
        <select id="chatSelect" style="min-width: 240px;"></select>
        <input id="chatTitle" type="text" placeholder="Chat title" value="Gateway Chat" style="width: 170px;" />
        <button class="primary" onclick="newChat()">New Chat</button>
        <button onclick="listChats()">List Chats</button>
        <button class="disconnect" onclick="deleteChat()">Delete Chat</button>
      </div>
      <div id="chatLog" class="chat-log">No messages yet.</div>
      <div class="row" style="margin-bottom: 0;">
        <input id="chatInput" type="text" placeholder="Send chat or command (e.g. 'list countries', 'create vpn session MD', 'ip DE 5')..." style="flex: 1; min-width: 240px;" />
        <button class="connect" onclick="sendChat()">Send Chat</button>
      </div>
    </div>
    <div class="card" style="margin-bottom: 20px;">
      <h2>Supported Countries (10)</h2>
      <div id="countryGrid" class="countries"></div>
    </div>
    <div class="card">
      <h2>API Response</h2>
      <pre id="output">Ready.</pre>
    </div>
  </div>
  <script>
    const outEl = document.getElementById("output");
    const selectEl = document.getElementById("countrySelect");
    const gridEl = document.getElementById("countryGrid");
    const healthEl = document.getElementById("healthStatus");
    const chatSelectEl = document.getElementById("chatSelect");
    const chatLogEl = document.getElementById("chatLog");
    const stateMap = new Map();
    let cachedCountries = [];
    let currentChatId = null;

    function show(data) { outEl.textContent = JSON.stringify(data, null, 2); }
    async function api(path, method = "GET", body = null) {
      const opts = { method, headers: { Accept: "application/json" } };
      if (body !== null) {
        opts.headers["Content-Type"] = "application/json";
        opts.body = JSON.stringify(body);
      }
      const res = await fetch(path, opts);
      const json = await res.json();
      show({ status: res.status, body: json });
      return { status: res.status, body: json };
    }
    async function checkHealth() {
      const r = await api("/api/healthz");
      healthEl.textContent = r.status === 200 ? "API Healthy (/api/healthz)" : "API Degraded";
    }
    function renderCountries(list) {
      gridEl.innerHTML = "";
      for (const c of list) {
        const st = stateMap.get(c.code) || "none";
        const pillClass = st === "connected" ? "state-pill state-connected" : st === "disconnected" ? "state-pill state-disconnected" : st === "created" ? "state-pill state-created" : "state-pill";
        const card = document.createElement("div");
        card.className = "country-card";
        card.innerHTML = '<div class="country-head" onclick="selectAndStatus(\\'' + c.code + '\\')">' +
          '<span><span class="flag">' + c.flag + '</span><strong>' + c.code + '</strong> ' + c.name + '</span>' +
          '<span class="' + pillClass + '">' + st + '</span>' +
          '</div>' +
          '<div class="country-actions">' +
          '<button class="connect" onclick="quickAction(\\'' + c.code + '\\', \\'connect\\')">Connect VPN</button>' +
          '<button class="disconnect" onclick="quickAction(\\'' + c.code + '\\', \\'disconnect\\')">Disconnect VPN</button>' +
          '</div>';
        gridEl.appendChild(card);
      }
    }
    async function loadCountries() {
      const r = await api("/api/vpn/countries");
      cachedCountries = r.body.countries || [];
      selectEl.innerHTML = "";
      for (const c of cachedCountries) {
        const opt = document.createElement("option");
        opt.value = c.code;
        opt.textContent = c.flag + " " + c.code + " — " + c.name;
        selectEl.appendChild(opt);
      }
      renderCountries(cachedCountries);
    }
    function selectedCountry() { return encodeURIComponent(selectEl.value); }
    async function runAction(action) {
      const code = selectEl.value;
      const connectMessage = document.getElementById("connectMsg").value.trim() || null;
      const r = action === "connect"
        ? await api("/api/vpn/connect?countryCode=" + encodeURIComponent(code), "POST", { connectMessage })
        : await api("/api/vpn/" + action + "?countryCode=" + encodeURIComponent(code), "POST");
      if (r.status === 200 && r.body.state) { stateMap.set(code, r.body.state); renderCountries(cachedCountries); }
      return r;
    }
    async function quickAction(code, action) {
      selectEl.value = code;
      const r = await api("/api/vpn/" + action + "?countryCode=" + encodeURIComponent(code), "POST");
      if (r.status === 200 && r.body.state) { stateMap.set(code, r.body.state); renderCountries(cachedCountries); }
    }
    async function selectAndStatus(code) { selectEl.value = code; await runStatus(); }
    async function runStatus() {
      const code = selectEl.value;
      const r = await api("/api/vpn/status?countryCode=" + encodeURIComponent(code), "GET");
      if (r.status === 200 && r.body.state) { stateMap.set(code, r.body.state); renderCountries(cachedCountries); }
      return r;
    }
    function generateIpPool() {
      const count = encodeURIComponent(document.getElementById("ipCount").value || "10");
      return api("/api/vpn/ip?countryCode=" + selectedCountry() + "&count=" + count, "POST");
    }
    function pullModel() {
      return api("/api/vpn/model/pull", "POST", { model: "${DEFAULT_MODEL}" });
    }
    function testSleep() {
      const ms = encodeURIComponent(document.getElementById("sleepMs").value || "100");
      return api("/api/vpn/test/sleep?ms=" + ms, "GET");
    }
    function renderChatMessages(chat) {
      if (!chat || !chat.messages || chat.messages.length === 0) {
        chatLogEl.textContent = "No messages yet.";
        return;
      }
      chatLogEl.innerHTML = chat.messages.map((m) =>
        '<div class="msg ' + m.role + '">' +
        '<div class="msg-meta">' + m.role + (m.model ? ' · ' + m.model : '') + (m.countryCode ? ' · ' + m.countryCode : '') + (m.command ? ' · cmd:' + m.command : '') + '</div>' +
        '<div>' + String(m.content).replace(/</g, "&lt;") + '</div>' +
        '</div>'
      ).join("");
    }
    async function listChats() {
      const r = await api("/api/vpn/chat", "GET");
      const list = r.body.chats || [];
      chatSelectEl.innerHTML = "";
      for (const c of list) {
        const opt = document.createElement("option");
        opt.value = c.id;
        opt.textContent = c.title + " (" + c.countryCode + ")";
        chatSelectEl.appendChild(opt);
      }
      if (list.length > 0) {
        currentChatId = currentChatId && list.some((c) => c.id === currentChatId) ? currentChatId : list[0].id;
        chatSelectEl.value = currentChatId;
        const active = list.find((c) => c.id === currentChatId);
        renderChatMessages(active);
      } else {
        currentChatId = null;
        renderChatMessages(null);
      }
    }
    async function newChat() {
      const title = document.getElementById("chatTitle").value || "Gateway Chat";
      const r = await api("/api/vpn/chat/new", "POST", { countryCode: selectEl.value, title, model: "${DEFAULT_MODEL}" });
      if (r.status === 201 && r.body.chat) {
        currentChatId = r.body.chat.id;
        await listChats();
      }
    }
    async function sendChat() {
      const input = document.getElementById("chatInput");
      const message = input.value.trim();
      if (!message) return;
      const r = await api("/api/vpn/chat/send", "POST", {
        chatId: currentChatId,
        countryCode: selectEl.value,
        model: "${DEFAULT_MODEL}",
        message
      });
      if (r.status === 200 && r.body.chat) {
        input.value = "";
        currentChatId = r.body.chat.id;
        if (r.body.commandExecuted && r.body.commandExecuted.body && r.body.commandExecuted.body.state) {
          const cmdBody = r.body.commandExecuted.body;
          stateMap.set(cmdBody.countryCode, cmdBody.state);
          renderCountries(cachedCountries);
        }
        await listChats();
      }
    }
    async function deleteChat() {
      const id = chatSelectEl.value || currentChatId;
      if (!id) return;
      await api("/api/vpn/chat/" + encodeURIComponent(id), "DELETE");
      if (currentChatId === id) currentChatId = null;
      await listChats();
    }
    chatSelectEl.addEventListener("change", () => {
      currentChatId = chatSelectEl.value;
      listChats();
    });
    checkHealth();
    loadCountries();
    listChats();
  </script>
</body>
</html>`;
}

app.get("/", (req, res) => {
  res.type("html").send(renderDashboardHtml());
});

app.get("/api/healthz", async (req, res) => {
  const result = await executeGatewayAction("healthz");
  res.status(result.statusCode).json(result.body);
});

app.get("/api/vpn/countries", async (req, res) => {
  const result = await executeGatewayAction("countries");
  res.status(result.statusCode).json(result.body);
});

app.get("/api/vpn/models", (req, res) => {
  res.json({ defaultModel: DEFAULT_MODEL, models: Array.from(models.values()) });
});

app.post("/api/vpn/model/pull", async (req, res) => {
  const result = await executeGatewayAction("pull_model", {
    model: req.body?.model || req.query?.model || DEFAULT_MODEL
  });
  res.status(result.statusCode).json(result.body);
});

app.post("/api/vpn/create", requireValidCountry, async (req, res) => {
  const result = await executeGatewayAction("create", { countryCode: req.countryCode });
  res.status(result.statusCode).json(result.body);
});

app.post("/api/vpn/connect", requireValidCountry, async (req, res) => {
  const connectMessage = req.body?.connectMessage ?? req.query?.connectMessage ?? null;
  const result = await executeGatewayAction("connect", {
    countryCode: req.countryCode,
    connectMessage
  });
  res.status(result.statusCode).json(result.body);
});

app.post("/api/vpn/disconnect", requireValidCountry, async (req, res) => {
  const result = await executeGatewayAction("disconnect", { countryCode: req.countryCode });
  res.status(result.statusCode).json(result.body);
});

app.get("/api/vpn/status", requireValidCountry, async (req, res) => {
  const result = await executeGatewayAction("status", { countryCode: req.countryCode });
  res.status(result.statusCode).json(result.body);
});

app.get("/api/vpn/test/sleep", async (req, res) => {
  const result = await executeGatewayAction("test_sleep", { ms: req.query.ms ?? "100" });
  res.status(result.statusCode).json(result.body);
});

app.post("/api/vpn/ip", requireValidCountry, async (req, res) => {
  const result = await executeGatewayAction("ip", {
    countryCode: req.countryCode,
    count: req.query.count ?? "10"
  });
  res.status(result.statusCode).json(result.body);
});

app.post("/api/vpn/command", async (req, res) => {
  const message = typeof req.body?.message === "string" ? req.body.message.trim() : "";
  if (!message) {
    return res.status(400).json({ error: "message is required" });
  }
  const parsed = parseCommandMessage(message);
  if (!parsed) {
    return res.status(400).json({
      error: "Unrecognized command message",
      supportedMessages: [
        "list countries",
        "create vpn session <COUNTRY_CODE>",
        "connect <COUNTRY_CODE> [connect message]",
        "status <COUNTRY_CODE>",
        "disconnect <COUNTRY_CODE>",
        "test sleep <ms>",
        "generate vpn ip <COUNTRY_CODE> [count]"
      ]
    });
  }
  const result = await executeGatewayAction(parsed.action, {
    ...parsed.payload,
    countryCode: parsed.payload.countryCode || req.body?.countryCode || "US"
  });
  res.status(result.statusCode).json({
    command: message,
    action: parsed.action,
    result: result.body
  });
});

app.get("/api/vpn/chat", (req, res) => {
  const list = Array.from(chats.values()).sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
  res.json({ model: DEFAULT_MODEL, count: list.length, chats: list });
});

app.post("/api/vpn/chat/new", (req, res) => {
  const countryCode = req.body?.countryCode || req.query?.countryCode || "US";
  const title = req.body?.title || "Gateway Chat";
  const modelName = req.body?.model || DEFAULT_MODEL;
  const chat = createChatRecord(countryCode, title, modelName);
  res.status(201).json({ model: DEFAULT_MODEL, chat });
});

app.post("/api/vpn/chat/send", requireModelMiddleware(), async (req, res) => {
  const result = await executeGatewayAction(
    "chat",
    {
      chatId: req.body?.chatId,
      countryCode: req.body?.countryCode || req.query?.countryCode || "US",
      title: req.body?.title,
      model: req.modelRecord.name,
      message: req.body?.message
    },
    req.modelRecord
  );
  res.status(result.statusCode).json(result.body);
});

app.post("/api/vpn/action", requireModelForAction, async (req, res) => {
  const action = typeof req.body?.action === "string" ? req.body.action.trim() : "";
  if (!action) {
    return res.status(400).json({ error: "action is required" });
  }
  const result = await executeGatewayAction(action, req.body || {}, req.modelRecord || null);
  res.status(result.statusCode).json(result.body);
});

app.delete("/api/vpn/chat/:chatId", (req, res) => {
  const { chatId } = req.params;
  if (!chats.has(chatId)) {
    return res.status(404).json({ error: "Chat not found", chatId });
  }
  chats.delete(chatId);
  res.json({ deleted: true, chatId });
});

app.use((req, res) => {
  if (req.accepts("html") && !req.path.startsWith("/api/")) {
    return res.status(404).type("html").send(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>404 Not Found — VPN Gateway Manager</title>
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&family=JetBrains+Mono:wght@400;600&display=swap" rel="stylesheet" />
  <style>
    body { margin: 0; min-height: 100vh; display: grid; place-items: center; background: #0b1020; color: #e6edf7; font-family: "Inter", system-ui, sans-serif; padding: 24px; }
    .box { max-width: 480px; background: #131b2e; border: 1px solid #263554; border-radius: 12px; padding: 24px; text-align: center; }
    h1 { margin: 0 0 8px; font-size: 2rem; font-family: "JetBrains Mono", monospace; color: #38bdf8; }
    p { margin: 0 0 16px; color: #93a4c3; }
    code { font-family: "JetBrains Mono", monospace; color: #e6edf7; }
    a { display: inline-block; color: #e6edf7; background: #0284c7; text-decoration: none; padding: 8px 14px; border-radius: 8px; font-weight: 600; }
  </style>
</head>
<body>
  <div class="box">
    <h1>404 Not Found</h1>
    <p>No route matched <code>${req.method} ${req.path}</code>.</p>
    <a href="/">Back to Dashboard</a>
  </div>
</body>
</html>`);
  }
  res.status(404).json({ error: "404 Page Not Found", path: req.path, method: req.method });
});

app.listen(PORT, HOST, () => {
  console.log(`VPN Gateway Manager running at http://${HOST}:${PORT}`);
});

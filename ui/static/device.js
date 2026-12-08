// PQ-Signal device screen. All cryptography happens on the device (Python);
// this script only displays what the device returns. Message text is always
// inserted as plain text (textContent), never as HTML.

"use strict";

const REFRESH_MILLISECONDS = 1000;
const AVATAR_COLOURS = ["#00a884", "#53bdeb", "#7f66ff", "#ff7aa8", "#ffa97a", "#009de2", "#a5b337"];
const TOKEN_KEY = "pqsignal-device-token";

const view = {
  token: null,
  username: null,
  peer: null,
  drawerOpen: false,
  drawerTab: "handshake",
  stepMode: false,
  revealed: {},          // "peer|tab" -> how many steps are shown in step mode
  lastContacts: "",
  lastChat: "",
  messageCount: 0,
};

const $ = (id) => document.getElementById(id);

// ---------- Talking to the device ----------

async function api(method, path, body) {
  const headers = { "Content-Type": "application/json" };
  if (view.token) headers.Authorization = `Bearer ${view.token}`;
  const response = await fetch(path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (response.status === 401 && view.token) {
    showLogin();
    throw new Error("please log in again");
  }
  const text = await response.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch (error) { data = { detail: text }; }
  if (!response.ok) throw new Error((data && data.detail) || `request failed (${response.status})`);
  return data;
}

function remember(key, value) {
  try {
    if (value === null) sessionStorage.removeItem(key);
    else sessionStorage.setItem(key, value);
  } catch (error) {
    // Storage can be unavailable (private windows); the app still works.
  }
}

function recall(key) {
  try { return sessionStorage.getItem(key); } catch (error) { return null; }
}

// ---------- Small helpers ----------

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function avatar(node, name) {
  let hash = 0;
  for (const character of name) hash = (hash * 31 + character.charCodeAt(0)) >>> 0;
  node.style.background = AVATAR_COLOURS[hash % AVATAR_COLOURS.length];
  node.textContent = name.slice(0, 1);
}

function clock(seconds) {
  if (!seconds) return "";
  const date = new Date(seconds * 1000);
  return date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

const STATUS_TEXT = {
  confirmed: "🔒 post-quantum authenticated",
  unconfirmed: "⏳ waiting for post-quantum confirmation",
  timed_out: "⚠ confirmation never arrived: possible impersonation",
  failed: "⚠ confirmation failed: session closed",
  none: "no session yet",
};

// ---------- Sign in ----------

function showLogin() {
  view.token = null;
  remember(TOKEN_KEY, null);
  $("app-view").classList.add("hidden");
  $("login-view").classList.remove("hidden");
}

function showApp() {
  $("login-view").classList.add("hidden");
  $("app-view").classList.remove("hidden");
  avatar($("my-avatar"), view.username);
  $("my-name").textContent = view.username;
  refresh();
}

async function signIn(path) {
  $("login-error").textContent = path.endsWith("register") ? "Creating your keys…" : "";
  try {
    const result = await api("POST", path, {
      username: $("username").value.trim().toLowerCase(),
      password: $("password").value,
    });
    view.token = result.token;
    view.username = result.username;
    remember(TOKEN_KEY, view.token);
    $("password").value = "";
    $("login-error").textContent = "";
    showApp();
  } catch (error) {
    $("login-error").textContent = error.message;
  }
}

$("login-form").addEventListener("submit", (event) => {
  event.preventDefault();
  signIn("/api/login");
});
$("register-button").addEventListener("click", () => signIn("/api/register"));

$("logout-button").addEventListener("click", async () => {
  try { await api("POST", "/api/logout"); } catch (error) { /* already logged out */ }
  view.peer = null;
  showLogin();
});

// ---------- Contacts ----------

function renderContacts(contacts) {
  const list = $("contacts");
  list.replaceChildren();
  for (const contact of contacts) {
    const row = element("button", "contact" + (contact.peer === view.peer ? " selected" : ""));
    const picture = element("div", "avatar");
    avatar(picture, contact.peer);
    const details = element("div", "details");
    const top = element("div", "row");
    top.append(element("span", "name", contact.peer), element("span", "time", clock(contact.last_at)));
    const preview = element("div", "preview", contact.last_text || STATUS_TEXT[contact.status]);
    details.append(top, preview);
    row.append(picture, details);
    row.addEventListener("click", () => openChat(contact.peer));
    list.append(row);
  }
}

$("new-chat-button").addEventListener("click", () => {
  $("new-chat-form").classList.toggle("hidden");
  $("new-chat-input").focus();
});

$("new-chat-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const peer = $("new-chat-input").value.trim().toLowerCase();
  if (!peer) return;
  try {
    await api("POST", "/api/contacts", { peer });
    $("new-chat-input").value = "";
    $("new-chat-form").classList.add("hidden");
    openChat(peer);
  } catch (error) {
    alert(error.message);
  }
});

// ---------- Chat ----------

function openChat(peer) {
  view.peer = peer;
  view.lastChat = "";
  view.messageCount = 0;
  $("empty-state").classList.add("hidden");
  $("chat-view").classList.remove("hidden");
  avatar($("peer-avatar"), peer);
  $("peer-name").textContent = peer;
  refresh();
  $("message-input").focus();
}

function renderChat(chat) {
  const status = $("peer-status");
  status.className = `status-line status-${chat.status}`;
  status.textContent = STATUS_TEXT[chat.status];

  const box = $("messages");
  box.replaceChildren();
  box.append(element("div", "system-note",
    "🔒 Messages are end-to-end encrypted and protected against quantum attackers. " +
    "Open “Under the hood” (</>) to see how."));
  if (chat.status === "unconfirmed" && chat.role === "responder") {
    box.append(element("div", "system-note",
      `${chat.peer} has not yet proved their post-quantum identity. ` +
      "Their messages stay UNVERIFIED until the automatic confirmation arrives."));
  }
  if (chat.status === "timed_out" || chat.status === "failed") {
    box.append(element("div", "system-note warning", STATUS_TEXT[chat.status]));
  }
  for (const message of chat.messages) {
    const bubble = element("div", "bubble " + (message.outgoing ? "out" : "in"), message.text);
    const meta = element("div", "meta");
    if (!message.outgoing) {
      meta.append(element("span", "badge " + (message.verified ? "verified" : "unverified"),
        message.verified ? "✓ verified" : "unverified"));
    }
    meta.append(element("span", "", clock(message.at)));
    bubble.append(meta);
    box.append(bubble);
  }
  if (chat.messages.length !== view.messageCount) {
    box.scrollTop = box.scrollHeight;
    view.messageCount = chat.messages.length;
  }
}

$("composer").addEventListener("submit", async (event) => {
  event.preventDefault();
  const input = $("message-input");
  const text = input.value.trim();
  if (!text || !view.peer) return;
  input.value = "";
  try {
    await api("POST", `/api/chats/${encodeURIComponent(view.peer)}`, { text });
    refresh();
  } catch (error) {
    alert(error.message);
    input.value = text;
  }
});

// ---------- "Under the hood" ----------

function setDrawer(open) {
  view.drawerOpen = open;
  $("drawer").classList.toggle("hidden", !open);
  $("app-view").classList.toggle("with-drawer", open);
  $("drawer-button").classList.toggle("active", open);
  view.lastChat = "";
  refresh();
}

$("drawer-button").addEventListener("click", () => setDrawer(!view.drawerOpen));
$("drawer-close").addEventListener("click", () => setDrawer(false));

for (const tab of document.querySelectorAll("#drawer-tabs .tab")) {
  tab.addEventListener("click", () => {
    view.drawerTab = tab.dataset.tab;
    for (const other of document.querySelectorAll("#drawer-tabs .tab")) {
      other.classList.toggle("active", other === tab);
    }
    view.lastChat = "";
    refresh();
  });
}

$("step-mode").addEventListener("change", (event) => {
  view.stepMode = event.target.checked;
  view.lastChat = "";
  refresh();
});

$("next-step").addEventListener("click", () => {
  const key = `${view.peer}|${view.drawerTab}`;
  view.revealed[key] = (view.revealed[key] || 0) + 1;
  view.lastChat = "";
  refresh();
});

$("skip-day").addEventListener("click", async () => {
  try { await api("POST", "/api/demo/skip-day"); refresh(); } catch (error) { alert(error.message); }
});

function renderEvents(chat) {
  const body = $("drawer-body");
  body.replaceChildren();
  const events = chat.events.filter((event) => event.tab === view.drawerTab);
  const key = `${view.peer}|${view.drawerTab}`;
  const shown = view.stepMode ? Math.min(view.revealed[key] || 0, events.length) : events.length;
  $("next-step").classList.toggle("hidden", !view.stepMode || shown >= events.length);
  if (events.length === 0) {
    body.append(element("p", "drawer-hint", "Nothing yet. Send or receive a message to see this part of the protocol."));
    return;
  }
  events.slice(0, shown).forEach((event, index) => {
    const card = element("div", `event ${event.tone}`);
    const title = element("div", "event-title");
    title.append(element("span", "event-step", `${index + 1}.`), document.createTextNode(event.title));
    const list = element("ul");
    for (const line of event.lines) list.append(element("li", "", line));
    card.append(title, list);
    body.append(card);
  });
  if (shown < events.length) {
    body.append(element("p", "drawer-hint", `Step mode: ${events.length - shown} more step(s). Press “Next step”.`));
  }
}

async function renderSafety() {
  const body = $("drawer-body");
  $("next-step").classList.add("hidden");
  try {
    const safety = await api("GET", `/api/safety/${encodeURIComponent(view.peer)}`);
    body.replaceChildren();
    body.append(element("p", "drawer-hint", `Compare this number with ${view.peer}, in person or by scanning the code.`));
    const groups = safety.number.split(" ");
    const number = element("div", "safety-number");
    for (let row = 0; row < groups.length; row += 4) {
      number.append(element("div", "", groups.slice(row, row + 4).join(" ")));
    }
    const qr = element("img", "qr");
    qr.src = safety.qr;
    qr.alt = "QR code with both full fingerprints";
    body.append(number, qr,
      element("p", "drawer-hint", "The QR code carries both full 512-bit fingerprints, safe even against Grover's algorithm."));
  } catch (error) {
    body.replaceChildren(element("p", "drawer-hint", error.message));
  }
}

function renderDrawer(chat) {
  $("skip-day").classList.toggle("hidden", view.drawerTab !== "confirmation");
  $("drawer-tools").classList.toggle("hidden", false);
  if (view.drawerTab === "safety") {
    if (!$("drawer-body").dataset.safetyFor || $("drawer-body").dataset.safetyFor !== view.peer) {
      $("drawer-body").dataset.safetyFor = view.peer;
      renderSafety();
    }
    return;
  }
  delete $("drawer-body").dataset.safetyFor;
  renderEvents(chat);
}

// ---------- Refreshing ----------

async function refresh() {
  if (!view.token) return;
  try {
    const contacts = await api("GET", "/api/contacts");
    const contactsJson = JSON.stringify(contacts) + view.peer;
    if (contactsJson !== view.lastContacts) {
      view.lastContacts = contactsJson;
      renderContacts(contacts);
    }
    if (view.peer) {
      const chat = await api("GET", `/api/chats/${encodeURIComponent(view.peer)}`);
      const chatJson = JSON.stringify(chat) + view.drawerTab + view.stepMode + view.drawerOpen;
      if (chatJson !== view.lastChat) {
        view.lastChat = chatJson;
        renderChat(chat);
        if (view.drawerOpen) renderDrawer(chat);
      }
    }
  } catch (error) {
    // The next refresh will try again.
  }
}

async function start() {
  view.token = recall(TOKEN_KEY);
  if (view.token) {
    try {
      const me = await api("GET", "/api/me");
      view.username = me.username;
      showApp();
    } catch (error) {
      showLogin();
    }
  }
  setInterval(refresh, REFRESH_MILLISECONDS);
}

start();

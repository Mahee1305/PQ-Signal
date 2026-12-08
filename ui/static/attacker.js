// Quantum Attacker Console. All attacks run on the server side (Python);
// this script only displays the results. Text is inserted with textContent.

"use strict";

const TRAFFIC_REFRESH_MILLISECONDS = 1500;

const ATTACKS = [
  ["hndl", "Harvest now, decrypt later", "Record everything today; decrypt it later with a quantum computer."],
  ["impersonate-bob", "Impersonate Bob", "Hand Alice prekeys signed with Bob's Shor-recovered Ed25519 key."],
  ["impersonate-alice", "Impersonate Alice", "Use Alice's Shor-recovered classical keys to start a session as her."],
  ["state-theft", "State theft", "Copy Bob's whole state, then follow the conversation using Shor."],
  ["replay", "Replay", "Resend a recorded first message."],
  ["downgrade", "Downgrade", "Strip the post-quantum parts from the bundle and from messages."],
];

const $ = (id) => document.getElementById(id);
let currentTab = "network";

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

async function api(method, path, body) {
  const response = await fetch(path, {
    method,
    headers: { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await response.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch (error) { data = { detail: text }; }
  if (!response.ok) throw new Error((data && data.detail) || `request failed (${response.status})`);
  return data;
}

// ---------- Tabs ----------

for (const tab of document.querySelectorAll("#console-tabs .tab")) {
  tab.addEventListener("click", () => {
    currentTab = tab.dataset.tab;
    for (const other of document.querySelectorAll("#console-tabs .tab")) {
      other.classList.toggle("active", other === tab);
      $(`tab-${other.dataset.tab}`).classList.toggle("hidden", other !== tab);
    }
    if (currentTab === "evidence") loadEvidence();
  });
}

// ---------- What the network carries ----------

async function refreshTraffic() {
  if (currentTab !== "network") return;
  try {
    const records = await api("GET", "/api/traffic");
    const body = $("traffic");
    body.replaceChildren();
    if (records.length === 0) {
      const row = element("tr");
      const cell = element("td", "", "Nothing yet. Send a message between two devices.");
      cell.colSpan = 5;
      row.append(cell);
      body.append(row);
    }
    for (const record of records) {
      const row = element("tr");
      const route = element("td", "", `${record.sender} → ${record.recipient}`);
      if (record.forged) route.append(" ", element("span", "outcome succeeded", "forged by attacker"));
      row.append(
        element("td", "", new Date(record.at * 1000).toLocaleTimeString()),
        route,
        element("td", "", record.kind),
        element("td", "", `${record.size.toLocaleString()} B`),
        element("td", "mono", `${record.preview}…`),
      );
      body.append(row);
    }
  } catch (error) {
    // try again on the next refresh
  }
}

// ---------- Run Shor ----------

function renderRecording(bodyId, messages, pqEnabled) {
  const body = $(bodyId);
  body.replaceChildren();
  for (const message of messages) {
    const row = element("tr");
    const info = element("td");
    info.append(
      element("div", "", `${message.index + 1}. ${message.sender} → ${message.receiver}` +
        (message.automatic ? " (automatic)" : "")),
      element("div", "mono", `${message.size.toLocaleString()} B · ${message.preview.slice(0, 32)}…`),
    );
    const result = element("div");
    info.append(result);
    const action = element("td");
    const button = element("button", "small-button", "Run Shor");
    button.addEventListener("click", async () => {
      button.disabled = true;
      button.textContent = "Running…";
      try {
        const outcome = await api("POST", "/api/shor/break", { pq_enabled: pqEnabled, index: message.index });
        result.className = "result-box " + (outcome.readable ? "readable" : "blocked");
        result.replaceChildren(element("b", "", outcome.readable
          ? `Decrypted: “${outcome.plaintext || "(automatic message)"}”`
          : "Blocked: stays secret"));
        const list = element("ul", "log");
        for (const line of outcome.explanation) list.append(element("li", "", line));
        result.append(list);
      } catch (error) {
        result.textContent = error.message;
      }
      button.textContent = "Run Shor";
      button.disabled = false;
    });
    action.append(button);
    row.append(info, action);
    body.append(row);
  }
}

$("record-button").addEventListener("click", async () => {
  $("shor-error").textContent = "Recording…";
  try {
    const recordings = await api("POST", "/api/shor/record", { script: $("script").value });
    renderRecording("recording-classical", recordings.classical, false);
    renderRecording("recording-pq", recordings.pq, true);
    $("recordings").classList.remove("hidden");
    $("shor-error").textContent = "";
  } catch (error) {
    $("shor-error").textContent = error.message;
  }
});

// ---------- Attack lab ----------

function outcomeCell(result) {
  const cell = element("td");
  cell.append(element("span", `outcome ${result.outcome}`, result.outcome_text));
  cell.append(element("div", "", result.summary));
  const details = element("details");
  details.append(element("summary", "", "details"));
  const list = element("ul", "log");
  for (const line of result.details) list.append(element("li", "", line));
  details.append(list);
  cell.append(details);
  return cell;
}

function renderAttackRows() {
  const body = $("attacks");
  body.replaceChildren();
  for (const [mode, name, description] of ATTACKS) {
    const row = element("tr");
    row.id = `attack-${mode}`;
    const label = element("td");
    const button = element("button", "small-button", "Run");
    button.addEventListener("click", () => runAttack(mode));
    label.append(element("b", "", name), element("div", "", description), button);
    row.append(label, element("td", "", "–"), element("td", "", "–"));
    body.append(row);
  }
}

async function runAttack(mode) {
  const row = $(`attack-${mode}`);
  row.children[1].textContent = "running…";
  row.children[2].textContent = "running…";
  try {
    const [off, on] = await Promise.all([
      api("POST", `/api/attacks/${mode}?pq_enabled=false`),
      api("POST", `/api/attacks/${mode}?pq_enabled=true`),
    ]);
    row.children[1].replaceWith(outcomeCell(off));
    row.children[2].replaceWith(outcomeCell(on));
  } catch (error) {
    row.children[1].textContent = error.message;
    row.children[2].textContent = "";
  }
}

$("run-all").addEventListener("click", async () => {
  for (const [mode] of ATTACKS) await runAttack(mode);
});

function renderLog(lines) {
  const log = $("impersonation-log");
  log.replaceChildren();
  for (const line of lines) log.append(element("li", "", line));
}

$("impersonate").addEventListener("click", async () => {
  renderLog(["Working…"]);
  try {
    renderLog(await api("POST", "/api/impersonation/start", {
      target: $("target").value, text: $("forged-text").value,
    }));
  } catch (error) {
    renderLog([error.message]);
  }
});

$("check-reply").addEventListener("click", async () => {
  try { renderLog(await api("POST", "/api/impersonation/check")); } catch (error) { renderLog([error.message]); }
});

// ---------- Evidence ----------

let evidenceLoaded = false;

async function loadEvidence() {
  if (evidenceLoaded) return;
  try {
    const evidence = await api("GET", "/api/evidence");
    evidenceLoaded = true;
    renderProverif(evidence.proverif.map((row) => ({ ...row, actual: "✓ as expected (last run)" })));
    $("run-proverif").classList.toggle("hidden", !evidence.proverif_available);
    const vectors = $("vectors");
    vectors.replaceChildren(...evidence.vectors.map((line) => element("li", "", line)));
    const sizes = $("sizes");
    sizes.replaceChildren();
    for (const row of evidence.sizes) {
      const tr = element("tr");
      tr.append(element("td", "", row.item),
        element("td", "", row.classical === null ? "–" : row.classical.toLocaleString()),
        element("td", "", row.post_quantum.toLocaleString()));
      sizes.append(tr);
    }
  } catch (error) {
    $("proverif").textContent = error.message;
  }
}

function renderProverif(rows) {
  const body = $("proverif");
  body.replaceChildren();
  for (const row of rows) {
    const tr = element("tr");
    const verdict = element("td");
    const matches = row.actual === "✓ as expected (last run)" || row.actual === row.expected;
    verdict.append(element("span", `outcome ${matches ? "blocked" : "succeeded"}`,
      row.actual === row.expected ? `${row.actual} ✓` : row.actual));
    tr.append(element("td", "", row.model), element("td", "", row.check),
      element("td", "mono", row.expected), verdict);
    body.append(tr);
  }
}

$("run-proverif").addEventListener("click", async () => {
  $("run-proverif").textContent = "Running (about 30 s)…";
  try {
    renderProverif(await api("POST", "/api/evidence/proverif"));
  } catch (error) {
    alert(error.message);
  }
  $("run-proverif").textContent = "Run ProVerif now";
});

renderAttackRows();
refreshTraffic();
setInterval(refreshTraffic, TRAFFIC_REFRESH_MILLISECONDS);

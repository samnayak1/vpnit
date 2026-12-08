// vpnit portal: lists the server's clients and adds new ones, drawing with the page's Polymorph elements.
// Served as a file (not inline) so the page's Content-Security-Policy can be script-src 'self'.
"use strict";

const $ = (id) => document.getElementById(id);

let token = new URLSearchParams(location.hash.slice(1)).get("t");
try {
  if (token) sessionStorage.setItem("vpnit-portal-token", token);
  else token = sessionStorage.getItem("vpnit-portal-token");
} catch (e) { /* storage blocked: the token in memory still works */ }
if (location.hash) history.replaceState(null, "", location.pathname);

const NO_TOKEN = ["This page needs its access token", "Open the full link that sudo vpnit portal printed on the server."];

async function api(method, form) {
  const opts = { method, headers: { "X-Vpnit-Token": token || "" } };
  if (form) {
    opts.headers["Content-Type"] = "application/x-www-form-urlencoded";
    opts.body = new URLSearchParams(form).toString();
  }
  const res = await fetch("/api/clients", opts);
  const data = await res.json().catch(() => ({ error: "unexpected response (" + res.status + ")" }));
  if (res.status === 401) alert("noToken", ...NO_TOKEN);
  if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
  return data;
}

function ago(s) {
  if (s == null) return "–";
  if (s < 0) return "never";
  if (s < 60) return s + " s ago";
  if (s < 3600) return Math.floor(s / 60) + " min ago";
  return Math.floor(s / 3600) + " h ago";
}
function bytes(b) {
  if (b == null) return "–";
  const u = ["B", "KiB", "MiB", "GiB", "TiB"]; let i = 0;
  while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
  return (i ? b.toFixed(1) : b) + " " + u[i];
}

function el(tag, attrs, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) if (v !== false && v != null) e.setAttribute(k, v === true ? "" : v);
  for (const c of children) e.append(c);
  return e;
}
/** Replaces a holder's content with new elements (Polymorph draws them); skipped when nothing changed. */
function put(holder, key, make) {
  if (holder.dataset.key === key) return;
  holder.dataset.key = key;
  holder.replaceChildren(...make());
  holder.hidden = holder.childElementCount === 0; // an empty holder would still take a gap in its Stack
}
// Alerts are rebuilt rather than edited: a member draws its own DOM inside itself, so its text can't be replaced in place.
function alert(id, title, body, tone = "danger") {
  put($(id), title ? tone + "\n" + title + "\n" + body : "", () => title ? [el("poly-alert", { tone, title }, body || "")] : []);
}

function table(clients) {
  const head = el("poly-table-head", {}, el("poly-table-row", {},
    ...["Name", "Address", "Status", "Last handshake", "Connected from", "Received / sent", "Added", "Added by"]
      .map((h) => el("poly-table-header", {}, h))));
  const rows = clients.map((c) => {
    const online = c.handshakeSecondsAgo != null && c.handshakeSecondsAgo >= 0 && c.handshakeSecondsAgo < 180;
    const label = c.handshakeSecondsAgo == null ? "unknown" : online ? "online" : c.handshakeSecondsAgo < 0 ? "never connected" : "idle";
    const cell = (...x) => el("poly-table-cell", {}, ...x);
    return el("poly-table-row", {},
      cell(c.name), cell(el("poly-code", {}, c.address)),
      cell(el("poly-badge", { tone: online ? "success" : "neutral", variant: "soft" }, label)),
      cell(ago(c.handshakeSecondsAgo)), cell(c.endpoint ? el("poly-code", {}, c.endpoint) : "–"),
      cell(c.rxBytes == null ? "–" : bytes(c.rxBytes) + " / " + bytes(c.txBytes)),
      cell(c.addedAt ? c.addedAt.replace("T", " ").replace("Z", " UTC") : "–"), cell(c.ownerEmail || "admin"));
  });
  return el("poly-table", { label: "Clients" }, head, el("poly-table-body", {}, ...rows));
}

function render(d) {
  const running = d.serverRunning ? "Server running" : "Server not reachable";
  put($("server"), running, () => [el("poly-badge", { tone: d.serverRunning ? "success" : "danger", variant: "soft" }, running)]);
  put($("clients"), JSON.stringify(d.clients), () => d.clients.length
    ? [table(d.clients)]
    : [el("poly-empty-state", { icon: "device", title: "No clients yet", "heading-level": "3", description: "Add the first one below." })]);
  put($("store"), d.store + d.clients.length, () => [el("poly-text", { size: "sm", tone: "secondary" },
    d.clients.length + (d.clients.length === 1 ? " client" : " clients") + ", stored in " + d.store)]);
}

async function refresh() {
  try { render(await api("GET")); alert("error"); } catch (e) { alert("error", "Something went wrong", e.message); }
}

const field = (name) => document.querySelector(`#addForm [name="${name}"]`);
const value = (name) => (field(name)?.value ?? "").trim();
function clear(name) {
  const f = field(name);
  if (!f) return;
  f.value = "";
  f.dispatchEvent(new Event("input", { bubbles: true }));
}

$("addForm").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const btn = $("addBtn");
  if (btn.hasAttribute("loading")) return;
  btn.setAttribute("loading", "");
  try {
    const r = await api("POST", { name: value("name"), publicKey: value("publicKey") });
    put($("resText"), r.invite, () => [el("poly-text", {}, el("strong", {}, r.name), " gets address ", el("poly-code", {}, r.address), ". " + r.status)]);
    if (r.secret) alert("resNote", "This invite contains the client's private key",
      "Send it privately (not in a group chat or email thread), and only once. It's shown only now.", "warning");
    else alert("resNote", "This invite contains no secret", "The client keeps its own key.", "info");
    put($("invite"), r.invite, () => [el("poly-code-block", { copyable: true, "copy-label": "Copy the invite", "copied-label": "Copied", label: "Invite" }, r.invite)]);
    $("result").hidden = false;
    clear("name"); clear("publicKey");
    alert("error");
    refresh();
  } catch (e) {
    alert("error", "The client wasn't added", e.message);
  } finally {
    btn.removeAttribute("loading");
  }
});

if (!token) alert("noToken", ...NO_TOKEN);
else {
  refresh();
  setInterval(() => { if (!document.hidden) refresh(); }, 5000);
}

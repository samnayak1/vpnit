// vpnit ui: fills the page's Polymorph elements from /api/state and sends the buttons' actions.
// Served as a file (not inline) so the page's Content-Security-Policy can be script-src 'self'.
"use strict";

const $ = (id) => document.getElementById(id);

// The token arrives in the URL fragment (never sent to servers or logged). Keep it for reloads, then hide it.
let token = new URLSearchParams(location.hash.slice(1)).get("t");
try {
  if (token) sessionStorage.setItem("vpnit-token", token);
  else token = sessionStorage.getItem("vpnit-token");
} catch (e) { /* storage blocked: the token in this tab's memory still works */ }
if (location.hash) history.replaceState(null, "", location.pathname);

let state = null;
let busy = false;
let tab = "invite";
let mode = null;        // what the user picked; null until they touch it, so the saved mode shows
let setupOpen = false;  // "Change setup" pressed

async function api(path, form) {
  const opts = { method: form ? "POST" : "GET", headers: { "X-Vpnit-Token": token || "" } };
  if (form) {
    opts.headers["Content-Type"] = "application/x-www-form-urlencoded";
    opts.body = new URLSearchParams(form).toString();
  }
  const res = await fetch(path, opts);
  const data = await res.json().catch(() => ({ error: "unexpected response (" + res.status + ")" }));
  if (res.status === 401) { alert("noToken", "This page needs the access token", "Open the full link that sudo vpnit ui printed in your terminal."); throw new Error(data.error); }
  if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
  return data;
}

function ago(s) {
  if (s < 0) return "never";
  if (s < 60) return s + " s ago";
  return Math.floor(s / 60) + " min " + (s % 60) + " s ago";
}
function bytes(b) {
  if (b == null) return "–";
  const u = ["B", "KiB", "MiB", "GiB"]; let i = 0;
  while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
  return (i ? b.toFixed(1) : b) + " " + u[i];
}


/** Replaces a holder's content with one new element (Polymorph draws it); skipped when nothing changed. */
function put(holder, key, make) {
  if (holder.dataset.key === key) return;
  holder.dataset.key = key;
  const made = make ? make() : [];
  holder.replaceChildren(...(Array.isArray(made) ? made : [made]));
  holder.hidden = holder.childElementCount === 0; // an empty holder would still take a gap in its Stack
}
function el(tag, attrs, text) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) if (v !== false && v != null) e.setAttribute(k, v === true ? "" : v);
  if (text != null) e.textContent = text;
  return e;
}
// Alerts are rebuilt rather than edited: a member draws its own DOM inside itself, so its text can't be replaced in place.
function alert(id, title, body, tone = "danger") {
  put($(id), title ? tone + "\n" + title + "\n" + body : "", () => title ? el("poly-alert", { tone, title }, body || "") : []);
}

function set(e, attr, v) {
  const s = v === true ? "" : v === false || v == null ? null : String(v);
  if (e.getAttribute(attr) === s) return;
  if (s === null) e.removeAttribute(attr); else e.setAttribute(attr, s);
}

function render(s) {
  state = s;
  let status, tone;
  if (s.connected && s.handshakeSecondsAgo >= 0 && s.handshakeSecondsAgo < 180) { status = "Connected"; tone = "success"; }
  else if (s.connected) { status = "Connecting…"; tone = "warning"; }
  else { status = s.configured ? "Disconnected" : "Not set up"; tone = "neutral"; }
  put($("status"), status, () => el("poly-badge", { tone, variant: "soft" }, status));

  $("connWrap").hidden = !s.configured;
  set($("details"), "items", JSON.stringify([
    { term: "Server", detail: s.serverEndpoint || "–" },
    { term: "Your VPN address", detail: s.address || "–" },
    { term: "Routes", detail: s.mode === "full" ? "All traffic" : s.mode === "split" ? "VPN network only" : "–" },
    { term: "Last handshake", detail: s.connected ? ago(s.handshakeSecondsAgo ?? -1) : "–" },
    { term: "Received / sent", detail: s.connected ? bytes(s.rxBytes) + " / " + bytes(s.txBytes) : "–" },
  ]));

  const t = $("toggle");
  set(t, "label", s.connected ? "Disconnect" : "Connect");
  set(t, "tone", s.connected ? "danger" : "accent");
  set(t, "icon", s.connected ? "stop" : "connect");
  set(t, "loading", busy);
  set($("save"), "loading", busy);
  set($("genkey"), "loading", busy);

  $("setupWrap").hidden = s.configured && !setupOpen;
  $("changeWrap").hidden = !s.configured || setupOpen;
  set($("setupCard"), "title", s.configured ? "Change setup" : "Set up");
  if (mode === null && s.mode) set(modeEl(), "value", s.mode);

  put($("key"), s.publicKey || "", () => s.publicKey
    ? el("poly-code-block", { copyable: true, "copy-label": "Copy my key", "copied-label": "Copied", label: "Your public key" }, s.publicKey)
    : el("poly-text", {}, "No key yet."));
  $("genkeyWrap").hidden = !!s.publicKey;
  put($("configPath"), s.configPath || "", () => el("poly-text", { size: "sm", tone: "secondary" }, "Config file: " + s.configPath));

  alert("error", s.error ? "Something went wrong" : s.configError ? "The config file can't be read" : "", s.error || s.configError || "");
  alert("notice", s.notice ? "Done" : "", s.notice || "", "success");
}

async function act(path, form) {
  busy = true; if (state) render(state);
  let ok = false;
  try { render(await api(path, form)); ok = true; }
  catch (e) { alert("error", "Something went wrong", e.message); }
  finally { busy = false; if (state) render(state); }
  return ok;
}

// Found by tag: FormField sets the id of the control it wraps.
const modeEl = () => document.querySelector("poly-choice-card");
const field = (name) => document.querySelector(`[name="${name}"]`);
function clear(name) {
  const f = field(name);
  f.value = "";
  f.dispatchEvent(new Event("input", { bubbles: true }));
}

// A member's callback is a poly-* event on its element; its value is event.detail.
$("toggle").addEventListener("poly-click", () => act(state && state.connected ? "/api/disconnect" : "/api/connect", {}));
$("genkey").addEventListener("poly-click", () => act("/api/key", {}));
$("change").addEventListener("poly-click", () => { setupOpen = true; if (state) render(state); });
$("tabs").addEventListener("poly-change", (e) => { tab = e.detail; });
modeEl().addEventListener("poly-change", (e) => { mode = e.detail; set(modeEl(), "value", mode); });

$("save").addEventListener("poly-click", async () => {
  const m = mode || (state && state.mode) || "split";
  const form = tab === "manual"
    ? { endpoint: field("endpoint").value, server: field("serverKey").value, address: field("myAddress").value, mode: m }
    : { invite: field("invite").value, mode: m };
  if (await act("/api/setup", form)) {
    clear("invite");
    setupOpen = false; mode = null;
    render(state);
  }
});

async function poll() {
  if (!document.hidden && !busy) {
    try { render(await api("/api/state")); } catch (e) { /* shown in the alerts */ }
  }
  setTimeout(poll, 2000);
}
if (!token) alert("noToken", "This page needs the access token", "Open the full link that sudo vpnit ui printed in your terminal.");
else poll();

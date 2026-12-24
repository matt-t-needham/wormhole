import * as box from "./crypto.js";

const POLL_MS = 3000;
const HOUR = 3600;
const RETRY_S = [1, 2, 5, 10, 20, 30];
const STALL_MS = 45000;

const $ = (id) => document.getElementById(id);
const make = (tag, cls, text) => {
  const el = document.createElement(tag);
  if (cls) el.className = cls;
  if (text !== undefined) el.textContent = text;
  return el;
};
const put = (el, text) => { if (el.textContent !== text) el.textContent = text; };
const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

// ── Server ──────────────────────────────────────────────────────────────

/** A refusal with words for the person. Trying the same again won't help. */
class Refused extends Error {}

const SIGNED_OUT = "You're signed out. Reload the page.";

function refusal(status, detail) {
  if (status === 401 || status === 403) return new Refused(SIGNED_OUT);
  return new Refused(status === 507 || status === 503 || status === 400 ? detail : "The HTPC didn't accept it.");
}

async function call(path, body) {
  // With this header Cloudflare Access answers 401 when the login has run out,
  // not with a redirect the page can't follow.
  const headers = { "X-Requested-With": "XMLHttpRequest" };
  const init = body ? { method: "POST", body: JSON.stringify(body), headers: { ...headers, "Content-Type": "application/json" } } : { headers };
  const r = await fetch(path, { ...init, redirect: "manual", signal: AbortSignal.timeout(STALL_MS) });
  if (r.type === "opaqueredirect") throw new Refused(SIGNED_OUT);
  if (r.ok) return r.json();
  const detail = await r.json().then((j) => j.detail, () => "");
  // 5xx other than these two is a restart or a hiccup on the way: worth a retry.
  if (r.status >= 500 && r.status !== 507 && r.status !== 503) throw new Error(`HTTP ${r.status}`);
  if (r.status === 503 && !detail) throw new Error("HTTP 503");
  throw Object.assign(refusal(r.status, detail), { status: r.status });
}

// ── Words ───────────────────────────────────────────────────────────────

const size = (b) => {
  const [n, unit] = b >= 1e9 ? [b / 1e9, "GB"] : b >= 1e6 ? [b / 1e6, "MB"] : [b / 1e3, "KB"];
  if (unit === "KB") return `${b ? Math.max(1, Math.round(n)) : 0} KB`;
  return `${n < 9.95 ? n.toFixed(1) : Math.round(n)} ${unit}`;
};
const count = (n, unit) => `${n} ${unit}${n === 1 ? "" : "s"}`;

/** "today 10:35", or "gone in 5 hours" for the last 12. */
function when(arrived) {
  const left = arrived + state.ttl - (Date.now() / 1000 + state.skew);
  if (left <= 12 * HOUR) {
    if (left >= HOUR) return `gone in ${count(Math.floor(left / HOUR), "hour")}`;
    return `gone in ${count(Math.max(1, Math.floor(left / 60)), "minute")}`;
  }
  const t = new Date(arrived * 1000);
  const yesterday = new Date();
  yesterday.setDate(yesterday.getDate() - 1);
  const day = t.toDateString() === new Date().toDateString() ? "today"
    : t.toDateString() === yesterday.toDateString() ? "yesterday"
    : t.toLocaleDateString("en-US", { weekday: "long" });
  return `${day} ${t.getHours()}:${String(t.getMinutes()).padStart(2, "0")}`;
}
const capital = (s) => s[0].toUpperCase() + s.slice(1);

function label(text) {
  const t = text.trim();
  if (/^https?:\/\/[^/\s]+\S*$/i.test(t) && URL.canParse(t)) return `Link to ${new URL(t).hostname}`;
  return "Pasted text";
}

// ── State ───────────────────────────────────────────────────────────────

const state = { files: [], pastes: [], key: null, maxPaste: 0, ttl: 48 * HOUR, skew: 0, loaded: false };
/** Opened pastes, in this page's memory only: id → {text} or {failed}. */
const opened = new Map();
const copied = new Map(); // paste id → what its action now says
const uploads = []; // newest first

// ── Rows ────────────────────────────────────────────────────────────────

const rows = new Map(); // key → <li>, kept between refreshes so focus survives

function row(key, tag, build) {
  let li = rows.get(key);
  if (!li) {
    li = make("li");
    const el = make(tag, "row");
    const what = make("span", "what");
    li.parts = { el, what, name: make("span", "name"), sub: make("span", "sub") };
    what.append(li.parts.name, li.parts.sub);
    el.append(what);
    li.append(el);
    build?.(li.parts);
    rows.set(key, li);
  }
  return li;
}

function fileRow(f) {
  const li = row(f.id, "a", ({ el }) => {
    el.href = `/files/${f.id}`;
    el.setAttribute("download", "");
  });
  put(li.parts.name, f.name);
  put(li.parts.sub, `${size(f.size)}, ${when(f.arrived)}`);
  li.parts.el.setAttribute("aria-label", `Download ${f.name}, ${li.parts.sub.textContent}`);
  return li;
}

function pasteRow(p) {
  const li = row(p.id, "button", (parts) => {
    parts.el.type = "button";
    parts.action = make("span", "");
    parts.el.append(parts.action);
    parts.el.addEventListener("click", () => copy(p.id));
  });
  const got = opened.get(p.id);
  const text = got?.text;
  put(li.parts.name, text === undefined ? "Pasted text" : label(text));
  put(li.parts.sub, capital(when(p.arrived)) + (got?.failed ? ". This text can't be read." : ""));
  put(li.parts.action, text === undefined ? "" : copied.get(p.id) ?? "Copy");
  li.parts.el.disabled = text === undefined;
  return li;
}

async function copy(id) {
  try {
    await navigator.clipboard.writeText(opened.get(id).text);
    copied.set(id, "Copied");
  } catch (e) {
    console.warn("clipboard:", e);
    copied.set(id, "Couldn't copy");
  }
  render();
}

function uploadRow(u) {
  const li = row(u.key, "div", (parts) => {
    parts.track = make("span", "track");
    parts.track.setAttribute("role", "progressbar");
    parts.track.setAttribute("aria-label", `Sending ${u.file.name}`);
    parts.fill = make("span", "fill");
    parts.track.append(parts.fill);
    parts.what.append(parts.track);
    parts.again = make("button", "again bix-button ghost small", "Try again");
    parts.again.type = "button";
    parts.again.setAttribute("aria-label", `Try again: ${u.file.name}`);
    parts.again.addEventListener("click", () => { u.state = "waiting"; u.error = ""; render(); work(); });
    parts.el.append(parts.again);
  });
  const percent = Math.floor(u.file.size ? (100 * u.sent) / u.file.size : 0);
  const { name, sub, track, fill, again } = li.parts;
  put(name, u.file.name);
  put(sub, u.final ? u.error : `${size(u.file.size)}, ` + {
    waiting: "waiting",
    sending: `${percent}%`,
    retrying: `${percent}%, reconnecting`,
    done: "sent",
    failed: `stopped at ${percent}%. ${u.error}`,
  }[u.state]);
  track.setAttribute("aria-valuenow", percent);
  fill.style.width = `${percent}%`;
  track.hidden = u.state === "failed" && !u.sent;
  again.hidden = u.state !== "failed" || u.final;
  return li;
}

function fill(list, wanted) {
  wanted.forEach((li, i) => { if (list.children[i] !== li) list.insertBefore(li, list.children[i] ?? null); });
  while (list.children.length > wanted.length) list.lastChild.remove();
}

function render() {
  const pastes = state.key ? state.pastes : [];
  for (const side of ["redshift", "blueshift"]) {
    const items = [
      ...state.files.filter((f) => f.side === side).map((f) => [f.arrived, () => fileRow(f)]),
      ...pastes.filter((p) => p.side === side).map((p) => [p.arrived, () => pasteRow(p)]),
    ].sort((a, b) => b[0] - a[0]).map(([, build]) => build());
    const list = side === "redshift" ? [...uploads.map(uploadRow), ...items] : items;
    fill($(side), list);
    $(`${side}-empty`).hidden = !state.loaded || list.length > 0;
  }
  const live = new Set([...uploads.map((u) => u.key), ...state.files.map((f) => f.id), ...state.pastes.map((p) => p.id)]);
  for (const store of [rows, opened, copied]) for (const k of store.keys()) if (!live.has(k)) store.delete(k);
  $("text").disabled = state.loaded && !state.key;
  $("text").placeholder = $("text").disabled ? "Pasting isn't set up" : "Paste text or a link";
  $("send").hidden = !$("text").value.trim() || !state.key;
}

// ── Refreshing ──────────────────────────────────────────────────────────

function notice(text) {
  if ($("notice").textContent !== text) $("notice").textContent = text;
  $("notice").hidden = !text;
}

let asked = 0;
async function refresh() {
  const turn = ++asked;
  let got;
  try {
    got = await call("/api/items");
  } catch (e) {
    if (turn === asked) notice(e instanceof Refused ? e.message : "Can't reach the HTPC. Trying again.");
    return;
  }
  if (turn !== asked) return; // a newer answer is on its way
  notice("");
  Object.assign(state, {
    files: got.files, pastes: got.pastes, ttl: got.ttl, maxPaste: got.max_paste,
    key: box.available ? got.key : null, skew: got.now - Date.now() / 1000, loaded: true,
  });
  for (const u of uploads.filter((u) => u.state === "done")) uploads.splice(uploads.indexOf(u), 1);
  render();
  await openPastes();
}

let opening = false;
async function openPastes() {
  if (opening || !state.key) return;
  opening = true;
  try {
    for (const { id } of state.pastes) {
      if (opened.has(id)) continue;
      let sealed;
      try {
        sealed = await call(`/api/pastes/${id}/read`, await box.readRequest());
      } catch (e) {
        if (e.status === 422) { opened.set(id, { failed: true }); render(); }
        else console.warn("paste", id, e.message); // the next refresh asks again
        continue;
      }
      try {
        opened.set(id, { text: await box.open(id, sealed) });
      } catch (e) {
        console.error("paste", id, "does not open:", e);
        opened.set(id, { failed: true });
      }
      render();
    }
  } finally {
    opening = false;
  }
}

async function loop() {
  for (;;) {
    if (document.visibilityState === "visible") await refresh();
    await sleep(POLL_MS);
  }
}
document.addEventListener("visibilitychange", () => { if (document.visibilityState === "visible") refresh(); });

// ── Uploading ───────────────────────────────────────────────────────────

class Dropped extends Error {}

/** One piece, with progress. XHR, because fetch doesn't report upload progress. */
function sendPiece(u, id, offset, blob) {
  return new Promise((done, fail) => {
    const x = new XMLHttpRequest();
    let stall;
    const alive = () => { clearTimeout(stall); stall = setTimeout(() => x.abort(), STALL_MS); };
    x.open("PUT", `/api/uploads/${id}?offset=${offset}`);
    x.setRequestHeader("X-Requested-With", "XMLHttpRequest");
    x.setRequestHeader("Content-Type", "application/octet-stream");
    x.responseType = "json";
    x.upload.onprogress = (e) => { alive(); u.sent = offset + Math.min(e.loaded, blob.size); render(); };
    x.onloadend = () => {
      clearTimeout(stall);
      if (x.status === 200 && x.response) done(x.response);
      else if (x.status === 507 || x.status === 401 || x.status === 403) fail(refusal(x.status, x.response?.detail));
      else fail(new Dropped(`HTTP ${x.status}`)); // lost, restarted or out of step: begin() finds the place
    };
    alive();
    x.send(blob);
  });
}

async function send(u) {
  const { file } = u;
  let id, attempt = 0;
  for (;;) {
    try {
      // Also after a drop: the server says how much it has, for this or an
      // earlier visit's upload of the same file.
      const begun = await call("/api/uploads", { name: file.name, size: file.size, modified: file.lastModified, id });
      id = begun.id;
      u.state = "sending";
      let { offset, item } = begun;
      u.sent = offset;
      render();
      while (!item) {
        ({ offset, item } = await sendPiece(u, id, offset, file.slice(offset, offset + begun.chunk)));
        u.sent = offset;
        attempt = 0;
        render();
      }
      return;
    } catch (e) {
      if (e instanceof Refused) throw e;
      await file.slice(0, 1).arrayBuffer().catch(() => { throw new Refused("This device can't read the file any more."); });
      if (attempt === RETRY_S.length) throw new Refused("The connection was lost.");
      u.state = "retrying";
      render();
      await Promise.race([sleep(1000 * RETRY_S[attempt++]), new Promise((go) => addEventListener("online", go, { once: true }))]);
    }
  }
}

// One at a time: two copies of one file then can't write to the same upload.
let working = false;
async function work() {
  if (working) return;
  working = true;
  for (let u; (u = uploads.findLast((x) => x.state === "waiting")); ) {
    u.state = "sending";
    render();
    try {
      await send(u);
      u.state = "done";
      u.sent = u.file.size;
      await refresh(); // swaps this row for the finished file
    } catch (e) {
      if (!(e instanceof Refused)) console.error(e);
      u.state = "failed";
      u.error = e instanceof Refused ? e.message : "Something went wrong.";
      render();
    }
  }
  working = false;
}

function add(files, isFolder = []) {
  for (const [i, file] of files.entries()) {
    const folder = Boolean(isFolder[i]);
    uploads.unshift({
      key: box.newId(),
      file, sent: 0, final: folder,
      state: folder ? "failed" : "waiting", error: folder ? "Folders can't be sent." : "",
    });
  }
  render();
  work();
}

// ── Choosing, dropping, pasting ─────────────────────────────────────────

$("choose").addEventListener("change", (e) => {
  add([...e.target.files]);
  e.target.value = ""; // so the same file can be chosen again
});

function dragging(on) {
  document.body.classList.toggle("dragging", on);
  put($("ask"), on ? "Let go to send" : "Drop files anywhere");
}
addEventListener("dragover", (e) => { e.preventDefault(); dragging(true); });
addEventListener("dragleave", (e) => { if (!e.relatedTarget) dragging(false); });
addEventListener("drop", (e) => {
  e.preventDefault();
  dragging(false);
  const d = e.dataTransfer;
  if (d.files.length) {
    const items = [...d.items].filter((i) => i.kind === "file"); // same order as d.files
    return add([...d.files], items.map((i) => i.webkitGetAsEntry?.()?.isDirectory));
  }
  const text = d.getData("text/plain");
  if (text && state.key) {
    $("text").value = text;
    $("text").focus();
    render();
  }
});

$("text").addEventListener("input", () => { $("paste-error").hidden = true; render(); });
$("paste").addEventListener("submit", async (e) => {
  e.preventDefault();
  const text = $("text").value;
  if (!text.trim() || $("send").disabled) return;
  const error = (words) => { put($("paste-error"), words); $("paste-error").hidden = !words; };
  error("");
  if (new TextEncoder().encode(text).length > state.maxPaste) return error("This text is too long. Send it as a file.");
  $("send").disabled = true;
  try {
    const sealed = await box.seal(text, state.key);
    await call("/api/pastes", sealed);
    if ($("text").value === text) $("text").value = "";
    await refresh();
  } catch (err) {
    error(err instanceof Refused ? err.message : "Couldn't send it. Try again.");
  } finally {
    $("send").disabled = false;
    render();
  }
});

render();
loop();

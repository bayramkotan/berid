// The interface of berid. It has no libraries, loads nothing from the network, and never
// turns text from others into markup: everything is built with `h`, which only makes
// text nodes.
"use strict";

const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;

// ---- building ----------------------------------------------------------------

function h(tag, attributes, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attributes ?? {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k === "value") e.value = v;
    else if (k === "checked" || k === "disabled") e[k] = !!v;
    else e.setAttribute(k, v === true ? "" : v);
  }
  e.append(...children.flat(3).filter((c) => c !== null && c !== undefined && c !== false));
  return e;
}

const ICONS = {
  plus: "M12 5v14M5 12h14", search: "M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14zM20 20l-4-4", gear: "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM19 12l2-1.2-1.8-3.2-2.3.8-1.6-1-.4-2.4h-3.8l-.4 2.4-1.6 1-2.3-.8L5 10.800l2 1.200M19 12l2 1.200-1.800 3.200-2.300-.8-1.600 1-.4 2.400h-3.800l-.4-2.400-1.600-1-2.300.8L5 13.200 7 12",
  send: "M4 12l16-7-5 15-3.500-6z", clip: "M19 11l-7.500 7.500a4.500 4.500 0 0 1-6.400-6.400L13 4.300a3 3 0 0 1 4.200 4.200L9.500 16.200a1.400 1.400 0 0 1-2-2l7-7", x: "M6 6l12 12M18 6L6 18", dots: "M12 5.500v.01M12 12v.01M12 18.500v.01", back: "M15 5l-7 7 7 7",
  check: "M5 12.500l4.500 4.500L19 7.500", twice: "M2.500 12.500L7 17l9-9.500M11.500 16l1 1 9-9.500", clock: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 7v5l3 2",
  file: "M6 3h8l5 5v13H6zM14 3v5h5", reply: "M9 7l-5 5 5 5M4 12h9a6 6 0 0 1 6 6v1", smile: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM8.500 14a4 4 0 0 0 7 0M9 9.500v.01M15 9.500v.01", trash: "M5 7h14M10 7V4h4v3M7 7l1 13h8l1-13", copy: "M9 9h11v11H9zM5 15H4V4h11v1", lock: "M6 11h12v9H6zM8.500 11V8a3.500 3.500 0 0 1 7 0v3",
  device: "M4 5h16v11H4zM9 20h6M12 16v4", relay: "M5 4h14v7H5zM5 13h14v7H5zM8.500 7.500v.01M8.500 16.500v.01", person: "M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM4.500 20a7.500 7.500 0 0 1 15 0", group: "M9 11.500a3.500 3.500 0 1 0 0-7 3.500 3.500 0 0 0 0 7zM2.500 19.500a6.500 6.500 0 0 1 13 0M16 4.800a3.500 3.500 0 0 1 0 6.400M18 14a6.500 6.500 0 0 1 3.500 5.500",
  shield: "M12 3l8 3v6c0 5-3.500 8-8 9-4.500-1-8-4-8-9V6zM8.500 12l2.500 2.500 4.500-5", warn: "M12 4l9 16H3zM12 10v4M12 17v.01", save: "M12 4v11M7.500 11l4.500 4.500 4.500-4.500M5 20h14", edit: "M4 20l1-4L16 5l3 3L8 19z", leave: "M14 4H5v16h9M10 12h11M17.500 8.500L21 12l-3.500 3.500", block: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM6 6l12 12", key: "M8 16a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM12 12h9M17 12v3.500M21 12v3", link: "M14 5h5v5M19 5l-9 9M10 6H5v13h13v-5",
};

function svg(path, className, box = "0 0 24 24") {
  const NS = "http://www.w3.org/2000/svg";
  const s = document.createElementNS(NS, "svg");
  s.setAttribute("viewBox", box);
  s.setAttribute("class", className);
  s.setAttribute("aria-hidden", "true");
  const p = document.createElementNS(NS, "path");
  p.setAttribute("d", path);
  s.append(p);
  return s;
}
const icon = (name) => svg(ICONS[name], `icon icon-${name}`);

/** The eight-pointed star that says whether the program is genuine. */
const seal = (verdict) =>
  svg("M12 0l3.515 3.515h4.970v4.970L24 12l-3.515 3.515v4.970h-4.970L12 24l-3.515-3.515H3.515v-4.970L0 12l3.515-3.515V3.515h4.970z", `seal ${verdict ?? ""}`);

const tool = (name, label, onclick, extra) => h("button", { class: "tool", type: "button", title: label, "aria-label": label, onclick, ...extra }, icon(name));

const $ = (s) => document.querySelector(s);

// ---- state -------------------------------------------------------------------

let info; // what `boot` says
let me = null; // address, settings, relay
let view = { chats: [], contacts: [], names: {} };
let chosen = null; // id of the open chat
let talk = { messages: [], progress: {} };
let answering = null; // message we reply to
let facts = null;
let chatProof = null;
let proofOpen = false;
let online = true;
let filter = "";
const drafts = new Map();
const pictures = new Map();

const chatOf = (id) => view.chats.find((c) => c.id === id);
const contactOf = (a) => view.contacts.find((c) => c.address === a);

/** The name to show for a person. Names they gave themselves are marked elsewhere. */
function person(address) {
  if (address === me.address) return t("you");
  return view.names[address] ?? `${address.slice(0, 8)}…`;
}
const title = (c) => (c.group ? c.name || t("new_group") : (c.name ?? c.says ?? `${c.id.slice(0, 8)}…`));

// ---- messages to the person ----------------------------------------------------

function toast(text, bad) {
  const e = h("div", { class: `toast ${bad ? "bad" : ""}` }, text);
  $("#toasts").append(e);
  setTimeout(() => e.remove(), bad ? 6500 : 2600);
}

function explain(e, over = {}) {
  const code = e?.code ?? "other";
  const key = over[code] ?? `e_${code}`;
  return key in TEXT.en ? t(key) : `${t("e_other")}: ${e?.message ?? e}`;
}

/** Runs something and shows the error if it fails. */
async function attempt(work) {
  try {
    return await work();
  } catch (e) {
    if (e?.code !== "locked") toast(explain(e), true);
    return undefined;
  }
}

let lastTrouble = "";
function trouble(e) {
  // The same trouble comes back every few seconds while it lasts.
  const quiet = ["network", "locked"].includes(e.code) || e.code === lastTrouble;
  lastTrouble = e.code;
  setTimeout(() => (lastTrouble = ""), 60_000);
  if (!quiet) toast(explain(e), true);
}

async function copy(text) {
  await navigator.clipboard.writeText(text).catch(() => {
    const area = h("textarea", { value: text });
    document.body.append(area);
    area.select();
    document.execCommand("copy");
    area.remove();
  });
  toast(t("copied"));
}

// ---- dialogs and menus -------------------------------------------------------

function dialog(heading, build, wide) {
  const before = document.activeElement;
  const close = () => {
    veil.remove();
    before?.focus?.();
  };
  const box = h("form", { class: `dialog ${wide ? "wide" : ""}`, role: "dialog", "aria-modal": "true", "aria-label": heading, onsubmit: (e) => e.preventDefault() });
  const veil = h("div", {
    class: "veil",
    onmousedown: (e) => e.target === veil && close(),
    onkeydown: (e) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        close();
      }
    },
  }, box);
  box.append(h("div", { class: "dialog-head" }, h("h2", {}, heading), tool("x", t("close"), close)), ...[build(close, box)].flat());
  $("#layer").append(veil);
  (box.querySelector("input:not([type=checkbox]), select") ?? box.querySelector(".button") ?? box.querySelector("button")).focus();
  return close;
}

/** Asks before something that cannot be taken back. */
function ask(question, yes, work, detail) {
  dialog(question, (close) => [
    detail && h("p", { class: "mono" }, detail),
    h("div", { class: "row end" },
      h("button", { class: "button plain", type: "button", onclick: close }, t("cancel")),
      h("button", { class: "button danger", type: "submit", onclick: () => { close(); attempt(work); } }, yes)),
  ].filter(Boolean));
}

function menu(at, entries) {
  document.querySelector(".menu")?.remove();
  const close = () => {
    m.remove();
    removeEventListener("mousedown", outside, true);
    removeEventListener("keydown", key, true);
  };
  const outside = (e) => m.contains(e.target) || close();
  const key = (e) => {
    if (e.key === "Escape") {
      e.stopPropagation();
      close();
      at.focus();
    }
  };
  const m = h("div", { class: "menu", role: "menu" }, entries.filter(Boolean).map((x) =>
    x instanceof Node ? x : h("button", { type: "button", role: "menuitem", class: x.danger && "danger", onclick: () => { close(); x.run(); } }, icon(x.icon), x.label)));
  m.addEventListener("click", (e) => e.target.closest(".emojis") && close());
  $("#layer").append(m);
  const a = at.getBoundingClientRect();
  const b = m.getBoundingClientRect();
  m.style.left = `${Math.max(8, Math.min(a.left, innerWidth - b.width - 8))}px`;
  m.style.top = `${a.bottom + b.height + 8 > innerHeight ? Math.max(8, a.top - b.height - 4) : a.bottom + 4}px`;
  addEventListener("mousedown", outside, true);
  addEventListener("keydown", key, true);
  m.querySelector("button")?.focus();
}

const field = (label, attributes, hint) => h("label", { class: "field" }, h("span", {}, label), h("input", attributes), hint && h("small", {}, hint));

/** A form that shows its own error and cannot be sent twice at once. */
function form(children, label, work, translate) {
  const error = h("p", { class: "error", role: "alert", hidden: true });
  const button = h("button", { class: "button", type: "submit" }, label);
  const send = async (e) => {
    e?.preventDefault();
    if (button.disabled) return;
    error.hidden = true;
    button.disabled = true;
    try {
      await work();
    } catch (x) {
      error.textContent = typeof x === "string" ? x : explain(x, translate);
      error.hidden = false;
    }
    button.disabled = false;
  };
  button.addEventListener("click", send);
  return [...children, error, button];
}

// ---- first screens -----------------------------------------------------------

function applyPrefs() {
  const p = info.prefs;
  const system = (navigator.language || "en").slice(0, 2);
  language = p.language ?? (system in LANGUAGES ? system : "en");
  document.documentElement.lang = language;
  document.documentElement.dir = language === "ar" ? "rtl" : "ltr";
  const dark = p.theme === "dark" || (p.theme !== "light" && matchMedia("(prefers-color-scheme: dark)").matches);
  document.documentElement.dataset.theme = dark ? "dark" : "light";
}

async function savePrefs(change) {
  Object.assign(info.prefs, change);
  applyPrefs();
  await attempt(() => invoke("set_prefs", { prefs: info.prefs }));
}

function gate(...content) {
  const wall = h("div", { class: "gate-tiles" });
  // Any 32 letters make a tile; these are not addresses of anybody.
  const letters = "abcdefghijklmnopqrstuvwxyz234567";
  let x = 2463534242;
  const next = () => ((x ^= x << 13), (x ^= x >>> 17), (x ^= x << 5), (x >>> 0) % 32);
  for (let i = 0; i < 130; i++) wall.append(tile(Array.from({ length: 32 }, () => letters[next()]).join(""), 104));
  const choose = (l) => async () => {
    await savePrefs({ language: l });
    start();
  };
  $("#app").replaceChildren(h("div", { class: "gate" },
    h("div", { class: "gate-wall", "aria-hidden": "true" }, wall),
    h("div", { class: "gate-body" }, h("form", { class: "gate-form", onsubmit: (e) => e.preventDefault() },
      h("h1", {}, language === "ar" ? "بريد" : "berid"), content,
      h("div", { class: "gate-language" }, Object.entries(LANGUAGES).map(([k, n]) =>
        h("button", { type: "button", lang: k, "aria-pressed": String(language === k), onclick: choose(k) }, n)))))));
  $(".gate-form input")?.focus();
}

function welcome() {
  gate(
    h("h2", {}, t("tagline")), h("p", {}, t("pitch")),
    h("button", { class: "button", type: "button", onclick: newIdentity }, t("start_new")),
    h("button", { class: "button plain", type: "button", onclick: fromBackup }, t("start_restore")));
}

function twoPassphrases(first, second) {
  if ([...first.value].length < 8) throw t("passphrase_short");
  if (first.value !== second.value) throw t("passphrase_differs");
}

const secret = (label, hint, autocomplete = "new-password") => field(label, { type: "password", autocomplete }, hint);

function newIdentity() {
  const name = field(t("nickname"), { maxlength: 40, autocomplete: "off" }, t("nickname_hint"));
  const a = secret(t("passphrase"), t("passphrase_hint"));
  const b = secret(t("passphrase_again"));
  const relay = field(t("relay"), { value: info.relay, type: "url", spellcheck: "false" });
  const value = (f) => f.querySelector("input");
  gate(h("h2", {}, t("start_new")), form([name, a, b, h("details", {}, h("summary", {}, t("advanced")), relay)], t("create"), async () => {
    twoPassphrases(value(a), value(b));
    me = await invoke("create", { passphrase: value(a).value, nickname: value(name).value, relay: value(relay).value });
    await enter();
    myAddress();
  }), h("button", { class: "button plain", type: "button", onclick: welcome }, t("back")));
}

function fromBackup() {
  const old = secret(t("backup_pass"), null, "off");
  const a = secret(t("passphrase_new"), t("passphrase_hint"));
  const b = secret(t("passphrase_again"));
  const value = (f) => f.querySelector("input");
  gate(h("h2", {}, t("start_restore")), h("p", {}, t("restore_hint")), form([old, a, b], t("choose_backup"), async () => {
    twoPassphrases(value(a), value(b));
    const out = await invoke("restore", { old: value(old).value, passphrase: value(a).value });
    if (out) {
      me = out;
      await enter();
    }
  }, { unlock: "e_unlock_backup" }), h("button", { class: "button plain", type: "button", onclick: welcome }, t("back")));
}

function locked() {
  const pass = secret(t("passphrase"), null, "current-password");
  gate(h("h2", {}, t("locked")), form([pass], t("unlock"), async () => {
    me = await invoke("unlock", { passphrase: pass.querySelector("input").value });
    await enter();
  }));
}

function start() {
  if (me) return main();
  info.exists ? locked() : welcome();
}

async function enter() {
  info.exists = true;
  online = true;
  await refresh();
  main();
}

async function lockNow() {
  await invoke("lock");
  me = null;
  chosen = answering = facts = chatProof = null;
  proofOpen = false;
  view = { chats: [], contacts: [], names: {} };
  talk = { messages: [], progress: {} };
  drafts.clear();
  pictures.clear();
  $("#layer").replaceChildren();
  locked();
}

// ---- main window -------------------------------------------------------------

async function refresh() {
  view = await invoke("overview");
  if (chosen && !chatOf(chosen)) chosen = null;
  if (chosen) {
    talk = await invoke("conversation", { chat: chosen });
    if (document.hasFocus() && chatOf(chosen).unread && chatOf(chosen).status === "accepted") {
      invoke("mark_read", { chat: chosen }).catch(() => {});
      chatOf(chosen).unread = 0;
    }
    if (proofOpen) chatProof = await invoke("proof", { chat: chosen });
  }
}

function main() {
  $("#app").replaceChildren(h("div", { class: "main" },
    h("nav", { class: "side" },
      h("div", { class: "side-head" }, h("h1", {}, language === "ar" ? "بريد" : "berid"),
        tool("plus", t("new_chat"), () => newChat()), tool("gear", t("settings"), openSettings)),
      h("div", { class: "search" }, icon("search"), h("input", { type: "search", placeholder: t("search"), "aria-label": t("search"), value: filter, oninput: (e) => { filter = e.target.value; drawList(); } })),
      h("div", { class: "list" }),
      h("button", { class: "genuine", type: "button", onclick: showGenuine }),
      h("div", { class: "me-row" })),
    h("main", { class: "talk" })));
  drawAll();
}

function drawAll() {
  if (!$(".main")) return;
  drawList();
  drawSide();
  drawTalk();
  drawProof();
}

function when(seconds) {
  const d = new Date(seconds * 1000);
  const days = Math.round((new Date().setHours(0, 0, 0, 0) - new Date(d).setHours(0, 0, 0, 0)) / 864e5);
  if (days <= 0) return d.toLocaleTimeString(language, { hour: "2-digit", minute: "2-digit" });
  if (days < 7) return d.toLocaleDateString(language, { weekday: "short" });
  return d.toLocaleDateString(language, { day: "numeric", month: "short" });
}

function noteText(m) {
  const n = m.note;
  const own = m.from === me.address;
  const kind = own && n.code !== "restarted" ? "own_" : n.who === me.address && n.code !== "left" ? "you_" : "";
  return t(`n_${kind}${n.code}`, person(m.from), n.who ? person(n.who) : n.name);
}

function preview(m) {
  if (!m) return "";
  if (m.note) return noteText(m);
  if (m.deleted) return t("deleted");
  const own = m.from === me.address ? `${t("you")}: ` : "";
  return own + (m.text || m.file?.name || "");
}

function drawList() {
  const wanted = filter.trim().toLocaleLowerCase(language);
  const fits = (c) => !wanted || `${title(c)} ${c.id}`.toLocaleLowerCase(language).includes(wanted);
  const entry = (c) => h("button", { class: "entry", type: "button", "aria-current": String(c.id === chosen), "data-chat": c.id, onclick: () => choose(c.id) },
    tile(c.id, 44),
    h("span", { class: "grow" },
      h("span", { class: "row" }, h("b", { class: "grow cut", dir: "auto" }, title(c)), c.last && h("time", {}, when(c.last.time))),
      h("span", { class: "row" }, h("span", { class: "under grow cut", dir: "auto" }, c.status === "blocked" ? t("blocked") : preview(c.last)),
        c.unread > 0 && h("span", { class: "badge" }, String(Math.min(c.unread, 999))))));
  const all = view.chats.filter(fits);
  const requests = all.filter((c) => c.status === "request");
  const rest = all.filter((c) => c.status !== "request" && (c.status !== "blocked" || wanted));
  $(".list").replaceChildren(...[
    requests.length > 0 && h("h2", {}, t("requests")), ...requests.map(entry),
    requests.length > 0 && rest.length > 0 && h("h2", {}, ""), ...rest.map(entry),
    !view.chats.length && h("div", { class: "side-empty" }, h("h3", {}, t("empty_title")), h("p", {}, t("empty_text")),
      h("button", { class: "button", type: "button", onclick: () => newChat() }, icon("plus"), t("new_chat"))),
  ].filter(Boolean));
}

function drawSide() {
  const v = facts?.app.verdict;
  $(".genuine").replaceChildren(seal(v), h("span", { class: "grow" }, t(v ? `app_${v}` : "app_wait")));
  $(".me-row").replaceChildren(
    h("button", { class: "row grow", type: "button", title: t("my_address"), onclick: myAddress }, tile(me.address, 34),
      h("span", { class: "grow cut", dir: "auto" }, h("b", {}, me.settings.nickname ?? t("my_address")))),
    tool("lock", t("s_lock_now"), lockNow));
}

async function choose(id) {
  keepDraft();
  chosen = id;
  answering = null;
  talk = { messages: [], progress: {} };
  chatProof = null;
  await attempt(refresh);
  drawAll();
  toEnd();
  $(".compose textarea")?.focus();
}

function keepDraft() {
  const area = $(".compose textarea");
  if (area && area.dataset.chat) drafts.set(area.dataset.chat, area.value);
}

// ---- conversation ------------------------------------------------------------

function routeState() {
  if (facts?.intercepted) return ["bad", "route_bad"];
  if (!online || (facts && !facts.route)) return ["", "route_off"];
  if (!facts) return ["", "route_wait"];
  return ["good", facts.route.tls ? "route_ok" : "route_local"];
}

function drawRoute(c) {
  const [state, text] = routeState();
  const ip = facts?.route?.ip;
  const station = (name, label) => h("span", { class: "station" }, icon(name), h("span", { class: "cut", dir: "auto" }, label));
  const other = c.group ? t("station_group", Math.max(0, c.members.length - 1)) : title(c);
  return h("button", { class: `route ${state}`, type: "button", title: t("proof_open"), "aria-label": `${t("proof_open")}: ${t(text)}`, onclick: toggleProof },
    station("device", t("station_you")), h("span", { class: "way", id: "way1" }, h("i")),
    station(state === "bad" ? "warn" : "relay", ip ? ip : t(text)), h("span", { class: "way", id: "way2" }, h("i")),
    station(c.group ? "group" : "person", other));
}

/** Lets a dot travel along the route when something really went out or came in. */
function ride(direction) {
  const ways = [$("#way1"), $("#way2")];
  if (!ways[0]) return;
  const order = direction === "out" ? ways : ways.reverse();
  order.forEach((w, i) => {
    w.className = "way";
    void w.offsetWidth;
    w.classList.add(direction, ...(i ? ["late"] : []));
  });
}

const near = (box) => box.scrollHeight - box.scrollTop - box.clientHeight < 90;
function toEnd() {
  const box = $(".messages");
  if (box) box.scrollTop = box.scrollHeight;
}

function drawTalk() {
  const root = $(".talk");
  const c = chatOf(chosen);
  $(".main").classList.toggle("in-chat", !!c);
  if (!c) {
    root.replaceChildren(h("div", { class: "nothing" }, tile(me.address, 120), h("h2", {}, view.chats.length ? t("pick_chat") : t("empty_title")), !view.chats.length && h("p", {}, t("empty_text")),
      h("button", { class: "button", type: "button", onclick: myAddress }, t("my_address"))));
    return;
  }
  const old = $(".messages");
  const stay = old && old.dataset.chat === c.id && !near(old) ? old.scrollTop : null;
  const sub = c.group ? t("members", c.members.length) : c.name && c.says && c.says !== c.name ? t("says", c.says) : null;
  const head = h("header", { class: "talk-head" },
    h("div", { class: "talk-title" },
      tool("back", t("back"), () => { keepDraft(); chosen = null; proofOpen = false; drawAll(); }, { class: "tool only-narrow" }),
      tile(c.id, 40),
      h("div", { class: "grow" }, h("h2", { class: "cut", dir: "auto" }, title(c), c.verified && h("span", { class: "compared", title: t("p_compared_done") }, icon("shield"))), sub && h("p", { class: "under cut" }, sub)),
      tool("shield", t("proof_open"), toggleProof, { "aria-expanded": String(proofOpen) }),
      tool("dots", t("more"), (e) => chatMenu(e.currentTarget, c))),
    drawRoute(c));
  const list = h("div", { class: "messages", "data-chat": c.id, "data-head": headOf(c), role: "log" }, drawMessages(c));
  root.replaceChildren(head, list, drawBottom(c));
  list.scrollTop = stay ?? list.scrollHeight;
  sizeArea();
}

/** What the head of a chat shows; if it changes, the whole chat is drawn again. */
const headOf = (c) => JSON.stringify([title(c), c.says, c.verified, c.members.length]);

/** Redraws the messages alone, so that what is being typed stays as it is. */
function updateTalk() {
  const c = chatOf(chosen);
  const list = $(".messages");
  const area = $(".compose textarea");
  const writable = c && c.status === "accepted" && !c.left;
  if (!c || !list || list.dataset.chat !== c.id || !area || !writable) return drawTalk();
  if (list.dataset.head !== headOf(c)) {
    const typing = document.activeElement === area;
    keepDraft();
    drawTalk();
    if (typing) $(".compose textarea")?.focus();
    return undefined;
  }
  const stay = near(list) ? null : list.scrollTop;
  list.replaceChildren(...drawMessages(c));
  list.scrollTop = stay ?? list.scrollHeight;
}

function updateRoute() {
  const c = chatOf(chosen);
  if (c) $(".route")?.replaceWith(drawRoute(c));
}

function drawMessages(c) {
  const out = [];
  let day = "";
  let before = null;
  for (const m of talk.messages) {
    const d = new Date(m.time * 1000);
    if (d.toDateString() !== day) {
      day = d.toDateString();
      before = null;
      out.push(h("div", { class: "day" }, dayName(d)));
    }
    if (m.note) {
      out.push(h("div", { class: "note", dir: "auto" }, noteText(m)));
      before = null;
      continue;
    }
    const first = !before || before.from !== m.from || m.time - before.time > 600;
    out.push(drawMessage(c, m, first));
    before = m;
  }
  return out;
}

function dayName(d) {
  const days = Math.round((new Date().setHours(0, 0, 0, 0) - new Date(d).setHours(0, 0, 0, 0)) / 864e5);
  if (days === 0) return t("today");
  if (days === 1) return t("yesterday");
  return d.toLocaleDateString(language, { weekday: "long", day: "numeric", month: "long", year: "numeric" });
}

const MARKS = { Queued: "clock", Sent: "check", Delivered: "twice", Read: "twice" };

function drawMessage(c, m, first) {
  const own = m.from === me.address;
  const answered = m.reply && talk.messages.find((x) => x.id === m.reply);
  const counts = new Map();
  for (const [who, e] of Object.entries(m.reactions ?? {})) counts.set(e, [...(counts.get(e) ?? []), who]);
  const canAct = !m.deleted && !c.left && c.status === "accepted";
  return h("div", { class: `message ${own ? "own" : ""} ${first ? "first" : ""}`, "data-id": m.id },
    !own && c.group && (first ? tile(m.from, 28) : h("span", { class: "gap" })),
    h("div", { class: "bubble" },
      !own && c.group && first && h("div", { class: "who", dir: "auto" }, person(m.from)),
      m.reply && h("button", { class: "quote", type: "button", onclick: () => jump(m.reply) }, answered ? [h("b", {}, person(answered.from)), h("span", { dir: "auto" }, preview(answered).slice(0, 140))] : "…"),
      m.file && drawFile(c, m),
      m.deleted ? h("div", { class: "text gone" }, t("deleted")) : m.text && h("div", { class: "text", dir: "auto" }, linked(m.text)),
      h("div", { class: "meta" }, h("time", {}, new Date(m.time * 1000).toLocaleTimeString(language, { hour: "2-digit", minute: "2-digit" })),
        own && h("span", { title: t(`st_${m.delivery}`), "aria-label": t(`st_${m.delivery}`), role: "img", class: m.delivery === "Read" ? "read" : "" }, icon(MARKS[m.delivery] ?? "check"))),
      counts.size > 0 && h("div", { class: "reactions" }, [...counts].map(([e, who]) => {
        const mine = who.includes(me.address);
        return h("button", { type: "button", "aria-pressed": String(mine), title: who.map(person).join(", "), onclick: () => canAct && react(m, mine ? "" : e) }, who.length > 1 ? `${e} ${who.length}` : e);
      }))),
    h("div", { class: "actions" },
      canAct && tool("reply", t("reply"), () => answer(m)),
      tool("dots", t("more"), (e) => messageMenu(e.currentTarget, m, own, canAct))));
}

/** Makes web addresses clickable. They open in the browser, after a question. */
function linked(text) {
  return text.split(/(https?:\/\/[^\s<>"]+[^\s<>".,;:!?)\]}'])/g).map((part, i) =>
    i % 2 ? h("a", { role: "link", tabindex: "0", onclick: () => openLink(part), onkeydown: (e) => e.key === "Enter" && openLink(part) }, part) : part);
}
function openLink(link) {
  let shown = link;
  try {
    shown = new URL(link).href; // look-alike letters become visible
  } catch { return; }
  dialog(t("link_ask"), (close) => [h("p", { class: "mono", dir: "ltr" }, shown), h("div", { class: "row end" },
    h("button", { class: "button plain", type: "button", onclick: close }, t("cancel")),
    h("button", { class: "button", type: "submit", onclick: () => { close(); attempt(() => invoke("open_link", { link: shown })); } }, t("open")))]);
}

const size = (n) => (n < 1024 * 1024 ? `${Math.max(1, Math.round(n / 1024))} KB` : `${(n / 1048576).toFixed(1)} MB`);

function drawFile(c, m) {
  const f = m.file;
  const step = talk.progress[m.id];
  if (f.ready && f.mime.startsWith("image/") && !step) {
    const img = h("img", { class: "picture", alt: f.name });
    const show = (data) => {
      img.src = data;
      img.onclick = () => $("#layer").append(h("div", { class: "viewer", tabindex: "0", onclick: (e) => e.currentTarget.remove() }, h("img", { src: data, alt: f.name })));
      img.onload = () => { const box = $(".messages"); if (box && box.scrollHeight - box.scrollTop - box.clientHeight < 450) toEnd(); };
    };
    if (pictures.has(m.id)) show(pictures.get(m.id));
    else invoke("picture", { chat: c.id, message: m.id }).then((d) => { pictures.set(m.id, d); show(d); }).catch(() => {});
    return img;
  }
  const state = step ? `${t(m.from === me.address ? "sending" : "arriving")} ${Math.round((step[0] / step[1]) * 100)}%` : f.ready ? size(f.size) : `${size(f.size)}, ${t("not_here")}`;
  return h("button", { class: "file", type: "button", disabled: !f.ready || !!step, title: f.ready ? t("save_file") : null, onclick: () => saveFile(m) },
    icon(f.ready && !step ? "save" : "file"),
    h("span", { class: "grow" }, h("b", { dir: "auto" }, f.name), h("small", {}, state), step && h("progress", { max: step[1], value: step[0] })));
}

const saveFile = (m) => attempt(async () => {
  const path = await invoke("save_file", { chat: chosen, message: m.id, name: m.file.name });
  if (path) toast(t("saved_to", path));
});

function jump(id) {
  const e = document.querySelector(`[data-id="${CSS.escape(id)}"]`);
  e?.scrollIntoView({ block: "center", behavior: "smooth" });
}

const react = (m, emoji) => attempt(async () => {
  await invoke("react", { chat: chosen, message: m.id, emoji });
  await redraw();
});

function messageMenu(at, m, own, canAct) {
  menu(at, [
    canAct && h("div", { class: "emojis" }, ["👍", "❤️", "😂", "😮", "😢", "🤲"].map((e) => h("button", { type: "button", "aria-label": `${t("react")} ${e}`, onclick: () => react(m, e) }, e))),
    canAct && { icon: "reply", label: t("reply"), run: () => answer(m) },
    m.text && { icon: "copy", label: t("copy_text"), run: () => copy(m.text) },
    m.file?.ready && { icon: "save", label: t("save_file"), run: () => saveFile(m) },
    !m.deleted && { icon: "trash", label: t("delete"), danger: true, run: () => ask(t(own && canAct ? "delete_ask" : "delete_here_ask"), t("delete"), async () => { await invoke("delete", { chat: chosen, message: m.id }); await redraw(); }) },
  ]);
}

function answer(m) {
  answering = m;
  keepDraft();
  $(".compose")?.replaceWith(drawBottom(chatOf(chosen)));
  sizeArea();
  $(".compose textarea").focus();
}

function drawBottom(c) {
  if (c.left) return h("div", { class: "banner" }, h("p", {}, t("left")), h("div", {}, h("button", { class: "button plain small", type: "button", onclick: () => clearChat(c) }, icon("trash"), t("clear"))));
  const go = (command) => attempt(async () => {
    await invoke(command, { chat: c.id });
    await redraw();
  });
  if (c.status === "blocked") return h("div", { class: "banner" }, h("p", {}, t("blocked")), h("div", {}, h("button", { class: "button plain small", type: "button", onclick: () => go("accept") }, t("unblock"))));
  if (c.status === "request") {
    return h("div", { class: "banner" },
      h("h3", { dir: "auto" }, c.group ? t("request_group") : t("request_title", c.says ?? c.id.slice(0, 8))), !c.group && h("p", { class: "mono", dir: "ltr" }, c.id), h("p", {}, t("request_text")),
      h("div", { class: "row" }, h("button", { class: "button", type: "button", onclick: async () => { await go("accept"); if (!c.group && !c.name) nameContact(c); } }, t("accept")),
        h("button", { class: "button plain", type: "button", onclick: () => go("block") }, t("block"))));
  }
  const area = h("textarea", { rows: "1", placeholder: t("write"), "aria-label": t("write"), dir: "auto", "data-chat": c.id, value: drafts.get(c.id) ?? "", oninput: sizeArea,
    onkeydown: (e) => {
      if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
        e.preventDefault();
        submit();
      } else if (e.key === "Escape" && answering) stopAnswer();
    },
    onpaste: pasted });
  return h("div", { class: "compose" },
    answering && h("div", { class: "answer" }, h("div", { class: "quote" }, h("b", { dir: "auto" }, answering.from === me.address ? t("reply_own") : t("reply_to", person(answering.from))), h("span", { class: "cut", dir: "auto" }, preview(answering).slice(0, 120))), tool("x", t("cancel"), stopAnswer)),
    h("div", { class: "compose-row" }, tool("clip", t("attach"), attach, { class: "tool clip" }), area,
      h("button", { class: "send", type: "button", title: t("send"), "aria-label": t("send"), onclick: submit }, icon("send"))));
}

function stopAnswer() {
  answering = null;
  keepDraft();
  $(".compose")?.replaceWith(drawBottom(chatOf(chosen)));
  sizeArea();
  $(".compose textarea").focus();
}

function sizeArea() {
  const a = $(".compose textarea");
  if (!a) return;
  a.style.height = "auto";
  a.style.height = `${a.scrollHeight + 3}px`;
}

let busy = false;
async function submit() {
  const area = $(".compose textarea");
  const text = area.value.trim();
  if (!text || busy) return;
  busy = true;
  const reply = answering?.id ?? null;
  area.value = "";
  sizeArea();
  try {
    await invoke("send", { chat: chosen, text, reply });
    drafts.delete(chosen);
    if (answering) stopAnswer();
    await redraw();
    toEnd();
  } catch (e) {
    if (!area.value) area.value = text; // nothing that was typed gets lost
    sizeArea();
    toast(explain(e), true);
  }
  busy = false;
}

async function sendFiles(command, more = {}) {
  await attempt(async () => {
    const n = await invoke(command, { chat: chosen, reply: answering?.id ?? null, ...more });
    if (n && answering) stopAnswer();
    await redraw();
    toEnd();
  });
}
const attach = () => sendFiles("attach");

function pasted(e) {
  const item = [...(e.clipboardData?.items ?? [])].find((i) => i.type.startsWith("image/"));
  if (!item) return;
  e.preventDefault();
  const reader = new FileReader();
  reader.onload = () => sendFiles("send_pasted", { data: String(reader.result).split(",")[1] });
  reader.readAsDataURL(item.getAsFile());
}

function clearChat(c) {
  ask(t("clear_ask"), t("delete"), async () => {
    await invoke("forget", { chat: c.id });
    if (c.group && c.left) chosen = null;
    await redraw();
  });
}

function nameContact(c) {
  dialog(t(c.name ? "rename" : "ask_add"), (close) => {
    const name = field(t("name"), { maxlength: 40, value: c.name ?? c.says ?? "", autocomplete: "off" });
    return form([name], t("save"), async () => {
      const value = name.querySelector("input").value;
      if (c.group) await invoke("rename_room", { chat: c.id, name: value });
      else await invoke("add_contact", { name: value, address: c.id });
      close();
      await redraw();
      drawTalk();
    });
  });
}

function chatMenu(at, c) {
  const admin = c.group && c.admin === me.address && !c.left;
  const normal = c.status === "accepted" && !c.left;
  menu(at, [
    (admin || !c.group) && { icon: "edit", label: t("rename"), run: () => nameContact(c) },
    admin && { icon: "plus", label: t("add_people"), run: () => addPeople(c) },
    !c.group && normal && { icon: "key", label: t("restart"), run: () => ask(t("restart_ask"), t("restart"), async () => { await invoke("restart_chat", { address: c.id }); await redraw(); }) },
    { icon: "trash", label: t("clear"), run: () => clearChat(c) },
    c.group && normal && { icon: "leave", label: t(admin ? "close_group" : "leave"), danger: true, run: () => ask(t(admin ? "close_ask" : "leave_ask"), t(admin ? "close_group" : "leave"), async () => { await invoke("leave_room", { chat: c.id }); await redraw(); }) },
    c.status !== "blocked" && !admin && !c.left && { icon: "block", label: t("block"), danger: true, run: () => ask(t("block_ask", title(c)), t("block"), async () => { await invoke("block", { chat: c.id }); await redraw(); }) },
  ]);
}

// ---- new chats ---------------------------------------------------------------

function peopleList(contacts) {
  return h("div", { class: "people" }, contacts.length ? contacts.map((c) => h("label", {}, h("input", { type: "checkbox", value: c.address }), tile(c.address, 32), h("span", { class: "cut", dir: "auto" }, person(c.address)))) : h("p", { class: "hint" }, t("no_contacts")));
}
const picked = (list) => [...list.querySelectorAll("input:checked")].map((i) => i.value);
const friends = () => view.contacts.filter((c) => c.status === "accepted").sort((a, b) => person(a.address).localeCompare(person(b.address), language));

function newChat(which = "person", text = "") {
  dialog(t("new_chat"), (close, box) => {
    const tabs = h("div", { class: "tabs", role: "tablist" });
    const body = h("div", { class: "dialog-body" });
    body.style.display = "grid";
    body.style.gap = "16px";
    const show = (kind) => {
      tabs.replaceChildren(...["person", "group"].map((k) => h("button", { type: "button", role: "tab", "aria-selected": String(k === kind), onclick: () => show(k) }, t(`new_${k}`))));
      if (kind === "person") {
        const seen = h("div", { class: "row", hidden: true });
        const address = field(t("address_or_link"), { value: text, spellcheck: "false", autocomplete: "off", dir: "ltr", oninput: look });
        const name = field(t("name"), { maxlength: 40, autocomplete: "off" });
        async function look() {
          const a = await invoke("address", { text: address.querySelector("input").value }).catch(() => null);
          seen.hidden = !a;
          if (a) seen.replaceChildren(tile(a, 56), h("span", { class: "mono hint", dir: "ltr" }, a));
          return a;
        }
        body.replaceChildren(...form([address, seen, name], t("add"), async () => {
          const a = await invoke("address", { text: address.querySelector("input").value });
          await invoke("add_contact", { name: name.querySelector("input").value, address: a });
          close();
          await choose(a);
        }));
        if (text) look();
        address.querySelector("input").focus();
      } else {
        const name = field(t("group_name"), { maxlength: 40, autocomplete: "off" });
        const list = peopleList(friends());
        body.replaceChildren(...form([name, h("div", { class: "field" }, h("span", {}, t("choose_people")), list)], t("make_group"), async () => {
          const id = await invoke("create_room", { name: name.querySelector("input").value, people: picked(list) });
          close();
          await choose(id);
        }));
        name.querySelector("input").focus();
      }
    };
    show(which);
    return [tabs, body];
  });
}

function addPeople(c) {
  dialog(t("add_people"), (close) => {
    const list = peopleList(friends().filter((x) => !c.members.includes(x.address)));
    return form([list], t("add"), async () => {
      await invoke("add_to_room", { chat: c.id, people: picked(list) });
      close();
      await redraw();
      drawAll();
    });
  });
}

const spaced = (a) => a.match(/.{1,4}/g).join(" ");
const invitation = () => `https://berid.link/#${me.address}`;

function myAddress() {
  dialog(t("my_address"), () => {
    const code = h("div", { class: "qr" });
    invoke("qr", { text: invitation() }).then((rows) => {
      const n = rows.length;
      const path = rows.flatMap((r, y) => r.map((d, x) => (d ? `M${x} ${y}h1v1h-1z` : ""))).join("");
      const s = svg(path, "", `0 0 ${n} ${n}`);
      s.setAttribute("fill", "#0d2257");
      code.append(s);
    }).catch(() => code.remove());
    return [
      h("div", { class: "mine" }, tile(me.address, 148), h("div", { class: "mono" }, spaced(me.address))),
      h("p", { class: "hint" }, t("share_hint")), code,
      h("div", { class: "row end" },
        h("button", { class: "button plain", type: "button", onclick: () => copy(me.address) }, icon("copy"), t("copy")),
        h("button", { class: "button", type: "button", onclick: () => copy(invitation()) }, icon("copy"), t("copy_link"))),
    ];
  });
}

// ---- proof -------------------------------------------------------------------

async function toggleProof() {
  proofOpen = !proofOpen;
  if (proofOpen) chatProof = await attempt(() => invoke("proof", { chat: chosen }));
  drawProof();
  $(".route")?.setAttribute("aria-expanded", String(proofOpen));
}

const factRow = (label, value) => value && [h("dt", {}, label), h("dd", {}, value)];
const clock = (s) => new Date(s * 1000).toLocaleTimeString(language, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
const dateTime = (s) => new Date(typeof s === "number" ? s * 1000 : s).toLocaleString(language, { dateStyle: "medium", timeStyle: "short" });

function drawProof() {
  const c = chatOf(chosen);
  const open = proofOpen && !!c;
  $(".main").classList.toggle("with-proof", open);
  const old = $(".proof");
  if (!open) return old?.remove();
  const top = old?.scrollTop ?? 0;
  const panel = h("aside", { class: "proof", "aria-label": t("proof") },
    h("div", { class: "proof-head" }, h("h2", {}, t("proof")), tool("x", t("close"), toggleProof)),
    drawKeys(c), chatProof && drawCode(c), drawWay(), chatProof && drawWire());
  old ? old.replaceWith(panel) : $(".main").append(panel);
  panel.scrollTop = top;
}

function drawKeys(c) {
  if (!chatProof) return h("section", {}, h("p", {}, t("p_none")));
  const admin = c.group && c.admin === me.address && !c.left;
  return h("section", {}, h("h3", {}, t("p_keys")),
    chatProof.members.map((a) => h("div", { class: "holder" }, tile(a, 42),
      h("div", { class: "grow" }, h("b", { dir: "auto" }, person(a)), c.group && a === c.admin && h("span", { class: "hint" }, ` ${t("maker")}`), h("div", { class: "mono", dir: "ltr" }, a)),
      admin && a !== me.address && tool("x", t("remove"), () => ask(t("remove_ask", person(a)), t("remove"), async () => { await invoke("remove_from_room", { chat: c.id, who: a }); await redraw(); })))),
    h("p", {}, t("p_keys_text")), chatProof.epoch > 1 && h("p", {}, t("p_renewed", chatProof.epoch - 1)));
}

function drawCode(c) {
  const mark = (v) => attempt(async () => {
    await invoke("set_verified", { address: c.id, verified: v });
    await redraw();
    drawAll();
  });
  return h("section", {}, h("h3", {}, t("p_code")), h("div", { class: "code" }, chatProof.code.split(" ").map((x) => h("span", {}, x))),
    h("p", {}, c.group ? t("p_code_group") : t("p_code_text", title(c))),
    !c.group && (c.verified
      ? h("div", { class: "state good" }, icon("shield"), h("span", { class: "grow" }, t("p_compared_done")), h("button", { type: "button", onclick: () => mark(false) }, t("p_undo")))
      : h("button", { class: "button plain", type: "button", onclick: () => mark(true) }, icon("check"), t("p_compared"))));
}

function drawWay() {
  const [state, text] = routeState();
  const r = facts?.route;
  const good = state === "good";
  return h("section", {}, h("h3", {}, t("p_route")),
    h("div", { class: `state ${state}` }, icon(good ? "shield" : state === "bad" ? "warn" : "clock"), h("div", {}, t(text), facts?.intercepted && h("p", {}, t("e_intercepted")))),
    r && h("dl", { class: "facts" },
      factRow(t("p_ip"), h("span", { dir: "ltr" }, `${r.host} · ${r.ip}:${r.port} · ${r.milliseconds} ms`)),
      r.tls && [factRow(t("p_tls"), h("span", { dir: "ltr" }, `${r.tls.version}, ${r.tls.cipher}`)), factRow(t("p_issuer"), h("span", { dir: "ltr" }, r.tls.issuer)), factRow(t("p_until"), dateTime(r.tls.valid_until)), factRow(t("p_cert"), h("span", { class: "mono", dir: "ltr" }, r.tls.sha256))],
      r.server.length > 0 && factRow(t("p_server"), h("span", { dir: "ltr" }, r.server.join(", ")))),
    r?.in_front.length > 0 && h("p", {}, t("p_front")),
    facts && h("p", {}, t("live", clock(facts.checked_at))), checkButton());
}

function checkButton() {
  return h("button", { class: "button plain small", type: "button", onclick: async (e) => {
    const b = e.currentTarget;
    b.disabled = true;
    const f = await attempt(() => invoke("facts"));
    if (f) gotFacts(f);
    b.disabled = false;
  } }, t("check_now"));
}

function drawWire() {
  const one = (label, w) => w && [h("p", {}, `${label}, ${dateTime(w.time)}, ${t("p_bytes", w.bytes.toLocaleString(language))}`), h("div", { class: "wire" }, `${w.head}…`)];
  if (!chatProof.last_sent && !chatProof.last_received) return null;
  return h("section", {}, h("h3", {}, t("p_wire")), one(t("p_wire_sent"), chatProof.last_sent), one(t("p_wire_got"), chatProof.last_received));
}

function gotFacts(f) {
  facts = f;
  if (!me || !$(".main")) return;
  drawSide();
  updateRoute();
  if (proofOpen) drawProof();
  const open = $("#genuine");
  if (open) open.replaceChildren(...genuine());
}

const outside = (link, label) => h("button", { class: "row", type: "button", onclick: () => openLink(link) }, h("span", { class: "mono", dir: "ltr" }, label ?? link), icon("link"));

function genuine() {
  const a = facts?.app;
  if (!a) return [h("p", {}, t("app_wait"))];
  const kind = { proven: "good", failed: "bad", unproven: "" }[a.verdict];
  const claim = facts.relay_claim;
  const REPO = "https://github.com/bayramkotan/berid";
  return [
    h("div", { class: `state ${kind}` }, icon(kind === "bad" ? "warn" : kind ? "shield" : "clock"), h("div", {}, t(`app_${a.verdict}`), h("p", {}, t(`a_${a.verdict}`)), a.verdict !== "proven" && h("p", { class: "hint", dir: "auto" }, a.asset ? a.reason : t("a_hand")))),
    h("dl", { class: "facts" },
      factRow(t("a_file"), h("span", { class: "mono", dir: "ltr" }, a.sha256)),
      a.commit && factRow(t("a_commit"), outside(`${REPO}/tree/${a.commit}`, `${a.tag} · ${a.commit}`)),
      a.commit_on_github && factRow(t("a_now"), h("span", { class: "mono", dir: "ltr" }, `${a.tag} · ${a.commit_on_github}`)),
      a.build && factRow(t("a_build"), outside(a.build)), a.log_entry && factRow(t("a_log"), outside(a.log_entry)), a.signed_at && factRow(t("a_signed"), dateTime(a.signed_at))),
    h("h3", {}, t("a_relay")),
    h("p", {}, claim?.verdict === "proven" ? t("a_relay_ok", claim.asset) : claim?.verdict === "failed" ? t("a_relay_bad", claim.asset) : claim?.asset ?? t("a_relay_none")),
    h("p", { class: "hint" }, t("a_relay_note")),
    h("h3", {}, t("a_self")),
    h("div", { class: "wire" }, facts.independent_check),
    h("div", { class: "row end" }, h("span", { class: "hint grow" }, t("live", clock(facts.checked_at))), h("button", { class: "button plain small", type: "button", onclick: () => copy(facts.independent_check) }, icon("copy"), t("copy")), checkButton()),
  ];
}

function showGenuine() {
  dialog(t("a_title"), () => {
    const box = h("div", { id: "genuine" }, genuine());
    box.style.display = "grid";
    box.style.gap = "14px";
    return box;
  }, true);
}

// ---- settings ----------------------------------------------------------------

function openSettings() {
  const redo = (close) => { close(); main(); openSettings(); };
  dialog(t("settings"), (close) => {
    const p = info.prefs;
    const select = (label, value, options, change) => h("label", { class: "field" }, h("span", {}, label), h("select", { onchange: (e) => change(e.target.value) }, options.map(([v, n]) => {
      const o = h("option", { value: v }, n);
      o.selected = String(v) === String(value);
      return o;
    })));
    const check = (label, value, change) => h("label", { class: "check" }, h("input", { type: "checkbox", checked: value, onchange: (e) => change(e.target.checked) }), label);
    const settings = (change) => attempt(async () => { me = await invoke("set_settings", { settings: { ...me.settings, ...change } }); drawSide(); toast(t("changed")); });
    const nick = h("input", { maxlength: 40, value: me.settings.nickname ?? "", autocomplete: "off", onchange: (e) => settings({ nickname: e.target.value || null }) });
    return h("div", { class: "settings" },
      h("section", {}, h("h3", {}, t("s_profile")), h("label", { class: "field" }, h("span", {}, t("nickname")), nick, h("small", {}, t("nickname_hint")))),
      h("section", {}, h("h3", {}, t("s_look")),
        select(t("s_language"), language, Object.entries(LANGUAGES), async (v) => { await savePrefs({ language: v }); redo(close); }),
        select(t("s_theme"), p.theme, ["auto", "light", "dark"].map((v) => [v, t(`th_${v}`)]), (v) => savePrefs({ theme: v }))),
      h("section", {}, h("h3", {}, t("s_privacy")),
        check(t("s_receipts"), me.settings.read_receipts, (v) => settings({ read_receipts: v })),
        check(t("s_notify"), p.notify, (v) => savePrefs({ notify: v })), check(t("s_preview"), p.preview, (v) => savePrefs({ preview: v })),
        select(t("s_lock"), p.lock_after, [0, 5, 15, 60].map((v) => [v, t(`lk_${v}`)]), (v) => savePrefs({ lock_after: Number(v) })),
        h("div", { class: "row" }, h("button", { class: "button plain", type: "button", onclick: changePass }, icon("key"), t("s_pass")), h("button", { class: "button plain", type: "button", onclick: makeBackup }, icon("save"), t("s_backup")))),
      h("section", {}, h("h3", {}, t("s_net")), h("p", { class: "mono", dir: "ltr" }, me.relay), h("p", { class: "hint" }, t("s_relay_text")), h("div", {}, h("button", { class: "button plain small", type: "button", onclick: () => { close(); changeRelay(); } }, t("s_change")))),
      h("section", {}, h("h3", {}, t("s_about")), h("p", {}, `berid ${info.version}. ${t("s_free")}`), h("p", {}, `${t("s_source")}:`), outside("https://github.com/bayramkotan/berid"), h("p", {}, t("s_install")), h("div", { class: "wire" }, "cargo install berid")));
  }, true);
}

function changePass() {
  dialog(t("s_pass"), (close) => {
    const [old, a, b] = [secret(t("passphrase_old"), null, "current-password"), secret(t("passphrase_new"), t("passphrase_hint")), secret(t("passphrase_again"))];
    const v = (f) => f.querySelector("input");
    return form([old, a, b], t("save"), async () => {
      twoPassphrases(v(a), v(b));
      await invoke("change_passphrase", { old: v(old).value, new: v(a).value });
      close();
      toast(t("changed"));
    });
  });
}

function makeBackup() {
  dialog(t("s_backup"), (close) => {
    const [a, b] = [secret(t("backup_pass"), t("passphrase_hint")), secret(t("passphrase_again"))];
    const v = (f) => f.querySelector("input");
    return form([h("p", { class: "hint" }, t("s_backup_text")), a, b], t("save"), async () => {
      twoPassphrases(v(a), v(b));
      const path = await invoke("backup", { passphrase: v(a).value });
      if (path) {
        close();
        toast(t("saved_to", path));
      }
    });
  });
}

function changeRelay() {
  dialog(t("s_net"), (close) => {
    const url = field(t("relay"), { value: me.relay, type: "url", spellcheck: "false", dir: "ltr" }, t("s_relay_text"));
    return form([url], t("save"), async () => {
      me = await invoke("set_relay", { url: url.querySelector("input").value });
      close();
      facts = null;
      drawAll();
      gotFacts(await invoke("facts"));
      toast(t("changed"));
    });
  });
}

// ---- keeping up --------------------------------------------------------------

async function redraw() {
  await refresh();
  drawList();
  updateTalk();
  if (proofOpen) drawProof();
}

let waiting = null;
/** Several pieces of news in a row are drawn once. */
function news(kind) {
  if (!me) return;
  if (kind === "sent") ride("out");
  if (kind === "received") ride("in");
  waiting ??= setTimeout(async () => {
    waiting = null;
    if (!me) return;
    await attempt(redraw);
  }, 60);
}

let used = Date.now();
for (const e of ["mousemove", "keydown", "mousedown", "wheel"]) addEventListener(e, () => (used = Date.now()), { passive: true });
setInterval(() => {
  const limit = info?.prefs.lock_after;
  if (me && limit && Date.now() - used > limit * 60_000) lockNow();
}, 5000);

addEventListener("keydown", (e) => {
  if (!me || $(".veil")) return;
  const command = e.ctrlKey || e.metaKey;
  if (command && e.key === "k") { e.preventDefault(); $(".search input")?.focus(); }
  if (command && e.key === "n") { e.preventDefault(); newChat(); }
  if (command && e.key === "l") { e.preventDefault(); lockNow(); }
  if (e.key === "Escape") {
    if ($(".viewer")) $(".viewer").remove();
    else if (proofOpen) toggleProof();
  }
});
matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => info && applyPrefs());

(async () => {
  await Promise.all([
    listen("news", (e) => news(e.payload)),
    listen("trouble", (e) => trouble(e.payload)),
    listen("facts", (e) => gotFacts(e.payload)),
    listen("online", (e) => { online = e.payload; if (me) { updateRoute(); toast(t(online ? "online" : "offline"), !online); } }),
    listen("focus", (e) => e.payload && me && news("focus")),
    listen("drag", (e) => {
      $(".dropping")?.remove();
      const c = chatOf(chosen);
      if (e.payload && me && c?.status === "accepted" && !c.left) $(".talk")?.append(h("div", { class: "dropping" }, t("drop")));
    }),
    listen("dropped", () => { const c = chatOf(chosen); if (me && c?.status === "accepted" && !c.left) sendFiles("send_dropped"); }),
  ]);
  info = await invoke("boot");
  applyPrefs();
  start();
})();

// teisync share-link reader (#173). Opens a link in the browser with WebCrypto alone: the secret is read from the
// URL fragment, which the browser never sends, and never leaves this page.
//
//   id        = HKDF-SHA256(secret, info "teisync/v1/link/id")[..16]   (checked against the path)
//   key       = HKDF-SHA256(secret, info "teisync/v1/link/body")
//   pin_check = HMAC-SHA256(HKDF-SHA256(secret, info "teisync/v1/link/pin"), PIN)
//   body      = 0x01 ‖ nonce (12) ‖ AES-256-GCM(key, nonce, payload, aad "teisync/v1/link" ‖ id)
//
// A link with a live part (its payload names a channel) is followed after it opened:
//   proof     = SHA-256("teisync/v1/link/live" ‖ id ‖ body)           (shows the server this page opened it)
//   live key  = HKDF-SHA256(secret, info "teisync/v1/link/live")
//   copy      = 0x01 ‖ nonce (12) ‖ AES-256-GCM(live key, nonce, {"v": 1, "at_ms", "value"},
//               aad "teisync/v1/link/live" ‖ id ‖ channel ‖ 0 ‖ device (16) ‖ seq (8, big-endian))
//
// A link with files (its payload lists them: blob, type, name, size, variants) fetches each copy with the proof:
//   file key  = HKDF-SHA256(secret, info "teisync/v1/link/file")
//   copy      = 0x01 ‖ chunk_0 ‖ … ‖ chunk_{n-1}                       n = max(1, ⌈size / 64 KiB⌉)
//   chunk_i   = nonce (12) ‖ AES-256-GCM(file key, nonce, 64 KiB (the last 0 to 64 KiB),
//               aad "teisync/v1/link/file" ‖ id ‖ blob (16) ‖ i (4, big-endian) ‖ last (1))
"use strict";

const enc = new TextEncoder();

function unb64url(s) {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4);
  const bin = atob(b64);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

function unb64(s) {
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}

function hex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function derive(subtle, secret, purpose) {
  const ikm = await subtle.importKey("raw", secret, "HKDF", false, ["deriveBits"]);
  const bits = await subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: enc.encode("teisync/v1/" + purpose) },
    ikm,
    256,
  );
  return new Uint8Array(bits);
}

/** Parses `…/s/{tenant}/{id}#{secret}` into its parts, or throws. */
function parseLink(href) {
  const url = new URL(href);
  const m = url.pathname.match(/^(.*)\/s\/([0-9a-fA-F-]{36})\/([0-9a-f]{32})\/?$/);
  const secret = url.hash.length > 1 ? unb64url(url.hash.slice(1)) : null;
  if (!m || !secret || secret.length !== 32) throw new Error("This isn't a complete share link.");
  return { base: url.origin + m[1], tenant: m[2], id: m[3], secret };
}

/** The link's id derived from its secret; a link whose path names another id was changed. */
async function linkId(subtle, secret) {
  return hex((await derive(subtle, secret, "link/id")).slice(0, 16));
}

async function pinCheck(subtle, secret, pin) {
  const key = await subtle.importKey("raw", await derive(subtle, secret, "link/pin"), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return hex(new Uint8Array(await subtle.sign("HMAC", key, enc.encode(pin))));
}

/** Opens a sealed body: the payload's fields, or throws when the secret is wrong or anything changed. */
async function openBody(subtle, secret, idHex, sealed) {
  if (sealed.length < 1 + 12 + 16 || sealed[0] !== 1) throw new Error("This link's content is damaged.");
  const key = await subtle.importKey("raw", await derive(subtle, secret, "link/body"), "AES-GCM", false, ["decrypt"]);
  const id = Uint8Array.from(idHex.match(/../g), (h) => parseInt(h, 16));
  const aad = new Uint8Array([...enc.encode("teisync/v1/link"), ...id]);
  const plain = await subtle.decrypt({ name: "AES-GCM", iv: sealed.slice(1, 13), additionalData: aad }, key, sealed.slice(13));
  const v = JSON.parse(new TextDecoder().decode(plain));
  if (v.v !== 1 || typeof v.type !== "string" || typeof v.body !== "string") throw new Error("Unknown link content.");
  const live = v.live && typeof v.live.channel === "string" ? v.live.channel : null;
  const files = Array.isArray(v.files) ? v.files.map(fileEntry).filter(Boolean) : [];
  return { type: v.type, title: v.title || "", createdMs: v.created_ms || 0, body: unb64(v.body), live, files, sealed };
}

/** One file the payload lists, checked, with its variants; null when it isn't one. */
function fileEntry(f) {
  if (!f || typeof f.blob !== "string" || !/^[0-9a-f]{32}$/.test(f.blob)) return null;
  if (!Number.isSafeInteger(f.size) || f.size < 0 || typeof f.type !== "string") return null;
  const variants = {};
  for (const [name, v] of Object.entries(f.variants && typeof f.variants === "object" ? f.variants : {})) {
    const e = fileEntry(v);
    if (e) variants[name] = e;
  }
  return { blob: f.blob, type: f.type, name: typeof f.name === "string" ? f.name : "", size: f.size, variants };
}

/** Opens `href` against its server: status, then one counted open. `askPin` is called when the link needs one. */
async function readLink(href, askPin, fetchFn = fetch, subtle = crypto.subtle) {
  const link = parseLink(href);
  if ((await linkId(subtle, link.secret)) !== link.id) throw new Error("This link was changed.");
  const api = `${link.base}/v1/shares/${link.tenant}/${link.id}`;
  const status = await fetchFn(api, { cache: "no-store", referrerPolicy: "no-referrer" });
  if (status.status === 404) throw new Error("This link has expired, was used up or was revoked.");
  if (!status.ok) throw new Error(`The server answered ${status.status}. Try again later.`);
  const { pin } = await status.json();
  let body = "";
  for (;;) {
    if (pin) body = JSON.stringify({ pin_check: await pinCheck(subtle, link.secret, await askPin(body !== "")) });
    const r = await fetchFn(`${api}/open`, { method: "POST", body, cache: "no-store", referrerPolicy: "no-referrer" });
    if (r.ok) return openBody(subtle, link.secret, link.id, new Uint8Array(await r.arrayBuffer()));
    if (r.status === 403 && pin) continue;
    if (r.status === 404) throw new Error("This link has expired, was used up, was revoked or is locked.");
    throw new Error(`The server answered ${r.status}. Try again later.`);
  }
}

function unhex(h) {
  return Uint8Array.from(h.match(/../g) || [], (x) => parseInt(x, 16));
}

/** Opens one live copy, or returns null when it doesn't open (another link, channel, device or order). */
async function openCopy(subtle, key, idHex, channel, m) {
  const sealed = unb64(m.payload);
  if (sealed.length < 1 + 12 + 16 || sealed[0] !== 1 || !/^[0-9a-f]{32}$/.test(m.device)) return null;
  const seq = new Uint8Array(8);
  new DataView(seq.buffer).setBigUint64(0, BigInt(m.seq));
  const aad = new Uint8Array([
    ...enc.encode("teisync/v1/link/live"),
    ...unhex(idHex),
    ...enc.encode(channel),
    0,
    ...unhex(m.device),
    ...seq,
  ]);
  try {
    const plain = await subtle.decrypt({ name: "AES-GCM", iv: sealed.slice(1, 13), additionalData: aad }, key, sealed.slice(13));
    const v = JSON.parse(new TextDecoder().decode(plain));
    if (v.v !== 1) return null;
    return { device: m.device, account: m.account, seq: BigInt(m.seq), atMs: v.at_ms || 0, ttlMs: m.ttl_ms || 0, value: v.value };
  } catch {
    return null;
  }
}

/** The proof of an open the server asks for the live part and the files: SHA-256 of the label, the id and the body. */
async function openProof(subtle, idHex, sealed) {
  const parts = new Uint8Array([...enc.encode("teisync/v1/link/live"), ...unhex(idHex), ...sealed]);
  return new Uint8Array(await subtle.digest("SHA-256", parts));
}

const FILE_CHUNK = 64 * 1024;
const SEALED_CHUNK = FILE_CHUNK + 12 + 16;

/**
 * Fetches and opens one file `f` (an entry of `c.files`, or one of its variants) of a link `readLink` opened (`c`),
 * chunk by chunk as the bytes arrive. Resolves with a Blob of `f.type`'s bytes typed `application/octet-stream`;
 * throws when the file is no longer shared (revoked, lapsed) or any byte was changed, moved or cut.
 */
async function fetchFile(href, c, f, fetchFn = fetch, subtle = crypto.subtle) {
  const link = parseLink(href);
  const proof = hex(await openProof(subtle, link.id, c.sealed));
  const key = await subtle.importKey("raw", await derive(subtle, link.secret, "link/file"), "AES-GCM", false, ["decrypt"]);
  const url = `${link.base}/v1/shares/${link.tenant}/${link.id}/files/${f.blob}`;
  let r;
  for (let tries = 0; ; tries++) {
    r = await fetchFn(url, { method: "POST", body: JSON.stringify({ proof }), cache: "no-store", referrerPolicy: "no-referrer" });
    if (r.status !== 429 || tries >= 5) break;
    const wait = Number(r.headers.get("retry-after")) || 1;
    await new Promise((done) => setTimeout(done, Math.min(wait, 30) * 1000));
  }
  if (r.status === 404) throw new Error("This file is no longer shared.");
  if (!r.ok || !r.body) throw new Error(`The server answered ${r.status}. Try again later.`);
  const damaged = () => new Error("This file is damaged.");
  const n = Math.max(1, Math.ceil(f.size / FILE_CHUNK));
  const lastLen = f.size - (n - 1) * FILE_CHUNK + 12 + 16;
  const prefix = new Uint8Array([...enc.encode("teisync/v1/link/file"), ...unhex(link.id), ...unhex(f.blob)]);
  const open = async (sealed, i, last) => {
    const aad = new Uint8Array(prefix.length + 5);
    aad.set(prefix);
    new DataView(aad.buffer).setUint32(prefix.length, i);
    aad[prefix.length + 4] = last ? 1 : 0;
    try {
      return new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: sealed.slice(0, 12), additionalData: aad }, key, sealed.slice(12)));
    } catch {
      throw damaged();
    }
  };
  // The bytes not yet opened, as the pieces they came in.
  const pending = [];
  let have = 0;
  const take = (len) => {
    const out = new Uint8Array(len);
    let at = 0;
    while (at < len) {
      const p = pending[0];
      const k = Math.min(p.length, len - at);
      out.set(p.subarray(0, k), at);
      at += k;
      if (k === p.length) pending.shift();
      else pending[0] = p.subarray(k);
    }
    have -= len;
    return out;
  };
  const parts = [];
  const reader = r.body.getReader();
  let started = false;
  let i = 0;
  for (;;) {
    const { value, done } = await reader.read();
    if (value && value.length) {
      pending.push(value);
      have += value.length;
    }
    if (!started && have >= 1) {
      if (take(1)[0] !== 1) throw damaged();
      started = true;
    }
    // Every chunk but the last is whole; the last is known by its length once the bytes end.
    while (started && i < n - 1 && have >= SEALED_CHUNK) parts.push(await open(take(SEALED_CHUNK), i++, false));
    if (started && i >= n - 1 && have > lastLen) throw damaged();
    if (done) break;
  }
  if (!started || i !== n - 1 || have !== lastLen) throw damaged();
  parts.push(await open(take(lastLen), i, true));
  return new Blob(parts, { type: "application/octet-stream" });
}

/**
 * Follows the live part of a link `readLink` opened (`c`, with its `sealed` body and `live` channel). Calls
 * `onEvent` with `{type: "message", device, account, atMs, ttlMs, value}` for each copy that opens and is newer than
 * the last from its device, and `{type: "end", reason}` when the server ends it. Resolves when the stream closes,
 * with the reason it ended (`null` when the connection dropped); throws when the server refuses to start it.
 */
async function followLive(href, c, onEvent, fetchFn = fetch, subtle = crypto.subtle) {
  const link = parseLink(href);
  const proof = await openProof(subtle, link.id, c.sealed);
  const key = await subtle.importKey("raw", await derive(subtle, link.secret, "link/live"), "AES-GCM", false, ["decrypt"]);
  const api = `${link.base}/v1/shares/${link.tenant}/${link.id}/live`;
  const r = await fetchFn(api, { method: "POST", body: JSON.stringify({ proof: hex(proof) }), cache: "no-store", referrerPolicy: "no-referrer" });
  if (r.status === 404) throw new Error("This link has expired or was revoked.");
  if (r.status === 403) throw new Error("This link's live part can't be followed from here.");
  if (!r.ok || !r.body) throw new Error(`The server answered ${r.status}. Try again later.`);
  const last = new Map();
  const reader = r.body.getReader();
  const dec = new TextDecoder();
  let buf = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done) return null;
    buf += dec.decode(value, { stream: true });
    let at;
    while ((at = buf.indexOf("\n\n")) >= 0) {
      const raw = buf.slice(0, at);
      buf = buf.slice(at + 2);
      let event = "message";
      let data = "";
      for (const line of raw.split("\n")) {
        if (line.startsWith("event:")) event = line.slice(6).trim();
        else if (line.startsWith("data:")) data += line.slice(5).trim();
      }
      if (!data) continue;
      const m = JSON.parse(data);
      if (event === "end") {
        onEvent({ type: "end", reason: m.reason });
        await reader.cancel().catch(() => {});
        return m.reason;
      }
      if (event !== "message") continue;
      const got = await openCopy(subtle, key, link.id, c.live, m);
      if (!got) continue;
      const who = got.account + "/" + got.device;
      if (last.has(who) && last.get(who) >= got.seq) continue;
      last.set(who, got.seq);
      onEvent({ type: "message", device: got.device, account: got.account, atMs: got.atMs, ttlMs: got.ttlMs, value: got.value });
    }
  }
}

if (typeof module !== "undefined") {
  module.exports = { parseLink, linkId, pinCheck, openBody, readLink, followLive, fetchFile, derive };
}

// The page: reads the link it was opened with, asks for the PIN when needed, and shows the content. Everything is
// written with textContent or blob URLs, never as HTML.
if (typeof document !== "undefined") {
  const $ = (id) => document.getElementById(id);
  const say = (text) => {
    $("status").textContent = text;
  };
  const SHOWN_IMAGES = ["image/png", "image/jpeg", "image/gif", "image/webp"];

  const askPin = (again) =>
    new Promise((resolve) => {
      $("pin-form").hidden = false;
      say(again ? "Wrong PIN. Try again; a few wrong tries lock the link." : "This link needs its PIN.");
      $("pin").focus();
      $("pin-form").onsubmit = (e) => {
        e.preventDefault();
        $("pin-form").hidden = true;
        say("Opening…");
        resolve($("pin").value);
      };
    });

  const show = (c) => {
    $("title").textContent = c.title || "Shared with you";
    document.title = c.title || "Shared with you";
    if (c.createdMs) $("when").textContent = "Shared " + new Date(c.createdMs).toLocaleString();
    const out = $("content");
    if (c.type.startsWith("text/plain")) {
      const pre = document.createElement("pre");
      pre.textContent = new TextDecoder().decode(c.body);
      out.append(pre);
    } else if (c.type.startsWith("application/json")) {
      const pre = document.createElement("pre");
      const text = new TextDecoder().decode(c.body);
      try {
        pre.textContent = JSON.stringify(JSON.parse(text), null, 2);
      } catch {
        pre.textContent = text;
      }
      out.append(pre);
    } else {
      // Only the listed image types keep their type, to be shown; anything else is bytes to save, never a page
      // the browser renders on this origin.
      if (SHOWN_IMAGES.includes(c.type)) {
        const img = document.createElement("img");
        img.src = URL.createObjectURL(new Blob([c.body], { type: c.type }));
        img.alt = c.title || "Shared image";
        out.append(img);
      }
      const a = document.createElement("a");
      a.href = URL.createObjectURL(new Blob([c.body], { type: "application/octet-stream" }));
      a.download = (c.title || "shared").replace(/[^\w .-]/g, "_");
      a.textContent = "Download";
      out.append(a);
    }
    say("");
  };

  // The live part: the latest message of each sending device, with how old it is. Written with textContent only.
  const showLive = (href, c) => {
    const section = $("live");
    section.hidden = false;
    const latest = new Map();
    const render = () => {
      const list = $("live-list");
      list.replaceChildren();
      const now = Date.now();
      for (const [who, m] of latest) {
        const item = document.createElement("li");
        const when = document.createElement("p");
        const age = Math.max(0, Math.round((now - m.atMs) / 1000));
        const stale = m.ttlMs && now - m.atMs > m.ttlMs;
        when.textContent = `${who.slice(-8)} · ${age < 60 ? age + " s" : Math.round(age / 60) + " min"} ago${stale ? " (not current)" : ""}`;
        const pre = document.createElement("pre");
        pre.textContent = JSON.stringify(m.value, null, 2);
        item.append(when, pre);
        list.append(item);
      }
    };
    setInterval(render, 1000);
    const live = (text) => {
      $("live-status").textContent = text;
    };
    let wait = 1000;
    const follow = () => {
      live("Following live updates…");
      followLive(href, c, (e) => {
        if (e.type === "message") {
          wait = 1000;
          latest.set(e.account + "/" + e.device, e);
          render();
          live("Live.");
        }
      })
        .then((reason) => {
          if (reason === "revoked") return live("The live part ended: the link was revoked.");
          if (reason === "gone") return live("The live part ended: the link can't be followed any more.");
          if (reason === "expired") return live("The live part ended: the link expired.");
          live("Reconnecting…");
          setTimeout(follow, wait);
          wait = Math.min(wait * 2, 30000);
        })
        .catch((e) => {
          if (e instanceof Error && /expired|revoked|can't be followed/.test(e.message)) return live(e.message);
          live("Reconnecting…");
          setTimeout(follow, wait);
          wait = Math.min(wait * 2, 30000);
        });
    };
    follow();
  };

  // The files: an image shows (its first image variant when it has one, a thumbnail say, else the image itself up
  // to 20 MiB), and each file downloads on request. Fetched only after the link opened, with its proof.
  const MAX_SHOWN = 20 * 1024 * 1024;
  const showFiles = (href, c) => {
    $("files").hidden = false;
    const list = $("file-list");
    // Images load one after another, within the link's rate.
    let queue = Promise.resolve();
    for (const f of c.files) {
      const item = document.createElement("li");
      const name = (f.name || "file").replace(/[^\w .-]/g, "_");
      const shown = [...Object.values(f.variants), f].find(
        (v) => SHOWN_IMAGES.includes(v.type) && (v !== f || f.size <= MAX_SHOWN),
      );
      if (shown) {
        const img = document.createElement("img");
        img.alt = name;
        item.append(img);
        queue = queue.then(() =>
          fetchFile(href, c, shown)
            .then((b) => {
              img.src = URL.createObjectURL(new Blob([b], { type: shown.type }));
            })
            .catch((e) => {
              img.replaceWith(Object.assign(document.createElement("p"), { textContent: e.message }));
            }),
        );
      }
      const button = document.createElement("button");
      const kb = Math.max(1, Math.round(f.size / 1024));
      const label = `Download ${name} (${kb < 1024 ? kb + " KB" : (kb / 1024).toFixed(1) + " MB"})`;
      button.textContent = label;
      button.onclick = () => {
        button.disabled = true;
        button.textContent = "Downloading…";
        fetchFile(href, c, f)
          .then((b) => {
            const a = document.createElement("a");
            a.href = URL.createObjectURL(b);
            a.download = name;
            a.click();
            button.textContent = label;
          })
          .catch((e) => {
            button.textContent = `${e.message} ${label}`;
          })
          .finally(() => {
            button.disabled = false;
          });
      };
      item.append(button);
      list.append(item);
    }
  };

  // The secret goes no further than this page: once the link opened, drop it from the address bar and history.
  // Until then it stays, so a reload can try again after a passing failure. A live part keeps what it needs (the
  // secret and the opened body) in memory only.
  const href = location.href;
  readLink(href, askPin)
    .then((c) => {
      history.replaceState(null, "", location.pathname);
      show(c);
      if (c.files.length) showFiles(href, c);
      if (c.live) showLive(href, c);
    })
    .catch((e) => say(e instanceof Error && e.message && !(e instanceof DOMException) ? e.message : "This link can't be opened."));
}

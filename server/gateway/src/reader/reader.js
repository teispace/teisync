// teisync share-link reader (#173). Opens a link in the browser with WebCrypto alone: the secret is read from the
// URL fragment, which the browser never sends, and never leaves this page.
//
//   id        = HKDF-SHA256(secret, info "teisync/v1/link/id")[..16]   (checked against the path)
//   key       = HKDF-SHA256(secret, info "teisync/v1/link/body")
//   pin_check = HMAC-SHA256(HKDF-SHA256(secret, info "teisync/v1/link/pin"), PIN)
//   body      = 0x01 ‖ nonce (12) ‖ AES-256-GCM(key, nonce, payload, aad "teisync/v1/link" ‖ id)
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
  return { type: v.type, title: v.title || "", createdMs: v.created_ms || 0, body: unb64(v.body) };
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

if (typeof module !== "undefined") {
  module.exports = { parseLink, linkId, pinCheck, openBody, readLink, derive };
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

  // The secret goes no further than this page: once the link opened, drop it from the address bar and history.
  // Until then it stays, so a reload can try again after a passing failure.
  readLink(location.href, askPin)
    .then((c) => {
      history.replaceState(null, "", location.pathname);
      show(c);
    })
    .catch((e) => say(e instanceof Error && e.message && !(e instanceof DOMException) ? e.message : "This link can't be opened."));
}

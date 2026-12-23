// Opens a share link with the browser reader's own code (server/gateway/src/reader/reader.js) under Node's fetch and
// WebCrypto, then fetches and opens every file it shows, variants too. Prints one JSON line: each file's name, type,
// length and SHA-256 (hex), or the error. Usage: node files.js <reader.js> <url>
"use strict";

const { createHash } = require("node:crypto");
const [readerPath, url] = process.argv.slice(2);
const { readLink, fetchFile } = require(readerPath);

const opened = async (c, f) => {
  const bytes = Buffer.from(await (await fetchFile(url, c, f)).arrayBuffer());
  return { name: f.name, type: f.type, len: bytes.length, sha256: createHash("sha256").update(bytes).digest("hex") };
};

(async () => {
  const c = await readLink(url, async () => {
    throw new Error("no PIN");
  });
  const files = [];
  for (const f of c.files) {
    const out = await opened(c, f);
    out.variants = {};
    for (const [name, v] of Object.entries(f.variants)) out.variants[name] = await opened(c, v);
    files.push(out);
  }
  console.log(JSON.stringify({ ok: true, title: c.title, files }));
})().catch((e) => console.log(JSON.stringify({ ok: false, error: String(e && e.message) })));

// Opens a share link with the browser reader's own code (server/gateway/src/reader/reader.js) under Node's fetch and
// WebCrypto, then follows its live part. Prints one JSON line per message and a last line for how it ended. Usage:
// node follow.js <reader.js> <url> <messages>: stops after that many messages, or when the server ends the stream.
"use strict";

const [readerPath, url, count] = process.argv.slice(2);
const { readLink, followLive } = require(readerPath);

(async () => {
  const c = await readLink(url, async () => {
    throw new Error("no PIN");
  });
  console.log(JSON.stringify({ opened: true, live: c.live }));
  let seen = 0;
  const done = new AbortController();
  const fetchFn = (u, o) => fetch(u, { ...o, signal: done.signal });
  const reason = await followLive(
    url,
    c,
    (e) => {
      console.log(JSON.stringify(e));
      if (e.type === "message" && ++seen >= Number(count)) done.abort();
    },
    fetchFn,
  ).catch((e) => (done.signal.aborted ? "enough" : "error: " + e.message));
  console.log(JSON.stringify({ ended: reason }));
})().catch((e) => console.log(JSON.stringify({ error: String(e && e.message) })));

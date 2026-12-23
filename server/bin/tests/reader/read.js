// Opens a share link with the browser reader's own code (server/gateway/src/reader/reader.js), under Node's fetch
// and WebCrypto, and prints what it shows as JSON. Usage: node read.js <reader.js> <url> [pin...]; each PIN is
// tried in turn when the link asks for one.
"use strict";

const [readerPath, url, ...pins] = process.argv.slice(2);
const { readLink } = require(readerPath);

let asked = 0;
const askPin = async () => {
  if (asked >= pins.length) throw new Error("no more PINs");
  return pins[asked++];
};

readLink(url, askPin)
  .then((c) =>
    console.log(JSON.stringify({ ok: true, type: c.type, title: c.title, body: Buffer.from(c.body).toString("utf8"), asked })),
  )
  .catch((e) => console.log(JSON.stringify({ ok: false, error: String(e && e.message), asked })));

// One HTTPS request with Node.js. Exit 0 only when the server gave an HTTP answer.
"use strict";
const fs = require("node:fs");
const https = require("node:https");

console.log(`client: Node.js https ${process.version}; tls: OpenSSL ${process.versions.openssl}`);
const url = `${process.env.PQTK_URL}/${process.env.PQTK_REQUEST_ID}`;
let options;
try {
  options = { ca: fs.readFileSync(process.env.PQTK_CA_FILE), timeout: 15000 };
} catch (error) {
  console.log("error:", String(error));
  process.exit(2);
}
https
  .get(url, options, (response) => {
    console.log("http status:", response.statusCode);
    response.resume();
  })
  .on("timeout", function () {
    this.destroy(new Error("timeout"));
  })
  .on("error", (error) => {
    console.log("error:", error.code || "", error.message);
    process.exit(1);
  });

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

import { copyFile, mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";

const [input, dir] = process.argv.slice(2);
if (!input || !dir) throw Error("Usage: node build.mjs https://proxy.example.com:8443/ output-directory");
const site = new URL(input);
if (site.protocol !== "https:" || site.href !== site.origin + "/" || site.hostname.includes("*")) {
  throw Error("Expected a single HTTPS proxy origin without credentials, path, query or fragment.");
}
const manifest = {
  manifest_version: 3,
  name: "kproxy consent (" + site.host + ")",
  version: "1.0.0",
  homepage_url: site.href,
  permissions: ["webNavigation"],
  host_permissions: ["https://" + site.hostname + "/*"],
  background: { service_worker: "worker.js" },
};
await mkdir(dir, { recursive: true });
await copyFile(new URL("worker.js", import.meta.url), join(dir, "worker.js"));
await writeFile(join(dir, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n");

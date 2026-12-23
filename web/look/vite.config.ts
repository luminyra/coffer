import { readFileSync } from "node:fs";
import path from "node:path";

import { mergeConfig } from "vite";

import base from "../vite.config.ts";
import { mock } from "./mock.ts";

// The console on made-up data, for looking at it: pnpm look. The built
// console is served under the policy of the nginx image.
const policy = /Content-Security-Policy "([^"]+)"/.exec(readFileSync(path.join(import.meta.dirname, "../deploy/nginx.conf.template"), "utf8"))![1].replace(" ${COFFER_CONNECT}", "");

export default mergeConfig(base, {
  root: path.join(import.meta.dirname, ".."),
  plugins: [mock()],
  server: { host: "127.0.0.1", strictPort: true, proxy: {} },
  preview: { host: "127.0.0.1", strictPort: true, headers: { "Content-Security-Policy": policy } },
});

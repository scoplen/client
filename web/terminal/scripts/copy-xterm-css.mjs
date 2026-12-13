// SPDX-License-Identifier: Apache-2.0
import { readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { URL } from "node:url";

const require = createRequire(import.meta.url);
const source = require.resolve("@xterm/xterm/css/xterm.css");
const component = new URL("../src/terminal.css", import.meta.url);
const destination = new URL("../dist/xterm.css", import.meta.url);
writeFileSync(destination, readFileSync(source, "utf8") + "\n" + readFileSync(component, "utf8"));

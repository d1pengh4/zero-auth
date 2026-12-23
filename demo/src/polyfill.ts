// Node globals used by the DKIM parser and bb.js; must be evaluated before the SDK modules.
import { Buffer } from "buffer";
import process from "process";

const g = globalThis as any;
g.Buffer ??= Buffer;
g.process ??= process;
g.global ??= globalThis;

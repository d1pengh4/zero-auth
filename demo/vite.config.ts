import { defineConfig } from "vite";
import { nodePolyfills } from "vite-plugin-node-polyfills";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
// the SDK lives outside this package, so point its injected shim imports back at our node_modules
const shim = (name: string) => require.resolve(`vite-plugin-node-polyfills/shims/${name}`);

// bb.js needs SharedArrayBuffer for multithreaded proving -> cross-origin isolation headers
const isolation = { "Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Embedder-Policy": "require-corp" };

export default defineConfig({
  plugins: [nodePolyfills({ include: ["buffer", "crypto", "stream", "util", "events", "process", "string_decoder", "timers"], globals: { Buffer: false, global: false, process: false } })],
  resolve: {
    alias: {
      "vite-plugin-node-polyfills/shims/buffer": shim("buffer"),
      "vite-plugin-node-polyfills/shims/global": shim("global"),
      "vite-plugin-node-polyfills/shims/process": shim("process"),
    },
  },
  server: { headers: isolation, fs: { allow: [".."] } },
  preview: { headers: isolation },
  optimizeDeps: {
    esbuildOptions: { target: "esnext" },
    exclude: ["@noir-lang/noirc_abi", "@noir-lang/acvm_js", "@aztec/bb.js"],
  },
  build: { target: "esnext", rollupOptions: { input: { index: "index.html", app: "app.html" } } },
});

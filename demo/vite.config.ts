import { defineConfig } from "vite";
import { nodePolyfills } from "vite-plugin-node-polyfills";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
// the SDK lives outside this package, so point its injected shim imports back at our node_modules
const shim = (name: string) => require.resolve(`vite-plugin-node-polyfills/shims/${name}`);

// bb.js needs SharedArrayBuffer for multithreaded proving -> cross-origin isolation headers.
// Not on the ZERO Connect pages: COOP same-origin would cut the popup off from the site that opened it,
// and the Pass proof (2^13 gates) is fast enough single-threaded.
const isolation = { "Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Embedder-Policy": "require-corp" };
const NOT_ISOLATED = /^\/(connect|service)\.html/;
const selectiveIsolation = {
  name: "selective-isolation",
  configureServer(server: any) {
    server.middlewares.use((req: any, res: any, next: () => void) => {
      if (!NOT_ISOLATED.test(req.url ?? "")) for (const [k, v] of Object.entries(isolation)) res.setHeader(k, v);
      next();
    });
  },
};

export default defineConfig({
  plugins: [selectiveIsolation, nodePolyfills({ include: ["buffer", "crypto", "stream", "util", "events", "process", "string_decoder", "timers"], globals: { Buffer: "build", global: "build", process: "build" } })],
  resolve: {
    alias: {
      "vite-plugin-node-polyfills/shims/buffer": shim("buffer"),
      "vite-plugin-node-polyfills/shims/global": shim("global"),
      "vite-plugin-node-polyfills/shims/process": shim("process"),
    },
  },
  server: { fs: { allow: [".."] } },
  preview: { headers: isolation },
  optimizeDeps: {
    esbuildOptions: { target: "esnext" },
    exclude: ["@noir-lang/noirc_abi", "@noir-lang/acvm_js", "@aztec/bb.js"],
  },
  build: { target: "esnext", rollupOptions: { input: { index: "index.html", app: "app.html", connect: "connect.html", service: "service.html", checkin: "checkin.html", console: "console.html" } } },
});

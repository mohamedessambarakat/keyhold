import { defineConfig } from "vite";

const host = process.env.TAURI_DEV_HOST;

// Tauri needs a fixed port and must not watch its own Rust folder.
export default defineConfig({
  root: "ui",
  clearScreen: false,
  build: { outDir: "../dist", emptyOutDir: true },
  server: {
    port: 1420,
    strictPort: true,
    host: host || false,
    hmr: host ? { protocol: "ws", host, port: 1421 } : undefined,
    watch: { ignored: ["**/src-tauri/**"] },
  },
});

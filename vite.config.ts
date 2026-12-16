import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react-swc";
import path from "path";

/**
 * Relax CSP strictly inside local `vite dev` for React Refresh inline preamble
 * and HMR WebSockets while keeping production `dist/index.html` hardened.
 */
function devCspPlugin(): Plugin {
  return {
    name: "edgeshield-dev-csp",
    apply: "serve",
    transformIndexHtml(html) {
      return html
        .replace("script-src 'self';", "script-src 'self' 'unsafe-inline';")
        .replace("connect-src 'self' ", "connect-src 'self' ws://localhost:* http://localhost:* ");
    },
  };
}

export default defineConfig({
  server: {
    host: "localhost",
    port: 5173,
  },
  plugins: [react(), devCspPlugin()],
  resolve: {
    alias: {
      "@": path.resolve(__dirname, "./src"),
    },
  },
});

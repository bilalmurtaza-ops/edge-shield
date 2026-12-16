import { describe, expect, test } from "bun:test";
import { readFileSync, readdirSync, statSync } from "node:fs";
import path from "node:path";

const ROOT_DIR = path.resolve(import.meta.dir, "..");
const SKIP_DIRS = new Set(["node_modules", "dist", ".git", ".temp"]);

// Generic secret and live-infrastructure patterns (zero real IDs or legacy tokens).
const SECRET_LEAK_PATTERNS: Array<{ name: string; regex: RegExp }> = [
  {
    name: "hardcoded JWT token",
    regex: /eyJ[A-Za-z0-9_-]{15,}\.eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}/,
  },
  {
    name: "live Supabase project URL",
    regex: /https:\/\/(?!your-project-ref\b)[a-z0-9]{15,30}\.supabase\.co\b/i,
  },
  {
    name: "live Discord webhook URL",
    regex: /https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9._-]+/i,
  },
  {
    name: "PEM private key block",
    regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/,
  },
];

function collectFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir)) {
    if (SKIP_DIRS.has(entry)) continue;
    const full = path.join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      out.push(...collectFiles(full));
    } else if (/\.(ts|tsx|js|jsx|json|sql|md|html|css|toml|yml|example)$/i.test(entry)) {
      out.push(full);
    }
  }
  return out;
}

describe("Showcase sanitization & header hardening gate", () => {
  test("contains zero hardcoded secrets, live webhook/project URLs, or injected forbidden terms", () => {
    const files = collectFiles(ROOT_DIR);
    expect(files.length).toBeGreaterThan(20);

    const extraTerms = (process.env.EDGESHIELD_FORBIDDEN_TERMS ?? "")
      .split(",")
      .map((s) => s.trim())
      .filter((s) => s.length > 0);

    const violations: string[] = [];
    for (const file of files) {
      const content = readFileSync(file, "utf8");
      const rel = path.relative(ROOT_DIR, file);
      for (const { name, regex } of SECRET_LEAK_PATTERNS) {
        if (regex.test(content)) {
          violations.push(`${rel} matched ${name}`);
        }
      }
      for (const term of extraTerms) {
        if (content.toLowerCase().includes(term.toLowerCase())) {
          violations.push(`${rel} matched forbidden CI term`);
        }
      }
    }

    expect(violations).toEqual([]);
  });

  test("enforces hardened production CSP without unsafe-inline scripts or ws://localhost and includes HSTS", () => {
    const indexHtml = readFileSync(path.join(ROOT_DIR, "index.html"), "utf8");
    expect(indexHtml).toContain("script-src 'self';");
    expect(indexHtml).not.toContain("ws://localhost");

    const headersFile = readFileSync(path.join(ROOT_DIR, "public", "_headers"), "utf8");
    expect(headersFile).toContain("Strict-Transport-Security: max-age=31536000; includeSubDomains");
    expect(headersFile).toContain("Content-Security-Policy: frame-ancestors 'none'");
  });
});

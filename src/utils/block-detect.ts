import { FN } from "@/lib/functions";

export type BlockVerdict = "clear" | "blocked" | "unknown";
export type DependencyId = "ipProbe" | "edgeFunctions" | "supabase";

export interface BlockDetectionResult {
  verdict: BlockVerdict;
  signals: string[];
  blockedDeps: DependencyId[];
  isBrave: boolean;
  signature: string;
}

const CONTROL = { src: "/es-control.js", marker: "__esCtl" };
const BAIT = [
  { src: "/ads.js", marker: "__esQa" },
  { src: "/pagead/js/adsbygoogle.js", marker: "__esQb" },
  { src: "/advertisement.js", marker: "__esQc" },
];

const SCRIPT_TIMEOUT_MS = 2500;
const DEP_TIMEOUT_MS = 3500;
const TOTAL_BUDGET_MS = 7500;

function loadMarkerScript(src: string, marker: string): Promise<boolean> {
  return new Promise<boolean>((resolve) => {
    let settled = false;
    const el = document.createElement("script");
    let timer = 0;

    const finish = (ok: boolean) => {
      if (settled) return;
      settled = true;
      window.clearTimeout(timer);
      el.remove();
      resolve(ok);
    };

    try {
      delete (window as unknown as Record<string, unknown>)[marker];
    } catch {
      (window as unknown as Record<string, unknown>)[marker] = undefined;
    }

    el.src = `${src}?_=${Date.now().toString(36)}`;
    el.async = true;
    el.onload = () => finish((window as unknown as Record<string, unknown>)[marker] !== undefined);
    el.onerror = () => finish(false);
    timer = window.setTimeout(() => finish(false), SCRIPT_TIMEOUT_MS);

    try {
      document.head.appendChild(el);
    } catch {
      finish(false);
    }
  });
}

async function baitAssetsPresent(): Promise<boolean> {
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), SCRIPT_TIMEOUT_MS);
  try {
    const res = await fetch(`${BAIT[0].src}?_=${Date.now().toString(36)}`, {
      method: "GET",
      cache: "no-store",
      credentials: "omit",
      signal: controller.signal,
    });
    const contentType = (res.headers.get("content-type") ?? "").toLowerCase();
    return !contentType.includes("html");
  } catch {
    return true;
  } finally {
    window.clearTimeout(timer);
  }
}

function runCosmeticProbe(): Promise<{ baitHidden: boolean; controlHidden: boolean }> {
  return new Promise((resolve) => {
    const style =
      "position:absolute;left:-9999px;top:-9999px;width:300px;height:250px;pointer-events:none;";

    const bait = document.createElement("div");
    bait.className = "adsbox ad-banner ads sponsored-ad";
    bait.setAttribute("style", style);

    const control = document.createElement("div");
    control.className = "es-layout-probe";
    control.setAttribute("style", style);

    const isHidden = (el: HTMLElement): boolean => {
      if (!el.isConnected) return true;
      if (el.offsetParent === null && getComputedStyle(el).position !== "fixed") return true;
      if (el.offsetHeight === 0 || el.clientHeight === 0) return true;
      const cs = getComputedStyle(el);
      return cs.display === "none" || cs.visibility === "hidden";
    };

    try {
      document.body.appendChild(bait);
      document.body.appendChild(control);
    } catch {
      resolve({ baitHidden: false, controlHidden: true });
      return;
    }

    let done = false;
    const measure = () => {
      if (done) return;
      done = true;
      window.clearTimeout(fallback);
      let result: { baitHidden: boolean; controlHidden: boolean };
      try {
        result = { baitHidden: isHidden(bait), controlHidden: isHidden(control) };
      } catch {
        result = { baitHidden: false, controlHidden: true };
      }
      bait.remove();
      control.remove();
      resolve(result);
    };

    const fallback = window.setTimeout(measure, 350);
    requestAnimationFrame(() => {
      requestAnimationFrame(() => {
        window.setTimeout(measure, 100);
      });
    });
  });
}

async function isReachable(url: string): Promise<boolean> {
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), DEP_TIMEOUT_MS);
  try {
    await fetch(url, {
      method: "HEAD",
      mode: "no-cors",
      cache: "no-store",
      credentials: "omit",
      signal: controller.signal,
    });
    return true;
  } catch {
    return false;
  } finally {
    window.clearTimeout(timer);
  }
}

function originOf(url: string | undefined): string | null {
  if (!url) return null;
  try {
    return new URL(url).origin;
  } catch {
    return null;
  }
}

async function detectBrave(): Promise<boolean> {
  try {
    const nav = navigator as Navigator & { brave?: { isBrave?: () => Promise<boolean> } };
    if (typeof nav.brave?.isBrave !== "function") return false;
    return await nav.brave.isBrave();
  } catch {
    return false;
  }
}

function hashSignature(parts: string[]): string {
  const input = parts.slice().sort().join("|");
  let h = 0x811c9dc5;
  for (let i = 0; i < input.length; i += 1) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h.toString(36);
}

const UNKNOWN: BlockDetectionResult = {
  verdict: "unknown",
  signals: [],
  blockedDeps: [],
  isBrave: false,
  signature: "unknown",
};

async function runDetection(): Promise<BlockDetectionResult> {
  const fnOrigin = originOf(FN.checkIp);
  const supabaseOrigin = originOf(import.meta.env.VITE_SUPABASE_URL as string | undefined);

  const [controlOk, baitResults, cosmetic, isBrave, deps] = await Promise.all([
    loadMarkerScript(CONTROL.src, CONTROL.marker),
    Promise.all(BAIT.map((b) => loadMarkerScript(b.src, b.marker))),
    runCosmeticProbe(),
    detectBrave(),
    (async (): Promise<DependencyId[]> => {
      const [ipOk, fnOk, sbOk] = await Promise.all([
        isReachable("https://icanhazip.com"),
        fnOrigin ? isReachable(fnOrigin) : Promise.resolve(true),
        supabaseOrigin ? isReachable(supabaseOrigin) : Promise.resolve(true),
      ]);
      const blocked: DependencyId[] = [];
      if (!ipOk) blocked.push("ipProbe");
      if (!fnOk) blocked.push("edgeFunctions");
      if (!sbOk) blocked.push("supabase");
      return blocked;
    })(),
  ]);

  if (!controlOk || cosmetic.controlHidden) {
    return { ...UNKNOWN, isBrave };
  }

  const blockedBait = BAIT.filter((_, i) => !baitResults[i]).map((b) => b.src);
  if (blockedBait.length === BAIT.length && !(await baitAssetsPresent())) {
    return { ...UNKNOWN, isBrave };
  }

  const signals: string[] = blockedBait.map((src) => `net:${src}`);
  if (cosmetic.baitHidden) signals.push("cosmetic");

  const blocked = signals.length >= 2 || deps.length >= 1;
  return {
    verdict: blocked ? "blocked" : "clear",
    signals,
    blockedDeps: deps,
    isBrave,
    signature: hashSignature([...signals, ...deps.map((d) => `dep:${d}`)]),
  };
}

export async function detectBlocking(): Promise<BlockDetectionResult> {
  if (typeof window === "undefined" || typeof document === "undefined") return UNKNOWN;
  return Promise.race([
    runDetection().catch(() => UNKNOWN),
    new Promise<BlockDetectionResult>((resolve) =>
      window.setTimeout(() => resolve(UNKNOWN), TOTAL_BUDGET_MS),
    ),
  ]);
}

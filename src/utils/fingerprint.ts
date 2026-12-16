import FingerprintJS, { type Agent } from "@fingerprintjs/fingerprintjs";

let fpPromise: Promise<Agent> | null = null;

function getAgent(): Promise<Agent> {
  if (!fpPromise) {
    // monitoring:false suppresses FingerprintJS's external telemetry beacon.
    fpPromise = FingerprintJS.load({ monitoring: false });
  }
  return fpPromise;
}

export async function getDeviceFingerprint(): Promise<string | null> {
  try {
    const agent = await getAgent();
    const result = await agent.get();
    return result.visitorId || null;
  } catch {
    return null;
  }
}

export async function getDeviceFingerprintDetails(): Promise<{
  visitorId: string;
  confidenceScore: number;
  componentCount: number;
} | null> {
  try {
    const agent = await getAgent();
    const result = await agent.get();
    return {
      visitorId: result.visitorId,
      confidenceScore: result.confidence?.score ?? 0,
      componentCount: Object.keys(result.components ?? {}).length,
    };
  } catch {
    return null;
  }
}

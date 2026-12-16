import { useCallback, useEffect, useState } from "react";
import { Shield } from "lucide-react";
import { AttackLab } from "@/components/AttackLab";
import { AuditLogFeed } from "@/components/AuditLogFeed";
import { LiveTelemetryCard } from "@/components/LiveTelemetryCard";
import { FN } from "@/lib/functions";
import {
  ATTACK_SCENARIOS,
  runAttackScenario,
  type SimulationResult,
} from "@/lib/simulator";
import { detectBlocking, type BlockDetectionResult } from "@/utils/block-detect";
import { getDeviceFingerprintDetails } from "@/utils/fingerprint";
import { collectDualStackTelemetry, type DualStackProbeResult } from "@/utils/ip-detect";
import { createRequestNonce } from "@/utils/request-nonce";

type ConsoleTab = "lab" | "telemetry" | "audit";

export function App() {
  const [activeTab, setActiveTab] = useState<ConsoleTab>("lab");
  const [visitorId, setVisitorId] = useState<string | null>(null);
  const [confidenceScore, setConfidenceScore] = useState<number | null>(null);
  const [dualStack, setDualStack] = useState<DualStackProbeResult | null>(null);
  const [nonceSample, setNonceSample] = useState<string>(() => createRequestNonce());
  const [blockResult, setBlockResult] = useState<BlockDetectionResult | null>(null);
  const [telemetryLoading, setTelemetryLoading] = useState(true);

  const [activeScenarioId, setActiveScenarioId] = useState(ATTACK_SCENARIOS[0].id);
  const [simResult, setSimResult] = useState<SimulationResult | null>(null);
  const [simRunning, setSimRunning] = useState(false);

  const hasLiveEdge = Boolean(FN.checkIp && FN.protectedAction);

  const refreshTelemetry = useCallback(async () => {
    setTelemetryLoading(true);
    setNonceSample(createRequestNonce());
    try {
      const [fp, ds, blk] = await Promise.all([
        getDeviceFingerprintDetails(),
        collectDualStackTelemetry(true),
        detectBlocking(),
      ]);
      setVisitorId(fp?.visitorId ?? null);
      setConfidenceScore(fp?.confidenceScore ?? null);
      setDualStack(ds);
      setBlockResult(blk);
    } finally {
      setTelemetryLoading(false);
    }
  }, []);

  const executeScenario = useCallback(async (scenarioId: string) => {
    setActiveScenarioId(scenarioId);
    setSimRunning(true);
    try {
      const outcome = await runAttackScenario(scenarioId);
      setSimResult(outcome);
    } finally {
      setSimRunning(false);
    }
  }, []);

  useEffect(() => {
    void refreshTelemetry();
    void executeScenario(ATTACK_SCENARIOS[0].id);
  }, [refreshTelemetry, executeScenario]);

  const auditCount = simResult?.auditEvents.length ?? 0;

  return (
    <div className="min-h-screen bg-[#F6F5F1] text-[#141413]">
      <header className="border-b border-[#E5E3DC] bg-[#F6F5F1]/90 backdrop-blur">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-5 py-5 sm:px-8">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-[#141413] text-[#F6F5F1]">
              <Shield className="h-4 w-4" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-base font-semibold tracking-[-0.02em] text-[#141413]">
                  EdgeShield
                </h1>
                <span className="font-mono text-[11px] text-[#8A8880]">
                  {hasLiveEdge ? "Live + Simulator" : "Zero-Trust Architecture"}
                </span>
              </div>
              <p className="text-xs text-[#6E6D68]">
                Dual-stack attestation · /64 identity graph · Fail-closed SQL enforcement
              </p>
            </div>
          </div>

          <nav
            aria-label="Console views"
            className="inline-flex rounded-full border border-[#E5E3DC] bg-white p-1"
          >
            <button
              type="button"
              onClick={() => setActiveTab("lab")}
              className={`rounded-full px-4 py-1.5 text-xs font-medium transition-colors ${
                activeTab === "lab"
                  ? "bg-[#141413] text-[#F6F5F1]"
                  : "text-[#575651] hover:text-[#141413]"
              }`}
            >
              Attack Lab
            </button>
            <button
              type="button"
              onClick={() => setActiveTab("telemetry")}
              className={`rounded-full px-4 py-1.5 text-xs font-medium transition-colors ${
                activeTab === "telemetry"
                  ? "bg-[#141413] text-[#F6F5F1]"
                  : "text-[#575651] hover:text-[#141413]"
              }`}
            >
              Live Telemetry
            </button>
            <button
              type="button"
              onClick={() => setActiveTab("audit")}
              className={`inline-flex items-center gap-1.5 rounded-full px-4 py-1.5 text-xs font-medium transition-colors ${
                activeTab === "audit"
                  ? "bg-[#141413] text-[#F6F5F1]"
                  : "text-[#575651] hover:text-[#141413]"
              }`}
            >
              <span>Audit Log</span>
              {auditCount > 0 && (
                <span
                  className={`rounded-full px-1.5 py-0.5 font-mono text-[10px] leading-none ${
                    activeTab === "audit"
                      ? "bg-[#D94E28] text-white"
                      : "bg-[#FCECE7] text-[#D94E28]"
                  }`}
                >
                  {auditCount}
                </span>
              )}
            </button>
          </nav>
        </div>
      </header>

      <main className="mx-auto max-w-6xl px-5 py-8 sm:px-8 sm:py-10">
        {activeTab === "lab" && (
          <AttackLab
            activeScenarioId={activeScenarioId}
            result={simResult}
            running={simRunning}
            onSelectAndRun={(id) => void executeScenario(id)}
          />
        )}

        {activeTab === "telemetry" && (
          <LiveTelemetryCard
            visitorId={visitorId}
            confidenceScore={confidenceScore}
            dualStack={dualStack}
            nonceSample={nonceSample}
            blockResult={blockResult}
            isLoading={telemetryLoading}
            onRefresh={() => void refreshTelemetry()}
          />
        )}

        {activeTab === "audit" && (
          <AuditLogFeed events={simResult?.auditEvents ?? []} />
        )}
      </main>
    </div>
  );
}

export default App;

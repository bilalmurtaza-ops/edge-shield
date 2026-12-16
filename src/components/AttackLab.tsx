import { useState } from "react";
import { Play } from "lucide-react";
import { PipelineVisualizer } from "@/components/PipelineVisualizer";
import { ATTACK_SCENARIOS, type SimulationResult } from "@/lib/simulator";

interface AttackLabProps {
  activeScenarioId: string;
  result: SimulationResult | null;
  running: boolean;
  onSelectAndRun: (scenarioId: string) => void;
}

export function AttackLab({
  activeScenarioId,
  result,
  running,
  onSelectAndRun,
}: AttackLabProps) {
  const [payloadTab, setPayloadTab] = useState<"response" | "request">("response");

  return (
    <div className="grid grid-cols-1 items-start gap-8 lg:grid-cols-12">
      {/* Left rail: clean typographic scenario selector */}
      <div className="space-y-1.5 lg:col-span-4">
        <div className="mb-3 px-2">
          <h2 className="text-xs font-semibold uppercase tracking-[0.08em] text-[#6E6D68]">
            Adversarial Scenarios
          </h2>
        </div>
        {ATTACK_SCENARIOS.map((sc) => {
          const selected = sc.id === activeScenarioId;
          const dotClass =
            sc.severity === "pass"
              ? "bg-[#1F6E43]"
              : sc.severity === "fail_closed"
              ? "bg-[#B45309]"
              : "bg-[#D94E28]";

          return (
            <button
              key={sc.id}
              type="button"
              disabled={running}
              onClick={() => onSelectAndRun(sc.id)}
              className={`group flex w-full items-start gap-3 rounded-2xl px-3.5 py-3 text-left transition-colors ${
                selected
                  ? "bg-white shadow-[0_1px_3px_rgba(20,20,19,0.06)] ring-1 ring-[#E4E1D8]"
                  : "hover:bg-[#ECEAE3]/70"
              }`}
            >
              <span className={`mt-1.5 h-2 w-2 shrink-0 rounded-full ${dotClass}`} />
              <div className="min-w-0 flex-1">
                <div className="flex items-center justify-between gap-2">
                  <span
                    className={`text-[13px] leading-snug ${
                      selected ? "font-semibold text-[#141413]" : "font-medium text-[#3A3936]"
                    }`}
                  >
                    {sc.title}
                  </span>
                </div>
                <span className="mt-0.5 block font-mono text-[10px] uppercase tracking-wider text-[#8A8880]">
                  {sc.badge}
                </span>
              </div>
            </button>
          );
        })}
      </div>

      {/* Right stage: single calm, spacious Swiss card */}
      <div className="lg:col-span-8">
        {result && (
          <div className="space-y-6 rounded-3xl border border-[#E5E3DC] bg-white p-6 shadow-[0_1px_3px_rgba(20,20,19,0.04)] sm:p-8">
            <div className="flex items-start justify-between gap-4">
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2.5">
                  <span
                    className={`rounded-full px-2.5 py-0.5 font-mono text-[11px] font-semibold ${
                      result.response.status === 200 && result.response.body.isBanned !== true
                        ? "bg-[#E8F3EC] text-[#1F6E43]"
                        : result.response.status === 503
                        ? "bg-[#FEF3C7] text-[#B45309]"
                        : "bg-[#FCECE7] text-[#D94E28]"
                    }`}
                  >
                    HTTP {result.response.status}
                  </span>
                  <span className="font-mono text-xs text-[#6E6D68]">
                    {result.requestPreview.method} {result.requestPreview.endpoint}
                  </span>
                </div>

                <h3 className="mt-3 text-xl font-semibold tracking-[-0.02em] text-[#141413]">
                  {result.scenario.title}
                </h3>
                <p className="mt-1.5 text-sm leading-relaxed text-[#575651]">
                  {result.scenario.summary}
                </p>
                <p className="mt-3 rounded-xl bg-[#F6F5F1] px-3.5 py-2 text-xs font-medium text-[#141413]">
                  Invariant: <span className="font-normal text-[#575651]">{result.scenario.invariant}</span>
                </p>
              </div>

              <button
                type="button"
                onClick={() => onSelectAndRun(result.scenario.id)}
                className="inline-flex items-center gap-1.5 rounded-full bg-[#141413] px-4 py-2 text-xs font-medium text-[#F6F5F1] transition-opacity hover:opacity-90"
              >
                <Play className="h-3 w-3" />
                Re-Run
              </button>
            </div>

            {/* Clean horizontal metric strip */}
            <div className="grid grid-cols-2 gap-4 border-y border-[#EEECE6] py-4 sm:grid-cols-4">
              <div>
                <div className="text-[11px] text-[#6E6D68]">Evaluation</div>
                <div className="mt-0.5 font-mono text-sm font-semibold tabular-nums text-[#141413]">
                  {result.metrics.durationMs} ms
                </div>
              </div>
              <div>
                <div className="text-[11px] text-[#6E6D68]">Device Risk Score</div>
                <div className="mt-0.5 font-mono text-sm font-semibold tabular-nums text-[#141413]">
                  {result.metrics.deviceRiskScore !== null
                    ? `${result.metrics.deviceRiskScore} / 100`
                    : "—"}
                </div>
              </div>
              <div>
                <div className="text-[11px] text-[#6E6D68]">IP Cache Entries</div>
                <div className="mt-0.5 font-mono text-sm font-semibold tabular-nums text-[#141413]">
                  {result.metrics.ipCacheEntries}
                </div>
              </div>
              <div>
                <div className="text-[11px] text-[#6E6D68]">Quota Consumed</div>
                <div className="mt-0.5 font-mono text-sm font-semibold tabular-nums text-[#141413]">
                  {result.metrics.quotaUsed}
                </div>
              </div>
            </div>

            <PipelineVisualizer key={result.scenario.id} stages={result.stages} />

            {/* Single-pane tabbed payload inspector */}
            <div>
              <div className="mb-2.5 flex items-center justify-between">
                <div className="inline-flex rounded-full bg-[#F6F5F1] p-1">
                  <button
                    type="button"
                    onClick={() => setPayloadTab("response")}
                    className={`rounded-full px-3.5 py-1 text-xs font-medium transition-colors ${
                      payloadTab === "response"
                        ? "bg-white text-[#141413] shadow-sm"
                        : "text-[#6E6D68] hover:text-[#141413]"
                    }`}
                  >
                    Verdict Payload
                  </button>
                  <button
                    type="button"
                    onClick={() => setPayloadTab("request")}
                    className={`rounded-full px-3.5 py-1 text-xs font-medium transition-colors ${
                      payloadTab === "request"
                        ? "bg-white text-[#141413] shadow-sm"
                        : "text-[#6E6D68] hover:text-[#141413]"
                    }`}
                  >
                    Incoming Request
                  </button>
                </div>
                <span className="font-mono text-[11px] text-[#8A8880]">
                  remoteAddr: {result.requestPreview.remoteAddr}
                </span>
              </div>

              <pre className="max-h-64 overflow-auto rounded-2xl bg-[#F6F5F1] p-4 font-mono text-xs leading-relaxed text-[#141413]">
                {JSON.stringify(
                  payloadTab === "response"
                    ? result.response.body
                    : result.requestPreview,
                  null,
                  2,
                )}
              </pre>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

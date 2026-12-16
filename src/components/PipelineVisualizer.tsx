import { useState } from "react";
import type { PipelineStageState } from "@/lib/simulator";

interface PipelineVisualizerProps {
  stages: PipelineStageState[];
}

export function PipelineVisualizer({ stages }: PipelineVisualizerProps) {
  const defaultFocus =
    stages.find((s) => s.status === "blocked" || s.status === "degraded") ??
    stages[stages.length - 1];

  const [selectedId, setSelectedId] = useState<string>(defaultFocus?.id ?? stages[0]?.id ?? "");
  const activeStage = stages.find((s) => s.id === selectedId) ?? defaultFocus ?? stages[0];

  return (
    <div className="rounded-2xl bg-[#F6F5F1] p-4">
      <div className="mb-3 flex items-center justify-between">
        <span className="text-[11px] font-medium uppercase tracking-[0.08em] text-[#6E6D68]">
          Execution Pipeline (12 Gates)
        </span>
        <span className="font-mono text-[11px] text-[#6E6D68]">
          Click any gate to inspect
        </span>
      </div>

      <div className="flex flex-wrap gap-1.5">
        {stages.map((stage, idx) => {
          const isSelected = activeStage?.id === stage.id;
          const dotColor =
            stage.status === "passed"
              ? "bg-[#1F6E43]"
              : stage.status === "blocked"
              ? "bg-[#D94E28]"
              : stage.status === "degraded"
              ? "bg-[#B45309]"
              : "bg-[#C9C6BD]";

          return (
            <button
              key={stage.id}
              type="button"
              onClick={() => setSelectedId(stage.id)}
              className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1.5 text-xs transition-all ${
                isSelected
                  ? "bg-[#141413] text-[#F6F5F1] shadow-sm"
                  : stage.status === "skipped"
                  ? "bg-white/60 text-[#9B9991] hover:bg-white"
                  : "bg-white text-[#141413] hover:bg-[#ECEAE3]"
              }`}
            >
              <span className={`h-1.5 w-1.5 rounded-full ${dotColor}`} />
              <span className="font-mono text-[10px] opacity-65">
                {String(idx + 1).padStart(2, "0")}
              </span>
              <span className="font-medium">{stage.label}</span>
            </button>
          );
        })}
      </div>

      {activeStage && (
        <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-xl bg-white px-3.5 py-2.5 text-xs">
          <div className="flex items-center gap-2">
            <span className="font-mono text-[11px] uppercase tracking-wider text-[#6E6D68]">
              {activeStage.layer}
            </span>
            <span className="text-[#D6D3CB]">·</span>
            <span className="font-medium text-[#141413]">{activeStage.detail}</span>
          </div>
          <span
            className={`rounded-full px-2 py-0.5 font-mono text-[10px] font-medium uppercase ${
              activeStage.status === "passed"
                ? "bg-[#E8F3EC] text-[#1F6E43]"
                : activeStage.status === "blocked"
                ? "bg-[#FCECE7] text-[#D94E28]"
                : activeStage.status === "degraded"
                ? "bg-[#FEF3C7] text-[#B45309]"
                : "bg-[#F0EFEA] text-[#6E6D68]"
            }`}
          >
            {activeStage.status}
          </span>
        </div>
      )}
    </div>
  );
}

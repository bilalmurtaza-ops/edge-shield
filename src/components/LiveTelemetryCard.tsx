import { RefreshCw } from "lucide-react";
import type { BlockDetectionResult } from "@/utils/block-detect";
import type { DualStackProbeResult } from "@/utils/ip-detect";

interface LiveTelemetryProps {
  visitorId: string | null;
  confidenceScore: number | null;
  dualStack: DualStackProbeResult | null;
  nonceSample: string;
  blockResult: BlockDetectionResult | null;
  isLoading: boolean;
  onRefresh: () => void;
}

export function LiveTelemetryCard({
  visitorId,
  confidenceScore,
  dualStack,
  nonceSample,
  blockResult,
  isLoading,
  onRefresh,
}: LiveTelemetryProps) {
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold tracking-[-0.02em] text-[#141413]">
            Browser Security Telemetry
          </h2>
          <p className="mt-1 text-sm text-[#575651]">
            Client-side signals gathered locally before contacting edge gates. External telemetry beacons are disabled.
          </p>
        </div>
        <button
          type="button"
          onClick={onRefresh}
          disabled={isLoading}
          className="inline-flex items-center gap-2 rounded-full border border-[#DDDAD0] bg-white px-4 py-2 text-xs font-medium text-[#141413] transition-colors hover:bg-[#ECEAE3] disabled:opacity-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${isLoading ? "animate-spin" : ""}`} />
          Re-Probe Signals
        </button>
      </div>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <div className="rounded-3xl border border-[#E5E3DC] bg-white p-6">
          <div className="text-xs font-medium uppercase tracking-[0.08em] text-[#6E6D68]">
            01 · Hardware Fingerprint
          </div>
          <div className="mt-3 truncate font-mono text-sm font-medium text-[#141413]">
            {visitorId ?? "Suppressed / Unavailable"}
          </div>
          <div className="mt-2 text-xs text-[#6E6D68]">
            Confidence:{" "}
            <span className="font-mono text-[#141413]">
              {confidenceScore !== null ? `${Math.round(confidenceScore * 100)}%` : "N/A"}
            </span>
          </div>
        </div>

        <div className="rounded-3xl border border-[#E5E3DC] bg-white p-6">
          <div className="text-xs font-medium uppercase tracking-[0.08em] text-[#6E6D68]">
            02 · Dual-Stack Probes
          </div>
          <div className="mt-3 space-y-1 font-mono text-xs text-[#141413]">
            <div className="truncate">
              <span className="text-[#6E6D68]">IPv4:</span>{" "}
              {dualStack?.ipv4Masked ?? dualStack?.ipv4 ?? "unavailable"}
            </div>
            <div className="truncate">
              <span className="text-[#6E6D68]">IPv6:</span>{" "}
              {dualStack?.ipv6Masked ?? dualStack?.ipv6 ?? "unavailable"}
            </div>
          </div>
          <div className="mt-2 text-xs text-[#6E6D68]">
            {dualStack?.mode === "cryptographic_attestation"
              ? "Tier-1 HMAC Attested"
              : "Tier-3 Advisory Hint (Quarantined on Server)"}
          </div>
        </div>

        <div className="rounded-3xl border border-[#E5E3DC] bg-white p-6">
          <div className="text-xs font-medium uppercase tracking-[0.08em] text-[#6E6D68]">
            03 · CSPRNG Replay Nonce
          </div>
          <div className="mt-3 truncate font-mono text-sm font-medium text-[#141413]">
            {nonceSample}
          </div>
          <div className="mt-2 text-xs text-[#6E6D68]">
            Accepted window: <span className="font-mono text-[#141413]">≤ 2m stale / ≤ 30s future</span>
          </div>
        </div>

        <div className="rounded-3xl border border-[#E5E3DC] bg-white p-6">
          <div className="text-xs font-medium uppercase tracking-[0.08em] text-[#6E6D68]">
            04 · Blocker Control Probe
          </div>
          <div className="mt-3 font-mono text-sm font-medium text-[#141413]">
            Verdict:{" "}
            <span
              className={
                blockResult?.verdict === "blocked"
                  ? "text-[#D94E28]"
                  : blockResult?.verdict === "clear"
                  ? "text-[#1F6E43]"
                  : "text-[#6E6D68]"
              }
            >
              {blockResult?.verdict ?? "probing..."}
            </span>
          </div>
          <div className="mt-2 truncate text-xs text-[#6E6D68]">
            Signals:{" "}
            <span className="font-mono text-[#141413]">
              {blockResult && blockResult.signals.length > 0
                ? blockResult.signals.join(", ")
                : "none"}
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}

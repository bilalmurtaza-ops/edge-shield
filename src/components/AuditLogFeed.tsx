import type { SecurityEventRow } from "@/lib/mock-db";

interface AuditLogFeedProps {
  events: SecurityEventRow[];
}

export function AuditLogFeed({ events }: AuditLogFeedProps) {
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold tracking-[-0.02em] text-[#141413]">
            Security Audit Log
          </h2>
          <p className="mt-1 text-sm text-[#575651]">
            Append-only <span className="font-mono text-xs">security_events</span> table — logs denials and anomalies only so write volume scales with attacks, not normal traffic.
          </p>
        </div>
        <span className="rounded-full bg-[#ECEAE3] px-3.5 py-1.5 font-mono text-xs font-medium text-[#141413]">
          {events.length} event{events.length === 1 ? "" : "s"}
        </span>
      </div>

      {events.length === 0 ? (
        <div className="rounded-3xl border border-[#E5E3DC] bg-white p-10 text-center text-sm text-[#6E6D68]">
          Zero denial events recorded for the active scenario. Legitimate requests pass without emitting audit noise.
        </div>
      ) : (
        <div className="overflow-x-auto rounded-3xl border border-[#E5E3DC] bg-white">
          <table className="w-full text-left font-mono text-xs">
            <thead className="border-b border-[#EEECE6] text-[10px] uppercase tracking-[0.08em] text-[#6E6D68]">
              <tr>
                <th className="px-5 py-3.5 font-medium">Severity</th>
                <th className="px-5 py-3.5 font-medium">Source</th>
                <th className="px-5 py-3.5 font-medium">Event Type</th>
                <th className="px-5 py-3.5 font-medium">IP / Match Key</th>
                <th className="px-5 py-3.5 font-medium">Account / Visitor</th>
                <th className="px-5 py-3.5 font-medium">Detail</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#F0EFEA]">
              {events.map((ev) => (
                <tr key={ev.id} className="hover:bg-[#FAF9F6]">
                  <td className="px-5 py-3.5">
                    <span
                      className={`rounded-full px-2.5 py-0.5 text-[10px] font-semibold uppercase ${
                        ev.severity === "deny"
                          ? "bg-[#FCECE7] text-[#D94E28]"
                          : ev.severity === "warn"
                          ? "bg-[#FEF3C7] text-[#B45309]"
                          : "bg-[#E8F3EC] text-[#1F6E43]"
                      }`}
                    >
                      {ev.severity}
                    </span>
                  </td>
                  <td className="px-5 py-3.5 text-[#141413]">{ev.source}</td>
                  <td className="px-5 py-3.5 font-medium text-[#141413]">
                    {ev.event_type}
                  </td>
                  <td className="px-5 py-3.5 text-[#575651]">
                    <div>{ev.ip_address ?? "—"}</div>
                    {ev.ip_key && ev.ip_key !== ev.ip_address && (
                      <div className="text-[10px] text-[#8A8880]">/64: {ev.ip_key}</div>
                    )}
                  </td>
                  <td className="px-5 py-3.5 text-[#575651]">
                    <div>{ev.account_id ?? "anonymous"}</div>
                    {ev.visitor_id && (
                      <div className="text-[10px] text-[#8A8880]">vid: {ev.visitor_id}</div>
                    )}
                  </td>
                  <td className="max-w-xs truncate px-5 py-3.5 text-[#6E6D68]">
                    {ev.reason ?? (ev.metadata ? JSON.stringify(ev.metadata) : "—")}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

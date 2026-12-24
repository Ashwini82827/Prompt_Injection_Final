import React from "react";

export function DecisionBadge({ decision }: { decision: string }) {
  const d = (decision || "").toUpperCase();
  const cls =
    d === "ALLOW"
      ? "bg-emerald-500/15 text-emerald-400 border-emerald-500/30"
      : d === "SANITIZE"
      ? "bg-cyan-500/15 text-cyan-300 border-cyan-500/30"
      : d === "FLAG"
      ? "bg-amber-500/15 text-amber-400 border-amber-500/30"
      : "bg-red-500/15 text-red-400 border-red-500/30";
  return (
    <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-semibold border ${cls}`}>
      {d || "UNKNOWN"}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: string }) {
  const s = (severity || "").toUpperCase();
  const cls =
    s === "CRITICAL"
      ? "bg-red-500/20 text-red-300 border-red-500/40"
      : s === "HIGH"
      ? "bg-orange-500/20 text-orange-300 border-orange-500/40"
      : s === "MEDIUM"
      ? "bg-amber-500/20 text-amber-300 border-amber-500/40"
      : "bg-slate-500/20 text-slate-300 border-slate-500/40";
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-semibold border ${cls}`}>
      {s}
    </span>
  );
}

export function StatCard({
  title,
  value,
  sub,
  icon,
  accent = "text-blue-400",
}: {
  title: string;
  value: string | number;
  sub?: string;
  icon: React.ReactNode;
  accent?: string;
}) {
  return (
    <div className="bg-[#111E30] border border-slate-800/80 rounded-xl p-5 shadow-lg hover:border-slate-700 transition">
      <div className="flex items-start justify-between">
        <div>
          <p className="text-xs font-medium uppercase tracking-wider text-slate-400">{title}</p>
          <p className="text-2xl font-bold text-slate-50 mt-2">{value}</p>
          {sub && <p className="text-xs text-slate-400 mt-1">{sub}</p>}
        </div>
        <div className={`p-2.5 rounded-lg bg-slate-900/70 border border-slate-800 ${accent}`}>{icon}</div>
      </div>
    </div>
  );
}

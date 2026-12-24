import React, { useEffect, useState } from "react";
import { Activity, AlertTriangle, Ban, CheckCircle2, Database, Server, ShieldCheck, Sparkles } from "lucide-react";
import {
  Bar, BarChart, CartesianGrid, Cell, Line, LineChart, Pie, PieChart,
  ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";
import { apiRequest } from "../services/api";
import { DecisionBadge, StatCard } from "../components/Badges";

export default function OverviewPage() {
  const [overview, setOverview] = useState<any>(null);
  const [trends, setTrends] = useState<any[]>([]);
  const [status, setStatus] = useState<any>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    Promise.all([
      apiRequest("/analytics/overview"),
      apiRequest("/analytics/trends"),
      apiRequest("/status"),
    ])
      .then(([ov, tr, st]) => {
        setOverview(ov);
        setTrends(tr.series || []);
        setStatus(st);
      })
      .catch((e) => setError(e.message));
  }, []);

  if (error) return <div className="p-6 bg-red-500/10 border border-red-500/30 rounded-xl text-red-300">{error}</div>;
  if (!overview) return <div className="p-10 text-slate-400">Loading live security metrics...</div>;

  const pieData = [
    { name: "ALLOW", value: overview.allowed_requests, color: "#22C55E" },
    { name: "SANITIZE", value: overview.sanitized_requests, color: "#22D3EE" },
    { name: "FLAG", value: overview.flagged_requests, color: "#F59E0B" },
    { name: "BLOCK", value: overview.blocked_requests, color: "#EF4444" },
  ].filter((d) => d.value > 0);

  const riskData = [
    { level: "LOW", count: overview.risk_distribution?.LOW || 0, fill: "#22C55E" },
    { level: "MEDIUM", count: overview.risk_distribution?.MEDIUM || 0, fill: "#F59E0B" },
    { level: "HIGH", count: overview.risk_distribution?.HIGH || 0, fill: "#EF4444" },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Security Overview</h1>
          <p className="text-sm text-slate-400">Live telemetry from PostgreSQL inline gateway store</p>
        </div>
        {status && (
          <div className="flex flex-wrap gap-2 text-xs">
            <span className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#111E30] border border-slate-800">
              <Database className="w-3.5 h-3.5 text-cyan-400" />
              PostgreSQL: <strong className={status.postgresql?.connected ? "text-emerald-400" : "text-red-400"}>{status.postgresql?.connected ? "Connected" : "Offline"}</strong>
            </span>
            <span className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#111E30] border border-slate-800">
              <Server className="w-3.5 h-3.5 text-blue-400" />
              LLM: <strong className={status.llm_provider?.configured ? "text-emerald-400" : "text-amber-400"}>{status.llm_provider?.mode}</strong>
            </span>
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-5 gap-4">
        <StatCard title="Total Requests" value={overview.total_requests} sub={`Avg risk: ${overview.average_risk_score}`} icon={<Activity className="w-5 h-5" />} />
        <StatCard title="Allowed" value={overview.allowed_requests} icon={<CheckCircle2 className="w-5 h-5" />} accent="text-emerald-400" />
        <StatCard title="Sanitized" value={overview.sanitized_requests} icon={<Sparkles className="w-5 h-5" />} accent="text-cyan-400" />
        <StatCard title="Flagged" value={overview.flagged_requests} sub={`${overview.pending_approvals} pending`} icon={<AlertTriangle className="w-5 h-5" />} accent="text-amber-400" />
        <StatCard title="Blocked" value={overview.blocked_requests} sub={`${overview.total_documents_scanned} docs scanned`} icon={<Ban className="w-5 h-5" />} accent="text-red-400" />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="bg-[#111E30] border border-slate-800 rounded-xl p-5">
          <h3 className="text-sm font-semibold mb-4">Security Decisions</h3>
          <div className="h-56">
            {pieData.length === 0 ? (
              <div className="h-full flex items-center justify-center text-sm text-slate-500">No requests yet</div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={pieData} dataKey="value" nameKey="name" innerRadius={50} outerRadius={80} paddingAngle={3}>
                    {pieData.map((d) => <Cell key={d.name} fill={d.color} />)}
                  </Pie>
                  <Tooltip contentStyle={{ backgroundColor: "#0B1424", border: "1px solid #334155" }} />
                </PieChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        <div className="bg-[#111E30] border border-slate-800 rounded-xl p-5">
          <h3 className="text-sm font-semibold mb-4">Risk Distribution</h3>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={riskData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="level" stroke="#94A3B8" fontSize={12} />
                <YAxis stroke="#94A3B8" fontSize={12} />
                <Tooltip contentStyle={{ backgroundColor: "#0B1424", border: "1px solid #334155" }} />
                <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                  {riskData.map((r) => <Cell key={r.level} fill={r.fill} />)}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="bg-[#111E30] border border-slate-800 rounded-xl p-5">
          <h3 className="text-sm font-semibold mb-4">24h Request Activity</h3>
          <div className="h-56">
            {trends.length === 0 ? (
              <div className="h-full flex items-center justify-center text-sm text-slate-500">No 24h activity yet</div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={trends}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                  <XAxis dataKey="hour" stroke="#94A3B8" fontSize={10} />
                  <YAxis stroke="#94A3B8" fontSize={12} />
                  <Tooltip contentStyle={{ backgroundColor: "#0B1424", border: "1px solid #334155" }} />
                  <Line type="monotone" dataKey="total" stroke="#3B82F6" strokeWidth={2} />
                  <Line type="monotone" dataKey="BLOCK" stroke="#EF4444" strokeWidth={2} />
                </LineChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 bg-[#111E30] border border-slate-800 rounded-xl p-5">
          <h3 className="text-sm font-semibold mb-3 flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-cyan-400" /> Recent Security Activity
          </h3>
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="text-left text-slate-400 border-b border-slate-800">
                  <th className="py-2 pr-3">Request ID</th>
                  <th className="py-2 pr-3">Source</th>
                  <th className="py-2 pr-3">Risk</th>
                  <th className="py-2 pr-3">Decision</th>
                  <th className="py-2">Forwarded</th>
                </tr>
              </thead>
              <tbody>
                {(overview.recent_activity || []).length === 0 && (
                  <tr><td colSpan={5} className="py-6 text-center text-slate-500">No requests logged yet. Try the Playground.</td></tr>
                )}
                {(overview.recent_activity || []).map((row: any) => (
                  <tr key={row.request_id} className="border-b border-slate-800/50 hover:bg-slate-900/40">
                    <td className="py-2.5 pr-3 font-mono text-cyan-300">{row.request_id}</td>
                    <td className="py-2.5 pr-3 text-slate-300">{row.source_type}</td>
                    <td className="py-2.5 pr-3 font-semibold">{row.risk_score}</td>
                    <td className="py-2.5 pr-3"><DecisionBadge decision={row.policy_decision} /></td>
                    <td className="py-2.5">{row.provider_forwarded ? "Yes" : "No"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="bg-[#111E30] border border-slate-800 rounded-xl p-5">
          <h3 className="text-sm font-semibold mb-3">Top Triggered Patterns</h3>
          <div className="space-y-2.5">
            {(overview.top_patterns || []).length === 0 ? (
              <p className="text-xs text-slate-500">No patterns triggered yet.</p>
            ) : (
              overview.top_patterns.map((p: any) => (
                <div key={p.category} className="flex items-center justify-between text-xs bg-slate-900/50 px-3 py-2 rounded-lg">
                  <span className="text-slate-300">{p.category}</span>
                  <span className="font-bold text-blue-400">{p.count}</span>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

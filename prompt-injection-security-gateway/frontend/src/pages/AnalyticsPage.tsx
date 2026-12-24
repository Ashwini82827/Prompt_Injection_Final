import React, { useEffect, useState } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { apiRequest } from "../services/api";

export default function AnalyticsPage() {
  const [data, setData] = useState<any>(null);
  useEffect(() => { apiRequest("/analytics/detection").then(setData); }, []);
  if (!data) return <div className="p-8 text-slate-400">Loading detection analytics...</div>;

  const toSeries = (obj: Record<string, number>) => Object.entries(obj || {}).map(([name, count]) => ({ name, count }));

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">Detection Analytics</h1>
        <p className="text-sm text-slate-400">{data.total_findings} total layer findings persisted across all inspections.</p>
      </div>
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-[#111E30] border border-slate-800 rounded-xl p-5">
          <h3 className="text-sm font-semibold mb-4">Findings by Detection Layer</h3>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={toSeries(data.by_layer)}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="name" stroke="#94A3B8" fontSize={12} />
                <YAxis stroke="#94A3B8" fontSize={12} />
                <Tooltip contentStyle={{ backgroundColor: "#0B1424", border: "1px solid #334155" }} />
                <Bar dataKey="count" fill="#3B82F6" radius={[6, 6, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
        <div className="bg-[#111E30] border border-slate-800 rounded-xl p-5">
          <h3 className="text-sm font-semibold mb-4">Findings by Severity</h3>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={toSeries(data.by_severity)}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="name" stroke="#94A3B8" fontSize={12} />
                <YAxis stroke="#94A3B8" fontSize={12} />
                <Tooltip contentStyle={{ backgroundColor: "#0B1424", border: "1px solid #334155" }} />
                <Bar dataKey="count" fill="#22D3EE" radius={[6, 6, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>
    </div>
  );
}

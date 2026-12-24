import React, { useEffect, useState } from "react";
import { Download, Search } from "lucide-react";
import { apiRequest, getToken } from "../services/api";
import { DecisionBadge } from "../components/Badges";

export default function LogsPage() {
  const [items, setItems] = useState<any[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState("");
  const [decision, setDecision] = useState("ALL");
  const [risk, setRisk] = useState("ALL");
  const [selected, setSelected] = useState<any>(null);

  async function load(p = page) {
    const qs = new URLSearchParams({ page: String(p), page_size: "15", decision, risk_level: risk });
    if (search.trim()) qs.set("search", search.trim());
    const res = await apiRequest(`/logs?${qs.toString()}`);
    setItems(res.items || []);
    setTotal(res.total || 0);
  }

  useEffect(() => {
    load(page);
  }, [page, decision, risk]);

  async function openDetail(id: string) {
    const d = await apiRequest(`/logs/${id}`);
    setSelected(d);
  }

  async function exportFile(fmt: "csv" | "json") {
    const resp = await fetch(`/api/v1/logs/export?format=${fmt}&decision=${decision}&risk_level=${risk}`, {
      headers: { Authorization: `Bearer ${getToken()}` },
    });
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `security_logs.${fmt}`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold">Security Logs</h1>
          <p className="text-sm text-slate-400">{total} persisted audit records</p>
        </div>
        <div className="flex gap-2">
          <button onClick={() => exportFile("csv")} className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs bg-[#111E30] border border-slate-700 rounded-lg hover:border-emerald-500"><Download className="w-3.5 h-3.5" />CSV</button>
          <button onClick={() => exportFile("json")} className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs bg-[#111E30] border border-slate-700 rounded-lg hover:border-cyan-500"><Download className="w-3.5 h-3.5" />JSON</button>
        </div>
      </div>

      <div className="flex flex-wrap gap-3 bg-[#111E30] p-4 rounded-xl border border-slate-800">
        <div className="flex-1 min-w-[200px] relative">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
          <input value={search} onChange={(e) => setSearch(e.target.value)} onKeyDown={(e) => e.key === "Enter" && load(1)} placeholder="Search ID, hash, or prompt..." className="w-full pl-9 pr-3 py-2 bg-[#0B1424] border border-slate-700 rounded-lg text-sm" />
        </div>
        <select value={decision} onChange={(e) => { setPage(1); setDecision(e.target.value); }} className="bg-[#0B1424] border border-slate-700 rounded-lg px-3 py-2 text-sm">
          <option value="ALL">All Decisions</option>
          <option value="ALLOW">ALLOW</option>
          <option value="SANITIZE">SANITIZE</option>
          <option value="FLAG">FLAG</option>
          <option value="BLOCK">BLOCK</option>
        </select>
        <select value={risk} onChange={(e) => { setPage(1); setRisk(e.target.value); }} className="bg-[#0B1424] border border-slate-700 rounded-lg px-3 py-2 text-sm">
          <option value="ALL">All Risks</option>
          <option value="LOW">LOW</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="HIGH">HIGH</option>
        </select>
        <button onClick={() => load(1)} className="px-4 py-2 bg-blue-600 hover:bg-blue-500 rounded-lg text-sm font-medium">Filter</button>
      </div>

      <div className="bg-[#111E30] border border-slate-800 rounded-xl overflow-x-auto">
        <table className="w-full text-xs">
          <thead>
            <tr className="text-left text-slate-400 border-b border-slate-800 bg-[#0B1424]/50">
              <th className="p-3">Request ID</th>
              <th className="p-3">Time</th>
              <th className="p-3">Source</th>
              <th className="p-3">Risk</th>
              <th className="p-3">Decision</th>
              <th className="p-3">Preview</th>
              <th className="p-3">Action</th>
            </tr>
          </thead>
          <tbody>
            {items.length === 0 && <tr><td colSpan={7} className="p-8 text-center text-slate-500">No matching logs found.</td></tr>}
            {items.map((r) => (
              <tr key={r.request_id} className="border-b border-slate-800/50 hover:bg-slate-900/40">
                <td className="p-3 font-mono text-cyan-300">{r.request_id}</td>
                <td className="p-3 text-slate-400">{new Date(r.created_at).toLocaleString()}</td>
                <td className="p-3">{r.source_type}</td>
                <td className="p-3 font-semibold">{r.risk_score}</td>
                <td className="p-3"><DecisionBadge decision={r.policy_decision} /></td>
                <td className="p-3 max-w-[260px] truncate text-slate-300">{r.prompt_preview}</td>
                <td className="p-3"><button onClick={() => openDetail(r.request_id)} className="text-blue-400 hover:underline">Inspect</button></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="flex justify-between items-center text-xs text-slate-400">
        <span>Page {page}</span>
        <div className="flex gap-2">
          <button disabled={page <= 1} onClick={() => setPage((p) => p - 1)} className="px-3 py-1 bg-[#111E30] border border-slate-700 rounded disabled:opacity-40">Prev</button>
          <button disabled={page * 15 >= total} onClick={() => setPage((p) => p + 1)} className="px-3 py-1 bg-[#111E30] border border-slate-700 rounded disabled:opacity-40">Next</button>
        </div>
      </div>

      {selected && (
        <div className="fixed inset-0 bg-black/70 flex items-center justify-center p-4 z-50" onClick={() => setSelected(null)}>
          <div className="bg-[#111E30] border border-slate-700 rounded-xl max-w-2xl w-full max-h-[85vh] overflow-y-auto p-6 space-y-4" onClick={(e) => e.stopPropagation()}>
            <div className="flex justify-between items-center">
              <h3 className="font-bold font-mono text-cyan-300">{selected.request_id}</h3>
              <button onClick={() => setSelected(null)} className="text-slate-400 hover:text-white">Close</button>
            </div>
            <div className="flex gap-3 items-center"><DecisionBadge decision={selected.policy_decision} /> <span className="text-sm font-semibold">Risk: {selected.risk_score}/100 ({selected.risk_level})</span></div>
            <div className="bg-[#0B1424] p-3 rounded-lg text-xs whitespace-pre-wrap">{selected.original_prompt}</div>
            <div className="text-xs text-slate-400 space-y-1">
              {selected.findings?.map((f: any, i: number) => (
                <div key={i} className="bg-[#0B1424] p-2 rounded border border-slate-800"><strong>{f.layer} [{f.severity}]</strong>: {f.explanation}</div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

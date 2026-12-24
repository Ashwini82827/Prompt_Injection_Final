import React, { useEffect, useState } from "react";
import { Check, X } from "lucide-react";
import { apiRequest } from "../services/api";
import { DecisionBadge } from "../components/Badges";

export default function ApprovalsPage() {
  const [items, setItems] = useState<any[]>([]);
  const [msg, setMsg] = useState("");
  const [error, setError] = useState("");

  async function load() {
    setError("");
    try {
      const res = await apiRequest("/approvals?status_filter=PENDING");
      setItems(res || []);
    } catch (e: any) {
      setError(e.message);
    }
  }

  useEffect(() => { load(); }, []);

  async function act(id: string, action: "approve" | "reject") {
    setMsg(""); setError("");
    try {
      const res = await apiRequest(`/approvals/${id}/${action}`, {
        method: "POST",
        body: JSON.stringify({ comments: `${action}d via SOC Console` }),
      });
      setMsg(`Request ${id} -> ${res.approval_status}`);
      await load();
    } catch (e: any) {
      setError(e.message);
      await load();
    }
  }

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-bold">Pending Approvals</h1>
        <p className="text-sm text-slate-400">FLAG (HOLD_FOR_APPROVAL) requests held prior to LLM forwarding. Approving revalidates security first.</p>
      </div>
      {msg && <div className="p-3 bg-emerald-500/10 border border-emerald-500/30 rounded-lg text-xs text-emerald-300">{msg}</div>}
      {error && <div className="p-3 bg-red-500/10 border border-red-500/30 rounded-lg text-xs text-red-300">{error}</div>}
      <div className="space-y-4">
        {items.length === 0 && <div className="p-8 bg-[#111E30] border border-slate-800 rounded-xl text-center text-sm text-slate-500">No pending approval requests.</div>}
        {items.map((r) => (
          <div key={r.request_id} className="bg-[#111E30] border border-slate-800 rounded-xl p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-3">
                <span className="font-mono text-xs text-cyan-300">{r.request_id}</span>
                <DecisionBadge decision={r.policy_decision} />
                <span className="text-xs font-semibold text-amber-400">Risk {r.risk_score}/100</span>
              </div>
              <div className="flex gap-2">
                <button onClick={() => act(r.request_id, "approve")} className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-semibold"><Check className="w-3.5 h-3.5" />Approve</button>
                <button onClick={() => act(r.request_id, "reject")} className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-red-600 hover:bg-red-500 text-xs font-semibold"><X className="w-3.5 h-3.5" />Reject</button>
              </div>
            </div>
            <div className="bg-[#0B1424] p-3 rounded-lg text-sm text-slate-200 whitespace-pre-wrap">{r.original_prompt}</div>
            <div className="flex flex-wrap gap-2 text-[11px]">
              {(r.findings || []).map((f: any, i: number) => (
                <span key={i} className="px-2 py-0.5 rounded bg-slate-800 text-slate-300">{f.layer}: {f.category}</span>
              ))}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

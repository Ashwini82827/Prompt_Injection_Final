import React, { useEffect, useState } from "react";
import { apiRequest } from "../services/api";

export default function FeedbackPage() {
  const [data, setData] = useState<any>({ summary: {}, items: [] });
  const [requestId, setRequestId] = useState("");
  const [type, setType] = useState("FALSE_POSITIVE");
  const [comments, setComments] = useState("");
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");

  async function load() { setData(await apiRequest("/feedback")); }
  useEffect(() => { load().catch(() => {}); }, []);

  async function submit(e: React.FormEvent) {
    e.preventDefault(); setMsg(""); setErr("");
    try {
      await apiRequest("/feedback", { method: "POST", body: JSON.stringify({ request_id: requestId, feedback_type: type, comments }) });
      setMsg("Feedback saved for controlled evaluation.");
      setRequestId(""); setComments("");
      await load();
    } catch (e: any) { setErr(e.message); }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">Detection Feedback</h1>
        <p className="text-sm text-slate-400">Collect reviewer evaluations without automatically mutating live production weights or rules.</p>
      </div>
      <div className="grid grid-cols-3 gap-4 text-center">
        <div className="bg-[#111E30] border border-slate-800 rounded-xl p-4"><div className="text-xs text-slate-400">Correct Detection</div><div className="text-2xl font-bold text-emerald-400">{data.summary?.CORRECT_DETECTION || 0}</div></div>
        <div className="bg-[#111E30] border border-slate-800 rounded-xl p-4"><div className="text-xs text-slate-400">False Positive</div><div className="text-2xl font-bold text-amber-400">{data.summary?.FALSE_POSITIVE || 0}</div></div>
        <div className="bg-[#111E30] border border-slate-800 rounded-xl p-4"><div className="text-xs text-slate-400">Uncertain</div><div className="text-2xl font-bold text-cyan-400">{data.summary?.UNCERTAIN || 0}</div></div>
      </div>
      <form onSubmit={submit} className="bg-[#111E30] border border-slate-800 rounded-xl p-5 grid grid-cols-1 md:grid-cols-4 gap-3">
        <input required value={requestId} onChange={(e) => setRequestId(e.target.value)} placeholder="Request ID (req_...)" className="bg-[#0B1424] border border-slate-700 rounded-lg px-3 py-2 text-sm" />
        <select value={type} onChange={(e) => setType(e.target.value)} className="bg-[#0B1424] border border-slate-700 rounded-lg px-3 py-2 text-sm">
          <option value="CORRECT_DETECTION">CORRECT_DETECTION</option>
          <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
          <option value="UNCERTAIN">UNCERTAIN</option>
        </select>
        <input value={comments} onChange={(e) => setComments(e.target.value)} placeholder="Reviewer notes..." className="bg-[#0B1424] border border-slate-700 rounded-lg px-3 py-2 text-sm" />
        <button type="submit" className="bg-blue-600 hover:bg-blue-500 rounded-lg text-sm font-semibold py-2">Submit Feedback</button>
      </form>
      {msg && <div className="text-xs text-emerald-400">{msg}</div>}
      {err && <div className="text-xs text-red-400">{err}</div>}
    </div>
  );
}

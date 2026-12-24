import React, { useEffect, useState } from "react";
import { KeyRound, Plus } from "lucide-react";
import { apiRequest } from "../services/api";

export default function ApplicationsPage() {
  const [apps, setApps] = useState<any[]>([]);
  const [name, setName] = useState("");
  const [createdKey, setCreatedKey] = useState("");
  const [error, setError] = useState("");

  async function load() {
    setApps((await apiRequest("/applications")) || []);
  }
  useEffect(() => { load().catch((e) => setError(e.message)); }, []);

  async function register(e: React.FormEvent) {
    e.preventDefault();
    setError(""); setCreatedKey("");
    try {
      const res = await apiRequest("/applications", { method: "POST", body: JSON.stringify({ name }) });
      setCreatedKey(res.api_key_once);
      setName("");
      await load();
    } catch (err: any) {
      setError(err.message);
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">Protected Applications</h1>
        <p className="text-sm text-slate-400">Register AI applications and issue scoped X-API-Key credentials.</p>
      </div>
      <form onSubmit={register} className="flex flex-wrap gap-3 bg-[#111E30] p-4 rounded-xl border border-slate-800">
        <input value={name} onChange={(e) => setName(e.target.value)} required placeholder="Application name (e.g., Enterprise Copilot)" className="flex-1 bg-[#0B1424] border border-slate-700 rounded-lg px-3 py-2 text-sm" />
        <button type="submit" className="inline-flex items-center gap-1.5 bg-blue-600 hover:bg-blue-500 px-4 py-2 rounded-lg text-sm font-semibold"><Plus className="w-4 h-4" />Register App</button>
      </form>
      {error && <div className="p-3 bg-red-500/10 border border-red-500/30 rounded-lg text-xs text-red-300">{error}</div>}
      {createdKey && (
        <div className="p-4 bg-emerald-500/10 border border-emerald-500/30 rounded-xl text-xs">
          <div className="font-semibold text-emerald-300 mb-1 flex items-center gap-1.5"><KeyRound className="w-4 h-4" /> API Key (shown once — copy now):</div>
          <code className="text-slate-100 select-all break-all">{createdKey}</code>
        </div>
      )}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {apps.map((a) => (
          <div key={a.app_id} className="bg-[#111E30] border border-slate-800 rounded-xl p-5 space-y-2">
            <div className="flex justify-between">
              <h3 className="font-bold">{a.name}</h3>
              <span className="text-xs px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-400">{a.status}</span>
            </div>
            <div className="text-xs font-mono text-slate-400">{a.app_id} • Flag: {a.flag_mode}</div>
            <div className="text-xs text-slate-300">Thresholds: ALLOW ≤ {a.allow_max} | FLAG ≤ {a.flag_max} | BLOCK ≥ {a.block_min}</div>
          </div>
        ))}
      </div>
    </div>
  );
}

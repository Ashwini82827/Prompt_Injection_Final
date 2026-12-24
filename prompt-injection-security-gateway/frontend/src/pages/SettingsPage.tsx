import React, { useEffect, useState } from "react";
import { apiRequest } from "../services/api";
import { UserProfile } from "../types";

interface ManagedUser {
  id: number;
  username: string;
  email: string;
  role: string;
  is_active: boolean;
  created_at: string;
}

export default function SettingsPage({ currentUser }: { currentUser?: UserProfile }) {
  const [editable, setEditable] = useState<Record<string, string>>({});
  const [env, setEnv] = useState<any>({});
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");
  const [users, setUsers] = useState<ManagedUser[]>([]);
  const [newUsername, setNewUsername] = useState("");
  const [newEmail, setNewEmail] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [newRole, setNewRole] = useState("VIEWER");
  const [userMsg, setUserMsg] = useState("");
  const [userErr, setUserErr] = useState("");

  const isAdmin = currentUser?.role?.toUpperCase() === "ADMIN";

  async function loadAll() {
    const res = await apiRequest("/settings");
    setEditable(res.editable || {});
    setEnv(res.environment || {});
    if (isAdmin) {
      try {
        const uList = await apiRequest<ManagedUser[]>("/users");
        setUsers(uList || []);
      } catch {
        /* non-admin cannot list users */
      }
    }
  }

  useEffect(() => {
    loadAll().catch((e: any) => setErr(e.message));
  }, [isAdmin]);

  async function save(e: React.FormEvent) {
    e.preventDefault(); setMsg(""); setErr("");
    try {
      await apiRequest("/settings", { method: "PATCH", body: JSON.stringify({ updates: editable }) });
      setMsg("Settings persisted to PostgreSQL and audited.");
    } catch (e: any) { setErr(e.message); }
  }

  async function createUser(e: React.FormEvent) {
    e.preventDefault(); setUserMsg(""); setUserErr("");
    try {
      await apiRequest("/users", {
        method: "POST",
        body: JSON.stringify({
          username: newUsername,
          email: newEmail,
          password: newPassword,
          role: newRole,
        }),
      });
      setUserMsg(`Created ${newRole} user '${newUsername}' on this same gateway port.`);
      setNewUsername("");
      setNewEmail("");
      setNewPassword("");
      await loadAll();
    } catch (e: any) {
      setUserErr(e.message);
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">Gateway Settings</h1>
        <p className="text-sm text-slate-400">Configure scoring weights, risk thresholds, users, and flag handling policy (secrets are never exposed).</p>
      </div>
      <form onSubmit={save} className="bg-[#111E30] border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
          {Object.entries(editable).map(([k, v]) => (
            <div key={k}>
              <label className="block text-xs text-slate-400 mb-1">{k}</label>
              <input
                value={v}
                onChange={(e) => setEditable((prev) => ({ ...prev, [k]: e.target.value }))}
                className="w-full bg-[#0B1424] border border-slate-700 rounded-lg px-3 py-2 text-sm"
              />
            </div>
          ))}
        </div>
        {msg && <div className="text-xs text-emerald-400">{msg}</div>}
        {err && <div className="text-xs text-red-400">{err}</div>}
        <button type="submit" className="bg-blue-600 hover:bg-blue-500 px-5 py-2 rounded-lg text-sm font-semibold">Save Settings</button>
      </form>

      {isAdmin && (
        <div className="bg-[#111E30] border border-slate-800 rounded-xl p-5 space-y-4">
          <div>
            <h2 className="text-base font-semibold">User &amp; Role Management</h2>
            <p className="text-xs text-slate-400">Add Admin, Analyst, or Normal (Viewer) users — everyone logs in on this same port.</p>
          </div>
          <form onSubmit={createUser} className="grid grid-cols-1 sm:grid-cols-5 gap-3 items-end">
            <div>
              <label className="block text-xs text-slate-400 mb-1">Username</label>
              <input required minLength={3} value={newUsername} onChange={(e) => setNewUsername(e.target.value)} placeholder="user1" className="w-full bg-[#0B1424] border border-slate-700 rounded-lg px-3 py-2 text-sm" />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Email</label>
              <input required type="email" value={newEmail} onChange={(e) => setNewEmail(e.target.value)} placeholder="user1@gateway.local" className="w-full bg-[#0B1424] border border-slate-700 rounded-lg px-3 py-2 text-sm" />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Password (min 8)</label>
              <input required type="password" minLength={8} value={newPassword} onChange={(e) => setNewPassword(e.target.value)} placeholder="UserPass!2026" className="w-full bg-[#0B1424] border border-slate-700 rounded-lg px-3 py-2 text-sm" />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Role</label>
              <select value={newRole} onChange={(e) => setNewRole(e.target.value)} className="w-full bg-[#0B1424] border border-slate-700 rounded-lg px-3 py-2 text-sm">
                <option value="VIEWER">VIEWER (Normal User)</option>
                <option value="ANALYST">ANALYST (Reviewer)</option>
                <option value="ADMIN">ADMIN</option>
              </select>
            </div>
            <button type="submit" className="bg-cyan-600 hover:bg-cyan-500 px-4 py-2 rounded-lg text-sm font-semibold">Add User</button>
          </form>
          {userMsg && <div className="text-xs text-emerald-400">{userMsg}</div>}
          {userErr && <div className="text-xs text-red-400">{userErr}</div>}
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left border-t border-slate-800">
              <thead className="text-slate-400">
                <tr><th className="py-2 pr-4">Username</th><th className="py-2 pr-4">Email</th><th className="py-2 pr-4">Role</th><th className="py-2">Status</th></tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {users.map((u) => (
                  <tr key={u.id}>
                    <td className="py-2 pr-4 font-medium">{u.username}</td>
                    <td className="py-2 pr-4 text-slate-400">{u.email}</td>
                    <td className="py-2 pr-4 text-cyan-300">{u.role}</td>
                    <td className="py-2 text-emerald-400">{u.is_active ? "Active" : "Disabled"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <div className="bg-[#111E30] border border-slate-800 rounded-xl p-5 text-xs space-y-1.5 text-slate-300">
        <h3 className="text-sm font-semibold text-slate-100 mb-2">Runtime Environment (Read-Only)</h3>
        <div>LLM Provider: <strong>{env.llm_provider}</strong> ({env.llm_model}) — API Key Configured: <strong>{String(env.llm_api_key_configured)}</strong></div>
        <div>ML Classifier: <strong>{env.ml_model_name}</strong> (Enabled: {String(env.ml_enabled)})</div>
        <div>OCR Enabled: <strong>{String(env.ocr_enabled)}</strong> • Rate Limit: <strong>{env.rate_limit_per_minute}/min</strong></div>
      </div>
    </div>
  );
}

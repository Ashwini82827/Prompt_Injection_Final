import React, { useEffect, useState } from "react";
import {
  Activity, BarChart3, CheckSquare, FileSearch, Layers, LayoutDashboard,
  LogOut, MessageSquareWarning, Settings, Shield, Terminal,
} from "lucide-react";
import { apiRequest, getToken, setToken } from "./services/api";
import { UserProfile } from "./types";
import OverviewPage from "./pages/OverviewPage";
import PlaygroundPage from "./pages/PlaygroundPage";
import LogsPage from "./pages/LogsPage";
import ApprovalsPage from "./pages/ApprovalsPage";
import DocumentsPage from "./pages/DocumentsPage";
import ApplicationsPage from "./pages/ApplicationsPage";
import AnalyticsPage from "./pages/AnalyticsPage";
import FeedbackPage from "./pages/FeedbackPage";
import SettingsPage from "./pages/SettingsPage";

const NAV_ITEMS = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "playground", label: "Playground", icon: Terminal },
  { id: "logs", label: "Security Logs", icon: Activity },
  { id: "approvals", label: "Pending Approvals", icon: CheckSquare },
  { id: "documents", label: "Document Scanner", icon: FileSearch },
  { id: "applications", label: "Applications", icon: Layers },
  { id: "analytics", label: "Detection Analytics", icon: BarChart3 },
  { id: "feedback", label: "Feedback", icon: MessageSquareWarning },
  { id: "settings", label: "Settings", icon: Settings },
];

export default function App() {
  const [user, setUser] = useState<UserProfile | null>(null);
  const [checking, setChecking] = useState(true);
  const [active, setActive] = useState("overview");
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [loginErr, setLoginErr] = useState("");

  useEffect(() => {
    if (!getToken()) { setChecking(false); return; }
    apiRequest<UserProfile>("/auth/me")
      .then((u) => setUser(u))
      .catch(() => setToken(null))
      .finally(() => setChecking(false));
  }, []);

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault(); setLoginErr("");
    try {
      const res = await apiRequest("/auth/login", {
        method: "POST",
        body: JSON.stringify({ username, password }),
      });
      setToken(res.access_token);
      setUser(res.user);
    } catch (err: any) {
      setLoginErr(err.message);
    }
  }

  function logout() {
    setToken(null);
    setUser(null);
  }

  if (checking) return <div className="min-h-screen flex items-center justify-center text-slate-400">Initializing SOC Console...</div>;

  if (!user) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[#080F1D] p-4">
        <form onSubmit={handleLogin} className="bg-[#111E30] border border-slate-800 rounded-2xl p-8 w-full max-w-md space-y-5 shadow-2xl">
          <div className="flex items-center gap-3">
            <div className="p-2.5 rounded-xl bg-blue-600/20 border border-blue-500/30"><Shield className="w-6 h-6 text-cyan-400" /></div>
            <div>
              <h1 className="font-bold text-lg">Prompt Injection Gateway</h1>
              <p className="text-xs text-slate-400">Security Operations Console</p>
            </div>
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Username</label>
            <input required value={username} onChange={(e) => setUsername(e.target.value)} className="w-full bg-[#0B1424] border border-slate-700 rounded-lg px-3 py-2.5 text-sm" />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Password</label>
            <input required type="password" value={password} onChange={(e) => setPassword(e.target.value)} className="w-full bg-[#0B1424] border border-slate-700 rounded-lg px-3 py-2.5 text-sm" />
          </div>
          {loginErr && <div className="text-xs text-red-400 bg-red-500/10 border border-red-500/30 p-2.5 rounded-lg">{loginErr}</div>}
          <button type="submit" className="w-full bg-blue-600 hover:bg-blue-500 text-white font-semibold py-2.5 rounded-lg text-sm transition">Sign In</button>
        </form>
      </div>
    );
  }

  return (
    <div className="min-h-screen flex bg-[#080F1D] text-[#F8FAFC]">
      <aside className="w-64 shrink-0 bg-[#0B1424] border-r border-slate-800/80 flex flex-col">
        <div className="p-5 flex items-center gap-2.5 border-b border-slate-800/80">
          <Shield className="w-6 h-6 text-cyan-400" />
          <div>
            <div className="font-bold text-sm leading-tight">PI Security Gateway</div>
            <div className="text-[10px] text-cyan-400 uppercase tracking-wider">Inline LLM Firewall</div>
          </div>
        </div>
        <nav className="flex-1 p-3 space-y-1">
          {NAV_ITEMS.map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              onClick={() => setActive(id)}
              className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm transition ${
                active === id ? "bg-blue-600/20 text-cyan-300 border border-blue-500/30" : "text-slate-400 hover:bg-slate-800/50 hover:text-slate-100"
              }`}
            >
              <Icon className="w-4 h-4" />
              {label}
            </button>
          ))}
        </nav>
        <div className="p-4 border-t border-slate-800/80 flex items-center justify-between text-xs">
          <div>
            <div className="font-semibold text-slate-200">{user.username}</div>
            <div className="text-slate-400">{user.role}</div>
          </div>
          <button onClick={logout} className="p-2 rounded-lg hover:bg-slate-800 text-slate-400 hover:text-red-400" title="Logout"><LogOut className="w-4 h-4" /></button>
        </div>
      </aside>
      <main className="flex-1 p-6 lg:p-8 overflow-y-auto">
        {active === "overview" && <OverviewPage />}
        {active === "playground" && <PlaygroundPage />}
        {active === "logs" && <LogsPage />}
        {active === "approvals" && <ApprovalsPage />}
        {active === "documents" && <DocumentsPage />}
        {active === "applications" && <ApplicationsPage />}
        {active === "analytics" && <AnalyticsPage />}
        {active === "feedback" && <FeedbackPage />}
        {active === "settings" && <SettingsPage currentUser={user} />}
      </main>
    </div>
  );
}

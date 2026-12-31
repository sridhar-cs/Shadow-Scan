import React from "react";
import {
  LayoutDashboard,
  UploadCloud,
  FileSearch,
  EyeOff,
  Binary,
  GitCompare,
  ShieldAlert,
  History,
  FileText,
  Settings,
  ShieldCheck,
} from "lucide-react";

const NAV_ITEMS = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "upload", label: "New Investigation", icon: UploadCloud },
  { id: "hidden", label: "Hidden Content", icon: EyeOff },
  { id: "hex", label: "Interactive Hex Viewer", icon: Binary },
  { id: "compare", label: "File Comparison", icon: GitCompare },
  { id: "threat", label: "Threat Intelligence", icon: ShieldAlert },
  { id: "history", label: "Investigation History", icon: History },
  { id: "reports", label: "Reports", icon: FileText },
];

export default function Sidebar({ activeTab, setActiveTab, backendOnline }) {
  return (
    <aside className="w-64 shrink-0 bg-[#070b16] border-r border-slate-800/80 flex flex-col justify-between min-h-screen">
      <div>
        <div className="p-5 border-b border-slate-800/80">
          <div className="flex items-center gap-2.5">
            <div className="w-9 h-9 rounded-lg bg-gradient-to-br from-cyan-500 to-blue-600 flex items-center justify-center shadow-lg shadow-cyan-500/20">
              <ShieldCheck className="w-5 h-5 text-white" />
            </div>
            <div>
              <h1 className="text-lg font-bold tracking-wider text-white">SHADOWSCAN</h1>
              <p className="text-[10px] text-cyan-400 uppercase tracking-widest">Forensics Platform</p>
            </div>
          </div>
        </div>

        <nav className="p-3 space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => setActiveTab(item.id)}
                className={`w-full flex items-center gap-3 px-3.5 py-2.5 rounded-lg text-sm font-medium transition-all ${
                  active
                    ? "bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 shadow-sm"
                    : "text-slate-400 hover:text-slate-200 hover:bg-slate-800/50"
                }`}
              >
                <Icon className={`w-4 h-4 ${active ? "text-cyan-400" : "text-slate-500"}`} />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </nav>
      </div>

      <div className="p-4 border-t border-slate-800/80">
        <div className="flex items-center gap-2 text-xs">
          <span
            className={`w-2 h-2 rounded-full ${
              backendOnline ? "bg-emerald-400 animate-pulse" : "bg-rose-500"
            }`}
          />
          <span className="text-slate-400">
            Engine: {backendOnline ? "Online (FastAPI)" : "Offline"}
          </span>
        </div>
        <p className="text-[11px] text-slate-600 mt-1">Read-Only Safe Sandbox</p>
      </div>
    </aside>
  );
}

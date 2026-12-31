import React, { useState, useEffect } from "react";
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
} from "recharts";
import {
  FileCheck,
  AlertTriangle,
  EyeOff,
  ShieldAlert,
  Files,
  Activity,
  Terminal,
  Lock,
  Radio,
} from "lucide-react";

const COLORS = ["#06b6d4", "#3b82f6", "#8b5cf6", "#f59e0b", "#ef4444", "#10b981"];

const RISK_STYLES = {
  Critical: "bg-rose-500/20 text-rose-300 border-rose-500/40",
  High: "bg-orange-500/20 text-orange-300 border-orange-500/40",
  Medium: "bg-amber-500/20 text-amber-300 border-amber-500/40",
  Low: "bg-blue-500/20 text-blue-300 border-blue-500/40",
  Informational: "bg-emerald-500/20 text-emerald-300 border-emerald-500/40",
};

export default function OverviewDashboard({ stats, onNavigateUpload, onSelectAnalysis }) {
  const [riskFilter, setRiskFilter] = useState("ALL");
  const [utcTime, setUtcTime] = useState(() => new Date().toISOString().slice(11, 19));

  useEffect(() => {
    const timer = setInterval(() => {
      setUtcTime(new Date().toISOString().slice(11, 19));
    }, 1000);
    return () => clearInterval(timer);
  }, []);

  const ov = stats?.overview || {
    total_files: 0,
    clean_files: 0,
    suspicious_files: 0,
    files_with_hidden_data: 0,
    high_risk_findings: 0,
  };

  const cards = [
    {
      label: "Total Files Analyzed",
      value: ov.total_files,
      icon: Files,
      color: "text-cyan-400",
      border: "hover:border-cyan-500/60",
      filter: "ALL",
    },
    {
      label: "Clean Files",
      value: ov.clean_files,
      icon: FileCheck,
      color: "text-emerald-400",
      border: "hover:border-emerald-500/60",
      filter: "CLEAN",
    },
    {
      label: "Suspicious Files",
      value: ov.suspicious_files,
      icon: AlertTriangle,
      color: "text-amber-400",
      border: "hover:border-amber-500/60",
      filter: "SUSPICIOUS",
    },
    {
      label: "Hidden Data Detected",
      value: ov.files_with_hidden_data,
      icon: EyeOff,
      color: "text-purple-400",
      border: "hover:border-purple-500/60",
      filter: "HIDDEN",
    },
    {
      label: "High-Risk Findings",
      value: ov.high_risk_findings,
      icon: ShieldAlert,
      color: "text-rose-400",
      border: "hover:border-rose-500/60",
      filter: "HIGH",
    },
  ];

  const timeline = (stats?.recent_timeline || []).filter((item) => {
    if (riskFilter === "ALL") return true;
    if (riskFilter === "HIGH") return item.overall_risk === "High" || item.overall_risk === "Critical";
    if (riskFilter === "SUSPICIOUS") return item.overall_risk === "Medium" || item.overall_risk === "Low";
    if (riskFilter === "CLEAN") return item.overall_risk === "Informational";
    if (riskFilter === "HIDDEN") return item.detection_count > 0;
    return true;
  });

  return (
    <div className="space-y-6">
      {/* Live SOC Telemetry Bar */}
      <div className="glass-panel rounded-xl px-4 py-2.5 flex flex-wrap items-center justify-between gap-3 border-cyan-500/20 text-xs font-mono">
        <div className="flex items-center gap-4">
          <span className="flex items-center gap-1.5 text-emerald-400">
            <Radio className="w-3.5 h-3.5 animate-pulse" /> SOC TELEMETRY: ONLINE
          </span>
          <span className="hidden sm:flex items-center gap-1.5 text-cyan-400">
            <Lock className="w-3.5 h-3.5" /> SANDBOX: READ-ONLY
          </span>
          <span className="hidden md:flex items-center gap-1.5 text-purple-400">
            <Terminal className="w-3.5 h-3.5" /> ENGINE: STATIC + HEURISTIC + MITRE ATT&amp;CK
          </span>
        </div>
        <div className="text-slate-400">
          UTC <span className="text-cyan-300">{utcTime}</span>
        </div>
      </div>

      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-white tracking-tight flex items-center gap-2">
            <Activity className="w-6 h-6 text-cyan-400" /> Forensic Operations Overview
          </h2>
          <p className="text-sm text-slate-400">
            Every File Has a Story. Reveal What&apos;s Hidden.
          </p>
        </div>
        <button
          onClick={onNavigateUpload}
          className="px-4 py-2 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 text-white text-sm font-semibold hover:opacity-90 transition shadow-lg shadow-cyan-500/25"
        >
          + New Investigation
        </button>
      </div>

      {/* Interactive KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
        {cards.map((c) => {
          const Icon = c.icon;
          const isSelected = riskFilter === c.filter;
          return (
            <button
              key={c.label}
              onClick={() => setRiskFilter(c.filter)}
              className={`text-left glass-panel rounded-xl p-4 transition-all duration-200 cursor-pointer hover:-translate-y-0.5 ${c.border} ${
                isSelected ? "border-cyan-400/70 ring-1 ring-cyan-400/30 cyber-glow" : ""
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="text-xs text-slate-400 font-medium">{c.label}</span>
                <Icon className={`w-4 h-4 ${c.color}`} />
              </div>
              <div className="text-2xl font-bold text-white mt-2 font-mono">{c.value}</div>
              <div className="text-[10px] text-slate-500 mt-1">
                {isSelected ? "● Active Filter" : "Click to filter timeline"}
              </div>
            </button>
          );
        })}
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="glass-panel rounded-xl p-5 hover:border-cyan-500/30 transition">
          <h3 className="text-sm font-semibold text-slate-200 mb-4">Risk Level Distribution</h3>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={stats?.risk_distribution || []}>
                <XAxis dataKey="name" stroke="#94a3b8" fontSize={12} />
                <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                <Tooltip
                  contentStyle={{ backgroundColor: "#0f172a", borderColor: "#1e293b", color: "#f8fafc" }}
                />
                <Bar dataKey="value" fill="#06b6d4" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="glass-panel rounded-xl p-5 hover:border-cyan-500/30 transition">
          <h3 className="text-sm font-semibold text-slate-200 mb-4">File Type Distribution</h3>
          <div className="h-64">
            {(stats?.file_type_distribution || []).length === 0 ? (
              <div className="h-full flex items-center justify-center text-sm text-slate-500">
                No files analyzed yet. Upload a file to begin.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={stats.file_type_distribution}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="50%"
                    outerRadius={85}
                    label
                  >
                    {stats.file_type_distribution.map((_, idx) => (
                      <Cell key={idx} fill={COLORS[idx % COLORS.length]} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{ backgroundColor: "#0f172a", borderColor: "#1e293b", color: "#f8fafc" }}
                  />
                </PieChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>
      </div>

      {/* Interactive Recent Analysis Timeline */}
      <div className="glass-panel rounded-xl p-5">
        <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
          <h3 className="text-sm font-semibold text-slate-200">Recent Analysis Timeline</h3>
          <div className="flex flex-wrap gap-1.5 text-xs">
            {[
              { id: "ALL", label: "All" },
              { id: "HIGH", label: "Critical / High" },
              { id: "SUSPICIOUS", label: "Medium / Low" },
              { id: "HIDDEN", label: "With Findings" },
            ].map((f) => (
              <button
                key={f.id}
                onClick={() => setRiskFilter(f.id)}
                className={`px-2.5 py-1 rounded-md transition ${
                  riskFilter === f.id
                    ? "bg-cyan-500/20 text-cyan-300 border border-cyan-500/40"
                    : "bg-slate-900 text-slate-400 hover:text-slate-200"
                }`}
              >
                {f.label}
              </button>
            ))}
          </div>
        </div>

        {timeline.length === 0 ? (
          <p className="text-sm text-slate-500 py-4 text-center">
            No investigations match the selected filter.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="text-xs text-slate-400 border-b border-slate-800">
                  <th className="py-2 pr-4">File Name</th>
                  <th className="py-2 pr-4">Type</th>
                  <th className="py-2 pr-4">Risk</th>
                  <th className="py-2 pr-4">Findings</th>
                  <th className="py-2">Action</th>
                </tr>
              </thead>
              <tbody>
                {timeline.map((item) => (
                  <tr
                    key={item.analysis_id}
                    className="border-b border-slate-800/50 hover:bg-cyan-500/5 transition"
                  >
                    <td className="py-2.5 pr-4 font-medium text-slate-200">{item.file_name}</td>
                    <td className="py-2.5 pr-4 text-slate-400 font-mono text-xs">{item.file_type}</td>
                    <td className="py-2.5 pr-4">
                      <span
                        className={`px-2 py-0.5 rounded text-xs font-medium border ${
                          RISK_STYLES[item.overall_risk] || RISK_STYLES.Informational
                        }`}
                      >
                        {item.overall_risk}
                      </span>
                    </td>
                    <td className="py-2.5 pr-4 text-slate-300 font-mono">{item.detection_count}</td>
                    <td className="py-2.5">
                      <button
                        onClick={() => onSelectAnalysis(item.analysis_id)}
                        className="px-2.5 py-1 rounded bg-cyan-500/15 text-cyan-300 hover:bg-cyan-500/25 text-xs font-medium transition"
                      >
                        Inspect →
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

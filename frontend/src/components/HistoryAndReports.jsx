import React from "react";
import { Trash2, Eye, Download } from "lucide-react";
import { getReportDownloadUrl } from "../api";

export function HistoryView({ items, onSelect, onDelete, onClearAll }) {
  return (
    <div className="space-y-5">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-2xl font-bold text-white">Investigation History</h2>
          <p className="text-sm text-slate-400">
            Stored forensic metadata and hashes (raw uploaded files are not retained).
          </p>
        </div>
        {items.length > 0 && (
          <button
            onClick={onClearAll}
            className="px-3 py-1.5 rounded-lg bg-rose-500/15 text-rose-300 border border-rose-500/30 text-xs font-semibold hover:bg-rose-500/25"
          >
            Clear All History
          </button>
        )}
      </div>

      <div className="glass-panel rounded-xl p-5 overflow-x-auto">
        {items.length === 0 ? (
          <p className="text-sm text-slate-500 py-6 text-center">No investigation history found.</p>
        ) : (
          <table className="w-full text-left text-sm">
            <thead>
              <tr className="text-xs text-slate-400 border-b border-slate-800">
                <th className="py-2 pr-4">File Name</th>
                <th className="py-2 pr-4">Type</th>
                <th className="py-2 pr-4">Risk</th>
                <th className="py-2 pr-4">Findings</th>
                <th className="py-2 pr-4">Date</th>
                <th className="py-2">Actions</th>
              </tr>
            </thead>
            <tbody>
              {items.map((item) => (
                <tr key={item.analysis_id} className="border-b border-slate-800/50 hover:bg-slate-800/30">
                  <td className="py-2.5 pr-4 font-medium text-slate-200">{item.file_name}</td>
                  <td className="py-2.5 pr-4 text-slate-400">{item.file_type}</td>
                  <td className="py-2.5 pr-4 text-cyan-300">{item.overall_risk}</td>
                  <td className="py-2.5 pr-4 text-slate-300">{item.detection_count}</td>
                  <td className="py-2.5 pr-4 text-xs text-slate-400">
                    {new Date(item.analysis_date).toLocaleString()}
                  </td>
                  <td className="py-2.5 flex items-center gap-3">
                    <button
                      onClick={() => onSelect(item.analysis_id)}
                      className="text-xs text-cyan-400 hover:underline flex items-center gap-1"
                    >
                      <Eye className="w-3.5 h-3.5" /> View
                    </button>
                    <button
                      onClick={() => onDelete(item.analysis_id)}
                      className="text-xs text-rose-400 hover:underline flex items-center gap-1"
                    >
                      <Trash2 className="w-3.5 h-3.5" /> Delete
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}

export function ReportsView({ items }) {
  return (
    <div className="space-y-5">
      <div>
        <h2 className="text-2xl font-bold text-white">Forensic Reports</h2>
        <p className="text-sm text-slate-400">Export PDF, JSON, or TXT investigation reports.</p>
      </div>
      <div className="glass-panel rounded-xl p-5 space-y-3">
        {items.length === 0 ? (
          <p className="text-sm text-slate-500 text-center py-6">Analyze a file first to generate reports.</p>
        ) : (
          items.map((item) => (
            <div
              key={item.analysis_id}
              className="flex flex-wrap items-center justify-between gap-3 p-3.5 rounded-lg bg-slate-950/70 border border-slate-800"
            >
              <div>
                <p className="text-sm font-semibold text-slate-200">{item.file_name}</p>
                <p className="text-xs text-slate-500 font-mono">{item.analysis_id} • {item.overall_risk}</p>
              </div>
              <div className="flex items-center gap-2">
                {["pdf", "json", "txt"].map((fmt) => (
                  <a
                    key={fmt}
                    href={getReportDownloadUrl(item.analysis_id, fmt)}
                    target="_blank"
                    rel="noreferrer"
                    className="flex items-center gap-1 px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-xs text-cyan-300"
                  >
                    <Download className="w-3.5 h-3.5" /> {fmt.toUpperCase()}
                  </a>
                ))}
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
}

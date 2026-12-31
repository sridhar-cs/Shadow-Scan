import React, { useState } from "react";
import { GitCompare, Download, AlertTriangle, CheckCircle2 } from "lucide-react";
import { compareFilesApi, downloadComparisonPdf } from "../api";

export default function FileComparison() {
  const [origFile, setOrigFile] = useState(null);
  const [modFile, setModFile] = useState(null);
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const handleCompare = async () => {
    if (!origFile || !modFile) return;
    setLoading(true);
    setError("");
    try {
      const res = await compareFilesApi(origFile, modFile);
      setResult(res);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const exportJson = () => {
    if (!result) return;
    const blob = new Blob([JSON.stringify(result, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "shadowscan_comparison.json";
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-white flex items-center gap-2">
          <GitCompare className="w-6 h-6 text-cyan-400" /> File Comparison &amp; Difference Analysis
        </h2>
        <p className="text-sm text-slate-400">
          Compare Original vs Modified files for binary, metadata, signature, and appended payload differences.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="glass-panel rounded-xl p-5 space-y-2">
          <label className="text-xs font-semibold text-cyan-400 uppercase">1. Original File</label>
          <input
            type="file"
            onChange={(e) => setOrigFile(e.target.files?.[0] || null)}
            className="block w-full text-xs text-slate-300 file:mr-3 file:py-2 file:px-3 file:rounded-lg file:border-0 file:bg-slate-800 file:text-cyan-300 hover:file:bg-slate-700"
          />
          {origFile && <p className="text-xs text-slate-400">{origFile.name} ({origFile.size} B)</p>}
        </div>

        <div className="glass-panel rounded-xl p-5 space-y-2">
          <label className="text-xs font-semibold text-purple-400 uppercase">2. Modified File</label>
          <input
            type="file"
            onChange={(e) => setModFile(e.target.files?.[0] || null)}
            className="block w-full text-xs text-slate-300 file:mr-3 file:py-2 file:px-3 file:rounded-lg file:border-0 file:bg-slate-800 file:text-purple-300 hover:file:bg-slate-700"
          />
          {modFile && <p className="text-xs text-slate-400">{modFile.name} ({modFile.size} B)</p>}
        </div>
      </div>

      <div className="flex items-center gap-3">
        <button
          disabled={!origFile || !modFile || loading}
          onClick={handleCompare}
          className="px-5 py-2 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 text-white text-sm font-semibold disabled:opacity-40"
        >
          {loading ? "Comparing..." : "Run Difference Analysis"}
        </button>
        {result && (
          <>
            <button
              onClick={() => downloadComparisonPdf(origFile, modFile)}
              className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-800 text-xs text-slate-200 border border-slate-700"
            >
              <Download className="w-3.5 h-3.5 text-cyan-400" /> Export PDF
            </button>
            <button
              onClick={exportJson}
              className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-800 text-xs text-slate-200 border border-slate-700"
            >
              <Download className="w-3.5 h-3.5 text-cyan-400" /> Export JSON
            </button>
          </>
        )}
      </div>

      {error && <p className="text-sm text-rose-400">{error}</p>}

      {result && (
        <div className="space-y-5">
          {result.limitation_note && (
            <div className="p-3 rounded-lg bg-amber-500/15 border border-amber-500/30 text-amber-300 text-xs flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" /> {result.limitation_note}
            </div>
          )}

          <div className="glass-panel rounded-xl p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-white">Comparison Summary</h3>
              <span className={`flex items-center gap-1 text-xs font-semibold ${result.hash_match ? "text-emerald-400" : "text-amber-400"}`}>
                {result.hash_match ? <CheckCircle2 className="w-4 h-4" /> : <AlertTriangle className="w-4 h-4" />}
                {result.hash_match ? "SHA-256 Match" : `Size Delta: ${result.size_delta} bytes`}
              </span>
            </div>
            <p className="text-xs text-slate-300">{result.summary}</p>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs font-mono pt-2">
              <div className="p-3 rounded bg-slate-950/70 border border-slate-800">
                <div className="text-cyan-400 font-sans font-semibold mb-1">Original</div>
                <div>Name: {result.original.file_name}</div>
                <div>Size: {result.original.file_size} B</div>
                <div className="truncate">SHA-256: {result.original.sha256}</div>
              </div>
              <div className="p-3 rounded bg-slate-950/70 border border-slate-800">
                <div className="text-purple-400 font-sans font-semibold mb-1">Modified</div>
                <div>Name: {result.modified.file_name}</div>
                <div>Size: {result.modified.file_size} B</div>
                <div className="truncate">SHA-256: {result.modified.sha256}</div>
              </div>
            </div>
          </div>

          {result.modified_regions?.length > 0 && (
            <div className="glass-panel rounded-xl p-5 space-y-3">
              <h3 className="text-sm font-semibold text-white">Modified Byte Regions ({result.modified_regions.length})</h3>
              <div className="space-y-2 max-h-72 overflow-y-auto font-mono text-xs">
                {result.modified_regions.map((r, i) => (
                  <div key={i} className="p-2.5 rounded bg-slate-950/70 border border-slate-800 grid grid-cols-1 md:grid-cols-3 gap-2">
                    <span className="text-amber-300">{r.offset_hex} ({r.length} B)</span>
                    <span className="text-rose-300 truncate">Orig: {r.original_hex}</span>
                    <span className="text-emerald-300 truncate">Mod: {r.modified_hex}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {result.added_data?.length > 0 && (
            <div className="glass-panel rounded-xl p-5 space-y-2">
              <h3 className="text-sm font-semibold text-emerald-400">Added / Appended Data</h3>
              {result.added_data.map((a, i) => (
                <div key={i} className="p-3 rounded bg-emerald-950/20 border border-emerald-500/30 font-mono text-xs space-y-1">
                  <div>Offset: {a.offset_hex} • Length: {a.length} bytes</div>
                  <div className="text-slate-300 break-all">ASCII: {a.ascii_preview}</div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

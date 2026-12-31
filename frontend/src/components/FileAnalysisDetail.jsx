import React from "react";
import { Download, ExternalLink, Binary, ShieldAlert, CheckCircle, AlertTriangle } from "lucide-react";
import { getReportDownloadUrl } from "../api";

const RISK_BADGE = {
  Critical: "bg-rose-500/20 text-rose-300 border-rose-500/40",
  High: "bg-orange-500/20 text-orange-300 border-orange-500/40",
  Medium: "bg-amber-500/20 text-amber-300 border-amber-500/40",
  Low: "bg-blue-500/20 text-blue-300 border-blue-500/40",
  Informational: "bg-emerald-500/20 text-emerald-300 border-emerald-500/40",
};

export default function FileAnalysisDetail({ analysis, onJumpToHex }) {
  if (!analysis) {
    return (
      <div className="glass-panel rounded-xl p-10 text-center text-slate-400">
        No file analysis selected. Upload a file or select one from Investigation History.
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header & Report Export */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-3">
            <h2 className="text-2xl font-bold text-white">{analysis.file_name}</h2>
            <span className={`px-2.5 py-0.5 rounded-full text-xs font-semibold border ${RISK_BADGE[analysis.overall_risk] || RISK_BADGE.Informational}`}>
              {analysis.overall_risk} ({analysis.risk_score}/100)
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-1 font-mono">
            ID: {analysis.analysis_id} • SHA-256: {analysis.sha256_hash}
          </p>
        </div>
        <div className="flex items-center gap-2">
          {["pdf", "json", "txt"].map((fmt) => (
            <a
              key={fmt}
              href={getReportDownloadUrl(analysis.analysis_id, fmt)}
              target="_blank"
              rel="noreferrer"
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-200 border border-slate-700"
            >
              <Download className="w-3.5 h-3.5 text-cyan-400" /> {fmt.toUpperCase()}
            </a>
          ))}
        </div>
      </div>

      {/* File Info & Detection Summary */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="glass-panel rounded-xl p-5 space-y-2 text-sm">
          <h3 className="text-sm font-semibold text-cyan-400 uppercase tracking-wider mb-3">File Information</h3>
          <div className="grid grid-cols-2 gap-y-2 text-xs">
            <span className="text-slate-400">Detected Type:</span>
            <span className="text-slate-200 font-medium">{analysis.file_type}</span>
            <span className="text-slate-400">MIME Type:</span>
            <span className="text-slate-200 font-mono">{analysis.mime_type}</span>
            <span className="text-slate-400">File Size:</span>
            <span className="text-slate-200">{analysis.file_size.toLocaleString()} bytes</span>
            <span className="text-slate-400">Signature:</span>
            <span className="text-slate-200">
              {analysis.file_signature}{" "}
              {analysis.signature_match ? (
                <span className="text-emerald-400">(Valid Match)</span>
              ) : (
                <span className="text-rose-400">(Mismatch!)</span>
              )}
            </span>
            <span className="text-slate-400">Analysis Date:</span>
            <span className="text-slate-200">{new Date(analysis.analysis_date).toLocaleString()}</span>
          </div>
        </div>

        <div className="glass-panel rounded-xl p-5 space-y-2 text-sm">
          <h3 className="text-sm font-semibold text-cyan-400 uppercase tracking-wider mb-3">Detection Summary</h3>
          <div className="grid grid-cols-2 gap-y-2 text-xs">
            <span className="text-slate-400">Total Findings:</span>
            <span className="text-slate-200 font-bold">{analysis.findings?.length || 0}</span>
            <span className="text-slate-400">Hidden Content:</span>
            <span className="text-slate-200">{analysis.hidden_content_status}</span>
            <span className="text-slate-400">Metadata Status:</span>
            <span className="text-slate-200">{analysis.metadata_status}</span>
            <span className="text-slate-400">Embedded Objects:</span>
            <span className="text-slate-200">{analysis.embedded_object_status}</span>
            <span className="text-slate-400">Completeness:</span>
            <span className="text-slate-200">{analysis.analysis_completeness}</span>
          </div>
        </div>
      </div>

      {/* Multi-Technique Analysis Matrix */}
      {analysis.technique_results?.length > 0 && (
        <div className="glass-panel rounded-xl p-5 space-y-3">
          <h3 className="text-base font-semibold text-white">Multi-Technique Detection Matrix</h3>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="text-slate-400 border-b border-slate-800">
                  <th className="py-2 pr-4">Technique</th>
                  <th className="py-2 pr-4">Compatibility</th>
                  <th className="py-2 pr-4">Detection</th>
                  <th className="py-2 pr-4">Extraction</th>
                  <th className="py-2">Evidence / Notes</th>
                </tr>
              </thead>
              <tbody>
                {analysis.technique_results.map((t, idx) => (
                  <tr key={idx} className="border-b border-slate-800/50">
                    <td className="py-2 pr-4 font-medium text-slate-200">{t.technique}</td>
                    <td className="py-2 pr-4 text-slate-400">{t.compatibility}</td>
                    <td className="py-2 pr-4">
                      <span
                        className={`px-2 py-0.5 rounded font-medium ${
                          t.detection === "Detected"
                            ? "bg-rose-500/20 text-rose-300"
                            : t.detection === "Suspected"
                            ? "bg-amber-500/20 text-amber-300"
                            : "bg-slate-800 text-slate-400"
                        }`}
                      >
                        {t.detection}
                      </span>
                    </td>
                    <td className="py-2 pr-4 text-cyan-300">{t.extraction}</td>
                    <td className="py-2 text-slate-400 font-mono">{t.evidence}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Findings & Evidence */}
      <div className="glass-panel rounded-xl p-5 space-y-4">
        <h3 className="text-base font-semibold text-white">Forensic Findings &amp; Evidence</h3>
        {(!analysis.findings || analysis.findings.length === 0) ? (
          <div className="flex items-center gap-2 text-sm text-emerald-400">
            <CheckCircle className="w-4 h-4" /> No suspicious indicators or hidden payloads detected.
          </div>
        ) : (
          <div className="space-y-3">
            {analysis.findings.map((f) => (
              <div key={f.finding_id} className="p-4 rounded-lg bg-slate-950/70 border border-slate-800 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className={`px-2 py-0.5 rounded text-[11px] font-semibold border ${RISK_BADGE[f.severity] || RISK_BADGE.Informational}`}>
                      {f.severity}
                    </span>
                    <span className="text-sm font-semibold text-slate-100">{f.detection_name}</span>
                    <span className={`text-[11px] px-2 py-0.5 rounded ${f.is_confirmed ? "bg-cyan-500/15 text-cyan-300" : "bg-slate-800 text-slate-400"}`}>
                      {f.is_confirmed ? "Confirmed" : "Heuristic"} • {f.confidence}% conf
                    </span>
                  </div>
                  {f.byte_offset !== null && f.byte_offset !== undefined && onJumpToHex && (
                    <button
                      onClick={() => onJumpToHex(f.byte_offset)}
                      className="flex items-center gap-1 text-xs text-cyan-400 hover:underline"
                    >
                      <Binary className="w-3.5 h-3.5" /> Inspect @ 0x{f.byte_offset.toString(16).toUpperCase()}
                    </button>
                  )}
                </div>
                <p className="text-xs text-slate-300">{f.description}</p>
                <div className="text-xs font-mono bg-slate-900 p-2 rounded text-slate-400 break-all">
                  Evidence: {f.evidence}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Extracted Hidden Content */}
      {analysis.extracted_content?.length > 0 && (
        <div className="glass-panel rounded-xl p-5 space-y-4">
          <h3 className="text-base font-semibold text-white">Safely Extracted Hidden Content</h3>
          <div className="space-y-3">
            {analysis.extracted_content.map((ext) => (
              <div key={ext.item_id} className="p-4 rounded-lg bg-slate-950/70 border border-slate-800 space-y-2">
                <div className="flex flex-wrap items-center justify-between text-xs text-slate-400">
                  <span>
                    <strong className="text-cyan-300">{ext.content_type}</strong> • {ext.extraction_method} ({ext.file_location})
                  </span>
                  <div className="flex items-center gap-3">
                    <span>Status: {ext.extraction_status} • {ext.confidence}% conf</span>
                    <button
                      onClick={() => navigator.clipboard?.writeText(ext.content)}
                      className="px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-cyan-300 text-[11px]"
                    >
                      Copy
                    </button>
                  </div>
                </div>
                <pre className="text-xs font-mono bg-slate-900 p-3 rounded text-slate-200 overflow-x-auto whitespace-pre-wrap break-all">
                  {ext.content}
                </pre>
                {ext.base64_decoded && (
                  <div className="text-xs font-mono bg-purple-950/30 border border-purple-500/30 p-2.5 rounded text-purple-200">
                    <span className="font-semibold text-purple-400">Base64 Decoded: </span>
                    {ext.base64_decoded}
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* MITRE ATT&CK Threat Mapping */}
      {analysis.mitre_mappings?.length > 0 && (
        <div className="glass-panel rounded-xl p-5 space-y-4">
          <div className="flex items-center gap-2">
            <ShieldAlert className="w-5 h-5 text-rose-400" />
            <h3 className="text-base font-semibold text-white">MITRE ATT&amp;CK Threat Mapping</h3>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {analysis.mitre_mappings.map((m) => (
              <div key={m.technique_id} className="p-4 rounded-lg bg-slate-950/70 border border-slate-800 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-mono px-2 py-0.5 rounded bg-rose-500/15 text-rose-300 border border-rose-500/30">
                    {m.technique_id} • {m.tactic}
                  </span>
                  <a
                    href={m.mitre_url}
                    target="_blank"
                    rel="noreferrer"
                    className="flex items-center gap-1 text-xs text-cyan-400 hover:underline"
                  >
                    MITRE Docs <ExternalLink className="w-3 h-3" />
                  </a>
                </div>
                <h4 className="text-sm font-semibold text-white">{m.technique_name}</h4>
                <p className="text-xs text-slate-300">{m.relationship}</p>
                <div className="text-[11px] text-slate-400">
                  <strong>Recommendations:</strong>
                  <ul className="list-disc list-inside mt-1 space-y-0.5">
                    {m.recommendations.map((r, i) => (
                      <li key={i}>{r}</li>
                    ))}
                  </ul>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* AI Plain-English Explanations */}
      {analysis.ai_explanations?.length > 0 && (
        <div className="glass-panel rounded-xl p-5 space-y-4">
          <h3 className="text-base font-semibold text-white">AI-Powered Forensic Explanation</h3>
          <div className="space-y-3">
            {analysis.ai_explanations.map((ai) => (
              <div key={ai.finding_id} className="p-4 rounded-lg bg-slate-950/70 border border-slate-800 space-y-1.5 text-xs">
                <div className="font-semibold text-cyan-300 text-sm">{ai.detection_name}</div>
                <p className="text-slate-200"><strong>What was detected:</strong> {ai.what_detected}</p>
                <p className="text-slate-300"><strong>Assessment:</strong> {ai.suspicious_or_harmless}</p>
                <p className="text-slate-400"><strong>Next Steps:</strong> {ai.next_steps}</p>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

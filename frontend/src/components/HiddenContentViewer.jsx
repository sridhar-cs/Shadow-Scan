import React, { useState } from "react";
import { EyeOff, Copy, Download, FileCode2, ShieldAlert, KeyRound, CheckCircle2, Lock } from "lucide-react";
import { decryptPayloadApi } from "../api";

export default function HiddenContentViewer({ analysis, history = [], onSelectAnalysis }) {
  const [revealed, setRevealed] = useState(true);
  const [viewMode, setViewMode] = useState("text"); // text, hex, raw
  const [decryptKey, setDecryptKey] = useState("");
  const [decryptResult, setDecryptResult] = useState(null);
  const [decrypting, setDecrypting] = useState(false);

  const downloadText = (text, filename) => {
    const blob = new Blob([text], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleDecrypt = async (content) => {
    setDecrypting(true);
    try {
      const res = await decryptPayloadApi(content, decryptKey);
      setDecryptResult(res);
    } catch {
      setDecryptResult({
        status: "failed",
        message: "Hidden content was detected, but it could not be decrypted. A valid decryption key or supported decryption method may be required.",
      });
    } finally {
      setDecrypting(false);
    }
  };

  if (!analysis) {
    return (
      <div className="space-y-6">
        <div>
          <h2 className="text-2xl font-bold text-white flex items-center gap-2">
            <EyeOff className="w-6 h-6 text-purple-400" /> Hidden Content Extraction &amp; Decryption
          </h2>
          <p className="text-sm text-slate-400">
            Select a scanned file below or upload a new file to inspect its recovered hidden content.
          </p>
        </div>

        <div className="glass-panel rounded-xl p-6 space-y-3">
          <h3 className="text-sm font-semibold text-slate-200">Recent Scanned Files</h3>
          {history.length === 0 ? (
            <p className="text-sm text-slate-500">No files scanned yet. Go to New Investigation to upload a file.</p>
          ) : (
            <div className="space-y-2">
              {history.slice(0, 8).map((item) => (
                <button
                  key={item.analysis_id}
                  onClick={() => {
                    setRevealed(false);
                    setDecryptResult(null);
                    onSelectAnalysis(item.analysis_id);
                  }}
                  className="w-full text-left flex items-center justify-between p-3 rounded-lg bg-slate-950/70 border border-slate-800 hover:border-cyan-500/40 transition"
                >
                  <div>
                    <p className="text-sm font-medium text-slate-200">{item.file_name}</p>
                    <p className="text-xs text-slate-500">
                      {item.file_type} • {item.detection_count} finding(s)
                    </p>
                  </div>
                  <span className="text-xs text-cyan-400 font-medium">View Hidden Content →</span>
                </button>
              ))}
            </div>
          )}
        </div>
      </div>
    );
  }

  const items = analysis.extracted_content || [];
  const hasEncryptedSuspected = analysis.findings?.some((f) =>
    f.detection_name.toLowerCase().includes("entropy") ||
    f.detection_name.toLowerCase().includes("encrypted")
  );

  return (
    <div className="space-y-6">
      {/* Workflow Status Indicator */}
      <div className="glass-panel rounded-xl px-4 py-2.5 flex items-center gap-3 text-xs font-mono">
        <span className="text-emerald-400">✓ 1. Investigation</span>
        <span className="text-slate-600">→</span>
        <span className="text-emerald-400">✓ 2. Analysis</span>
        <span className="text-slate-600">→</span>
        <span className="text-cyan-300 font-bold">● 3. Hidden Content</span>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-white flex items-center gap-2">
            <EyeOff className="w-6 h-6 text-purple-400" /> Hidden Content: {analysis.file_name}
          </h2>
          <p className="text-xs text-slate-400 font-mono mt-1">
            {analysis.file_type} • {analysis.file_size.toLocaleString()} bytes • SHA-256: {analysis.sha256_hash.slice(0, 16)}...
          </p>
        </div>

        {items.length > 0 && !revealed && (
          <button
            onClick={() => setRevealed(true)}
            className="px-4 py-2 rounded-lg bg-gradient-to-r from-purple-500 to-cyan-500 text-white text-sm font-semibold shadow-lg shadow-purple-500/20 hover:opacity-90"
          >
            View Hidden Content
          </button>
        )}
      </div>

      {/* CASE 3: No Hidden Content */}
      {items.length === 0 && !hasEncryptedSuspected && (
        <div className="glass-panel rounded-xl p-8 text-center space-y-2 border-emerald-500/30">
          <CheckCircle2 className="w-9 h-9 text-emerald-400 mx-auto" />
          <p className="text-base font-semibold text-emerald-300">No hidden files found</p>
          <p className="text-xs text-slate-300">
            It is safe to use. No concealed payloads, scripts, or suspicious embedded files were detected.
          </p>
        </div>
      )}

      {/* CASE 2: Encrypted / Suspected Encrypted */}
      {items.length === 0 && hasEncryptedSuspected && (
        <div className="glass-panel rounded-xl p-6 space-y-3 border-amber-500/30">
          <div className="flex items-center gap-2 text-amber-400 font-semibold text-sm">
            <Lock className="w-4 h-4" /> Encrypted Content Detected
          </div>
          <p className="text-xs text-slate-300">
            Hidden content was detected, but it could not be decrypted. A valid decryption key or supported decryption method may be required.
          </p>
        </div>
      )}

      {/* CASE 1: Successfully Extracted */}
      {items.length > 0 && !revealed && (
        <div className="glass-panel rounded-xl p-6 space-y-2 border-purple-500/30">
          <p className="text-sm font-semibold text-purple-300">Hidden Content Found ({items.length} item(s))</p>
          <p className="text-xs text-slate-400">
            Click <strong>View Hidden Content</strong> above to inspect the safely extracted payload.
          </p>
        </div>
      )}

      {items.length > 0 && revealed && (
        <div className="space-y-4">
          {items.map((ext, idx) => (
            <div key={ext.item_id || idx} className="glass-panel rounded-xl p-5 space-y-3 border-purple-500/20">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                  <span className="text-xs font-semibold text-emerald-300">Extraction Successful</span>
                  <span className="px-2.5 py-0.5 rounded bg-purple-500/20 text-purple-300 border border-purple-500/30 text-xs font-semibold">
                    {ext.content_type}
                  </span>
                  <span className="text-xs text-slate-400">
                    {ext.extraction_method} • {ext.file_location}
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    onClick={() => navigator.clipboard?.writeText(ext.content)}
                    className="flex items-center gap-1 px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-xs text-cyan-300"
                  >
                    <Copy className="w-3.5 h-3.5" /> Copy
                  </button>
                  <button
                    onClick={() => downloadText(ext.content, `${analysis.file_name}_extracted_${idx + 1}.txt`)}
                    className="flex items-center gap-1 px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-xs text-emerald-300"
                  >
                    <Download className="w-3.5 h-3.5" /> Save .txt
                  </button>
                </div>
              </div>

              <div className="flex items-center gap-2 text-xs">
                {["text", "hex", "raw"].map((m) => (
                  <button
                    key={m}
                    onClick={() => setViewMode(m)}
                    className={`px-2.5 py-1 rounded uppercase font-medium ${
                      viewMode === m ? "bg-cyan-500/20 text-cyan-300 border border-cyan-500/40" : "bg-slate-900 text-slate-400"
                    }`}
                  >
                    {m === "text" ? "Readable Text" : m === "hex" ? "HEX View" : "Raw Info"}
                  </button>
                ))}
              </div>

              {viewMode === "text" && (
                <pre className="text-xs font-mono bg-slate-950/90 border border-slate-800 p-4 rounded-lg text-emerald-300 overflow-x-auto whitespace-pre-wrap break-all max-h-96">
                  {ext.content}
                </pre>
              )}

              {viewMode === "hex" && (
                <pre className="text-xs font-mono bg-slate-950/90 border border-slate-800 p-4 rounded-lg text-cyan-300 overflow-x-auto whitespace-pre-wrap break-all max-h-96">
                  {ext.raw_hex_preview ||
                    Array.from(new TextEncoder().encode(ext.content.slice(0, 256)))
                      .map((b) => b.toString(16).padStart(2, "0").toUpperCase())
                      .join(" ")}
                </pre>
              )}

              {viewMode === "raw" && (
                <div className="text-xs font-mono bg-slate-950/90 border border-slate-800 p-4 rounded-lg text-slate-300 space-y-1">
                  <div>Extraction Method: {ext.extraction_method}</div>
                  <div>Detection Technique: {ext.detection_technique}</div>
                  <div>Location: {ext.file_location || "N/A"}</div>
                  <div>Confidence: {ext.confidence}%</div>
                  <div>Status: {ext.extraction_status}</div>
                </div>
              )}

              {ext.base64_decoded && (
                <div className="text-xs font-mono bg-purple-950/30 border border-purple-500/30 p-3 rounded-lg text-purple-200">
                  <span className="font-semibold text-purple-400">Base64 Decoded: </span>
                  {ext.base64_decoded}
                </div>
              )}

              {/* Optional Decryption Key Input */}
              <div className="pt-2 border-t border-slate-800/80 flex flex-wrap items-center gap-2">
                <KeyRound className="w-4 h-4 text-amber-400" />
                <input
                  type="text"
                  value={decryptKey}
                  onChange={(e) => setDecryptKey(e.target.value)}
                  placeholder="Optional decryption key (if encrypted)..."
                  className="bg-slate-900 border border-slate-700 rounded-lg px-3 py-1.5 text-xs text-slate-200 w-64"
                />
                <button
                  disabled={decrypting}
                  onClick={() => handleDecrypt(ext.content)}
                  className="px-3 py-1.5 rounded-lg bg-amber-500/20 text-amber-300 border border-amber-500/30 text-xs font-semibold hover:bg-amber-500/30"
                >
                  {decrypting ? "Attempting..." : "Attempt Decryption"}
                </button>
              </div>

              {decryptResult && (
                <div className="p-3 rounded-lg bg-slate-900 border border-slate-700 text-xs">
                  {decryptResult.status === "decrypted" ? (
                    <div className="space-y-1">
                      <span className="text-emerald-400 font-semibold">Decrypted ({decryptResult.method}):</span>
                      <pre className="font-mono text-emerald-200 whitespace-pre-wrap">{decryptResult.decrypted_content}</pre>
                    </div>
                  ) : (
                    <span className="text-amber-300">{decryptResult.message}</span>
                  )}
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

import React, { useState, useRef } from "react";
import { UploadCloud, File as FileIcon, Trash2, Play, CheckCircle2, AlertCircle, Loader2 } from "lucide-react";
import { analyzeFile } from "../api";

export default function UploadInvestigation({ onAnalysisComplete }) {
  const [queue, setQueue] = useState([]);
  const [dragOver, setDragOver] = useState(false);
  const inputRef = useRef(null);

  const addFiles = (fileList) => {
    const newItems = Array.from(fileList).map((f) => ({
      id: `${f.name}-${f.size}-${Math.random().toString(36).slice(2, 7)}`,
      file: f,
      name: f.name,
      size: f.size,
      type: f.type || "application/octet-stream",
      status: "Ready", // Ready, Analyzing, Done, Error
      error: null,
      result: null,
    }));
    setQueue((prev) => [...prev, ...newItems]);
  };

  const handleDrop = (e) => {
    e.preventDefault();
    setDragOver(false);
    if (e.dataTransfer.files?.length) addFiles(e.dataTransfer.files);
  };

  const removeItem = (id) => {
    setQueue((prev) => prev.filter((item) => item.id !== id));
  };

  const runAnalysis = async (item) => {
    setQueue((prev) =>
      prev.map((q) => (q.id === item.id ? { ...q, status: "Analyzing", error: null } : q))
    );
    try {
      const result = await analyzeFile(item.file);
      setQueue((prev) =>
        prev.map((q) => (q.id === item.id ? { ...q, status: "Done", result } : q))
      );
      onAnalysisComplete(result, item.file);
    } catch (err) {
      setQueue((prev) =>
        prev.map((q) =>
          q.id === item.id ? { ...q, status: "Error", error: err.message } : q
        )
      );
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-white">New Forensic Investigation</h2>
        <p className="text-sm text-slate-400">
          Upload images, PDFs, Office documents, audio, video, or archives for safe read-only inspection.
        </p>
      </div>

      <div
        onDragOver={(e) => {
          e.preventDefault();
          setDragOver(true);
        }}
        onDragLeave={() => setDragOver(false)}
        onDrop={handleDrop}
        onClick={() => inputRef.current?.click()}
        className={`glass-panel rounded-2xl p-10 border-2 border-dashed transition-all cursor-pointer text-center ${
          dragOver
            ? "border-cyan-400 bg-cyan-500/10"
            : "border-slate-700 hover:border-cyan-500/50 hover:bg-slate-900/90"
        }`}
      >
        <input
          ref={inputRef}
          type="file"
          multiple
          className="hidden"
          onChange={(e) => e.target.files?.length && addFiles(e.target.files)}
        />
        <UploadCloud className="w-12 h-12 text-cyan-400 mx-auto mb-3" />
        <p className="text-base font-semibold text-slate-200">
          Drag &amp; drop files here, or click to browse
        </p>
        <p className="text-xs text-slate-500 mt-1">
          Supports PNG, JPG, GIF, BMP, TIFF, WEBP, PDF, DOCX, XLSX, PPTX, MP3, WAV, FLAC, MP4, AVI, MKV, ZIP, TAR, GZ (Max 50 MB)
        </p>
      </div>

      {queue.length > 0 && (
        <div className="glass-panel rounded-xl p-5 space-y-3">
          <h3 className="text-sm font-semibold text-slate-200">
            Evidence Queue ({queue.length})
          </h3>
          <div className="space-y-2.5">
            {queue.map((item) => (
              <div
                key={item.id}
                className="flex flex-wrap items-center justify-between gap-3 p-3.5 rounded-lg bg-slate-950/70 border border-slate-800"
              >
                <div className="flex items-center gap-3 min-w-0">
                  <FileIcon className="w-5 h-5 text-cyan-400 shrink-0" />
                  <div className="min-w-0">
                    <p className="text-sm font-medium text-slate-200 truncate">{item.name}</p>
                    <p className="text-xs text-slate-500">
                      {(item.size / 1024).toFixed(1)} KB • {item.type}
                    </p>
                  </div>
                </div>

                <div className="flex items-center gap-3">
                  {item.status === "Ready" && (
                    <button
                      onClick={() => runAnalysis(item)}
                      className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-500/20 text-cyan-300 border border-cyan-500/30 text-xs font-semibold hover:bg-cyan-500/30"
                    >
                      <Play className="w-3.5 h-3.5" /> Analyze
                    </button>
                  )}
                  {item.status === "Analyzing" && (
                    <span className="flex items-center gap-1.5 text-xs text-cyan-400">
                      <Loader2 className="w-4 h-4 animate-spin" /> Inspecting...
                    </span>
                  )}
                  {item.status === "Done" && (
                    <span className="flex items-center gap-1 text-xs text-emerald-400 font-medium">
                      <CheckCircle2 className="w-4 h-4" /> Completed
                    </span>
                  )}
                  {item.status === "Error" && (
                    <span className="flex items-center gap-1 text-xs text-rose-400">
                      <AlertCircle className="w-4 h-4" /> {item.error}
                    </span>
                  )}
                  <button
                    onClick={() => removeItem(item.id)}
                    className="p-1.5 text-slate-500 hover:text-rose-400 transition"
                    title="Remove file"
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

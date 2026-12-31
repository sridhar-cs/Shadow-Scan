import React, { useState, useEffect } from "react";
import { Search, ChevronLeft, ChevronRight, Binary, AlertTriangle } from "lucide-react";
import { fetchHexPage, searchHex } from "../api";

export default function HexViewer({ activeFile, findings = [], initialOffset = 0 }) {
  const [file, setFile] = useState(activeFile || null);
  const [offset, setOffset] = useState(initialOffset || 0);
  const [hexData, setHexData] = useState(null);
  const [viewMode, setViewMode] = useState("both"); // both, hex, ascii
  const [searchQuery, setSearchQuery] = useState("");
  const [searchMode, setSearchMode] = useState("ascii");
  const [matches, setMatches] = useState([]);
  const [selectedByte, setSelectedByte] = useState(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (activeFile) setFile(activeFile);
  }, [activeFile]);

  useEffect(() => {
    if (initialOffset !== null && initialOffset !== undefined) {
      setOffset(initialOffset);
    }
  }, [initialOffset]);

  useEffect(() => {
    if (!file) return;
    let cancelled = false;
    setLoading(true);
    fetchHexPage(file, offset, 512)
      .then((res) => {
        if (!cancelled) setHexData(res);
      })
      .catch(() => {})
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [file, offset]);

  const handleSearch = async (e) => {
    e.preventDefault();
    if (!file || !searchQuery.trim()) return;
    const res = await searchHex(file, searchQuery.trim(), searchMode);
    setMatches(res.matches || []);
    if (res.matches?.length > 0) {
      setOffset(res.matches[0].offset);
    }
  };

  const isOffsetSuspicious = (byteOffset) => {
    return findings.some(
      (f) =>
        f.byte_offset !== null &&
        f.byte_offset !== undefined &&
        byteOffset >= f.byte_offset &&
        byteOffset < (f.byte_end || f.byte_offset + 16)
    );
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-white flex items-center gap-2">
            <Binary className="w-6 h-6 text-cyan-400" /> Interactive Hex Viewer
          </h2>
          <p className="text-sm text-slate-400">
            Read-only binary inspection with suspicious offset highlighting.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <label className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-200 border border-slate-700 cursor-pointer">
            Load Local File
            <input
              type="file"
              className="hidden"
              onChange={(e) => {
                if (e.target.files?.[0]) {
                  setFile(e.target.files[0]);
                  setOffset(0);
                  setMatches([]);
                }
              }}
            />
          </label>
          <div className="flex rounded-lg overflow-hidden border border-slate-700 text-xs">
            {["both", "hex", "ascii"].map((m) => (
              <button
                key={m}
                onClick={() => setViewMode(m)}
                className={`px-3 py-1.5 uppercase font-medium ${
                  viewMode === m ? "bg-cyan-500/20 text-cyan-300" : "bg-slate-900 text-slate-400"
                }`}
              >
                {m}
              </button>
            ))}
          </div>
        </div>
      </div>

      {!file ? (
        <div className="glass-panel rounded-xl p-10 text-center text-slate-400">
          Upload or select a file to inspect its raw hexadecimal and ASCII bytes.
        </div>
      ) : (
        <>
          {/* Search & Suspicious Offsets */}
          <div className="glass-panel rounded-xl p-4 flex flex-wrap items-center justify-between gap-4">
            <form onSubmit={handleSearch} className="flex items-center gap-2">
              <select
                value={searchMode}
                onChange={(e) => setSearchMode(e.target.value)}
                className="bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200"
              >
                <option value="ascii">ASCII</option>
                <option value="hex">HEX</option>
              </select>
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder={searchMode === "hex" ? "e.g. 50 4B 03 04" : "Search string..."}
                className="bg-slate-900 border border-slate-700 rounded-lg px-3 py-1.5 text-xs text-slate-200 w-56"
              />
              <button
                type="submit"
                className="flex items-center gap-1 px-3 py-1.5 rounded-lg bg-cyan-500/20 text-cyan-300 border border-cyan-500/30 text-xs font-semibold"
              >
                <Search className="w-3.5 h-3.5" /> Find
              </button>
            </form>

            <div className="flex items-center gap-3 text-xs text-slate-400">
              <span>File: <strong className="text-slate-200">{file.name}</strong></span>
              <span>Size: <strong className="text-slate-200">{hexData?.total_bytes?.toLocaleString() || file.size.toLocaleString()} B</strong></span>
            </div>
          </div>

          {/* Suspicious Offset Quick-Jump */}
          {findings.some((f) => f.byte_offset !== null && f.byte_offset !== undefined) && (
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs text-amber-400 flex items-center gap-1">
                <AlertTriangle className="w-3.5 h-3.5" /> Suspicious Offsets:
              </span>
              {findings
                .filter((f) => f.byte_offset !== null && f.byte_offset !== undefined)
                .map((f) => (
                  <button
                    key={f.finding_id}
                    onClick={() => setOffset(f.byte_offset)}
                    className="px-2.5 py-1 rounded bg-rose-500/15 border border-rose-500/30 text-rose-300 text-xs font-mono hover:bg-rose-500/25"
                  >
                    {f.detection_name} @ 0x{f.byte_offset.toString(16).toUpperCase()}
                  </button>
                ))}
            </div>
          )}

          {/* Matches */}
          {matches.length > 0 && (
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className="text-cyan-400">Matches ({matches.length}):</span>
              {matches.slice(0, 8).map((m, i) => (
                <button
                  key={i}
                  onClick={() => setOffset(m.offset)}
                  className="px-2 py-0.5 rounded bg-slate-800 text-cyan-300 font-mono hover:bg-slate-700"
                >
                  {m.offset_hex}
                </button>
              ))}
            </div>
          )}

          {/* Hex Grid */}
          <div className="glass-panel rounded-xl p-4 font-mono text-xs overflow-x-auto">
            {loading ? (
              <div className="py-8 text-center text-slate-400">Loading bytes...</div>
            ) : (
              <table className="w-full border-collapse">
                <thead>
                  <tr className="text-slate-500 border-b border-slate-800 text-left">
                    <th className="py-1.5 pr-4">Offset</th>
                    {viewMode !== "ascii" && <th className="py-1.5 pr-4">Hexadecimal (16 bytes/row)</th>}
                    {viewMode !== "hex" && <th className="py-1.5">ASCII</th>}
                  </tr>
                </thead>
                <tbody>
                  {(hexData?.rows || []).map((row) => (
                    <tr key={row.offset} className="hover:bg-slate-800/40">
                      <td className="py-1 pr-4 text-cyan-500 select-none">{row.offset_hex}</td>
                      {viewMode !== "ascii" && (
                        <td className="py-1 pr-4 whitespace-nowrap">
                          {row.hex.map((h, idx) => {
                            const bOff = row.offset + idx;
                            const susp = isOffsetSuspicious(bOff);
                            return (
                              <span
                                key={idx}
                                onClick={() => setSelectedByte({ offset: bOff, hex: h, dec: parseInt(h, 16) })}
                                className={`inline-block w-6 text-center cursor-pointer rounded ${
                                  susp
                                    ? "bg-rose-500/30 text-rose-200 font-bold"
                                    : "text-slate-300 hover:bg-cyan-500/20"
                                }`}
                              >
                                {h}
                              </span>
                            );
                          })}
                        </td>
                      )}
                      {viewMode !== "hex" && (
                        <td className="py-1 text-emerald-300/90 whitespace-pre">{row.ascii}</td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>

          {/* Pagination & Selected Byte Inspector */}
          <div className="flex flex-wrap items-center justify-between gap-4 text-xs">
            <div className="flex items-center gap-2">
              <button
                disabled={offset <= 0}
                onClick={() => setOffset(Math.max(0, offset - 512))}
                className="flex items-center gap-1 px-3 py-1.5 rounded-lg bg-slate-800 text-slate-200 disabled:opacity-40"
              >
                <ChevronLeft className="w-4 h-4" /> Prev 512B
              </button>
              <button
                disabled={!hexData || offset + 512 >= hexData.total_bytes}
                onClick={() => setOffset(offset + 512)}
                className="flex items-center gap-1 px-3 py-1.5 rounded-lg bg-slate-800 text-slate-200 disabled:opacity-40"
              >
                Next 512B <ChevronRight className="w-4 h-4" />
              </button>
            </div>

            {selectedByte && (
              <div className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 font-mono text-slate-300">
                Selected Byte @ 0x{selectedByte.offset.toString(16).toUpperCase()} ({selectedByte.offset}):
                Hex <span className="text-cyan-400">0x{selectedByte.hex}</span> • Dec{" "}
                <span className="text-amber-300">{selectedByte.dec}</span>
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}

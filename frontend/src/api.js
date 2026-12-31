const API_BASE = import.meta.env.VITE_API_URL || "http://localhost:8000";

export async function checkHealth() {
  const res = await fetch(`${API_BASE}/api/health`);
  if (!res.ok) throw new Error("Backend unreachable");
  return res.json();
}

export async function analyzeFile(file) {
  const form = new FormData();
  form.append("file", file);
  const res = await fetch(`${API_BASE}/api/analyze`, {
    method: "POST",
    body: form,
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || "Analysis failed");
  }
  return res.json();
}

export async function fetchDashboardStats() {
  const res = await fetch(`${API_BASE}/api/dashboard/stats`);
  if (!res.ok) throw new Error("Failed to load dashboard stats");
  return res.json();
}

export async function fetchHistory() {
  const res = await fetch(`${API_BASE}/api/history`);
  if (!res.ok) throw new Error("Failed to load history");
  return res.json();
}

export async function fetchAnalysisDetail(id) {
  const res = await fetch(`${API_BASE}/api/analysis/${id}`);
  if (!res.ok) throw new Error("Analysis not found");
  return res.json();
}

export async function deleteHistoryItem(id) {
  const res = await fetch(`${API_BASE}/api/history/${id}`, { method: "DELETE" });
  if (!res.ok) throw new Error("Failed to delete item");
  return res.json();
}

export async function clearAllHistory() {
  const res = await fetch(`${API_BASE}/api/history`, { method: "DELETE" });
  if (!res.ok) throw new Error("Failed to clear history");
  return res.json();
}

export function getReportDownloadUrl(id, fmt) {
  return `${API_BASE}/api/report/${id}/${fmt}`;
}

export async function fetchHexPage(file, offset = 0, limit = 512) {
  const form = new FormData();
  form.append("file", file);
  form.append("offset", String(offset));
  form.append("limit", String(limit));
  const res = await fetch(`${API_BASE}/api/hex/view`, { method: "POST", body: form });
  if (!res.ok) throw new Error("Hex view failed");
  return res.json();
}

export async function searchHex(file, query, mode = "ascii") {
  const form = new FormData();
  form.append("file", file);
  form.append("query", query);
  form.append("mode", mode);
  const res = await fetch(`${API_BASE}/api/hex/search`, { method: "POST", body: form });
  if (!res.ok) throw new Error("Hex search failed");
  return res.json();
}

export async function compareFilesApi(origFile, modFile) {
  const form = new FormData();
  form.append("original_file", origFile);
  form.append("modified_file", modFile);
  const res = await fetch(`${API_BASE}/api/compare`, { method: "POST", body: form });
  if (!res.ok) throw new Error("Comparison failed");
  return res.json();
}

export async function downloadComparisonPdf(origFile, modFile) {
  const form = new FormData();
  form.append("original_file", origFile);
  form.append("modified_file", modFile);
  const res = await fetch(`${API_BASE}/api/compare/pdf`, { method: "POST", body: form });
  if (!res.ok) throw new Error("PDF export failed");
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "shadowscan_comparison_report.pdf";
  a.click();
  URL.revokeObjectURL(url);
}

export async function decryptPayloadApi(content, key) {
  const form = new FormData();
  form.append("content", content);
  form.append("key", key);
  const res = await fetch(`${API_BASE}/api/decrypt`, { method: "POST", body: form });
  if (!res.ok) throw new Error("Decryption request failed");
  return res.json();
}

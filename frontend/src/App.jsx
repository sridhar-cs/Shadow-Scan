import React, { useState, useEffect } from "react";
import Sidebar from "./components/Sidebar";
import CyberBackground from "./components/CyberBackground";
import CinematicIntro from "./components/CinematicIntro";
import OverviewDashboard from "./components/OverviewDashboard";
import UploadInvestigation from "./components/UploadInvestigation";
import FileAnalysisDetail from "./components/FileAnalysisDetail";
import HiddenContentViewer from "./components/HiddenContentViewer";
import HexViewer from "./components/HexViewer";
import FileComparison from "./components/FileComparison";
import { HistoryView, ReportsView } from "./components/HistoryAndReports";
import {
  checkHealth,
  fetchDashboardStats,
  fetchHistory,
  fetchAnalysisDetail,
  deleteHistoryItem,
  clearAllHistory,
} from "./api";

export default function App() {
  const [showIntro, setShowIntro] = useState(true);
  const [activeTab, setActiveTab] = useState("overview");
  const [backendOnline, setBackendOnline] = useState(false);
  const [stats, setStats] = useState(null);
  const [history, setHistory] = useState([]);
  const [currentAnalysis, setCurrentAnalysis] = useState(null);
  const [activeFileObj, setActiveFileObj] = useState(null);
  const [hexJumpOffset, setHexJumpOffset] = useState(0);

  const refreshData = async () => {
    try {
      await checkHealth();
      setBackendOnline(true);
      const [s, h] = await Promise.all([fetchDashboardStats(), fetchHistory()]);
      setStats(s);
      setHistory(h.items || []);
    } catch {
      setBackendOnline(false);
    }
  };

  useEffect(() => {
    refreshData();
  }, []);

  const handleAnalysisComplete = (result, fileObj) => {
    setCurrentAnalysis(result);
    setActiveFileObj(fileObj);
    refreshData();
    setActiveTab("hidden");
  };

  const handleSelectAnalysis = async (id) => {
    const detail = await fetchAnalysisDetail(id);
    setCurrentAnalysis(detail);
    setActiveTab("hidden");
  };

  const handleDeleteHistory = async (id) => {
    await deleteHistoryItem(id);
    refreshData();
  };

  const handleClearHistory = async () => {
    await clearAllHistory();
    setCurrentAnalysis(null);
    refreshData();
  };

  return (
    <div className="relative flex min-h-screen bg-[#050811] text-slate-100 overflow-hidden">
      {showIntro && <CinematicIntro onComplete={() => setShowIntro(false)} />}
      <CyberBackground />
      <div className="relative z-10 flex w-full min-h-screen">
        <Sidebar activeTab={activeTab} setActiveTab={setActiveTab} backendOnline={backendOnline} />

        <main className="flex-1 p-6 lg:p-8 overflow-y-auto max-w-7xl mx-auto w-full">
        {activeTab === "overview" && (
          <OverviewDashboard
            stats={stats}
            onNavigateUpload={() => setActiveTab("upload")}
            onSelectAnalysis={handleSelectAnalysis}
          />
        )}

        {activeTab === "upload" && (
          <UploadInvestigation onAnalysisComplete={handleAnalysisComplete} />
        )}

        {activeTab === "hidden" && (
          <HiddenContentViewer
            analysis={currentAnalysis}
            history={history}
            onSelectAnalysis={handleSelectAnalysis}
          />
        )}

        {activeTab === "threat" && (
          <FileAnalysisDetail
            analysis={currentAnalysis}
            onJumpToHex={(off) => {
              setHexJumpOffset(off);
              setActiveTab("hex");
            }}
          />
        )}

        {activeTab === "hex" && (
          <HexViewer
            activeFile={activeFileObj}
            findings={currentAnalysis?.findings || []}
            initialOffset={hexJumpOffset}
          />
        )}

        {activeTab === "compare" && <FileComparison />}

        {activeTab === "history" && (
          <HistoryView
            items={history}
            onSelect={handleSelectAnalysis}
            onDelete={handleDeleteHistory}
            onClearAll={handleClearHistory}
          />
        )}

        {activeTab === "reports" && <ReportsView items={history} />}
        </main>
      </div>
    </div>
  );
}

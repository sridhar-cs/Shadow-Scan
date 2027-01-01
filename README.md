# SHADOWSCAN — AI-Powered Hidden Content & Payload Forensics Platform.

Live Link:https://shadow-scan-1.onrender.com

> **"Every File Has a Story. Reveal What's Hidden."**

SHADOWSCAN is a defensive digital forensics and cybersecurity investigation platform designed to inspect, extract, and explain hidden content, steganographic payloads, suspicious metadata, appended data, and structural anomalies inside uploaded digital files — **without ever executing untrusted files, scripts, or macros**.

---

## Why SHADOWSCAN? (Purpose & Problem Statement)

Attackers and insiders frequently conceal payloads inside seemingly harmless files (images, PDFs, Office documents, audio, video, and archives) using techniques such as LSB steganography, trailing EOF data, polyglot signatures, or embedded scripts. Standard antivirus tools often miss non-executable or custom-encoded payloads.

SHADOWSCAN provides security analysts, students, and investigators with a **safe, read-only forensic workbench** to:

1. Validate true file types via magic bytes (never trusting extensions alone).
2. Detect and safely extract hidden payloads, metadata, and embedded files.
3. Inspect raw bytes in an **Interactive Hex Viewer** and compare file versions via **File Comparison & Difference Analysis**.
4. Map findings to **MITRE ATT&CK** techniques and generate **PDF / JSON / TXT** forensic reports.

---

## Technology Stack

### Frontend

- **React 18** + **Vite** — Fast modular UI
- **Tailwind CSS** — Dark cybersecurity glassmorphism theme
- **Lucide React** — Security & forensic iconography
- **Recharts** — Interactive risk & file-type analytics charts
- **HTML5 Canvas & Web Audio API** — Aviation-style radar background & synchronized cinematic intro audio

### Backend

- **Python 3.12+** & **FastAPI** — High-performance REST API
- **Pillow** — Image, EXIF, and RGB LSB bit-plane inspection
- **PyMuPDF (`fitz`)** & **pypdf** — Read-only PDF object, `/JavaScript`, `/OpenAction`, `/Launch`, and embedded file inspection
- **python-docx**, **python-pptx**, **openpyxl** — OOXML structure & macro (`vbaProject.bin`) inspection
- **Mutagen** — Audio ID3/tag/artwork inspection
- **ReportLab** — Forensic PDF report generation
- **SQLite** — Investigation history & metadata storage
- **Pytest** & **HTTPX** — Automated forensic engine & API test suite

---

## System Architecture

```text
+-----------------------+        REST API        +----------------------------------+
|   React + Vite UI     | ---------------------> |      FastAPI Server (main.py)    |
|  (Tailwind, Recharts) | <--------------------- |                                  |
+-----------------------+      JSON / PDF        |  - signature_analyzer.py         |
                                                 |  - steganography_analyzer.py     |
                                                 |  - image_analyzer.py             |
                                                 |  - pdf_analyzer.py               |
                                                 |  - document_analyzer.py          |
                                                 |  - audio_analyzer.py / video     |
                                                 |  - archive_analyzer.py           |
                                                 |  - hex_analyzer.py               |
                                                 |  - diff_analyzer.py              |
                                                 |  - risk_engine.py (AI + MITRE)   |
                                                 |  - report_generator.py           |
                                                 +----------------+-----------------+
                                                                  |
                                                                  v
                                                        +-------------------+
                                                        | SQLite History DB |
                                                        +-------------------+
```

---

## Investigation Flow Diagram

```text
[ 1. Upload File (Drag & Drop) ]
               |
               v
[ 2. File Validation (Size, SHA-256, Magic Bytes) ]
               |
               v
[ 3. Multi-Method Detection (LSB, STEG Header, EOF, Metadata, Entropy) ]
               |
               v
[ 4. Safe Content Extraction & Language Classification ]
               |
               v
[ 5. Risk Scoring & MITRE ATT&CK Mapping ]
               |
               v
[ 6. Hidden Content Viewer / Hex Viewer / Decryption Attempt ]
               |
               v
[ 7. Export Forensic Report (PDF / JSON / TXT) ]
```

---

## Project Structure

```text
Shadow-Scan/
├── .github/workflows/
│   └── deploy.yml                 # GitHub Pages frontend deployment
├── backend/
│   ├── forensic_engine/
│   │   ├── models.py              # Pydantic data models
│   │   ├── signature_analyzer.py  # Magic bytes, polyglots, EOF appended data
│   │   ├── steganography_analyzer.py # STEG header, LSB, Shannon entropy
│   │   ├── image_analyzer.py      # EXIF, GPS, PNG/GIF/WEBP text chunks
│   │   ├── pdf_analyzer.py        # PDF /JS, /OpenAction, EmbeddedFiles
│   │   ├── document_analyzer.py   # OOXML macros & external relationships
│   │   ├── audio_analyzer.py      # ID3 tags & embedded artwork
│   │   ├── video_analyzer.py      # FFprobe / container atom inspection
│   │   ├── archive_analyzer.py    # Safe ZIP/TAR/GZ inspection
│   │   ├── content_classifier.py  # Python/JS/HTML/JSON/SQL/Base64 classifier
│   │   ├── hex_analyzer.py        # Paginated hex/ASCII viewer & search
│   │   ├── diff_analyzer.py       # File comparison & byte diffing
│   │   ├── risk_engine.py         # Risk scoring, AI explanations, MITRE ATT&CK
│   │   └── report_generator.py    # PDF, JSON, TXT report generator
│   ├── database.py                # SQLite history persistence
│   └── main.py                    # FastAPI REST endpoints
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   │   ├── CinematicIntro.jsx
│   │   │   ├── CyberBackground.jsx
│   │   │   ├── Sidebar.jsx
│   │   │   ├── OverviewDashboard.jsx
│   │   │   ├── UploadInvestigation.jsx
│   │   │   ├── FileAnalysisDetail.jsx
│   │   │   ├── HiddenContentViewer.jsx
│   │   │   ├── HexViewer.jsx
│   │   │   ├── FileComparison.jsx
│   │   │   └── HistoryAndReports.jsx
│   │   ├── api.js
│   │   └── App.jsx
│   ├── .env.example
│   └── package.json
├── tests/
│   └── test_forensic_engine.py    # Pytest suite
├── requirements.txt
├── LICENSE
└── README.md
```

---

## Local Execution

### 1. Backend (FastAPI)

```bash
python -m venv backend/.venv
backend/.venv/Scripts/activate   # Windows
pip install -r requirements.txt
cd backend
uvicorn main:app --reload --port 8000
```

### 2. Frontend (React + Vite)

```bash
cd frontend
npm install
npm run dev
```

### 3. Run Tests

```bash
backend/.venv/Scripts/pytest tests/ -v
```

---

## Disclaimer

SHADOWSCAN is an assistive digital forensics tool. It cannot guarantee detection of every hidden payload, zero-day exploit, or malware sample. Always handle suspicious files in an isolated environment.

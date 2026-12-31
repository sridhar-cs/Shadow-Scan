"""
Pytest suite for SHADOWSCAN Forensic Engine & FastAPI endpoints.
"""
import io
import zipfile
from PIL import Image
from fastapi.testclient import TestClient
import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "backend")))
from main import app  # noqa: E402

client = TestClient(app)


def _make_png_with_trailing_data() -> bytes:
    buf = io.BytesIO()
    img = Image.new("RGB", (32, 32), color=(10, 20, 30))
    img.save(buf, format="PNG")
    return buf.getvalue() + b"SHADOWSCAN_HIDDEN_PAYLOAD_TEST_12345"


def test_health():
    res = client.get("/api/health")
    assert res.status_code == 200
    assert res.json()["status"] == "ok"


def test_analyze_png_appended_data():
    png_bytes = _make_png_with_trailing_data()
    res = client.post("/api/analyze", files={"file": ("test_stego.png", png_bytes, "image/png")})
    assert res.status_code == 200
    data = res.json()
    assert data["file_type"] == "PNG"
    assert data["signature_match"] is True
    assert any("Appended Data" in f["detection_name"] for f in data["findings"])
    assert len(data["extracted_content"]) >= 1
    assert any(m["technique_id"] == "T1027" for m in data["mitre_mappings"])


def test_signature_mismatch():
    png_bytes = _make_png_with_trailing_data()
    # Claim it is a .txt file
    res = client.post("/api/analyze", files={"file": ("fake.txt", png_bytes, "text/plain")})
    assert res.status_code == 200
    data = res.json()
    assert data["signature_match"] is False
    assert any("Signature Mismatch" in f["detection_name"] for f in data["findings"])


def test_hex_view_and_search():
    png_bytes = _make_png_with_trailing_data()
    res = client.post("/api/hex/view", files={"file": ("test.png", png_bytes, "image/png")}, data={"offset": 0, "limit": 64})
    assert res.status_code == 200
    assert res.json()["rows"][0]["hex"][0] == "89"

    s_res = client.post("/api/hex/search", files={"file": ("test.png", png_bytes, "image/png")}, data={"query": "SHADOWSCAN_HIDDEN", "mode": "ascii"})
    assert s_res.status_code == 200
    assert s_res.json()["count"] >= 1


def test_file_comparison():
    buf1 = io.BytesIO()
    Image.new("RGB", (16, 16), color=(1, 2, 3)).save(buf1, format="PNG")
    orig = buf1.getvalue()
    mod = orig + b"EXTRA_BYTES"
    res = client.post(
        "/api/compare",
        files={
            "original_file": ("orig.png", orig, "image/png"),
            "modified_file": ("mod.png", mod, "image/png"),
        },
    )
    assert res.status_code == 200
    data = res.json()
    assert data["hash_match"] is False
    assert data["size_delta"] == len(b"EXTRA_BYTES")
    assert len(data["added_data"]) == 1


def test_steg_header_lsb_extraction():
    import struct
    payload = b"Hello, I am Cyber Security. Scan me!"
    header_payload = b"STEG" + struct.pack(">I", len(payload)) + payload
    bits = "".join(f"{b:08b}" for b in header_payload)

    img = Image.new("RGB", (64, 64), color=(100, 120, 140))
    pixels = list(img.getdata())
    new_pixels = []
    bit_idx = 0
    for r, g, b in pixels:
        channels = [r, g, b]
        for c in range(3):
            if bit_idx < len(bits):
                channels[c] = (channels[c] & ~1) | int(bits[bit_idx])
                bit_idx += 1
        new_pixels.append(tuple(channels))
    img.putdata(new_pixels)

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    res = client.post("/api/analyze", files={"file": ("steg_test.png", buf.getvalue(), "image/png")})
    assert res.status_code == 200
    data = res.json()
    assert any("STEG Header" in f["detection_name"] for f in data["findings"])
    assert any("Hello, I am Cyber Security. Scan me!" in e["content"] for e in data["extracted_content"])

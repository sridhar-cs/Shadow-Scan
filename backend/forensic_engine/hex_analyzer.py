"""
Interactive Hex Viewer Backend Module.
Provides paginated read-only hex/ASCII rows, byte search, and highlighted suspicious regions.
"""
from typing import List, Dict, Any, Optional


def get_hex_page(
    data: bytes,
    offset: int = 0,
    limit: int = 512,
    bytes_per_row: int = 16,
) -> Dict[str, Any]:
    """Return paginated hex + ASCII rows for read-only inspection."""
    total_bytes = len(data)
    offset = max(0, min(offset, total_bytes))
    end = min(total_bytes, offset + limit)
    chunk = data[offset:end]

    rows = []
    for i in range(0, len(chunk), bytes_per_row):
        row_bytes = chunk[i : i + bytes_per_row]
        row_offset = offset + i
        hex_list = [f"{b:02X}" for b in row_bytes]
        ascii_str = "".join(chr(b) if 32 <= b <= 126 else "." for b in row_bytes)
        rows.append(
            {
                "offset": row_offset,
                "offset_hex": f"0x{row_offset:08X}",
                "hex": hex_list,
                "ascii": ascii_str,
                "length": len(row_bytes),
            }
        )

    return {
        "total_bytes": total_bytes,
        "offset": offset,
        "limit": limit,
        "returned_bytes": len(chunk),
        "rows": rows,
    }


def search_hex_or_ascii(
    data: bytes,
    query: str,
    mode: str = "ascii",
    max_matches: int = 50,
) -> List[Dict[str, Any]]:
    """Search for ASCII string or hex byte sequence in file bytes."""
    matches: List[Dict[str, Any]] = []
    if not query:
        return matches

    if mode == "hex":
        cleaned = query.replace(" ", "").replace("0x", "").strip()
        try:
            pattern = bytes.fromhex(cleaned)
        except ValueError:
            return []
    else:
        pattern = query.encode("utf-8", errors="ignore")

    if not pattern:
        return matches

    start = 0
    while len(matches) < max_matches:
        idx = data.find(pattern, start)
        if idx == -1:
            break
        matches.append(
            {
                "offset": idx,
                "offset_hex": f"0x{idx:08X}",
                "end_offset": idx + len(pattern),
                "preview": data[max(0, idx - 8) : min(len(data), idx + len(pattern) + 8)].hex(" ").upper(),
            }
        )
        start = idx + 1

    return matches

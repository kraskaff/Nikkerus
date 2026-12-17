"""Extract all localizable .lsc/.lss tables and generate original-manifest.json."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import nkdb
import staticdata

ROOT = Path(__file__).resolve().parent.parent
MAIN_CLIENT_LSS = Path(r"D:\Games\EpinelPS\client\NIKKE\game\nikke_Data\StreamingAssets\lss")
MAIN_SAUS = Path(r"D:\Games\EpinelPS\resources\com_proximabeta_NIKKE\com.shiftup.patch\saus")
RU_CLIENT_LSS = Path(r"D:\Games\EpinelPS-RU\client\NIKKE\game\nikke_Data\StreamingAssets\lss")
RU_SAUS = Path(r"D:\Games\EpinelPS-RU\resources\com_proximabeta_NIKKE\com.shiftup.patch\saus")

EXTRACTED_DIR = ROOT / "extracted"
MANIFEST_PATH = ROOT / "original-manifest.json"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def map_saus_files(saus_dir: Path) -> dict[str, Path]:
    """Decrypt saus/catalog.ndb and map logical keys to physical files in saus/raw."""
    _, cat_sql = nkdb.decrypt_bytes((saus_dir / "catalog.ndb").read_bytes())
    tmp = EXTRACTED_DIR / "_saus_catalog.sqlite"
    tmp.write_bytes(cat_sql)
    con = sqlite3.connect(f"file:{tmp}?mode=ro", uri=True)
    raw_dir = saus_dir / "raw"
    raw_set = {p.name for p in raw_dir.iterdir() if p.is_file()}
    mapping: dict[str, Path] = {}
    for _, key, h, ext, sz in con.execute(
        "SELECT file_id, key, hash, extension, size FROM files_rawtype"
    ):
        cand1 = hashlib.md5(key.encode("utf-8")).hexdigest() + ext
        cand2 = h.hex() + ext
        if cand1 in raw_set:
            mapping[key] = raw_dir / cand1
        elif cand2 in raw_set:
            mapping[key] = raw_dir / cand2
    con.close()
    tmp.unlink(missing_ok=True)
    return mapping


def main() -> int:
    EXTRACTED_DIR.mkdir(parents=True, exist_ok=True)
    scene_path = EXTRACTED_DIR / "scene_index.json"
    if not scene_path.exists():
        print("Building StaticData scene index...")
        staticdata.build_scene_index(EXTRACTED_DIR)
    scene_index: dict[str, dict] = json.loads(scene_path.read_text(encoding="utf-8"))

    saus_map = map_saus_files(MAIN_SAUS)
    targets: list[dict] = []

    for lsc in sorted(MAIN_CLIENT_LSS.glob("Locale_*.lsc")):
        targets.append(
            {
                "logical_name": f"client_lss/{lsc.name}",
                "table_hint": lsc.stem,
                "main_path": lsc,
                "ru_path": RU_CLIENT_LSS / lsc.name,
                "format": "nkdb",
            }
        )

    for key, path in sorted(saus_map.items()):
        if key.startswith("Locale_") and key.endswith(".lsc"):
            targets.append(
                {
                    "logical_name": f"saus/{key}",
                    "table_hint": Path(key).stem,
                    "main_path": path,
                    "ru_path": RU_SAUS / "raw" / path.name,
                    "format": "nkdb",
                }
            )
        elif key == "lss/Locale_DaveSystem.lss":
            targets.append(
                {
                    "logical_name": f"saus/{key}",
                    "table_hint": "Locale_DaveSystem",
                    "main_path": path,
                    "ru_path": RU_SAUS / "raw" / path.name,
                    "format": "sqlite",
                }
            )

    manifest_files: dict[str, dict] = {}
    summary: dict[str, dict] = {}
    tables_out = EXTRACTED_DIR / "tables"
    tables_out.mkdir(parents=True, exist_ok=True)

    total_rows = 0
    total_with_scene = 0

    for item in targets:
        raw_bytes = item["main_path"].read_bytes()
        manifest_files[item["logical_name"]] = {
            "main_path": str(item["main_path"]),
            "ru_path": str(item["ru_path"]),
            "format": item["format"],
            "size": len(raw_bytes),
            "sha256": sha256_bytes(raw_bytes),
        }

        if item["format"] == "nkdb":
            _, sql_bytes = nkdb.decrypt_bytes(raw_bytes)
        else:
            sql_bytes = raw_bytes

        tmp_sql = tables_out / f"_{item['table_hint']}.sqlite"
        tmp_sql.write_bytes(sql_bytes)
        con = sqlite3.connect(f"file:{tmp_sql}?mode=ro", uri=True)
        table_names = [
            r[0]
            for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")
        ]
        tbl = table_names[0]
        cols = [c[1] for c in con.execute(f'PRAGMA table_info("{tbl}")')]
        has_ko = "ko" in cols
        has_ja = "ja" in cols
        has_smart = "IsSmart" in cols

        select_cols = ["Key", "en"]
        if has_ko:
            select_cols.append("ko")
        if has_ja:
            select_cols.append("ja")
        if has_smart:
            select_cols.append("IsSmart")

        rows = con.execute(
            f'SELECT {", ".join(select_cols)} FROM "{tbl}"'
        ).fetchall()
        con.close()
        tmp_sql.unlink(missing_ok=True)

        jsonl_path = tables_out / f"{tbl}.jsonl"
        cnt_nonempty = 0
        cnt_scene = 0
        with jsonl_path.open("w", encoding="utf-8") as f:
            for row in rows:
                key_val = row[0]
                en_val = row[1] if row[1] is not None else ""
                idx = 2
                ko_val = (row[idx] or "") if has_ko else ""
                if has_ko:
                    idx += 1
                ja_val = (row[idx] or "") if has_ja else ""
                if has_ja:
                    idx += 1
                smart_val = int(row[idx] or 0) if has_smart else 0

                if not en_val:
                    continue
                cnt_nonempty += 1
                cid = f"{tbl}::{key_val}"
                sc = scene_index.get(cid)
                if sc:
                    cnt_scene += 1

                rec = {
                    "id": cid,
                    "table": tbl,
                    "key": key_val,
                    "source_file": item["logical_name"],
                    "en": en_val,
                    "ko": ko_val,
                    "ja": ja_val,
                    "is_smart": smart_val,
                    "en_sha256": sha256_bytes(en_val.encode("utf-8")),
                    "scene_id": sc["scene_id"] if sc else None,
                    "seq": sc["seq"] if sc else None,
                    "speaker_id": sc["speaker_id"] if sc else None,
                    "cues": sc["cues"] if sc else [],
                }
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")

        total_rows += cnt_nonempty
        total_with_scene += cnt_scene
        summary[tbl] = {
            "logical_name": item["logical_name"],
            "en_nonempty": cnt_nonempty,
            "with_scene_context": cnt_scene,
        }

    manifest = {
        "client_version": "153.6.10",
        "total_en_strings": total_rows,
        "total_with_scene_context": total_with_scene,
        "files": manifest_files,
        "tables": summary,
    }
    MANIFEST_PATH.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Extracted {total_rows} strings across {len(summary)} tables ({total_with_scene} linked to StaticData scenes).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

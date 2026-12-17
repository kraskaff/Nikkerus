"""Build patched .lsc/.lss localization files from translation/*.jsonl into build/."""

from __future__ import annotations

import argparse
import hashlib
import json
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import nkdb
import validate

ROOT = Path(__file__).resolve().parent.parent
MANIFEST_PATH = ROOT / "original-manifest.json"
TRANSLATION_DIR = ROOT / "translation"
BUILD_DIR = ROOT / "build"
STAGING_DIR = ROOT / "staging" / "build"


def build_table(table: str, manifest: dict) -> dict:
    info = None
    logical_name = None
    for lname, fmeta in manifest["files"].items():
        if Path(lname).stem == table:
            info = fmeta
            logical_name = lname
            break
    if info is None or logical_name is None:
        raise KeyError(f"Table {table} not found in original-manifest.json")

    src_map = validate.load_extracted(table)
    tr_map, dups = validate.load_translations(table)
    if dups:
        raise ValueError(f"Duplicate IDs in {table}: {dups[:5]}")
    if not tr_map:
        return {"table": table, "built": False, "reason": "no_translations"}

    for cid, tr in tr_map.items():
        src = src_map.get(cid)
        if src is None:
            raise ValueError(f"Unknown translation ID {cid} in {table}")
        errs = validate.validate_entry(src, tr)
        if errs:
            raise ValueError(f"Validation failed for {cid}: {errs}")

    main_path = Path(info["main_path"])
    tmpl_bytes = main_path.read_bytes()
    if hashlib.sha256(tmpl_bytes).hexdigest() != info["sha256"]:
        raise RuntimeError(f"Template SHA-256 mismatch on {main_path}")

    if info["format"] == "nkdb":
        _, raw_sql = nkdb.decrypt_bytes(tmpl_bytes)
    else:
        raw_sql = tmpl_bytes

    STAGING_DIR.mkdir(parents=True, exist_ok=True)
    tmp_sql = STAGING_DIR / f"{table}.sqlite"
    tmp_sql.write_bytes(raw_sql)

    con = sqlite3.connect(tmp_sql)
    updated = 0
    for cid, tr in tr_map.items():
        if tr.get("status") in ("translated", "reviewed"):
            key = tr["key"]
            cur = con.execute(f'UPDATE "{table}" SET en = ? WHERE Key = ?', (tr["ru"], key))
            if cur.rowcount != 1:
                con.close()
                raise RuntimeError(f"Expected 1 updated row for {cid}, got {cur.rowcount}")
            updated += 1
    con.commit()
    assert con.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    con.close()

    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    rel_out = Path(logical_name)
    out_file = BUILD_DIR / rel_out
    out_file.parent.mkdir(parents=True, exist_ok=True)

    new_sql = tmp_sql.read_bytes()
    if info["format"] == "nkdb":
        rebuilt_bytes, stats = nkdb.encrypt_bytes(new_sql, tmpl_bytes)
        nkdb._atomic_write(out_file, rebuilt_bytes, overwrite=True)
    else:
        rebuilt_bytes = new_sql
        nkdb._atomic_write(out_file, rebuilt_bytes, overwrite=True)
        stats = {"encodedBytes": len(rebuilt_bytes)}

    # Verify rebuilt output by re-extracting updated keys
    if info["format"] == "nkdb":
        _, ver_sql = nkdb.decrypt_bytes(out_file.read_bytes())
    else:
        ver_sql = out_file.read_bytes()
    ver_p = STAGING_DIR / f"{table}.verify.sqlite"
    ver_p.write_bytes(ver_sql)
    vcon = sqlite3.connect(f"file:{ver_p}?mode=ro", uri=True)
    for cid, tr in tr_map.items():
        if tr.get("status") in ("translated", "reviewed"):
            got = vcon.execute(f'SELECT en FROM "{table}" WHERE Key = ?', (tr["key"],)).fetchone()
            if not got or got[0] != tr["ru"]:
                vcon.close()
                raise RuntimeError(f"Re-extraction mismatch for {cid}")
    vcon.close()

    return {
        "table": table,
        "built": True,
        "logical_name": logical_name,
        "build_path": str(out_file),
        "ru_target": info["ru_path"],
        "updated_rows": updated,
        "output_sha256": hashlib.sha256(rebuilt_bytes).hexdigest(),
        "output_size": len(rebuilt_bytes),
        **stats,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Build patched localization files.")
    ap.add_argument("--table", action="append", help="Specific table(s) to build")
    args = ap.parse_args()

    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    tables = args.table or sorted(p.stem for p in TRANSLATION_DIR.glob("*.jsonl"))
    results = [build_table(t, manifest) for t in tables]
    build_manifest = {"client_version": manifest["client_version"], "artifacts": [r for r in results if r.get("built")]}
    (BUILD_DIR / "build-manifest.json").write_text(
        json.dumps(build_manifest, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(json.dumps(build_manifest, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

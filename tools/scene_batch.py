"""Scene-oriented reader & exporter for literary batch translation (Section 5.1)."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXTRACTED_TABLES = ROOT / "extracted" / "tables"
TRANSLATION_DIR = ROOT / "translation"
GLOSSARY_DIR = ROOT / "glossary"


def load_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def group_messenger_thread(key: str) -> str:
    # e.g. m_ex_anis_01_1 -> m_ex_anis_01
    m = re.match(r"^(.+)_(\d+)$", key)
    return m.group(1) if m else key


def list_scenes(table: str, prefix: str | None = None) -> list[tuple[str, int, str]]:
    rows = load_jsonl(EXTRACTED_TABLES / f"{table}.jsonl")
    tr_ids = {r["id"] for r in load_jsonl(TRANSLATION_DIR / f"{table}.jsonl")}
    scenes: dict[str, list[dict]] = {}
    for r in rows:
        sc = r.get("scene_id") or (
            group_messenger_thread(r["key"]) if table == "Locale_SuddenMessage" else "_unlinked"
        )
        if prefix and not sc.startswith(prefix):
            continue
        scenes.setdefault(sc, []).append(r)

    summary = []
    for sc, items in sorted(scenes.items()):
        done = sum(1 for x in items if x["id"] in tr_ids)
        status = "done" if done == len(items) else ("partial" if done > 0 else "pending")
        summary.append((sc, len(items), f"{done}/{len(items)} ({status})"))
    return summary


def show_scene(table: str, scene_id: str) -> dict:
    rows = load_jsonl(EXTRACTED_TABLES / f"{table}.jsonl")
    if table == "Locale_SuddenMessage":
        items = [r for r in rows if group_messenger_thread(r["key"]) == scene_id]
        items.sort(key=lambda x: int(x["key"].rsplit("_", 1)[-1]) if x["key"].rsplit("_", 1)[-1].isdigit() else 0)
    else:
        items = [r for r in rows if r.get("scene_id") == scene_id]
        items.sort(key=lambda x: (x["seq"] is None, x["seq"] if x["seq"] is not None else 0, x["key"]))

    chars_db = json.loads((GLOSSARY_DIR / "characters.json").read_text(encoding="utf-8"))["characters"]
    terms_db = json.loads((GLOSSARY_DIR / "terms.json").read_text(encoding="utf-8"))["terms"]

    speakers = sorted({r["speaker_id"] for r in items if r.get("speaker_id") and r["speaker_id"] not in ("Choice", "Self", "Narration")})
    char_cards = {sp: chars_db[sp] for sp in speakers if sp in chars_db}

    # Find relevant glossary terms occurring in English text of the scene
    all_en = " ".join(r["en"] for r in items).lower()
    rel_terms = [t for t in terms_db if t["en"].lower() in all_en]

    return {
        "table": table,
        "scene_id": scene_id,
        "line_count": len(items),
        "speakers": speakers,
        "character_cards": char_cards,
        "relevant_terms": [{"en": t["en"], "ko": t["ko"], "ru": t["ru"], "forms": t["forms"]} for t in rel_terms],
        "lines": [
            {
                "seq": r["seq"],
                "id": r["id"],
                "speaker": r["speaker_id"],
                "cues": r["cues"],
                "ko": r["ko"],
                "en": r["en"],
                "en_sha256": r["en_sha256"],
            }
            for r in items
        ],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Inspect whole scenes with character cards and glossary.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_ls = sub.add_parser("list")
    p_ls.add_argument("--table", default="Locale_MainScenario")
    p_ls.add_argument("--prefix", default=None)
    p_ls.add_argument("--limit", type=int, default=40)

    p_sh = sub.add_parser("show")
    p_sh.add_argument("--table", default="Locale_MainScenario")
    p_sh.add_argument("--scene", required=True)

    args = ap.parse_args()
    if args.cmd == "list":
        for sc, cnt, st in list_scenes(args.table, args.prefix)[: args.limit]:
            print(f"{sc:38} lines={cnt:>4}  {st}")
        return 0
    if args.cmd == "show":
        data = show_scene(args.table, args.scene)
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

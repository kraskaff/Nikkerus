"""Validate Russian translations against extracted source tables."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXTRACTED_TABLES = ROOT / "extracted" / "tables"
TRANSLATION_DIR = ROOT / "translation"
REPORTS_DIR = ROOT / "reports"

PLACEHOLDER_RE = re.compile(r"(\{\d+(?::[^}]*)?\}|\{[A-Za-z_][A-Za-z0-9_]*\}|%[sdifux]|%\.\d+[fd])")
TAG_RE = re.compile(r"</?(?:color|size|b|i|u|s|align|indent|line-height|sprite|link|nobr|voffset|cspace|mspace|alpha|mark|sub|sup|word_group|word|ruby|br)(?:=[^>]*)?>", re.IGNORECASE)
NUMBER_RE = re.compile(r"(?<![A-Za-z0-9_])\d+(?:\.\d+)?%?")


def extract_numbers(text: str) -> list[str]:
    s = strip_tags_and_placeholders(text)
    # Collapse thousand separators: "210,000,000" or "5 000" -> "210000000" / "5000"
    s = re.sub(r"(?<=\d)[,\s](?=\d{3}(?!\d))", "", s)
    # Normalize Russian decimal comma "1,5" -> "1.5"
    s = re.sub(r"(?<=\d),(?=\d)", ".", s)
    return sorted(NUMBER_RE.findall(s))
CYR_RE = re.compile(r"[А-Яа-яЁё]")
LATIN_WORD_RE = re.compile(r"\b[A-Za-z]{3,}\b")


def load_extracted(table: str) -> dict[str, dict]:
    p = EXTRACTED_TABLES / f"{table}.jsonl"
    if not p.exists():
        raise FileNotFoundError(f"Extracted table not found: {p}")
    out: dict[str, dict] = {}
    with p.open("r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                rec = json.loads(line)
                out[rec["id"]] = rec
    return out


def load_translations(table: str) -> tuple[dict[str, dict], list[str]]:
    p = TRANSLATION_DIR / f"{table}.jsonl"
    out: dict[str, dict] = {}
    dups: list[str] = []
    if not p.exists():
        return out, dups
    with p.open("r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                rec = json.loads(line)
                cid = rec["id"]
                if cid in out:
                    dups.append(cid)
                out[cid] = rec
    return out, dups


def strip_tags_and_placeholders(text: str) -> str:
    s = TAG_RE.sub(" ", text)
    s = PLACEHOLDER_RE.sub(" ", s)
    return s


def validate_entry(src: dict, tr: dict) -> list[str]:
    errors: list[str] = []
    ru = tr.get("ru", "")
    status = tr.get("status", "")

    if tr.get("en_sha256") != src["en_sha256"]:
        errors.append("source_hash_mismatch")
    if status not in ("translated", "reviewed", "needs_review", "skip_keep_en"):
        errors.append(f"invalid_status:{status}")
    if status == "skip_keep_en":
        return errors
    if not isinstance(ru, str) or not ru.strip():
        errors.append("empty_translation")
        return errors
    if "\ufffd" in ru:
        errors.append("replacement_char_encoding_error")
    if any(tok in ru and tok not in src["en"] and tok not in src.get("ko", "") for tok in ("TODO", "TBD", "[TRANSLATE]", "???", "__MISSING__")):
        errors.append("unprocessed_placeholder_stub")

    # Placeholders must match multiset (same tokens & counts)
    en_ph = sorted(PLACEHOLDER_RE.findall(src["en"]))
    ru_ph = sorted(PLACEHOLDER_RE.findall(ru))
    if en_ph != ru_ph:
        errors.append(f"placeholder_mismatch:en={en_ph},ru={ru_ph}")

    # TMP/Unity markup tags: count & tag names must match
    en_tags = [t.split("=")[0].lower().rstrip(">") for t in TAG_RE.findall(src["en"])]
    ru_tags = [t.split("=")[0].lower().rstrip(">") for t in TAG_RE.findall(ru)]
    if sorted(en_tags) != sorted(ru_tags):
        errors.append(f"tag_mismatch:en={en_tags},ru={ru_tags}")

    # Numbers outside tags/placeholders (check UI/skills carefully)
    if src["table"] in ("Locale_Skill", "Locale_SurfaceSkill", "Locale_Item", "Locale_System"):
        en_nums = extract_numbers(src["en"])
        ru_nums = extract_numbers(ru)
        if en_nums != ru_nums:
            errors.append(f"number_mismatch:en={en_nums},ru={ru_nums}")

    return errors


def validate_tables(tables: list[str] | None = None) -> dict:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    if tables is None:
        tables = sorted(p.stem for p in EXTRACTED_TABLES.glob("*.jsonl"))

    report: dict = {
        "tables": {},
        "total_errors": 0,
        "total_translated": 0,
        "total_source": 0,
        "total_with_scene_context": 0,
        "total_without_scene_context": 0,
        "total_ko_checked": 0,
        "total_needs_review": 0,
    }
    for tbl in tables:
        src_map = load_extracted(tbl)
        tr_map, dups = load_translations(tbl)
        errs: list[dict] = [{"id": d, "errors": ["duplicate_id"]} for d in dups]
        translated_cnt = 0
        needs_review_cnt = 0
        skipped_cnt = 0
        with_ctx = 0
        without_ctx = 0
        ko_checked_cnt = 0
        residual_en: list[str] = []

        for cid, src in src_map.items():
            tr = tr_map.get(cid)
            if not tr:
                continue
            st = tr.get("status", "")
            if st == "skip_keep_en":
                skipped_cnt += 1
                continue
            if st == "needs_review":
                needs_review_cnt += 1
            e = validate_entry(src, tr)
            if e:
                errs.append({"id": cid, "errors": e})
            else:
                translated_cnt += 1
                if src.get("scene_id"):
                    with_ctx += 1
                else:
                    without_ctx += 1
                if tr.get("ko_checked"):
                    ko_checked_cnt += 1
                cleaned = strip_tags_and_placeholders(tr["ru"])
                if not CYR_RE.search(cleaned) and LATIN_WORD_RE.search(cleaned):
                    residual_en.append(cid)

        src_cnt = len(src_map)
        pct = round((translated_cnt / src_cnt) * 100, 3) if src_cnt else 0.0
        report["tables"][tbl] = {
            "source_rows": src_cnt,
            "translated": translated_cnt,
            "coverage_pct": pct,
            "with_scene_context": with_ctx,
            "without_scene_context": without_ctx,
            "ko_checked": ko_checked_cnt,
            "needs_review": needs_review_cnt,
            "skipped_keep_en": skipped_cnt,
            "errors_count": len(errs),
            "sample_errors": errs[:20],
            "residual_latin_ids": residual_en[:20],
        }
        report["total_source"] += src_cnt
        report["total_translated"] += translated_cnt
        report["total_errors"] += len(errs)
        report["total_with_scene_context"] += with_ctx
        report["total_without_scene_context"] += without_ctx
        report["total_ko_checked"] += ko_checked_cnt
        report["total_needs_review"] += needs_review_cnt

    (REPORTS_DIR / "validation-report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return report


def main() -> int:
    ap = argparse.ArgumentParser(description="Validate RU translation JSONL files.")
    ap.add_argument("--table", action="append", help="Validate specific table(s)")
    args = ap.parse_args()
    rep = validate_tables(args.table)
    print(
        json.dumps(
            {
                "total_source": rep["total_source"],
                "total_translated": rep["total_translated"],
                "total_with_scene_context": rep["total_with_scene_context"],
                "total_without_scene_context": rep["total_without_scene_context"],
                "total_ko_checked": rep["total_ko_checked"],
                "total_needs_review": rep["total_needs_review"],
                "total_errors": rep["total_errors"],
            },
            indent=2,
        )
    )
    return 1 if rep["total_errors"] > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Decrypt StaticData.pack and extract scene order, speakers, and character metadata."""

from __future__ import annotations

import base64
import io
import json
import re
import struct
import zipfile
from pathlib import Path

from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Util import Counter

DEFAULT_COMMON = Path(r"D:\Games\EpinelPS\gamecommon.json")
DEFAULT_CONFIG = Path(r"D:\Games\EpinelPS\gameconfig.json")
DEFAULT_PACK = Path(
    r"D:\Games\EpinelPS\linux-server\cache\prdenv\153-c76c7e8b0f\staticdata\data\qa-261119-10b-p1\580722\mpk\StaticData.pack"
)

DIALOG_PREFIXES = (
    "ScenarioDialogTable.",
    "AttractiveScenarioDialogTable.",
    "AttractiveCounselDialogTable.",
    "SideStoryScenarioDialogTable.",
    "EventScenarioDialogTable.",
)

LOCALE_REF_RE = re.compile(r"^(Locale_[A-Za-z0-9_]+):(.+)$")


def open_staticdata_zip(
    common_path: Path = DEFAULT_COMMON,
    config_path: Path = DEFAULT_CONFIG,
    pack_path: Path = DEFAULT_PACK,
) -> zipfile.ZipFile:
    """Decrypt StaticData.pack in memory and return the inner ZipFile."""
    pw = base64.b64decode(json.loads(common_path.read_text(encoding="utf-8-sig"))["SmallNumber"])
    gc = json.loads(config_path.read_text(encoding="utf-8-sig"))["StaticDataMpk"]
    k1 = PBKDF2(pw, base64.b64decode(gc["Salt1"]), dkLen=32, count=10000, hmac_hash_module=SHA256)
    k2 = PBKDF2(pw, base64.b64decode(gc["Salt2"]), dkLen=32, count=10000, hmac_hash_module=SHA256)

    raw = pack_path.read_bytes()
    part1 = AES.new(k2[:16], AES.MODE_CBC, k2[16:32]).decrypt(raw)
    with zipfile.ZipFile(io.BytesIO(part1)) as z1:
        inner = z1.read(z1.namelist()[0])

    ctr = Counter.new(128, initial_value=int.from_bytes(k1[16:32], "big"))
    final_zip = AES.new(k1[:16], AES.MODE_CTR, counter=ctr).decrypt(inner)
    return zipfile.ZipFile(io.BytesIO(final_zip))


def extract_mpk_strings(data: bytes) -> list[tuple[int, str]]:
    """Extract length-prefixed MemoryPack UTF-8 strings with their byte offsets."""
    out: list[tuple[int, str]] = []
    i = 0
    n = len(data)
    while i <= n - 8:
        k = struct.unpack_from("<i", data, i)[0]
        if -8192 <= k <= -2:
            blen = -1 - k
            u16len = struct.unpack_from("<I", data, i + 4)[0]
            if blen <= u16len * 4 and i + 8 + blen <= n:
                try:
                    s = data[i + 8 : i + 8 + blen].decode("utf-8")
                    out.append((i, s))
                    i += 8 + blen
                    continue
                except UnicodeDecodeError:
                    pass
        i += 1
    return out


def parse_dialog_table(name: str, data: bytes) -> list[dict]:
    """Parse dialog rows in exact scene sequence from a Scenario/Counsel/Event .mpk."""
    strs = extract_mpk_strings(data)
    scene_name = name.split(".", 1)[1].rsplit(".", 1)[0]
    records: list[dict] = []

    ref_indices = [idx for idx, (_, s) in enumerate(strs) if LOCALE_REF_RE.match(s)]
    for seq, r_idx in enumerate(ref_indices):
        ref_off, ref_str = strs[r_idx]
        m = LOCALE_REF_RE.match(ref_str)
        assert m is not None
        locale_table, locale_key = m.group(1), m.group(2)

        prev_bound = ref_indices[seq - 1] + 1 if seq > 0 else 0
        next_bound = ref_indices[seq + 1] if seq + 1 < len(ref_indices) else len(strs)

        # Tokens immediately preceding Locale_X:key hold line_id, scene_id, speaker(s)
        pre = [s for _, s in strs[max(prev_bound, r_idx - 6) : r_idx]]
        # Filter out pure numbers/mood tags from previous record tail if any
        line_id = locale_key
        speaker = ""
        scene_id = scene_name
        for tok in pre:
            if tok == scene_name or tok.startswith(("d_", "s0", "event_", "re_", "mog", "snowfall", "treasure")):
                if tok == locale_key:
                    line_id = tok
                elif not tok.endswith(("_1", "_2", "_3")) and "_" in tok:
                    scene_id = tok
            elif tok not in ("none", "idle", "event") and not tok.isdigit():
                if not speaker:
                    speaker = tok

        # Detect choice flag: 8 bytes after scene_id string (null_str_or_int + talk_type uint32)
        is_choice = False
        for idx_tok in range(max(prev_bound, r_idx - 6), r_idx):
            off_tok, val_tok = strs[idx_tok]
            if val_tok == scene_id:
                flag_off = off_tok + 8 + len(val_tok.encode("utf-8")) + 4
                if flag_off + 4 <= len(data):
                    talk_type = struct.unpack_from("<I", data, flag_off)[0]
                    if talk_type == 4:
                        is_choice = True
                break

        # If pre had speaker right before ref_str (e.g. 'marian', 'marian', 'Locale_...')
        if len(pre) >= 1 and pre[-1] not in (scene_id, line_id) and not pre[-1].isdigit():
            speaker = pre[-1]
        if is_choice:
            speaker = "Choice"

        post = [s for _, s in strs[r_idx + 1 : min(next_bound, r_idx + 14)]]
        cues = [
            s
            for s in post
            if len(s) > 2
            and not s.isdigit()
            and not s.startswith(("d_", "s0", "event_", "Locale_"))
        ][:6]

        records.append(
            {
                "table_file": name,
                "scene_id": scene_id,
                "seq": seq,
                "line_id": line_id,
                "speaker_id": speaker,
                "locale_table": locale_table,
                "locale_key": locale_key,
                "cues": cues,
            }
        )
    return records


def build_scene_index(out_dir: Path) -> dict:
    """Decrypt StaticData.pack and write scene_index.json and character_refs.json."""
    out_dir.mkdir(parents=True, exist_ok=True)
    scene_records: dict[str, dict] = {}
    char_refs: list[dict] = []

    with open_staticdata_zip() as zf:
        for name in sorted(zf.namelist()):
            if name.startswith(DIALOG_PREFIXES) and name.endswith(".mpk"):
                for rec in parse_dialog_table(name, zf.read(name)):
                    k = f"{rec['locale_table']}::{rec['locale_key']}"
                    scene_records[k] = rec
            elif name == "CharacterTable.mpk":
                strs = extract_mpk_strings(zf.read(name))
                for i, (_, s) in enumerate(strs):
                    if s.startswith("Locale_Character:") and s.endswith("_name"):
                        key = s.split(":", 1)[1]
                        cid = key[:-5]
                        tail = [t for _, t in strs[i + 1 : i + 8]]
                        char_refs.append({"char_id": cid, "name_key": key, "meta": tail})

    (out_dir / "scene_index.json").write_text(
        json.dumps(scene_records, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (out_dir / "character_refs.json").write_text(
        json.dumps(char_refs, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return {"scene_links": len(scene_records), "character_refs": len(char_refs)}


if __name__ == "__main__":
    stats = build_scene_index(Path(__file__).resolve().parent.parent / "extracted")
    print(json.dumps(stats, indent=2))

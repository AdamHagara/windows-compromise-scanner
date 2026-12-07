"""Reading EVTX files and normalizing events into a flat dict.

Every event is a dict with the fields:
  Channel, EventID, Provider_Name, Computer, TimeCreated, EventRecordID, _file
  + every field from EventData / UserData (flattened, by name).
Security 4688 events also get Sysmon-style aliases (Image, ParentImage, ...)
so the same rules apply to them.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Iterator

from evtx import PyEvtxParser


def _text(v):
    """Value from the EVTX JSON representation (may be a dict with '#text')."""
    if isinstance(v, dict):
        return v.get("#text", "")
    return v


def _flatten(node, out: dict, prefix: str = "") -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "#attributes":
                # e.g. UserData/<Element xmlns=...>; attributes are not interesting
                continue
            if k == "#text":
                if prefix:
                    if isinstance(v, list):
                        v = "\n".join(str(x) for x in v if x is not None)
                    out.setdefault(prefix, v)
                continue
            if isinstance(v, (dict, list)):
                _flatten(v, out, k)
            else:
                out[k] = v
    elif isinstance(node, list):
        # unnamed <Data> items (e.g. Windows PowerShell 400/800)
        vals = [str(_text(x)) for x in node if x is not None]
        if prefix:
            out[prefix] = "\n".join(vals)
    elif node is not None and prefix:
        out[prefix] = node


# Security 4688 -> Sysmon EID 1 field names (what Sigma expects)
_4688_ALIASES = {
    "NewProcessName": "Image",
    "ParentProcessName": "ParentImage",
    "SubjectUserName": "User",
}


def normalize(record_json: dict, source: str = "") -> dict:
    ev = record_json.get("Event", record_json)
    sys_ = ev.get("System", {})
    eid = _text(sys_.get("EventID"))
    try:
        eid = int(eid)
    except (TypeError, ValueError):
        pass
    prov = sys_.get("Provider", {}).get("#attributes", {})
    channel = sys_.get("Channel")
    out = {
        "Channel": channel or _guess_channel(prov.get("Name", "")),
        "EventID": eid,
        "Provider_Name": prov.get("Name", ""),
        "Computer": sys_.get("Computer", ""),
        "TimeCreated": sys_.get("TimeCreated", {}).get("#attributes", {}).get("SystemTime", ""),
        "EventRecordID": sys_.get("EventRecordID"),
        "_file": source,
    }
    sec = sys_.get("Security") or {}
    if isinstance(sec, dict) and "#attributes" in sec:
        out["SecurityUserID"] = sec["#attributes"].get("UserID", "")
    data = {}
    for key in ("EventData", "UserData"):
        if ev.get(key) is not None:
            _flatten(ev[key], data, "Data" if key == "EventData" else key)
    for k, v in data.items():
        if k not in out:
            out[k] = v
    if out["Channel"] == "Security" and eid == 4688:
        for src, dst in _4688_ALIASES.items():
            if src in out and dst not in out:
                out[dst] = out[src]
        # 4688 has no OriginalFileName; use the file name as a best guess
        if "Image" in out:
            out.setdefault("OriginalFileName", str(out["Image"]).rsplit("\\", 1)[-1])
    return out


def _guess_channel(provider: str) -> str | None:
    # ETW captures (e.g. etw_rpc_*.evtx) have no Channel
    return f"ETW:{provider}" if provider else None


def iter_file(path: str | Path) -> Iterator[dict]:
    path = Path(path)
    parser = PyEvtxParser(str(path))
    for rec in parser.records_json():
        try:
            yield normalize(json.loads(rec["data"]), source=str(path))
        except Exception:  # corrupted record: skip it instead of failing the whole run
            continue


def _extract_zip(p: Path) -> Path:
    """ZIP bundle from the collector (Invoke-WcsCollection.ps1) -> temporary folder."""
    import tempfile
    import zipfile
    dst = Path(tempfile.mkdtemp(prefix="wcs_"))
    with zipfile.ZipFile(p) as z:
        for m in z.infolist():
            if m.filename.lower().endswith(".evtx") and ".." not in m.filename:
                z.extract(m, dst)
    return dst


def find_evtx(paths) -> list[Path]:
    files: list[Path] = []
    for p in paths:
        p = Path(p)
        if p.suffix.lower() == ".zip" and p.is_file():
            p = _extract_zip(p)
        if p.is_dir():
            files.extend(sorted(p.rglob("*.evtx")))
        elif p.suffix.lower() == ".evtx":
            files.append(p)
    return files


def iter_events(paths) -> Iterator[dict]:
    for f in find_evtx(paths):
        yield from iter_file(f)

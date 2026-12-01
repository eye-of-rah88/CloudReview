# Copyright (c) 2026 [COPYRIGHT HOLDER]. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""Versioned check packs.

A check pack is one JSON file for one benchmark version, for example
packs/aws-foundations/6.0.0.json. It holds

* references   which recommendation number each check maps to in that version
* manual       the recommendations a person has to confirm by hand
* rules        new declarative checks (see rules.py) for that version

CIS benchmark content is licensed, so nothing is generated from the PDF. Each
pack is written and reviewed by a person, then published with its SHA-256
hash. The tool will only load a pack whose hash it trusts:

* packs shipped with the tool are listed in cloudreview/trusted_packs.json,
  which is part of the reviewed code
* packs you download or install yourself go to packs/pending first. Nothing
  in them runs until you approve them with
  ``python -m cloudreview benchmarks --approve <benchmark> <version>``,
  which shows every API call the pack would make and records its hash in
  packs/APPROVED.json

A pack whose file has changed since it was trusted or approved is refused.
Rules in a pack still go through the read only guards, so a pack can never
make the tool write anything.

For each benchmark the tool uses the newest trusted pack, unless the scope
file pins a version, for example

    [benchmarks.versions]
    aws-foundations = "5.0.0"
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import urllib.parse
import urllib.request
from pathlib import Path

from .engine import REGISTRY

log = logging.getLogger("cloudreview")

ROOT = Path(__file__).resolve().parent.parent
PACK_DIR = ROOT / "packs"
PENDING_DIR = PACK_DIR / "pending"
APPROVED_FILE = PACK_DIR / "APPROVED.json"
TRUSTED_FILE = Path(__file__).with_name("trusted_packs.json")
PACK_FORMAT = 1
VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")
KEY_RE = re.compile(r"^[a-z0-9-]+$")
DEFAULT_SOURCE = "https://raw.githubusercontent.com/eye-of-rah88/cloudreview/main/packs/index.json"
DOWNLOAD_HOSTS = {"raw.githubusercontent.com"}


class PackError(Exception):
    pass


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def vtuple(v: str):
    return tuple(int(x) for x in re.findall(r"\d+", v))


def _load_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default


def trusted_hashes() -> dict[str, str]:
    """hash -> where the trust came from."""
    out = {h: "shipped with the tool" for h in _load_json(TRUSTED_FILE, {}).get("sha256", {}).values()}
    for h, info in _load_json(APPROVED_FILE, {}).items():
        out.setdefault(h, f"approved by {info.get('approved_by', 'a user')} on {info.get('approved_on', '?')}")
    return out


def pack_path(benchmark: str, version: str, base: Path | None = None) -> Path:
    base = PACK_DIR if base is None else base
    if not KEY_RE.match(benchmark) or not VERSION_RE.match(version):
        raise PackError(f"bad pack name {benchmark} {version}")
    return base / benchmark / f"{version}.json"


def read_pack(path: Path) -> dict:
    try:
        pack = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise PackError(f"{path.name} is not valid JSON. {exc}") from exc
    for k in ("pack_format", "benchmark", "version"):
        if k not in pack:
            raise PackError(f"{path} is missing {k}")
    if pack["pack_format"] != PACK_FORMAT:
        raise PackError(f"{path} uses pack format {pack['pack_format']}, this tool reads format {PACK_FORMAT}")
    if path.stem != pack["version"] or path.parent.name != pack["benchmark"]:
        raise PackError(f"{path} does not match its benchmark and version fields")
    return pack


def validate_pack(pack: dict, catalogue: dict) -> list[str]:
    """Check everything in a pack before it is trusted. Returns a list of problems."""
    from .rules import RuleError, validate_rule
    problems = []
    if pack["benchmark"] not in catalogue:
        problems.append(f"unknown benchmark {pack['benchmark']}. Add it to cloudreview/benchmarks.json first.")
    for cid in pack.get("references", {}):
        rule_ids = {r.get("id") for r in pack.get("rules", [])}
        if cid not in REGISTRY and cid not in rule_ids and not cid.startswith(("aws.", "azure.", "entra.")):
            problems.append(f"reference to unknown check {cid}")
    for r in pack.get("rules", []):
        try:
            validate_rule(r, set(catalogue))
        except RuleError as exc:
            problems.append(str(exc))
        if pack["benchmark"] not in [b[0] for b in r.get("benchmarks", [])]:
            problems.append(f"{r.get('id')}: a rule must map to the pack's own benchmark")
    for m in pack.get("manual", []):
        if not isinstance(m, dict) or "ref" not in m or "title" not in m:
            problems.append("manual items need ref and title")
    return problems


def available(base: Path | None = None) -> dict[str, list[tuple[str, Path]]]:
    """Every pack file on disk outside pending, newest first per benchmark."""
    base = PACK_DIR if base is None else base
    out: dict[str, list] = {}
    if not base.exists():
        return out
    for d in sorted(p for p in base.iterdir() if p.is_dir() and p.name != "pending"):
        for f in d.glob("*.json"):
            if VERSION_RE.match(f.stem):
                out.setdefault(d.name, []).append((f.stem, f))
    for k in out:
        out[k].sort(key=lambda x: vtuple(x[0]), reverse=True)
    return out


def choose_active(pins: dict | None = None, base: Path | None = None) -> dict[str, dict]:
    """Pick the pack to use for each benchmark. Untrusted or changed packs are skipped with a warning."""
    pins = pins or {}
    trusted = trusted_hashes()
    active = {}
    for bm, versions in available(base).items():
        wanted = pins.get(bm)
        for ver, path in versions:
            if wanted and ver != wanted:
                continue
            h = sha256(path)
            if h not in trusted:
                log.warning("Skipping pack %s %s. Its hash %s is not trusted or approved. "
                            "Approve it with: python -m cloudreview benchmarks --approve %s %s", bm, ver, h[:12], bm, ver)
                continue
            try:
                pack = read_pack(path)
            except PackError as exc:
                log.warning("Skipping pack %s %s. %s", bm, ver, exc)
                continue
            pack["_path"], pack["_sha256"], pack["_trust"] = str(path), h, trusted[h]
            active[bm] = pack
            break
        if wanted and bm not in active:
            raise SystemExit(f"Pinned pack {bm} {wanted} is not installed and trusted. Run "
                             f"'python -m cloudreview benchmarks --packs' to see what is available.")
    return active


def apply(active: dict[str, dict], catalogue: dict) -> list[str]:
    """Register rules and set CIS references from the active packs. Returns warnings."""
    from .rules import RuleError, register_rule, validate_rule
    warnings = []
    for bm, pack in active.items():
        for r in pack.get("rules", []):
            if r["id"] in REGISTRY:
                continue
            try:
                validate_rule(r, set(catalogue))
                register_rule(r, f"pack {bm} {pack['version']}")
            except RuleError as exc:
                warnings.append(f"Pack {bm} {pack['version']}: rule skipped. {exc}")
        catalogue[bm]["pack_version"] = pack["version"]
        catalogue[bm]["manual_items"] = pack.get("manual", [])
        refs = pack.get("references")
        if refs is None:
            continue
        for c in REGISTRY.values():
            ref = refs.get(c.id)
            has = any(b == bm for b, _ in c.benchmarks)
            if has:
                c.benchmarks = [(b, ref if b == bm else r) for b, r in c.benchmarks]
            elif ref is not None:
                c.benchmarks.append((bm, ref))
        catalogue[bm]["reference_numbering"] = pack["version"]
    return warnings


# Download, install and approve ---------------------------------------------------------

def _fetch(url: str) -> bytes:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme == "file" or (not parsed.scheme and Path(url).exists()):
        return Path(parsed.path if parsed.scheme else url).read_bytes()
    if parsed.scheme != "https":
        raise PackError("packs can only be downloaded over HTTPS")
    headers = {"User-Agent": "cloudreview-pack-download", "Accept": "application/json"}
    token = os.environ.get("CLOUDREVIEW_PACK_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if token and parsed.netloc in DOWNLOAD_HOSTS:
        headers["Authorization"] = f"token {token}"
    req = urllib.request.Request(url, method="GET", headers=headers)
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read()


def read_index(source: str | None = None) -> dict:
    src = source or DEFAULT_SOURCE
    try:
        return json.loads(_fetch(src).decode("utf-8"))
    except Exception as exc:
        raise PackError(f"Could not read the pack index at {src}. {type(exc).__name__}. {exc}. If the repository is "
                        "private set GITHUB_TOKEN, or install a pack file with --install-pack.") from exc


def newer_in_index(index: dict, installed: dict[str, dict]) -> list[dict]:
    out = []
    for p in index.get("packs", []):
        cur = installed.get(p["benchmark"])
        if cur is None or vtuple(p["version"]) > vtuple(cur["version"]):
            out.append(p)
    return out


def download(benchmark: str, version: str, source: str | None = None) -> Path:
    """Download one pack into packs/pending after checking it against the index hash."""
    index = read_index(source)
    entry = next((p for p in index.get("packs", []) if p["benchmark"] == benchmark and p["version"] == version), None)
    if entry is None:
        raise PackError(f"{benchmark} {version} is not in the pack index")
    base = (source or DEFAULT_SOURCE).rsplit("/", 1)[0]
    raw = _fetch(f"{base}/{entry['file']}")
    if hashlib.sha256(raw).hexdigest() != entry["sha256"]:
        raise PackError("The downloaded pack does not match the hash in the index. It was not saved.")
    dst = pack_path(benchmark, version, PENDING_DIR)
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(raw)
    read_pack(dst)
    return dst


def install_file(src: Path) -> Path:
    """Copy a pack file into packs/pending. It still needs approving."""
    pack = json.loads(src.read_text(encoding="utf-8"))
    dst = pack_path(pack["benchmark"], pack["version"], PENDING_DIR)
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(src.read_bytes())
    read_pack(dst)
    return dst


def describe(pack: dict) -> list[str]:
    """Human readable summary used before approval."""
    lines = [f"Pack {pack['benchmark']} {pack['version']}  {pack.get('title', '')}",
             f"  {len(pack.get('references', {}))} recommendation references, {len(pack.get('manual', []))} manual items, "
             f"{len(pack.get('rules', []))} declarative rules"]
    for r in pack.get("rules", []):
        src = r.get("source", {})
        what = src.get("call") or f"GET {src.get('path')}"
        lines.append(f"  rule {r.get('id')}  reads {what}")
    return lines


def approve(benchmark: str, version: str, catalogue: dict, who: str = "") -> Path:
    src = pack_path(benchmark, version, PENDING_DIR)
    if not src.exists():
        src = pack_path(benchmark, version)
        if not src.exists():
            raise PackError(f"No pack {benchmark} {version} in packs/pending or packs/")
    pack = read_pack(src)
    problems = validate_pack(pack, catalogue)
    if problems:
        raise PackError("The pack failed validation and was not approved.\n  " + "\n  ".join(problems))
    dst = pack_path(benchmark, version)
    dst.parent.mkdir(parents=True, exist_ok=True)
    if src != dst:
        dst.write_bytes(src.read_bytes())
        src.unlink()
    approved = _load_json(APPROVED_FILE, {})
    from datetime import date
    approved[sha256(dst)] = {"benchmark": benchmark, "version": version, "approved_on": date.today().isoformat(),
                             "approved_by": who or os.environ.get("USER") or os.environ.get("USERNAME") or "local user"}
    APPROVED_FILE.parent.mkdir(parents=True, exist_ok=True)
    APPROVED_FILE.write_text(json.dumps(approved, indent=2) + "\n", encoding="utf-8")
    return dst


def build_index(base: Path | None = None) -> dict:
    """Used by maintainers to publish packs. Writes packs/index.json and returns it."""
    base = PACK_DIR if base is None else base
    packs = []
    for bm, versions in available(base).items():
        for ver, path in versions:
            pack = read_pack(path)
            packs.append({"benchmark": bm, "version": ver, "title": pack.get("title", ""),
                          "file": f"{bm}/{ver}.json", "sha256": sha256(path)})
    index = {"pack_format": PACK_FORMAT, "packs": sorted(packs, key=lambda p: (p["benchmark"], vtuple(p["version"])))}
    (base / "index.json").write_text(json.dumps(index, indent=2) + "\n", encoding="utf-8")
    return index

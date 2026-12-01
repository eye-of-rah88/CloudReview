# Copyright (c) 2026 [COPYRIGHT HOLDER]. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""Benchmark catalogue, update checker and interactive selection."""

from __future__ import annotations

import html
import json
import re
import urllib.request
from pathlib import Path

from .engine import REGISTRY

CATALOGUE_PATH = Path(__file__).with_name("benchmarks.json")
CIS_PAGES = {
    "aws": "https://www.cisecurity.org/benchmark/amazon_web_services",
    "azure": "https://www.cisecurity.org/benchmark/azure",
}


_CATALOGUE: dict | None = None
_PACKS: dict = {}


def load_catalogue() -> dict:
    """The catalogue, with the active pack version of each benchmark once activate() has run."""
    global _CATALOGUE
    if _CATALOGUE is None:
        _CATALOGUE = json.loads(CATALOGUE_PATH.read_text(encoding="utf-8"))["benchmarks"]
    return _CATALOGUE


def activate(pins: dict | None = None) -> dict:
    """Load the built in checks, then apply the newest trusted check pack for each benchmark
    (or the pinned version). Safe to call more than once."""
    from . import aws, azure, entra  # noqa: F401  (registers the built in checks)
    from .packs import apply, choose_active
    if _PACKS.get("_done") == (pins or {}):
        return _PACKS
    active = choose_active(pins)
    for w in apply(active, load_catalogue()):
        import logging
        logging.getLogger("cloudreview").warning(w)
    _PACKS.clear()
    _PACKS.update(active)
    _PACKS["_done"] = pins or {}
    return _PACKS


def active_packs() -> dict:
    return {k: v for k, v in _PACKS.items() if not k.startswith("_")}


def resolve_selection(include: list[str] | None, clouds: list[str]) -> set[str]:
    cat = load_catalogue()
    keys = [k for k, b in cat.items() if b["cloud"] in clouds and not b.get("not_covered")]
    if not include or "all" in include:
        return set(keys)
    unknown = [i for i in include if i not in cat]
    if unknown:
        raise SystemExit(f"Unknown benchmark key(s): {', '.join(unknown)}. Run 'python -m cloudreview benchmarks' to list them.")
    return {k for k in include if k in keys}


def check_counts() -> dict[str, int]:
    counts: dict[str, int] = {}
    for c in REGISTRY.values():
        for b, _ in c.benchmarks:
            counts[b] = counts.get(b, 0) + 1
    return counts


def _vtuple(v: str):
    return tuple(int(x) for x in re.findall(r"\d+", v))


def _page_text(url: str) -> str:
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "Mozilla/5.0 (cloudreview benchmark version check)"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        raw = resp.read().decode("utf-8", "ignore")
    text = re.sub(r"<script.*?</script>|<style.*?</style>", " ", raw, flags=re.S | re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    return re.sub(r"\s+", " ", html.unescape(text))


def parse_versions(text: str) -> dict[str, str]:
    """Find 'Benchmark Name (1.2.3)' or 'Benchmark Name v1.2.3' pairs in page text."""
    found = {}
    for name, ver in re.findall(r"((?:Microsoft Azure|Amazon Web Services|AWS)[A-Za-z0-9&\-\s]{2,60}?)\s*\(?v?(\d+\.\d+\.\d+)\)?", text):
        name = re.sub(r"\s+", " ", name).strip()
        name = re.sub(r"^(CIS\s+)", "", name)
        name = re.sub(r"\s+Benchmark$", "", name)
        if name not in found or _vtuple(ver) > _vtuple(found[name]):
            found[name] = ver
    return found


def check_updates(clouds=("aws", "azure"), fetch=_page_text) -> list[dict]:
    """Compare the catalogue with the CIS website. Read only, plain GET requests."""
    cat = load_catalogue()
    rows = []
    for cloud in clouds:
        try:
            published = parse_versions(fetch(CIS_PAGES[cloud]))
        except Exception as exc:
            rows.append({"cloud": cloud, "key": "-", "title": f"Could not reach {CIS_PAGES[cloud]}",
                         "catalogue": "-", "published": "-", "status": f"error: {exc}"})
            continue
        known_names = set()
        for key, b in cat.items():
            if b["cloud"] != cloud or b.get("cis") is False:
                continue
            known_names.add(b["cis_listing_name"].lower())
            pub = published.get(b["cis_listing_name"])
            have = b.get("pack_version") or b["version"]
            if pub is None:
                status = "not found on page, check manually"
            elif _vtuple(pub) > _vtuple(have):
                status = "NEWER VERSION AVAILABLE"
            else:
                status = "up to date"
            rows.append({"cloud": cloud, "key": key, "title": b["title"], "catalogue": have,
                         "published": pub or "-", "status": status})
        for name, ver in published.items():
            is_platform = "services" in name.lower() or "foundations" in name.lower()
            if is_platform and name.lower() not in known_names:
                rows.append({"cloud": cloud, "key": "-", "title": f"CIS {name} Benchmark", "catalogue": "-",
                             "published": ver, "status": "new benchmark, not covered by this tool"})
    return rows


def print_catalogue(selected: set[str] | None = None):
    cat = load_catalogue()
    counts = check_counts()
    print(f"{'KEY':<20} {'CIS SITE':<9} {'PACK':<7} {'CHECKS':<7} {'SELECTED':<9} TITLE")
    for k, b in cat.items():
        sel = "-" if b.get("not_covered") else ("yes" if (selected is None or k in selected) else "no")
        site = b["version"] if b.get("cis") is not False else "-"
        print(f"{k:<20} {site:<9} {b.get('pack_version', '-'):<7} {counts.get(k, 0):<7} {sel:<9} {b['title']}")
    print("\nCIS SITE is the newest version on the CIS website when the tool was released. PACK is the check pack "
          "the tool uses for recommendation numbers. entra-review only runs with --entra.")


def choose_interactive(config_path: Path) -> list[str]:
    """Ask which benchmarks to include and save the answer in the config file."""
    cat = {k: b for k, b in load_catalogue().items() if not b.get("not_covered")}
    keys = list(cat)
    counts = check_counts()
    print("Which CIS benchmarks should this assessment include?\n")
    for i, k in enumerate(keys, 1):
        ver = f" v{cat[k].get('pack_version') or cat[k]['version']}" if cat[k].get("cis") is not False else ""
        print(f"  {i:>2}. {cat[k]['title']}{ver}  ({counts.get(k, 0)} checks)")
    print("\nType the numbers separated by spaces, or press Enter for all.")
    answer = input("> ").strip()
    if not answer:
        chosen = ["all"]
    else:
        idx = [int(x) for x in re.findall(r"\d+", answer) if 1 <= int(x) <= len(keys)]
        chosen = [keys[i - 1] for i in idx] or ["all"]
    text = config_path.read_text(encoding="utf-8")
    line = "include = [" + ", ".join(f'"{c}"' for c in chosen) + "]"
    if re.search(r"(?m)^include\s*=.*$", text):
        text = re.sub(r"(?m)^include\s*=.*$", line, text, count=1)
    else:
        text += f"\n[benchmarks]\n{line}\n"
    config_path.write_text(text, encoding="utf-8")
    print(f"\nSaved to {config_path}: {line}")
    return chosen

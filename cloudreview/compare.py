# Copyright (c) 2026 eye-of-rah88. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""Compare two run folders, usually an assessment and its retest.

Works offline on findings.json from each folder. A failed result is identified by its
check, scope (account, subscription or tenant), region and resource, and lands in one
of five groups:

  new           FAIL in the later run, not FAIL in the earlier one, and not excepted
  unchanged     FAIL in both runs and not excepted
  excepted      FAIL in the later run and covered by an exceptions file entry
  fixed         FAIL in the earlier run, and the later run assessed the same check in
                the same scope without failing it (it passed, or the resource is gone)
  not retested  FAIL in the earlier run, but the later run did not assess that check
                in that scope, or only got an ERROR or MANUAL result for it

"Not retested" keeps a gap in the retest from being reported as a fix.
"""

from __future__ import annotations

import csv
import html
import json
from collections import defaultdict
from pathlib import Path

from .exceptions import apply as apply_exceptions, summary as exceptions_summary

GROUPS = ("new", "unchanged", "excepted", "not_retested", "fixed")
LABELS = {"new": "New", "unchanged": "Unchanged", "excepted": "Excepted", "not_retested": "Not retested", "fixed": "Fixed"}
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


class CompareError(Exception):
    """A run folder could not be read."""


def load_run(folder: Path) -> dict:
    path = Path(folder) / "findings.json"
    if not path.exists():
        raise CompareError(f"{folder} is not a run folder. It has no findings.json.")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise CompareError(f"{path} could not be read. {exc}") from None


def _key(f):
    return (f["check_id"], f.get("scope", ""), f.get("region", ""), f.get("resource", ""))


def compare(old: dict, new: dict, rules=None, today=None) -> dict:
    """Sort failed results into the five groups. With rules, the exceptions are applied
    to the later run afresh. Without, the exception marks saved in the later run are used."""
    old_f = [dict(f) for f in old.get("findings", [])]
    new_f = [dict(f) for f in new.get("findings", [])]
    if rules is not None:
        apply_exceptions(new_f, rules, today)
    checks = {c["id"]: c for c in old.get("checks", [])}
    checks.update({c["id"]: c for c in new.get("checks", [])})

    def index(findings):
        by_key = defaultdict(list)
        for f in findings:
            by_key[_key(f)].append(f)
        return by_key

    old_by, new_by = index(old_f), index(new_f)
    old_fail = {k for k, fs in old_by.items() if any(f["status"] == "FAIL" for f in fs)}
    new_fail = {k for k, fs in new_by.items() if any(f["status"] == "FAIL" for f in fs)}
    # (check, scope) pairs the later run really assessed: at least one result that is not ERROR or MANUAL
    assessed = {(f["check_id"], f.get("scope", "")) for f in new_f if f["status"] not in ("ERROR", "MANUAL")}
    new_scopes = {f.get("scope", "") for f in new_f} | {str(s.get("id", "")) for s in new.get("meta", {}).get("scopes", [])}
    new_checks = {f["check_id"] for f in new_f} | {c["id"] for c in new.get("checks", [])}
    # A check that ran but returned nothing for a scope found no resources there, which also counts as assessed
    seen = {(f["check_id"], f.get("scope", "")) for f in new_f}
    # ERROR and MANUAL results usually carry no resource, so they stand for the whole region, or the whole scope
    unsure = {}
    for f in new_f:
        if f["status"] in ("ERROR", "MANUAL"):
            unsure.setdefault((f["check_id"], f.get("scope", ""), f.get("region", "")), f["status"])

    def status_of(by, k):
        st = {f["status"] for f in by.get(k, [])}
        for s in ("FAIL", "ERROR", "MANUAL", "PASS", "INFO"):
            if s in st:
                return s
        return "not assessed"

    rows = []
    for k in sorted(old_fail | new_fail):
        check_id, scope, region, resource = k
        if k in new_fail:
            fails = [f for f in new_by[k] if f["status"] == "FAIL"]
            ex = next((f["exception"] for f in fails if f.get("exception")), None)
            group = "excepted" if ex else ("unchanged" if k in old_fail else "new")
            note = "" if k in old_fail else f"Earlier result: {status_of(old_by, k)}"
        else:
            fails = [f for f in old_by[k] if f["status"] == "FAIL"]
            ex = None
            after = status_of(new_by, k)
            if after == "not assessed":
                after = unsure.get((check_id, scope, region)) or unsure.get((check_id, scope, "")) or after
            ran_empty = (check_id, scope) not in seen and check_id in new_checks and scope in new_scopes
            if ((check_id, scope) in assessed or ran_empty) and after not in ("ERROR", "MANUAL"):
                group = "fixed"
                note = "Passed in the later run" if after in ("PASS", "INFO") else "Resource not found in the later run"
            else:
                group = "not_retested"
                if scope not in new_scopes:
                    note = "Scope not in the later run"
                elif check_id not in new_checks:
                    note = "Check not run in the later run"
                else:
                    note = f"Later result: {after}"
        c = checks.get(check_id, {})
        rows.append({"group": group, "check_id": check_id, "title": c.get("title", ""), "severity": c.get("severity", ""),
                     "scope": scope, "region": region, "resource": resource,
                     "before": status_of(old_by, k), "after": status_of(new_by, k),
                     "detail": " | ".join(dict.fromkeys(f.get("detail", "") for f in fails)), "note": note,
                     "exception": ex})
    rows.sort(key=lambda r: (GROUPS.index(r["group"]), SEV_ORDER.get(r["severity"], 5), r["check_id"], r["scope"],
                             r["region"], r["resource"]))

    warnings = []
    old_scopes = {s.get("id") for s in old.get("meta", {}).get("scopes", [])}
    later_scopes = {s.get("id") for s in new.get("meta", {}).get("scopes", [])}
    if old_scopes - later_scopes:
        warnings.append(f"{len(old_scopes - later_scopes)} scope(s) in the earlier run are missing from the later run: "
                        f"{', '.join(sorted(str(x) for x in old_scopes - later_scopes))}")
    ob = set(old.get("meta", {}).get("benchmarks_selected", []))
    nb = set(new.get("meta", {}).get("benchmarks_selected", []))
    if ob != nb:
        warnings.append("The two runs selected different benchmarks, so some checks were only run once.")
    os_, ns_ = old.get("meta", {}).get("started", ""), new.get("meta", {}).get("started", "")
    if os_ and ns_ and os_ > ns_:
        warnings.append("The earlier run folder is newer than the later one. Check the order of the two folders.")

    result = {"before": _run_info(old), "after": _run_info(new),
              "counts": {g: sum(1 for r in rows if r["group"] == g) for g in GROUPS},
              "warnings": warnings, "findings": rows}
    if rules is not None:
        result["exceptions"] = exceptions_summary(rules, today)
    elif "exceptions" in new:
        result["exceptions"] = new["exceptions"]
    return result


def _run_info(data):
    m = data.get("meta", {})
    return {"started": m.get("started", ""), "finished": m.get("finished", ""), "tool_version": m.get("tool_version", ""),
            "scopes": [f"{s.get('cloud', '').upper()} {s.get('label', '')} {s.get('id', '')}".strip()
                       for s in m.get("scopes", [])],
            "exceptions": m.get("exceptions")}


def compare_folders(old: Path, new: Path, rules=None, out: Path | None = None, today=None):
    result = compare(load_run(old), load_run(new), rules, today)
    result["before"]["folder"], result["after"]["folder"] = str(old), str(new)
    out = Path(out or new)
    out.mkdir(parents=True, exist_ok=True)
    write(out, result)
    return result, out


def write(out: Path, result: dict):
    (out / "comparison.json").write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
    with (out / "comparison.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["change", "check_id", "title", "severity", "scope", "region", "resource", "before", "after",
                    "detail", "note", "exception_id", "exception_owner", "exception_expires", "exception_reason"])
        for r in result["findings"]:
            ex = r["exception"] or {}
            w.writerow([LABELS[r["group"]].lower(), r["check_id"], r["title"], r["severity"], r["scope"], r["region"],
                        r["resource"], r["before"], r["after"], r["detail"], r["note"], ex.get("id", ""),
                        ex.get("owner", ""), ex.get("expires", ""), ex.get("reason", "")])
    (out / "comparison.html").write_text(render_html(result), encoding="utf-8")


def _e(s):
    return html.escape(str(s))


def render_html(result: dict) -> str:
    from .report import CSS
    c = result["counts"]
    css = CSS + ".new{color:var(--fail)}.unchanged{color:var(--warn)}.excepted{color:var(--info)}.not_retested{color:var(--err)}.fixed{color:var(--pass)}"
    cards = "".join(f"<div class='card'><div class='muted'>{LABELS[g]}</div><div class='big {g}'>{c[g]}</div></div>"
                    for g in GROUPS)
    sections = []
    for g in GROUPS:
        rows = [r for r in result["findings"] if r["group"] == g]
        if not rows:
            continue
        body = "".join(
            f"<tr><td>{_e(r['severity'].title())}</td><td><b>{_e(r['title'] or r['check_id'])}</b>"
            f"<div class='muted'><code>{_e(r['check_id'])}</code></div></td><td><code>{_e(r['resource'])}</code></td>"
            f"<td>{_e(r['region'])}</td><td>{_e(r['scope'])}</td><td>{_e(r['detail'])}"
            f"{'<div class=muted>' + _e(r['note']) + '</div>' if r['note'] else ''}"
            f"{_ex_html(r['exception'])}</td></tr>" for r in rows)
        sections.append(
            f"<h2 class='{g}'>{LABELS[g]} ({len(rows)})</h2><details {'open' if g != 'fixed' else ''}><summary>Show "
            f"{LABELS[g].lower()} findings</summary><div class='wrap'><table class='res'><tr><th>Severity</th><th>Check</th>"
            f"<th>Resource</th><th>Region</th><th>Scope</th><th>Detail</th></tr>{body}</table></div></details>")
    warn = "".join(f"<li>{_e(w)}</li>" for w in result["warnings"])
    b, a = result["before"], result["after"]
    return f"""<!doctype html><html lang="en-GB"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Cloud Security Review comparison</title><style>{css}</style></head><body><main>
<h1>Cloud Security Review comparison</h1>
<div class="muted">Earlier run {_e(b['started'])} compared with later run {_e(a['started'])}. Read only, built from the two findings.json files.</div>
<h2>Summary</h2><div class="cards">{cards}</div>
<p class="muted">Each failed result is matched on check, scope, region and resource. Fixed means the later run assessed the
same check in the same scope and it no longer fails. Not retested means the later run could not confirm a fix, because the
scope or check was not run, or it gave an error or needs a manual review.</p>
{'<h2>Notes</h2><ul>' + warn + '</ul>' if warn else ''}
{''.join(sections) or '<p>No failed results in either run.</p>'}
</main></body></html>"""


def _ex_html(ex):
    if not ex:
        return ""
    return (f"<div class='muted'>Accepted risk {_e(ex['id'])} (owner {_e(ex['owner'])}, until {_e(ex['expires'])}): "
            f"{_e(ex['reason'])}</div>")

# Copyright (c) 2026 eye-of-rah88. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""JSON, CSV and self contained HTML reports. No external scripts, fonts or images."""

from __future__ import annotations

import csv
import html
import json
from collections import defaultdict
from pathlib import Path

from .benchmarks import load_catalogue
from .engine import ERROR, FAIL, INFO, MANUAL, PASS

EXCEPTED = "EXCEPTED"  # a check whose only failures are covered by the exceptions file
ORDER = {FAIL: 0, ERROR: 1, MANUAL: 2, EXCEPTED: 3, PASS: 4, INFO: 5}
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def overall(statuses):
    for s in (FAIL, ERROR, MANUAL, EXCEPTED, PASS):
        if s in statuses:
            return s
    return INFO if statuses else "NO RESOURCES"


def summarise(findings, checks):
    by_check = defaultdict(list)
    for f in findings:
        by_check[f.check_id].append(f)
    rows = []
    for c in checks:
        fs = by_check.get(c.id, [])
        st = overall({EXCEPTED if _excepted(f) else f.status for f in fs})
        if not fs:
            st = "NO RESOURCES"
        rows.append({"check": c, "status": st, "findings": fs,
                     "failed": sum(1 for f in fs if f.status == FAIL and not _excepted(f)),
                     "excepted": sum(1 for f in fs if _excepted(f)),
                     "total": len(fs)})
    rows.sort(key=lambda r: (ORDER.get(r["status"], 5), SEV_ORDER[r["check"].severity], r["check"].id))
    return rows


def _excepted(f):
    return f.status == FAIL and bool(getattr(f, "exception", None))


def benchmark_scores(rows, selected):
    cat = load_catalogue()
    out = []
    for key in sorted(selected):
        rel = [r for r in rows if any(b == key for b, _ in r["check"].benchmarks)]
        p = sum(1 for r in rel if r["status"] == PASS)
        f = sum(1 for r in rel if r["status"] == FAIL)
        e = sum(1 for r in rel if r["status"] == EXCEPTED)
        ver = cat[key].get("pack_version") or cat[key]["version"]
        out.append({"key": key, "title": cat[key]["title"], "version": ver,
                    "pass": p, "fail": f, "excepted": e, "other": len(rel) - p - f - e,
                    "score": round(100 * p / (p + f)) if p + f else None})
    return out


def _refs(c):
    cat = load_catalogue()
    out = []
    for b, ref in c.benchmarks:
        name = cat[b]["title"].replace("CIS ", "").replace(" Benchmark", "")
        num = cat[b].get("pack_version")
        out.append(f"{name} v{num} {ref}" if ref and num else f"{name} {ref}" if ref else name)
    return out


def write_all(out_dir: Path, meta: dict, findings, checks, selected, problems=None, exceptions=None):
    out_dir.mkdir(parents=True, exist_ok=True)
    rows = summarise(findings, checks)
    scores = benchmark_scores(rows, selected)
    data = {
        "meta": meta,
        "benchmarks": scores,
        "checks": [{"id": r["check"].id, "cloud": r["check"].cloud, "service": r["check"].service,
                    "title": r["check"].title, "severity": r["check"].severity, "status": r["status"],
                    "cis": _refs(r["check"]), "api_calls": r["check"].calls,
                    "remediation": r["check"].remediation} for r in rows],
        "findings": [f.as_dict() for f in findings],
    }
    data["problems"] = problems or []
    data["manual_recommendations"] = manual_items(selected)
    if exceptions is not None:
        data["exceptions"] = exceptions
    (out_dir / "findings.json").write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
    paths = None
    if meta.get("attack_paths", True):
        from .attackpaths import write as write_paths
        paths = write_paths(out_dir, json.loads(json.dumps(data, default=str)))
    (out_dir / "errors.json").write_text(json.dumps(problems or [], indent=2, default=str), encoding="utf-8")

    with (out_dir / "findings.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["check_id", "title", "severity", "status", "scope", "region", "resource", "detail", "cis",
                    "exception_id", "exception_owner", "exception_expires", "exception_reason"])
        by_id = {x.id: x for x in checks}
        for f in findings:
            c = by_id.get(f.check_id)
            ex = getattr(f, "exception", None) or {}
            w.writerow([f.check_id, c.title if c else "", c.severity if c else "", f.status, f.scope,
                        f.region, f.resource, f.detail, "; ".join(_refs(c)) if c else "",
                        ex.get("id", ""), ex.get("owner", ""), ex.get("expires", ""), ex.get("reason", "")])

    (out_dir / "report.html").write_text(render_html(meta, rows, scores, findings, problems or [], paths,
                                                     data["manual_recommendations"], exceptions), encoding="utf-8")
    return out_dir


def manual_items(selected):
    cat = load_catalogue()
    out = []
    for key in sorted(selected):
        for m in cat.get(key, {}).get("manual_items", []):
            out.append({"benchmark": key, "version": cat[key].get("pack_version"), "ref": m["ref"], "title": m["title"]})
    return out


def _paths_html(paths):
    if paths is None:
        return ""
    from .attackpaths import ATTACK_VERSION, CSS as AP_CSS, html_section
    likely = sum(1 for p in paths if p["status"] == "likely")
    return (f"<style>{AP_CSS}</style><h2>Attack paths</h2><p class='muted'>{likely} likely and {len(paths) - likely} to review. "
            f"Each path chains failed checks into the steps an attacker would take, mapped to {ATTACK_VERSION}. "
            f"Also in attack-paths.html and attack-paths.json.</p>"
            f"<details {'open' if paths else ''}><summary>Show attack paths</summary>{html_section(paths)}</details>")


def _manual_html(items):
    if not items:
        return ""
    rows = "".join(f"<tr><td>{_e(m['benchmark'])} v{_e(m['version'])}</td><td>{_e(m['ref'])}</td><td>{_e(m['title'])}</td></tr>"
                   for m in items)
    return (f"<h2>Recommendations to confirm by hand</h2><p class='muted'>{len(items)} CIS recommendations in the selected "
            f"benchmark versions cannot be read from the cloud APIs. Confirm them with the client.</p><details><summary>Show list"
            f"</summary><div class='wrap'><table class='res'><tr><th>Benchmark</th><th>Ref</th><th>Recommendation</th></tr>{rows}"
            f"</table></div></details>")


def _e(s):
    return html.escape(str(s))


CSS = """
:root{--accent:#1849a9;--bg:#f7f7f5;--card:#fff;--ink:#1d1d1f;--muted:#5f6368;--line:#e3e3e0;--fail:#c62828;--pass:#2e7d32;--warn:#b26a00;--err:#6a1b9a;--info:#455a64}
@media (prefers-color-scheme:dark){:root{--accent:#84adff;--bg:#141416;--card:#1e1e22;--ink:#ececec;--muted:#a0a0a8;--line:#33333a;--fail:#ef5350;--pass:#66bb6a;--warn:#ffb74d;--err:#ce93d8;--info:#90a4ae}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
main{max-width:1200px;margin:0 auto;padding:24px 16px}h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:28px 0 10px}
.muted{color:var(--muted)}.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:12px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px}
.big{font-size:28px;font-weight:600}.bar{height:6px;background:var(--line);border-radius:3px;overflow:hidden;margin-top:8px}.bar>i{display:block;height:100%;background:var(--pass)}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}th{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}
.st{font-weight:600;font-size:12px;padding:2px 8px;border-radius:999px;border:1px solid currentColor;white-space:nowrap}
.FAIL{color:var(--fail)}.EXCEPTED{color:var(--info)}.PASS{color:var(--pass)}.MANUAL{color:var(--warn)}.ERROR{color:var(--err)}.INFO,.NO{color:var(--info)}
details summary{cursor:pointer}.res td{font-size:13px}.filters{display:flex;flex-wrap:wrap;gap:8px;margin:8px 0 12px}
.filters label{background:var(--card);border:1px solid var(--line);border-radius:999px;padding:4px 10px;cursor:pointer}
code{font-size:12px;word-break:break-all}.wrap{overflow-x:auto}
"""

JS = """
function f(){const on=[...document.querySelectorAll('.filters input:checked')].map(x=>x.value);
document.querySelectorAll('tr.chk').forEach(r=>{const show=on.includes(r.dataset.status);r.style.display=show?'':'none';
const d=document.getElementById(r.dataset.detail);if(d)d.style.display=show?'':'none';});}
document.querySelectorAll('.filters input').forEach(i=>i.addEventListener('change',f));
"""


def _problems_html(problems):
    if not problems:
        return "<h2>Run problems</h2><p class='muted'>None. Every API call succeeded.</p>"
    rows = "".join(
        f"<tr><td><span class='st {'ERROR' if p['kind'] == 'error' else 'MANUAL'}'>{_e(p['kind'].upper())}</span></td>"
        f"<td><code>{_e(p['check_id'])}</code></td><td>{_e(p['scope'])}</td><td>{_e(p['region'])}</td>"
        f"<td><code>{_e(p['call'])}</code></td><td>{_e(p['code'])}{' (HTTP ' + _e(p['http_status']) + ')' if p.get('http_status') else ''}"
        f"{'<div class=muted>Request ID ' + _e(p['request_id']) + '</div>' if p.get('request_id') else ''}</td>"
        f"<td>{_e(p['message'])}{'<div><b>Hint.</b> ' + _e(p['hint']) + '</div>' if p['hint'] else ''}</td></tr>"
        for p in problems)
    n_err = sum(1 for p in problems if p["kind"] == "error")
    return (f"<h2>Run problems</h2><p class='muted'>{n_err} error(s) and {len(problems) - n_err} warning(s). "
            f"Errors mean a check could not complete. The full detail is in errors.json and run.log.</p>"
            f"<details><summary>Show run problems</summary><div class='wrap'><table class='res'><tr><th>Type</th><th>Check</th>"
            f"<th>Scope</th><th>Region</th><th>API call</th><th>Code</th><th>Message</th></tr>{rows}</table></div></details>")


def _exceptions_html(rules):
    if rules is None:
        return ""
    if not rules:
        return "<h2>Exceptions</h2><p class='muted'>The exceptions file has no entries.</p>"
    cls = {"active": "PASS", "expires soon": "MANUAL", "expired": "FAIL"}
    body = "".join(
        f"<tr><td><b>{_e(r['id'])}</b></td><td><span class='st {cls[r['state']]}'>{_e(r['state'].upper())}</span></td>"
        f"<td><code>{_e(r['check'])}</code><div class='muted'>scope {_e(r['scope'])}, region {_e(r['region'])}, "
        f"resource <code>{_e(r['resource'])}</code></div></td><td>{_e(r['reason'])}</td><td>{_e(r['owner'])}</td>"
        f"<td>{_e(r['expires'])}</td><td>{r['matched']}"
        f"{'<div class=muted>' + str(r['expired_matches']) + ' not applied, expired</div>' if r['expired_matches'] else ''}</td></tr>"
        for r in rules)
    matched = sum(r["matched"] for r in rules)
    expired = sum(1 for r in rules if r["state"] == "expired")
    unused = sum(1 for r in rules if not r["matched"] and not r["expired_matches"])
    return (f"<h2>Exceptions</h2><p class='muted'>{len(rules)} accepted risk(s) in the exceptions file cover {matched} failed "
            f"result(s). Those results still show as FAIL with the exception beside them, and a check whose only failures are "
            f"excepted shows as EXCEPTED. {expired} exception(s) have expired and were not applied. {unused} matched nothing.</p>"
            f"<details open><summary>Show exceptions</summary><div class='wrap'><table class='res'><tr><th>ID</th><th>State</th>"
            f"<th>Applies to</th><th>Reason</th><th>Owner</th><th>Expires</th><th>Results</th></tr>{body}</table></div></details>")


def _finding_status(f):
    ex = getattr(f, "exception", None)
    badge = f"<span class='st {f.status}'>{f.status}</span>"
    if f.status == FAIL and ex:
        badge += f"<div><span class='st EXCEPTED'>EXCEPTED {_e(ex['id'])}</span></div>"
    return badge


def _finding_detail(f):
    ex = getattr(f, "exception", None)
    if f.status != FAIL or not ex:
        return _e(f.detail)
    return (f"{_e(f.detail)}<div class='muted'>Accepted risk {_e(ex['id'])} (owner {_e(ex['owner'])}, until "
            f"{_e(ex['expires'])}): {_e(ex['reason'])}</div>")


def render_html(meta, rows, scores, findings, problems=(), paths=None, manual=(), exceptions=None):
    counts = defaultdict(int)
    for r in rows:
        counts[r["status"]] += 1
    scope_lines = "".join(
        f"<li>{_e(s['cloud'].upper())} {_e(s['label'])} <span class='muted'>{_e(s['id'])}</span>"
        f"{' regions: ' + _e(', '.join(s.get('regions', []))) if s.get('regions') else ''}</li>"
        for s in meta.get("scopes", []))
    cards = "".join(
        f"<div class='card'><div class='muted'>{_e(b['title'])}{' v' + _e(b['version']) if 'CIS' in b['title'] else ''}</div>"
        f"<div class='big'>{_e(b['score']) + '%' if b['score'] is not None else 'n/a'}</div>"
        f"<div class='muted'>{b['pass']} passed, {b['fail']} failed{', ' + str(b['excepted']) + ' excepted' if b.get('excepted') else ''}, {b['other']} other</div>"
        f"<div class='bar'><i style='width:{b['score'] or 0}%'></i></div></div>" for b in scores)
    statuses = ["FAIL", "ERROR", "MANUAL"] + (["EXCEPTED"] if exceptions is not None else []) + ["PASS", "INFO", "NO RESOURCES"]
    filt = "".join(f"<label><input type='checkbox' value='{s}' {'checked' if s in ('FAIL', 'ERROR', 'MANUAL') else ''}> {s.title()} ({counts.get(s, 0)})</label>" for s in statuses)
    body = []
    for i, r in enumerate(rows):
        c = r["check"]
        st = r["status"]
        res = "".join(
            f"<tr><td>{_finding_status(f)}</td><td><code>{_e(f.resource)}</code></td>"
            f"<td>{_e(f.region)}</td><td>{_e(f.scope)}</td><td>{_finding_detail(f)}</td></tr>"
            for f in sorted(r["findings"], key=lambda x: ORDER.get(EXCEPTED if _excepted(x) else x.status, 6)))
        body.append(
            f"<tr class='chk' data-status='{st}' data-detail='d{i}'><td><span class='st {st.split()[0]}'>{st}</span></td>"
            f"<td>{_e(c.severity.title())}</td><td><b>{_e(c.title)}</b><div class='muted'><code>{_e(c.id)}</code></div></td>"
            f"<td>{'<br>'.join(_e(x) for x in _refs(c))}</td><td>{r['failed']} / {r['total']}"
            f"{'<div class=muted>' + str(r['excepted']) + ' excepted</div>' if r.get('excepted') else ''}</td></tr>"
            f"<tr id='d{i}'><td></td><td colspan='4'><details><summary>Details, remediation and API calls</summary>"
            f"<p><b>Remediation.</b> {_e(c.remediation)}</p>"
            f"<p><b>Read only API calls.</b> {', '.join('<code>' + _e(x) + '</code>' for x in c.calls)}"
            f"{' <span class=muted>Defined in ' + _e(c.origin) + '</span>' if c.origin != 'code' else ''}</p>"
            f"<div class='wrap'><table class='res'><tr><th>Status</th><th>Resource</th><th>Region</th><th>Scope</th><th>Detail</th></tr>{res or '<tr><td colspan=5 class=muted>No resources in scope</td></tr>'}</table></div>"
            f"</details></td></tr>")
    return f"""<!doctype html><html lang="en-GB"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Cloud Security Review</title><style>{CSS}</style></head><body><main>
<h1>Cloud Security Review</h1>
<div class="muted">Generated {_e(meta['finished'])} by CloudReview {_e(meta['tool_version'])}. Read only assessment.</div>
<h2>Scope</h2><ul>{scope_lines or '<li>No scope completed</li>'}</ul>
<h2>Benchmark results</h2><div class="cards">{cards}</div>
<p class="muted">Score is checks passed divided by checks passed plus failed. Manual, excepted, error and no resource results are excluded from the score.</p>
{_paths_html(paths)}
{_exceptions_html(exceptions)}
{_problems_html(list(problems))}
{_manual_html(list(manual))}
<h2>Checks</h2><div class="filters">{filt}</div>
<div class="wrap"><table><tr><th>Status</th><th>Severity</th><th>Check</th><th>CIS mapping</th><th>Failed / total</th></tr>{''.join(body)}</table></div>
</main><script>{JS} f();</script></body></html>"""

# Copyright (c) 2026 [COPYRIGHT HOLDER]. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""Declarative checks.

A declarative check is plain JSON data, not code. It names one read only API
call, which items to look at, and a condition each item must meet. This lets
new checks arrive in a check pack (for example when CIS publishes a new
benchmark version) without shipping new Python, and without widening what
the tool is able to do:

* AWS rules may only use operations whose names start with Get, List or
  Describe and that exist in the installed botocore service models.
* Azure rules may only use GET paths on Azure Resource Manager, scoped to the
  subscription or to a resource the tool already listed.
* Entra rules may only use GET paths on Microsoft Graph v1.0.

Every rule still runs through the same read only guards as the built in
checks, so a pack cannot make the tool write anything.

Rule format (all keys required unless marked optional)

    {
      "id": "aws.ec2.snapshot_encrypted",
      "cloud": "aws" | "azure" | "entra",
      "service": "EC2",
      "title": "EBS snapshots are encrypted",
      "severity": "critical" | "high" | "medium" | "low" | "info",
      "benchmarks": [["aws-compute", "2.2.3"]],
      "source": {
        "call": "ec2:DescribeSnapshots",              (aws)
        "params": {"OwnerIds": ["self"]},              (aws, optional)
        "items": "Snapshots",                          (aws result key, may fan out
                                                        e.g. "Reservations.Instances[]")
        "regional": true,                              (aws, optional, default true)
        "iam_action": "ec2:DescribeSnapshots",         (aws, optional, when it differs)
        "path": "/subscriptions/{sub}/providers/Microsoft.Cache/redis",   (azure or entra)
        "api_version": "2024-11-01",                   (azure)
        "rbac_action": "Microsoft.Cache/redis/read",   (azure, must end in /read)
        "parent": "storage_accounts",                  (azure, optional. Run path once per
                                                        resource of this built in list,
                                                        with {id} set to its ID)
        "parent_where": <condition>,                   (azure, optional. Only parents matching
                                                        this are read)
        "single": true,                                (azure or entra, optional. The path
                                                        returns one object, not a list)
        "graph_permission": "Policy.Read.All"          (entra)
      },
      "where": <condition>,             (optional, only items matching are checked)
      "resource": "SnapshotId",         (path to the resource identifier)
      "pass_when": <condition>,
      "show": ["Encrypted"],            (optional, paths shown in the result detail)
      "remediation": "...",
      "manual": false                   (optional)
    }

A condition is {"all": [...]}, {"any": [...]}, {"not": cond}, or
{"path": "a.b.c", "op": "<op>", "value": ...}. Paths use dots, and "[]" to
fan out over a list, for example "properties.securityRules[].properties.access".
When a path fans out, the comparison passes if any value passes, unless the
op starts with "all_".
"""

from __future__ import annotations

import re

from .engine import FAIL, INFO, MANUAL, PASS, REGISTRY, SEVERITIES, Check

OPS = {"equals", "not_equals", "in", "not_in", "exists", "missing", "truthy", "falsy", "contains",
       "not_contains", "gte", "lte", "regex", "not_regex", "length_gte", "length_lte",
       "all_equals", "all_in", "all_truthy", "none_equals", "none_in", "none_regex"}

AWS_READ_PREFIXES = ("Get", "List", "Describe")
API_VERSION_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(-preview)?$")
ID_RE = re.compile(r"^(aws|azure|entra)\.[a-z0-9_]+\.[a-z0-9_]+$")


class RuleError(ValueError):
    pass


_MISSING = object()


def get_path(obj, path: str):
    """Return a list of values found at path. An empty list means not present."""
    current = [obj]
    for part in path.split("."):
        fan = part.endswith("[]")
        key = part[:-2] if fan else part
        nxt = []
        for c in current:
            if isinstance(c, dict) and key in c:
                v = c[key]
                if fan:
                    nxt.extend(v if isinstance(v, list) else [])
                else:
                    nxt.append(v)
        current = nxt
    return current


def _cmp(op, v, value):
    if op == "equals":
        return v == value
    if op == "not_equals":
        return v != value
    if op == "in":
        return v in value
    if op == "not_in":
        return v not in value
    if op == "truthy":
        return bool(v)
    if op == "falsy":
        return not v
    if op == "contains":
        return value in v if isinstance(v, (list, str, dict)) else False
    if op == "not_contains":
        return value not in v if isinstance(v, (list, str, dict)) else True
    if op == "gte":
        return isinstance(v, (int, float)) and v >= value
    if op == "lte":
        return isinstance(v, (int, float)) and v <= value
    if op == "regex":
        return isinstance(v, str) and re.search(value, v) is not None
    if op == "not_regex":
        return not (isinstance(v, str) and re.search(value, v) is not None)
    if op == "length_gte":
        return hasattr(v, "__len__") and len(v) >= value
    if op == "length_lte":
        return hasattr(v, "__len__") and len(v) <= value
    raise RuleError(f"unknown op {op}")


def evaluate(cond, item) -> bool:
    if "all" in cond:
        return all(evaluate(c, item) for c in cond["all"])
    if "any" in cond:
        return any(evaluate(c, item) for c in cond["any"])
    if "not" in cond:
        return not evaluate(cond["not"], item)
    op, path, value = cond["op"], cond["path"], cond.get("value")
    vals = get_path(item, path)
    if op == "exists":
        return bool(vals) and vals[0] is not None
    if op == "missing":
        return not vals or vals[0] is None
    if op.startswith("all_"):
        base = op[4:]
        return all(_cmp(base, v, value) for v in vals)
    if op.startswith("none_"):
        base = op[5:]
        return not any(_cmp(base, v, value) for v in vals)
    if not vals:
        return op in ("not_equals", "not_in", "falsy", "not_contains", "not_regex")
    return any(_cmp(op, v, value) for v in vals)


def _validate_cond(cond, where):
    if not isinstance(cond, dict):
        raise RuleError(f"{where}: condition must be an object")
    if "all" in cond or "any" in cond:
        for c in cond.get("all", cond.get("any")):
            _validate_cond(c, where)
        return
    if "not" in cond:
        _validate_cond(cond["not"], where)
        return
    if cond.get("op") not in OPS:
        raise RuleError(f"{where}: unknown op {cond.get('op')}")
    if not isinstance(cond.get("path"), str):
        raise RuleError(f"{where}: condition needs a path")


def validate_rule(rule: dict, known_benchmarks: set[str]) -> None:
    """Refuse anything that is not a plain read. Raises RuleError."""
    rid = rule.get("id", "?")
    for k in ("id", "cloud", "service", "title", "severity", "benchmarks", "source", "resource", "pass_when", "remediation"):
        if k not in rule:
            raise RuleError(f"{rid}: missing {k}")
    if not ID_RE.match(rid):
        raise RuleError(f"{rid}: id must look like cloud.service.name")
    if rule["severity"] not in SEVERITIES:
        raise RuleError(f"{rid}: bad severity")
    for b in rule["benchmarks"]:
        if b[0] not in known_benchmarks:
            raise RuleError(f"{rid}: unknown benchmark {b[0]}")
    src = rule["source"]
    cloud = rule["cloud"]
    if cloud == "aws":
        call = src.get("call", "")
        if ":" not in call:
            raise RuleError(f"{rid}: AWS source.call must be service:Operation")
        service, op = call.split(":", 1)
        if not op.startswith(AWS_READ_PREFIXES):
            raise RuleError(f"{rid}: AWS operation {op} is not a read operation (Get, List or Describe)")
        from botocore.session import get_session
        try:
            model = get_session().get_service_model(service)
        except Exception as exc:
            raise RuleError(f"{rid}: unknown AWS service {service}") from exc
        if op not in model.operation_names:
            raise RuleError(f"{rid}: {op} does not exist in the {service} API")
        if not isinstance(src.get("items"), str):
            raise RuleError(f"{rid}: source.items must name the result key")
        if "iam_action" in src and not src["iam_action"].split(":")[-1].startswith(AWS_READ_PREFIXES):
            raise RuleError(f"{rid}: iam_action must be a read action")
    elif cloud == "azure":
        path = src.get("path", "")
        if not (path.startswith("/subscriptions/{sub}/") or path.startswith("{id}/")):
            raise RuleError(f"{rid}: Azure path must start with /subscriptions/{{sub}}/")
        if any(x in path.lower() for x in ("listkeys", "/list", "regenerate", "secrets/", "/action")):
            raise RuleError(f"{rid}: Azure path looks like an action or secret read")
        if not API_VERSION_RE.match(src.get("api_version", "")):
            raise RuleError(f"{rid}: Azure api_version is required")
        if not str(src.get("rbac_action", "")).lower().endswith("/read"):
            raise RuleError(f"{rid}: Azure rbac_action is required and must be a /read action")
        if path.startswith("{id}/"):
            from .azure.client import ENDPOINTS
            if src.get("parent") not in ENDPOINTS or src["parent"].startswith("rule:"):
                raise RuleError(f"{rid}: a path starting {{id}}/ needs parent set to a built in list")
        if "?" in path or "#" in path:
            raise RuleError(f"{rid}: put no query string in the Azure path")
    elif cloud == "entra":
        path = src.get("path", "")
        if not path.startswith("/v1.0/"):
            raise RuleError(f"{rid}: Entra path must be a Microsoft Graph v1.0 path")
        low = path.lower()
        if any(x in low for x in ("/$ref", "secret", "/microsoft.graph.", "/content", "/messages", "/drive",
                                  "/mailfolders", "/events", "/chats", "/onenote")):
            raise RuleError(f"{rid}: Entra path looks like a data or action endpoint")
        if not isinstance(src.get("graph_permission"), str) or not src["graph_permission"].endswith(".Read.All"):
            raise RuleError(f"{rid}: Entra graph_permission is required and must be a .Read.All permission")
    else:
        raise RuleError(f"{rid}: unknown cloud {cloud}")
    _validate_cond(rule["pass_when"], rid)
    if "parent_where" in src:
        _validate_cond(src["parent_where"], rid)
    if "where" in rule:
        _validate_cond(rule["where"], rid)


def _first(item, path, default=""):
    vals = get_path(item, path)
    return vals[0] if vals else default


def _detail(rule, item):
    shown = []
    for p in rule.get("show", []):
        vals = get_path(item, p)
        v = vals if len(vals) != 1 else vals[0]
        shown.append(f"{p.split('.')[-1].replace('[]', '')} {v if vals else 'not set'}")
    return ", ".join(shown)


def register_rule(rule: dict, origin: str) -> Check:
    """Turn a validated rule into a normal check in the registry."""
    cloud, src = rule["cloud"], rule["source"]
    if cloud == "aws":
        calls = [src["call"]]
    else:
        from .azure.client import ARM, ENDPOINTS, GRAPH
        key = f"rule:{rule['id']}"
        base = ARM if cloud == "azure" else GRAPH
        ENDPOINTS[key] = (base, src["path"], src.get("api_version"), f"{rule['service']}: {rule['title']}")
        from .permissions import AZURE_ACTIONS, GRAPH_PERMISSIONS
        if cloud == "azure":
            AZURE_ACTIONS[key] = src["rbac_action"]
        else:
            GRAPH_PERMISSIONS[key] = src["graph_permission"]
        calls = [src["parent"], key] if src.get("parent") else [key]

    def run(ctx, rule=rule):
        items, out = [], []
        if cloud == "aws":
            service, op = src["call"].split(":", 1)
            regions = ctx.regions if src.get("regional", True) else [None]
            head, _, rest = src["items"].partition(".")
            fan = head.endswith("[]")
            head = head[:-2] if fan else head
            for region in regions:
                for top in ctx.paginate(service, op, region, head, **src.get("params", {})):
                    for it in (get_path(top, rest) if rest else [top]):
                        items.append((region or "global", it))
        elif src.get("parent"):
            for parent in ctx.list(src["parent"]):
                if "parent_where" in src and not evaluate(src["parent_where"], parent):
                    continue
                child = ctx.get(calls[-1], id=parent["id"])
                if child.get("__not_found__"):
                    continue
                child = dict(child, parent=parent)
                items.append((parent.get("location", "global"), child))
        elif src.get("single"):
            it = ctx.get(calls[-1])
            if not it.get("__not_found__"):
                items.append(("tenant" if cloud == "entra" else "global", it))
        else:
            for it in ctx.list(calls[-1], scoped=(cloud == "azure")):
                items.append((it.get("location", "global") if isinstance(it, dict) else "global", it))
        for region, it in items:
            if "where" in rule and not evaluate(rule["where"], it):
                continue
            ok = evaluate(rule["pass_when"], it)
            status = (MANUAL if not ok else PASS) if rule.get("manual") else (PASS if ok else FAIL)
            out.append((status, region, str(_first(it, rule["resource"], "?")), _detail(rule, it) or ("Meets the rule" if ok else "Does not meet the rule")))
        if not out and rule.get("report_empty"):
            return [(INFO, "global", "-", "No resources of this type in scope")]
        return out

    check = Check(id=rule["id"], cloud=cloud, service=rule["service"], title=rule["title"],
                  severity=rule["severity"], benchmarks=[tuple(b) for b in rule["benchmarks"]], calls=calls,
                  rationale=rule.get("rationale", ""), remediation=rule["remediation"], func=run,
                  manual=bool(rule.get("manual")), origin=origin)
    if cloud == "aws" and src.get("iam_action"):
        from .permissions import IAM_ACTION_OVERRIDES
        IAM_ACTION_OVERRIDES[src["call"]] = src["iam_action"]
    if rule["id"] in REGISTRY:
        raise RuleError(f"{rule['id']}: duplicate check id (also defined in {getattr(REGISTRY[rule['id']], 'origin', 'code')})")
    REGISTRY[rule["id"]] = check
    return check

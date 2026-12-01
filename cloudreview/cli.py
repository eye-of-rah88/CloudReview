"""Command line interface.

  python -m cloudreview run        Run an assessment
  python -m cloudreview init       Create scope.toml from the example
  python -m cloudreview benchmarks List benchmarks, check for CIS updates, choose which to include
  python -m cloudreview checks     List every check
  python -m cloudreview permissions aws|azure   Print the least privilege policy or role
  python -m cloudreview docs       Regenerate docs/CHECKS.md
"""

from __future__ import annotations

import argparse
import json
import logging
import platform
import re
import shutil
import sys
import time
import tomllib
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .benchmarks import check_updates, choose_interactive, print_catalogue, resolve_selection
from .engine import ERRORS, REGISTRY

ROOT = Path(__file__).resolve().parent.parent
log = logging.getLogger("cloudreview")


class RedactFilter(logging.Filter):
    """Belt and braces. The tool never logs credentials, but this scrubs anything that
    looks like a bearer token, AWS secret or session token if a library ever does."""
    PATTERNS = [
        (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9\-_.~+/=]+"), r"\1[REDACTED]"),
        (re.compile(r"(?i)(aws_secret_access_key|secretaccesskey|aws_session_token|sessiontoken|x-amz-security-token|client_secret|password)(\s*[=:]\s*['\"]?)[^\s,'\"]+"), r"\1\2[REDACTED]"),
        (re.compile(r"\b(ASIA|AKIA)[A-Z0-9]{16}\b"), r"\1[REDACTED]"),
        (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+"), "[REDACTED JWT]"),
    ]

    def filter(self, record):
        msg = record.getMessage()
        for pat, rep in self.PATTERNS:
            msg = pat.sub(rep, msg)
        record.msg, record.args = msg, None
        if record.exc_info:
            text = logging.Formatter().formatException(record.exc_info)
            for pat, rep in self.PATTERNS:
                text = pat.sub(rep, text)
            record.msg = f"{msg}\n{text}"
            record.exc_info, record.exc_text = None, None
        return True


def setup_logging(verbose: bool):
    log.setLevel(logging.DEBUG)
    log.propagate = False
    console = logging.StreamHandler(sys.stdout)
    console.setLevel(logging.DEBUG if verbose else logging.INFO)
    console.setFormatter(logging.Formatter("%(message)s"))
    console.addFilter(RedactFilter())
    log.addHandler(console)
    # Third party libraries stay at WARNING so request headers are never written out.
    for noisy in ("botocore", "boto3", "urllib3", "azure", "s3transfer"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def _safe_config(cfg: dict) -> dict:
    out = json.loads(json.dumps(cfg, default=str))
    if out.get("aws", {}).get("external_id"):
        out["aws"]["external_id"] = "[set]"
    return out


def _csv(v):
    return [x.strip() for x in v.split(",") if x.strip()] if v else None


def load_config(path: Path | None) -> dict:
    if path and path.exists():
        with path.open("rb") as fh:
            return tomllib.load(fh)
    if path:
        raise SystemExit(f"Config file {path} not found. Run 'python -m cloudreview init' to create one.")
    return {}


def apply_overrides(cfg: dict, a) -> dict:
    g = cfg.setdefault("general", {})
    aws = cfg.setdefault("aws", {})
    az = cfg.setdefault("azure", {})
    b = cfg.setdefault("benchmarks", {})
    if a.cloud:
        g["clouds"] = _csv(a.cloud)
    if a.benchmarks:
        b["include"] = _csv(a.benchmarks)
    if a.output:
        g["output_dir"] = a.output
    if a.aws_profile:
        aws["profiles"] = _csv(a.aws_profile)
    if a.aws_accounts:
        aws["account_ids"] = _csv(a.aws_accounts)
    if a.aws_role:
        aws["assume_role_name"] = a.aws_role
    if a.regions:
        aws["regions"] = _csv(a.regions)
    if a.exclude_regions:
        aws["exclude_regions"] = _csv(a.exclude_regions)
    if a.subscriptions:
        az["subscriptions"] = _csv(a.subscriptions)
    if a.exclude_subscriptions:
        az["exclude_subscriptions"] = _csv(a.exclude_subscriptions)
    if a.resource_groups:
        az["resource_groups"] = _csv(a.resource_groups)
    if a.tenant:
        az["tenant_id"] = a.tenant
    if a.azure_auth:
        az["auth"] = a.azure_auth
    if a.no_entra:
        az["include_entra_checks"] = False
    g.setdefault("clouds", ["aws", "azure"])
    return cfg


def cmd_run(a):
    cfg = apply_overrides(load_config(Path(a.config) if a.config else (Path("scope.toml") if Path("scope.toml").exists() else None)), a)
    clouds = cfg["general"]["clouds"]
    selected = resolve_selection(cfg["benchmarks"].get("include"), clouds)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    out_dir = Path(cfg["general"].get("output_dir", "output")) / f"cloudreview-{stamp}"
    out_dir.mkdir(parents=True, exist_ok=True)
    fh = logging.FileHandler(out_dir / "run.log", encoding="utf-8")
    fh.setLevel(logging.DEBUG)  # the run log always has full detail, whatever the console shows
    fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(message)s"))
    fh.addFilter(RedactFilter())
    log.addHandler(fh)
    ERRORS.reset()

    log.info("CloudReview %s, read only assessment", __version__)
    log.debug("Python %s on %s", platform.python_version(), platform.platform())
    log.debug("Libraries %s", _lib_versions())
    log.debug("Scope %s", json.dumps(_safe_config(cfg)))
    log.info("Clouds: %s. Benchmarks: %s", ", ".join(clouds), ", ".join(sorted(selected)))
    log.info("Full log: %s", out_dir / "run.log")
    started = time.time()
    findings, scopes, checks = [], [], []
    if "aws" in clouds:
        from .aws import run_aws
        f, s, c = run_aws(cfg.get("aws", {}), selected)
        findings += f
        scopes += s
        checks += c
    if "azure" in clouds:
        from .azure import run_azure
        f, s, c = run_azure(cfg.get("azure", {}), selected)
        findings += f
        scopes += s
        checks += c
    from .report import write_all
    meta = {"tool_version": __version__, "started": datetime.fromtimestamp(started, timezone.utc).isoformat(),
            "finished": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "scopes": scopes, "clouds": clouds, "benchmarks_selected": sorted(selected),
            "config": _safe_config(cfg)}
    write_all(out_dir, meta, findings, checks, selected, ERRORS.items)
    fails = sum(1 for x in findings if x.status == "FAIL")
    _print_problem_summary(out_dir)
    log.info("\nDone in %ss. %s results, %s failed checks, %s errors, %s warnings.", int(time.time() - started),
             len(findings), fails, sum(1 for e in ERRORS.items if e["kind"] == "error"),
             sum(1 for e in ERRORS.items if e["kind"] == "warning"))
    log.info("Open %s in a browser. Send the whole folder %s back to the assessor.", out_dir / "report.html", out_dir)
    log.removeHandler(fh)
    fh.close()
    return 0


def _lib_versions():
    from importlib.metadata import PackageNotFoundError, version
    out = []
    for pkg in ("boto3", "botocore", "azure-identity"):
        try:
            out.append(f"{pkg} {version(pkg)}")
        except PackageNotFoundError:
            out.append(f"{pkg} not installed")
    return ", ".join(out)


def _print_problem_summary(out_dir):
    """Group problems so the cause is obvious, for example one missing permission across many regions."""
    if not ERRORS.items:
        return
    groups = {}
    for e in ERRORS.items:
        k = (e["kind"], e["call"] or "-", e["code"] or "-")
        g = groups.setdefault(k, {"n": 0, "checks": set(), "hint": e["hint"], "scopes": set()})
        g["n"] += 1
        g["checks"].add(e["check_id"])
        g["scopes"].add(e["scope"])
    log.info("\nProblems during the run (details in errors.json and run.log)")
    for (kind, call, code), g in sorted(groups.items(), key=lambda x: (x[0][0] != "error", -x[1]["n"])):
        log.info("  %-7s %-45s %-28s x%-4s %s check(s), %s scope(s)", kind.upper(), call, code, g["n"],
                 len(g["checks"]), len(g["scopes"]))
        if g["hint"]:
            log.info("          Hint: %s", g["hint"])


def cmd_init(a):
    dst = Path(a.path)
    if dst.exists() and not a.force:
        raise SystemExit(f"{dst} already exists. Use --force to overwrite.")
    shutil.copy(ROOT / "scope.example.toml", dst)
    print(f"Created {dst}. Edit it, then run: python -m cloudreview run --config {dst}")


def cmd_benchmarks(a):
    from . import aws, azure  # noqa: F401  (registers checks so counts are right)
    if a.check_updates:
        rows = check_updates()
        print(f"{'KEY':<20} {'TOOL':<8} {'CIS SITE':<9} STATUS")
        for r in rows:
            print(f"{r['key']:<20} {r['catalogue']:<8} {r['published']:<9} {r['status']}  {r['title']}")
        if any("NEWER" in r["status"] for r in rows):
            print("\nA newer CIS version is published. Download it from the CIS site, review the changes and update"
                  " cloudreview/benchmarks.json and the affected checks. The tool keeps working with the current mapping.")
        return 0
    if a.choose:
        choose_interactive(Path(a.config))
        return 0
    cfg = load_config(Path(a.config)) if Path(a.config).exists() else {}
    inc = cfg.get("benchmarks", {}).get("include")
    print_catalogue(resolve_selection(inc, ["aws", "azure"]) if inc else None)
    return 0


def cmd_checks(a):
    from . import aws, azure  # noqa: F401
    for c in sorted(REGISTRY.values(), key=lambda c: c.id):
        if a.cloud and c.cloud != a.cloud:
            continue
        print(f"{c.id:<55} {c.severity:<9} {c.title}")
    print(f"\n{sum(1 for c in REGISTRY.values() if not a.cloud or c.cloud == a.cloud)} checks")


def cmd_permissions(a):
    from . import aws, azure  # noqa: F401
    from .permissions import aws_policy, azure_custom_role, dump
    print(dump(aws_policy() if a.cloud == "aws" else azure_custom_role()))


def cmd_docs(a):
    from .docgen import generate
    out = ROOT / "docs" / "CHECKS.md"
    out.write_text(generate(), encoding="utf-8")
    from .permissions import aws_policy, azure_custom_role, dump
    (ROOT / "policies" / "aws-cloudreview-readonly-policy.json").write_text(dump(aws_policy()) + "\n", encoding="utf-8")
    (ROOT / "policies" / "azure-cloudreview-readonly-role.json").write_text(dump(azure_custom_role()) + "\n", encoding="utf-8")
    print(f"Wrote {out} and the policy files in {ROOT / 'policies'}")


def main(argv=None):
    p = argparse.ArgumentParser(prog="python -m cloudreview", description="Read only AWS and Azure security review mapped to CIS benchmarks.")
    p.add_argument("-v", "--verbose", action="store_true", help="show debug output")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="run an assessment")
    r.add_argument("--config", help="scope file (default scope.toml if present)")
    r.add_argument("--cloud", help="aws, azure or aws,azure")
    r.add_argument("--benchmarks", help="comma separated benchmark keys, or all")
    r.add_argument("--output", help="output folder")
    r.add_argument("--aws-profile", help="comma separated AWS profiles, one per account")
    r.add_argument("--aws-accounts", help="comma separated AWS account IDs to allow or to assume into")
    r.add_argument("--aws-role", help="role name to assume in each account")
    r.add_argument("--regions", help="comma separated AWS regions to assess (region restrictor)")
    r.add_argument("--exclude-regions", help="comma separated AWS regions to skip")
    r.add_argument("--subscriptions", help="comma separated Azure subscription IDs or names")
    r.add_argument("--exclude-subscriptions", help="comma separated Azure subscriptions to skip")
    r.add_argument("--resource-groups", help="comma separated Azure resource groups to limit to")
    r.add_argument("--tenant", help="Azure tenant ID")
    r.add_argument("--azure-auth", choices=["cli", "device", "browser", "environment", "default"])
    r.add_argument("--no-entra", action="store_true", help="skip tenant wide Entra ID checks")
    r.add_argument("--debug", action="store_true", help="show every API call on screen (run.log always has them)")
    r.set_defaults(func=cmd_run)

    i = sub.add_parser("init", help="create a scope file from the example")
    i.add_argument("path", nargs="?", default="scope.toml")
    i.add_argument("--force", action="store_true")
    i.set_defaults(func=cmd_init)

    b = sub.add_parser("benchmarks", help="list benchmarks, check for CIS updates, choose which to include")
    b.add_argument("--check-updates", action="store_true", help="compare with the versions on the CIS website")
    b.add_argument("--choose", action="store_true", help="pick benchmarks from a menu and save to the scope file")
    b.add_argument("--config", default="scope.toml")
    b.set_defaults(func=cmd_benchmarks)

    c = sub.add_parser("checks", help="list every check")
    c.add_argument("--cloud", choices=["aws", "azure"])
    c.set_defaults(func=cmd_checks)

    pm = sub.add_parser("permissions", help="print the least privilege AWS policy or Azure custom role")
    pm.add_argument("cloud", choices=["aws", "azure"])
    pm.set_defaults(func=cmd_permissions)

    d = sub.add_parser("docs", help="regenerate docs/CHECKS.md and the policy files")
    d.set_defaults(func=cmd_docs)

    a = p.parse_args(argv)
    setup_logging(a.verbose or getattr(a, "debug", False))
    return a.func(a) or 0

# Copyright (c) 2026 eye-of-rah88. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""Command line interface.

  python -m cloudreview run           Run an assessment (starts with the pre-flight permissions check)
  python -m cloudreview preflight     Check every permission the assessment needs, without collecting anything
  python -m cloudreview init          Create scope.toml from the example
  python -m cloudreview benchmarks    List benchmarks and check packs, check for updates, download,
                                      approve and choose benchmarks
  python -m cloudreview checks        List every check
  python -m cloudreview attack-paths  Rebuild attack paths from a saved run folder
  python -m cloudreview diff OLD NEW  Compare two run folders: new, fixed, unchanged and excepted findings
  python -m cloudreview exceptions FILE  Check an exceptions file and list each accepted risk
  python -m cloudreview permissions aws|azure|entra   Print the least privilege policy, role or Graph permissions
  python -m cloudreview docs          Regenerate docs/CHECKS.md and the policy files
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
from .benchmarks import activate, active_packs, check_updates, choose_interactive, print_catalogue, resolve_selection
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
    en = cfg.setdefault("entra", {})
    if getattr(a, "entra", False):
        en["enabled"] = True
    if getattr(a, "no_entra", False):
        en["enabled"] = False
    if getattr(a, "keyvault_items", False):
        az["keyvault_items"] = True
    if getattr(a, "scan_secrets", False):
        aws["scan_for_secrets"] = True
    if getattr(a, "no_attack_paths", False):
        g["attack_paths"] = False
    if getattr(a, "exceptions", None):
        g["exceptions"] = a.exceptions
    if az.get("include_entra_checks") is False and "enabled" not in en:
        en["enabled"] = False
    g.setdefault("clouds", ["aws", "azure"])
    return cfg


def _scope(a):
    """Scope file plus command line overrides, and the benchmarks they select."""
    cfg = apply_overrides(load_config(Path(a.config) if a.config else (Path("scope.toml") if Path("scope.toml").exists() else None)), a)
    clouds = cfg["general"]["clouds"]
    entra_on = bool(cfg.get("entra", {}).get("enabled"))
    activate(cfg["benchmarks"].get("versions"))
    selected = resolve_selection(cfg["benchmarks"].get("include"), clouds + (["entra"] if entra_on else []))
    if entra_on:
        selected.add("entra-review")
    return cfg, clouds, entra_on, selected


def _azure_http(cfg, clouds, entra_on):
    if "azure" not in clouds and not entra_on:
        return None
    from .azure import make_credential
    from .azure.client import HttpGetClient
    az = cfg.get("azure", {})
    try:
        return HttpGetClient(make_credential(az.get("auth", "cli"), az.get("tenant_id") or None),
                             allow_keyvault=bool(az.get("keyvault_items")))
    except Exception as exc:  # reported by each runner with a hint
        log.debug("Could not build Azure credential", exc_info=exc)
        return None


def cmd_preflight(a):
    from .preflight import blocking, report_lines, run_preflight, to_json
    cfg, clouds, entra_on, selected = _scope(a)
    log.info("CloudReview %s, pre-flight permissions check. Nothing is collected.", __version__)
    probes = run_preflight(cfg, selected, _azure_http(cfg, clouds, entra_on))
    for line in report_lines(probes, verbose=a.verbose):
        log.info(line)
    if a.json:
        Path(a.json).write_text(to_json(probes) + "\n", encoding="utf-8")
        log.info("Wrote %s", a.json)
    return 1 if blocking(probes) else 0


def cmd_run(a):
    cfg, clouds, entra_on, selected = _scope(a)
    rules, ex_path = _load_exceptions(cfg["general"].get("exceptions"))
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
    packs = {k: v["version"] for k, v in active_packs().items()}
    log.info("Clouds: %s%s. Benchmarks: %s", ", ".join(clouds), " and Entra ID" if entra_on else "", ", ".join(sorted(selected)))
    log.info("Check packs: %s", ", ".join(f"{k} {v}" for k, v in sorted(packs.items())) or "none")
    log.info("Full log: %s", out_dir / "run.log")
    http = _azure_http(cfg, clouds, entra_on)
    if not a.skip_preflight:
        from .preflight import blocking, report_lines, run_preflight, to_json
        probes = run_preflight(cfg, selected, http)
        (out_dir / "preflight.json").write_text(to_json(probes) + "\n", encoding="utf-8")
        log.info("")
        for line in report_lines(probes, verbose=a.verbose):
            log.info(line)
        if blocking(probes) and a.strict_preflight:
            log.error("\nStopped before collection because of --strict-preflight. Fix the permissions above and run again.")
            log.removeHandler(fh)
            fh.close()
            return 2
        if blocking(probes):
            log.info("Continuing. Checks that need a missing permission will report ERROR. "
                     "Use --strict-preflight to stop here instead.")
        log.info("")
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
        f, s, c = run_azure(cfg.get("azure", {}), selected, http)
        findings += f
        scopes += s
        checks += c
    if entra_on:
        from .entra import run_entra
        f, s, c = run_entra(cfg.get("entra", {}), selected, http, cfg.get("azure", {}))
        findings += f
        scopes += s
        checks += c
    from .report import write_all
    meta = {"tool_version": __version__, "started": datetime.fromtimestamp(started, timezone.utc).isoformat(),
            "finished": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "scopes": scopes, "clouds": clouds + (["entra"] if entra_on else []), "benchmarks_selected": sorted(selected),
            "check_packs": {k: {"version": v["version"], "sha256": v["_sha256"], "trust": v["_trust"]}
                            for k, v in active_packs().items()},
            "attack_paths": cfg["general"].get("attack_paths", True), "config": _safe_config(cfg)}
    ex_rows = None
    if ex_path:
        from . import exceptions as exc_mod
        exc_mod.apply(findings, rules)
        ex_rows = exc_mod.summary(rules)
        meta["exceptions"] = exc_mod.file_info(ex_path)
        shutil.copy(ex_path, out_dir / "exceptions.toml")  # the run folder records exactly what was accepted
        log.info("Exceptions: %s failed result(s) excepted by %s rule(s) from %s.",
                 sum(r["matched"] for r in ex_rows), len(rules), ex_path)
        for r in ex_rows:
            if r["state"] == "expired":
                log.warning("Exception %s expired on %s and was not applied (%s result(s) would have matched).",
                            r["id"], r["expires"], r["expired_matches"])
    write_all(out_dir, meta, findings, checks, selected, ERRORS.items, ex_rows)
    fails = sum(1 for x in findings if x.status == "FAIL")
    _print_problem_summary(out_dir)
    log.info("\nDone in %ss. %s results, %s failed checks, %s errors, %s warnings.", int(time.time() - started),
             len(findings), fails, sum(1 for e in ERRORS.items if e["kind"] == "error"),
             sum(1 for e in ERRORS.items if e["kind"] == "warning"))
    if meta["attack_paths"]:
        ap = json.loads((out_dir / "attack-paths.json").read_text(encoding="utf-8"))["paths"]
        log.info("Attack paths: %s likely, %s to review. See attack-paths.html.", sum(1 for x in ap if x["status"] == "likely"),
                 sum(1 for x in ap if x["status"] != "likely"))
    log.info("Open %s in a browser. Send the whole folder %s back to the assessor.", out_dir / "report.html", out_dir)
    log.removeHandler(fh)
    fh.close()
    return 0


def _load_exceptions(path):
    """Read the exceptions file before collection, so a mistake in it stops the run straight away."""
    if not path:
        return [], None
    from .exceptions import ExceptionsError, load
    try:
        return load(Path(path)), Path(path)
    except ExceptionsError as exc:
        raise SystemExit(str(exc)) from None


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
    from . import packs as pk
    from .benchmarks import load_catalogue
    cfg = load_config(Path(a.config)) if Path(a.config).exists() else {}
    if a.install_pack:
        dst = pk.install_file(Path(a.install_pack))
        print(f"Saved to {dst}. It will not run until you approve it:")
        pack = pk.read_pack(dst)
        print("\n".join(pk.describe(pack)))
        print(f"\n  python -m cloudreview benchmarks --approve {pack['benchmark']} {pack['version']}")
        return 0
    if a.download:
        bm, ver = a.download
        dst = pk.download(bm, ver, a.source or cfg.get("packs", {}).get("source"))
        print(f"Downloaded and hash checked. Saved to {dst}. It will not run until you approve it:")
        print("\n".join(pk.describe(pk.read_pack(dst))))
        print(f"\n  python -m cloudreview benchmarks --approve {bm} {ver}")
        return 0
    activate(cfg.get("benchmarks", {}).get("versions"))
    if a.approve:
        bm, ver = a.approve
        src = pk.pack_path(bm, ver, pk.PENDING_DIR)
        pack = pk.read_pack(src if src.exists() else pk.pack_path(bm, ver))
        print("\n".join(pk.describe(pack)))
        if not a.yes and input("\nApprove this pack so its checks can run? Type yes: ").strip().lower() != "yes":
            print("Not approved.")
            return 1
        dst = pk.approve(bm, ver, load_catalogue())
        print(f"Approved. {dst} is now trusted (hash recorded in {pk.APPROVED_FILE.name}).")
        return 0
    if a.packs:
        trusted = pk.trusted_hashes()
        active = active_packs()
        print(f"{'BENCHMARK':<20} {'VERSION':<9} {'STATUS':<10} TRUST")
        for bm, versions in pk.available().items():
            for ver, path in versions:
                h = pk.sha256(path)
                st = "active" if active.get(bm, {}).get("_path") == str(path) else ("available" if h in trusted else "untrusted")
                print(f"{bm:<20} {ver:<9} {st:<10} {trusted.get(h, 'not trusted, approve it to use it')}")
        for f in sorted(pk.PENDING_DIR.glob("*/*.json")) if pk.PENDING_DIR.exists() else []:
            print(f"{f.parent.name:<20} {f.stem:<9} {'pending':<10} waiting for --approve")
        return 0
    if a.publish_packs:
        idx = pk.build_index()
        hashes = {f"{p['benchmark']}/{p['version']}": p["sha256"] for p in idx["packs"]}
        pk.TRUSTED_FILE.write_text(json.dumps({"_note": "Hashes of the check packs shipped with this release. Written by "
                                               "'benchmarks --publish-packs'. Part of the reviewed code.",
                                               "sha256": hashes}, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote {pk.PACK_DIR / 'index.json'} and {pk.TRUSTED_FILE} for {len(hashes)} pack(s).")
        return 0
    if a.check_updates:
        rows = check_updates()
        print(f"{'KEY':<20} {'IN USE':<8} {'CIS SITE':<9} STATUS")
        for r in rows:
            print(f"{r['key']:<20} {r['catalogue']:<8} {r['published']:<9} {r['status']}  {r['title']}")
        try:
            newer = pk.newer_in_index(pk.read_index(a.source or cfg.get("packs", {}).get("source")),
                                      {k: v for k, v in active_packs().items()})
            if newer:
                print("\nNewer check packs are published:")
                for n in newer:
                    print(f"  {n['benchmark']} {n['version']}  {n.get('title', '')}")
                    print(f"    python -m cloudreview benchmarks --download {n['benchmark']} {n['version']}")
            else:
                print("\nThe installed check packs are the newest published.")
        except pk.PackError as exc:
            print(f"\nCould not check for newer check packs. {exc}")
        if any("NEWER" in r["status"] for r in rows):
            print("\nCIS has published a newer version than the pack in use. When a pack for it is published, download and "
                  "approve it. Until then the tool keeps running with the current pack.")
        return 0
    if a.choose:
        choose_interactive(Path(a.config))
        return 0
    inc = cfg.get("benchmarks", {}).get("include")
    print_catalogue(resolve_selection(inc, ["aws", "azure", "entra"]) if inc else None)
    return 0


def cmd_checks(a):
    activate()
    for c in sorted(REGISTRY.values(), key=lambda c: c.id):
        if a.cloud and c.cloud != a.cloud:
            continue
        flag = f" [opt in: {c.opt_in}]" if c.opt_in else (" [pack]" if c.origin != "code" else "")
        print(f"{c.id:<55} {c.severity:<9} {c.title}{flag}")
    print(f"\n{sum(1 for c in REGISTRY.values() if not a.cloud or c.cloud == a.cloud)} checks")


def cmd_permissions(a):
    activate()
    from .permissions import aws_policy, azure_custom_role, dump, graph_permissions
    if a.cloud == "entra":
        print("Microsoft Graph application permissions for a service principal (a user needs Global Reader):")
        print("\n".join("  " + p for p in graph_permissions()))
        return
    print(dump(aws_policy() if a.cloud == "aws" else azure_custom_role()))


def cmd_attack_paths(a):
    from .attackpaths import run_on_folder
    folder = Path(a.folder)
    paths = run_on_folder(folder)
    print(f"{len(paths)} attack path(s). Wrote {folder / 'attack-paths.html'} and {folder / 'attack-paths.json'}.")
    for p in paths:
        print(f"  {p['id']:<7} {p['status']:<7} {p['impact']:<9} {p['title']}  [{p['scope']}]")


def cmd_diff(a):
    from .compare import CompareError, compare_folders
    try:
        rules = None
        if a.exceptions:
            from .exceptions import ExceptionsError, load
            try:
                rules = load(Path(a.exceptions))
            except ExceptionsError as exc:
                raise SystemExit(str(exc)) from None
        result, out = compare_folders(Path(a.old), Path(a.new), rules, Path(a.output) if a.output else None)
    except CompareError as exc:
        raise SystemExit(str(exc)) from None
    c = result["counts"]
    print(f"Compared {a.old} (before) with {a.new} (after).")
    print(f"  New        {c['new']}\n  Fixed      {c['fixed']}\n  Unchanged  {c['unchanged']}\n"
          f"  Excepted   {c['excepted']}\n  Not retested {c['not_retested']}")
    for w in result["warnings"]:
        print(f"Note: {w}")
    print(f"Wrote {out / 'comparison.html'}, comparison.csv and comparison.json.")
    return 1 if a.fail_on_new and c["new"] else 0


def cmd_exceptions(a):
    from .exceptions import ExceptionsError, load, summary
    try:
        rules = load(Path(a.file))
    except ExceptionsError as exc:
        print(exc)
        return 1
    rows = summary(rules)
    print(f"{a.file}: {len(rows)} exception(s), no mistakes found.\n")
    print(f"{'ID':<10} {'STATE':<13} {'EXPIRES':<11} {'OWNER':<25} APPLIES TO")
    for r in rows:
        print(f"{r['id']:<10} {r['state']:<13} {r['expires']:<11} {r['owner'][:25]:<25} "
              f"{r['check']} scope={r['scope']} region={r['region']} resource={r['resource']}")
    expired = [r["id"] for r in rows if r["state"] == "expired"]
    if expired:
        print(f"\nExpired and no longer applied: {', '.join(expired)}. Renew the date or remove them.")
    return 0


def cmd_docs(a):
    activate()
    from .docgen import generate
    out = ROOT / "docs" / "CHECKS.md"
    out.write_text(generate(), encoding="utf-8")
    from .permissions import aws_policy, azure_custom_role, dump
    (ROOT / "policies" / "aws-cloudreview-readonly-policy.json").write_text(dump(aws_policy()) + "\n", encoding="utf-8")
    (ROOT / "policies" / "azure-cloudreview-readonly-role.json").write_text(dump(azure_custom_role()) + "\n", encoding="utf-8")
    from .engine import REGISTRY
    from .permissions import graph_permissions
    every = list(REGISTRY.values())
    (ROOT / "policies" / "aws-cloudreview-readonly-policy-with-opt-ins.json").write_text(
        dump(aws_policy([c for c in every if c.cloud == "aws"])) + "\n", encoding="utf-8")
    (ROOT / "policies" / "azure-cloudreview-readonly-role-with-keyvault-items.json").write_text(
        dump(azure_custom_role([c for c in every if c.cloud == "azure"])) + "\n", encoding="utf-8")
    (ROOT / "policies" / "entra-graph-permissions.txt").write_text(
        "Microsoft Graph application or delegated permissions needed for the Entra review.\n"
        "When you sign in as a user, that account also needs a directory role that can read these, such as Global Reader.\n\n" + "\n".join(graph_permissions()) + "\n",
        encoding="utf-8")
    print(f"Wrote {out} and the policy files in {ROOT / 'policies'}")


def _scope_args(p):
    """Options that set the scope, shared by run and preflight."""
    p.add_argument("--config", help="scope file (default scope.toml if present)")
    p.add_argument("--cloud", help="aws, azure or aws,azure")
    p.add_argument("--benchmarks", help="comma separated benchmark keys, or all")
    p.add_argument("--output", help="output folder")
    p.add_argument("--aws-profile", help="comma separated AWS profiles, one per account")
    p.add_argument("--aws-accounts", help="comma separated AWS account IDs to allow or to assume into")
    p.add_argument("--aws-role", help="role name to assume in each account")
    p.add_argument("--regions", help="comma separated AWS regions to assess (region restrictor)")
    p.add_argument("--exclude-regions", help="comma separated AWS regions to skip")
    p.add_argument("--subscriptions", help="comma separated Azure subscription IDs or names")
    p.add_argument("--exclude-subscriptions", help="comma separated Azure subscriptions to skip")
    p.add_argument("--resource-groups", help="comma separated Azure resource groups to limit to")
    p.add_argument("--tenant", help="Azure tenant ID")
    p.add_argument("--azure-auth", choices=["cli", "device", "browser", "environment", "default"])
    p.add_argument("--entra", action="store_true", help="also run the Entra ID tenant review (off by default)")
    p.add_argument("--no-entra", action="store_true", help="do not run the Entra ID review even if the scope file turns it on")
    p.add_argument("--keyvault-items", action="store_true", help="read Key Vault key, secret and certificate metadata for expiry checks")
    p.add_argument("--scan-secrets", action="store_true", help="scan EC2 user data and Lambda settings for secrets (values never stored)")


def main(argv=None):
    p = argparse.ArgumentParser(prog="python -m cloudreview", description="Read only AWS and Azure security review mapped to CIS benchmarks.")
    p.add_argument("-v", "--verbose", action="store_true", help="show debug output")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="run an assessment")
    _scope_args(r)
    r.add_argument("--no-attack-paths", action="store_true", help="skip attack path mapping")
    r.add_argument("--exceptions", metavar="FILE", help="exceptions file of accepted risks (TOML) to mark in the results")
    r.add_argument("--debug", action="store_true", help="show every API call on screen (run.log always has them)")
    r.add_argument("--skip-preflight", action="store_true", help="do not run the pre-flight permissions check first")
    r.add_argument("--strict-preflight", action="store_true",
                   help="stop before collection if the pre-flight check finds a missing permission")
    r.set_defaults(func=cmd_run)

    pf = sub.add_parser("preflight", help="check every permission the assessment needs, without collecting anything")
    _scope_args(pf)
    pf.add_argument("--json", metavar="FILE", help="also write the results to a JSON file")
    pf.set_defaults(func=cmd_preflight)

    i = sub.add_parser("init", help="create a scope file from the example")
    i.add_argument("path", nargs="?", default="scope.toml")
    i.add_argument("--force", action="store_true")
    i.set_defaults(func=cmd_init)

    b = sub.add_parser("benchmarks", help="list benchmarks, check for CIS updates, choose which to include")
    b.add_argument("--check-updates", action="store_true", help="compare with the versions on the CIS website")
    b.add_argument("--choose", action="store_true", help="pick benchmarks from a menu and save to the scope file")
    b.add_argument("--packs", action="store_true", help="list installed check packs and whether they are trusted")
    b.add_argument("--download", nargs=2, metavar=("BENCHMARK", "VERSION"), help="download a check pack into packs/pending")
    b.add_argument("--install-pack", metavar="FILE", help="install a check pack file into packs/pending")
    b.add_argument("--approve", nargs=2, metavar=("BENCHMARK", "VERSION"), help="review and approve a pack so it can run")
    b.add_argument("--yes", action="store_true", help="with --approve, do not ask for confirmation")
    b.add_argument("--source", help="pack index URL or file (default from scope.toml [packs] source)")
    b.add_argument("--publish-packs", action="store_true", help=argparse.SUPPRESS)
    b.add_argument("--config", default="scope.toml")
    b.set_defaults(func=cmd_benchmarks)

    c = sub.add_parser("checks", help="list every check")
    c.add_argument("--cloud", choices=["aws", "azure", "entra"])
    c.set_defaults(func=cmd_checks)

    ap = sub.add_parser("attack-paths", help="rebuild attack paths from a saved run folder")
    ap.add_argument("folder", help="the run folder that holds findings.json")
    ap.set_defaults(func=cmd_attack_paths)

    df = sub.add_parser("diff", help="compare two run folders: new, fixed, unchanged and excepted findings")
    df.add_argument("old", help="the earlier run folder")
    df.add_argument("new", help="the later run folder, usually the retest")
    df.add_argument("--exceptions", metavar="FILE", help="apply this exceptions file to the later run instead of the one it was run with")
    df.add_argument("--output", help="folder for comparison.html, .csv and .json (default: the later run folder)")
    df.add_argument("--fail-on-new", action="store_true", help="exit with status 1 when there are new findings")
    df.set_defaults(func=cmd_diff)

    ex = sub.add_parser("exceptions", help="check an exceptions file and list each accepted risk")
    ex.add_argument("file", help="the exceptions file, for example exceptions.toml")
    ex.set_defaults(func=cmd_exceptions)

    pm = sub.add_parser("permissions", help="print the least privilege AWS policy, Azure custom role or Graph permissions")
    pm.add_argument("cloud", choices=["aws", "azure", "entra"])
    pm.set_defaults(func=cmd_permissions)

    d = sub.add_parser("docs", help="regenerate docs/CHECKS.md and the policy files")
    d.set_defaults(func=cmd_docs)

    a = p.parse_args(argv)
    setup_logging(a.verbose or getattr(a, "debug", False))
    return a.func(a) or 0

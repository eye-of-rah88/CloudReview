# Copyright (c) 2026 eye-of-rah88. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""Redact a CloudReview output folder before sharing it for troubleshooting.

Reads every file in the folder you give it and writes a redacted copy to a new
folder. The originals are never changed. Values are swapped for consistent
placeholders (SUB-1, TENANT-1, ACCOUNT-1, USER-1, RG-1, NAME-1 and so on), so the
same subscription, resource or user has the same placeholder in every file.

A mapping file (placeholder to real value) is written NEXT TO the redacted
folder, never inside it. Keep the mapping file private and do not share it.

Needs only Python 3.10 or later. No extra packages.

Usage
    python tools/redact_output.py RUN_FOLDER [--client "Client Name"] [--term WORD] [--terms-file FILE]

Run with --help for every option.
"""
from __future__ import annotations

import argparse
import csv
import html
import ipaddress
import json
import re
import shutil
import sys
from pathlib import Path

VERSION = "1.0.0"

# ---------------------------------------------------------------------------
# Words that are safe to leave in place. Resource names that match one of these
# are kept, because they are Azure or AWS built in names rather than client data.
# ---------------------------------------------------------------------------
KEEP_NAMES = {
    "", "*", "?", "-", "none", "default", "current", "master", "main", "root", "<root_account>", "aws", "lambda",
    "global", "tenant", "web", "api", "app", "data", "logs", "log", "backup", "test", "prod", "dev", "true", "false",
    "subscription policy", "this tenant", "microsoft", "securitydefaults", "authorizationpolicy", "conditionalaccess", "domains", "guests",
    "adminconsentrequestpolicy", "authenticationmethodspolicy", "deviceregistrationpolicy", "directoryroles",
    "namedlocations", "serviceprincipals", "userregistrationdetails", "crosstenantaccesspolicy", "groupsettings",
    "group.unified", "password rule settings", "pim", "policies", "settings", "config", "configuration",
    "blobservices", "fileservices", "queueservices", "tableservices", "networkwatcher", "pricings", "subnets",
    "auditingsettings", "securityalertpolicies", "vulnerabilityassessments", "encryptionprotector", "administrators",
    "firewallrules", "diagnosticsettings", "providers", "resourcegroups", "subscriptions", "service-role",
    "aws-service-role", "aws-reserved", "sso.amazonaws.com", "user", "role", "group", "policy", "key", "keys",
    "secrets", "certificates", "function", "db", "cluster", "table", "stream", "log-group", "trail", "topic",
    "bucket", "instance", "volume", "snapshot", "image", "loadbalancer", "targetgroup", "listener", "rule",
}
# Entra built in role names and Microsoft service names that are not client data.
KEEP_PREFIXES = ("microsoft.", "aws-", "awsservicerole", "awsreserved", "azure ")
KEEP_SUFFIXES = (" administrator", " reader", " writer", " operator", " contributor", " owner", " user",
                 " developer", " manager", " analyst")

# Entra resource labels the tool writes itself. Anything else in an Entra
# resource field is a display name (group, app, policy, user) and is redacted.
ENTRA_FIXED = re.compile(r"^(?:Microsoft Graph|PIM|applications|authenticationMethodsPolicy|authorizationPolicy|"
                         r"conditionalAccess|crossTenantAccessPolicy/[A-Za-z]+|deviceRegistrationPolicy|directoryRoles|"
                         r"domains|guests|namedLocations|oauth2PermissionGrants|securityDefaults|servicePrincipals|"
                         r"userRegistrationDetails|adminConsentRequestPolicy|groupSettings/[A-Za-z .]+|"
                         r"[A-Za-z ]+ Administrator|[a-z][A-Za-z]+Policy)$")

# Hosts whose left hand labels belong to the vendor, not the client. Kept as is.
VENDOR_HOSTS = ("microsoft.com", "microsoftonline.com", "windows.com", "live.com", "office.com", "office365.com",
                "amazon.com", "amazontrust.com", "mitre.org", "cisecurity.org", "github.com", "githubusercontent.com",
                "python.org", "pypi.org", "aka.ms", "azure.cn", "w3.org", "mozilla.org", "schema.org")
VENDOR_EXACT = {"management.azure.com", "portal.azure.com", "management.core.windows.net", "vault.azure.net",
                "login.windows.net", "graph.windows.net", "s3.amazonaws.com", "amazonaws.com", "azure.com",
                "database.windows.net", "core.windows.net", "azurewebsites.net", "azurecr.io"}
AWS_ENDPOINT = re.compile(r"^[a-z0-9-]+(?:\.(?:[a-z]{2}(?:-gov)?-[a-z]+-\d|fips|dualstack))*\.amazonaws\.com(?:\.cn)?$")
# Suffixes where everything to the left is a client chosen name.
CLIENT_SUFFIXES = (
    "blob.core.windows.net", "file.core.windows.net", "queue.core.windows.net", "table.core.windows.net",
    "dfs.core.windows.net", "web.core.windows.net", "database.windows.net", "servicebus.windows.net",
    "redis.cache.windows.net", "vault.azure.net", "managedhsm.azure.net", "scm.azurewebsites.net",
    "azurewebsites.net", "azurecr.io", "azmk8s.io", "documents.azure.com", "postgres.database.azure.com",
    "mysql.database.azure.com", "cloudapp.azure.com", "azure-api.net", "azurefd.net", "azureedge.net",
    "azurestaticapps.net", "azuredatabricks.net", "azurehdinsight.net", "cognitiveservices.azure.com",
    "openai.azure.com", "search.windows.net", "cloudapp.net", "trafficmanager.net", "onmicrosoft.com",
    "sharepoint.com", "s3.amazonaws.com", "cloudfront.net", "awsapps.com", "amazoncognito.com",
)
GENERIC_CLOUD = ("amazonaws.com", "amazonaws.com.cn", "windows.net", "azure.com", "azure.net", "azure.cn")
# Top level domains treated as real domains in free text. Deliberately short so
# Python module names and file names in tracebacks are not mistaken for domains.
TLDS = {"com", "net", "org", "uk", "io", "cloud", "eu", "de", "fr", "nl", "ie", "ca", "au", "nz", "ch", "se",
        "dk", "fi", "es", "pt", "pl", "be", "lu", "ae", "sa", "qa", "sg", "hk", "jp", "za", "ms", "gov", "edu",
        "mil", "int", "biz", "info", "local", "internal", "corp", "lan", "intra", "ltd", "plc", "bank",
        "insurance", "tech", "online", "site", "global", "group", "london", "scot", "wales", "cymru", "us"}
SECOND_LEVEL = {"co", "org", "gov", "ac", "com", "net", "ltd", "plc", "nhs", "police", "mod", "sch"}

GUID = re.compile(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
# Microsoft built in IDs the tool itself uses (role templates, first party apps). Public, so kept.
WELL_KNOWN_GUID = re.compile(r"(?i)^(?:0{8}-0{4}-0{4}-0{4}-0{12}|0000000[0-9a-f]-0000-0000-c000-000000000000|"
                             r"10dae51f-b6af-4016-8d66-8c2a99b929b3|2af84b1e-32c8-42b7-82bc-daa82404023b|"
                             r"62e90394-69f5-4237-9190-012177145e10|797f4846-ba00-4fd7-ba43-dac1f8f63013|"
                             r"f8cdef31-a31e-4b4a-93e4-5f571e91255a)$")
ACCOUNT = re.compile(r"(?<![\w.-])\d{12}(?![\w-])")
ACCESS_KEY = re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA|AIPA|ANPA|ANVA|AGPA|APKA)[A-Z0-9]{12,16}\b")
AWS_ID = re.compile(r"\b(vpc|subnet|sg|i|eni|igw|eigw|nat|rtb|acl|vol|snap|ami|tgw|tgw-attach|tgw-rtb|vpce|pcx|lt|"
                    r"eipalloc|eipassoc|dopt|pl|fs|fsap|cgw|vgw|vpn|dx|r|ri|sir|elb|cluster|db|key)-([0-9a-f]{8,17})\b")
ARN = re.compile(r"\barn:(aws|aws-cn|aws-us-gov|aws-iso[a-z-]*):([a-z0-9-]+):([a-z0-9-]*):(\d{12}|aws|[a-z-]*)?:"
                 r"([^\s\"'<>,;()\[\]{}|]+)")
S3_URI = re.compile(r"\bs3://([a-z0-9][a-z0-9.\-]{1,62})")
AZ_ID = re.compile(r"(?i)/subscriptions/([0-9a-f-]{36})((?:/resourceGroups/[^/\s\"'<>,;?&|]+)?"
                   r"(?:/providers/[^\s\"'<>,;?&|]+)?)")
EMAIL = re.compile(r"(?i)\b([a-z0-9._%+'\-]+?)((?:_[a-z0-9.\-]+\.[a-z]{2,24})?#EXT#)?@"
                   r"((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})\b")
HOST = re.compile(r"(?i)(?<![\w@.\-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(?![\w\-]|\.[a-z0-9])")
IPV4 = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?![\w]|\.\d)")
IPV6 = re.compile(r"(?<![\w:.])([0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{0,4}){2,7})(?![\w:])")
WIN_USER = re.compile(r"(?i)\b([a-z]:(?:\\\\|\\|/)(?:Users|Documents and Settings)(?:\\\\|\\|/))([^\\/:*?\"<>|\r\n]+)")
NIX_USER = re.compile(r"(?<![\w.])(/(?:home|Users)/)([^/\s\"'<>|]+)")
ONEDRIVE = re.compile(r"(OneDrive - )([^\\/\r\n\"<>|]+)")
PARAM = re.compile(r"\b(\w*(?:Name|Names|Identifier|Bucket|Id|Ids|Arn|Url|Prefix|Alias))=([^,\s)\]}'\"]+)")
# Entra details that list display names after a fixed phrase.
ENTRA_LISTS = re.compile(r"(?:Enforced by|Location block:|Report only:|Disabled:|very wide ranges:|holder\(s\):|"
                         r"policy assigned:|Owned by) (.+?)(?=\. [A-Z]|\. Disabled:|$)")
ENTRA_EXCLUDES = re.compile(r"(?:^|[.;:] )([^.;:]+?) excludes ")


class Mapper:
    """Keeps one placeholder per real value, for every file."""

    def __init__(self):
        self.map: dict[tuple[str, str], str] = {}   # (kind, lower value) -> placeholder
        self.real: dict[str, tuple[str, str]] = {}  # placeholder -> (kind, original)
        self.counts: dict[str, int] = {}
        self.names: dict[str, str] = {}             # lower name -> placeholder, one for all name kinds
        self.literals: dict[str, str] = {}          # lower name -> placeholder, for free text
        self.literal_re = None
        self.client_re = None
        self.client_terms: list[str] = []

    def get(self, kind: str, value: str, prefix: str, fmt="{p}-{n}") -> str:
        if value in self.real:      # already a placeholder
            return value
        key = (kind, value.lower())
        if key not in self.map:
            self.counts[prefix] = self.counts.get(prefix, 0) + 1
            ph = fmt.format(p=prefix, n=self.counts[prefix])
            self.map[key] = ph
            self.real[ph] = (kind, value)
        return self.map[key]

    def is_placeholder(self, s: str) -> bool:
        return s in self.real


M = Mapper()


AWS_REGION = re.compile(r"(?:us|eu|ap|ca|sa|me|af|il|mx|cn|us-gov)-(?:east|west|north|south|central|northeast|"
                        r"southeast|northwest|southwest)-\d")
AZURE_REGIONS = set("""
eastus eastus2 westus westus2 westus3 centralus northcentralus southcentralus westcentralus canadacentral canadaeast
brazilsouth brazilsoutheast mexicocentral northeurope westeurope uksouth ukwest francecentral francesouth
germanywestcentral germanynorth norwayeast norwaywest swedencentral swedensouth switzerlandnorth switzerlandwest
polandcentral italynorth spaincentral austriaeast belgiumcentral denmarkeast finlandcentral greececentral
uaenorth uaecentral qatarcentral israelcentral saudiarabiacentral southafricanorth southafricawest australiaeast
australiasoutheast australiacentral australiacentral2 newzealandnorth eastasia southeastasia japaneast japanwest
koreacentral koreasouth centralindia southindia westindia jioindiawest jioindiacentral indonesiacentral
malaysiawest taiwannorth chilecentral global""".split())


def keep(name: str) -> bool:
    n = name.strip().lower()
    return (n in KEEP_NAMES or n.startswith(KEEP_PREFIXES) or n.endswith(KEEP_SUFFIXES)
            or M.is_placeholder(name) or bool(AWS_REGION.fullmatch(n)) or n in AZURE_REGIONS)


def guid(value: str, kind="id") -> str:
    if WELL_KNOWN_GUID.match(value):
        return value
    prefix = {"tenant": "TENANT", "sub": "SUB"}.get(kind, "ID")
    existing = next((M.map[(k, value.lower())] for k in ("tenant", "sub", "id") if (k, value.lower()) in M.map), None)
    return existing or M.get(kind, value, prefix)


def name(value: str, prefix="NAME", kind="name", literal=True) -> str:
    """Map a free form resource or object name."""
    if keep(value):
        return value
    if GUID.fullmatch(value):
        return guid(value)
    m = AWS_ID.fullmatch(value)
    if m:
        return aws_id(m)
    ph = M.names.get(value.lower())
    if ph is None:
        ph = M.names[value.lower()] = M.get(kind, value, prefix)
    if literal and _literal_ok(value):
        M.literals[value.lower()] = ph
        M.literals[html.escape(value).lower()] = ph
    return ph


def _literal_ok(value: str) -> bool:
    v = value.strip()
    if len(v) < 3 or keep(v):
        return False
    if len(v) < 5 and not re.search(r"[\d\-_.]", v):
        return False
    return True


def aws_id(m: re.Match) -> str:
    return M.get("awsid", m.group(0), m.group(1), fmt="{p}-ID{n}")


def account(value: str) -> str:
    return M.get("account", value, "ACCOUNT")


# ---------------------------------------------------------------------------
# Structured replacements
# ---------------------------------------------------------------------------
def sub_arn(m: re.Match) -> str:
    part, svc, region, acct, res = m.groups()
    if res.endswith((".", ":")):
        res, tail = res[:-1], res[-1]
    else:
        tail = ""
    acct_out = account(acct) if acct and acct.isdigit() else (acct or "")
    if acct == "aws":       # AWS managed policy, not client data
        return m.group(0)
    if svc == "s3":
        bucket, _, key = res.partition("/")
        out = name(bucket, "BUCKET", "bucket") + (f"/{name(key, 'OBJECT')}" if key and key != "*" else ("/*" if key == "*" else ""))
    else:
        pieces = re.split(r"([:/])", res)
        out = pieces[0] if len(pieces) > 1 else name(pieces[0])
        for i in range(1, len(pieces), 2):
            seg = pieces[i + 1] if i + 1 < len(pieces) else ""
            out += pieces[i] + (seg if keep(seg) or seg.isdigit() and len(seg) < 6 else name(seg))
    return f"arn:{part}:{svc}:{region}:{acct_out}:{out}{tail}"


def sub_azure_id(m: re.Match) -> str:
    sub_id, rest = m.group(1), m.group(2) or ""
    out = "/subscriptions/" + guid(sub_id, "sub")
    if not rest:
        return out
    tail = ""
    if rest[-1] in ".:)":
        rest, tail = rest[:-1], rest[-1]
    segs = rest.strip("/").split("/")
    i = 0
    while i < len(segs):
        s = segs[i]
        if s.lower() == "resourcegroups" and i + 1 < len(segs):
            out += f"/{s}/{name(segs[i + 1], 'RG', 'rg')}"
            i += 2
        elif s.lower() == "providers" and i + 1 < len(segs):
            out += f"/{s}/{segs[i + 1]}"
            i += 2
            while i < len(segs) and segs[i].lower() != "providers":
                typ = segs[i]
                out += f"/{typ}"
                if i + 1 < len(segs):
                    out += "/" + name(segs[i + 1], "AZRES")
                i += 2
        else:
            out += "/" + (s if keep(s) else name(s))
            i += 1
    return out + tail


def map_domain(host: str) -> str:
    """Redact a domain the client owns. Keeps the shape name.example so it still reads as a domain."""
    labels = host.lower().split(".")
    if len(labels) >= 3 and labels[-2] in SECOND_LEVEL and len(labels[-1]) == 2:
        reg, sub = ".".join(labels[-3:]), labels[:-3]
    else:
        reg, sub = ".".join(labels[-2:]), labels[:-2]
    ph = M.get("domain", reg, "DOMAIN")
    M.literals[reg] = f"{ph}.example"
    out = ".".join(sub + [f"{ph}.example"])
    return out


def sub_host(host: str, force=False) -> str:
    h = host.lower()
    labels = h.split(".")
    if any(M.is_placeholder(l.upper()) or M.is_placeholder(l) for l in host.split(".")):
        return host
    if labels[-1] == "example":
        return host
    if h in VENDOR_EXACT or AWS_ENDPOINT.match(h) or any(h == v or h.endswith("." + v) for v in VENDOR_HOSTS):
        return host
    for suf in CLIENT_SUFFIXES:
        if h.endswith("." + suf):
            prefix = host[: -len(suf) - 1]
            if suf == "onmicrosoft.com":
                return f"{M.get('tenantdomain', prefix, 'TENANTDOMAIN')}.{host[-len(suf):]}"
            return f"{name(prefix, 'HOST', 'host')}.{host[-len(suf):]}"
    for base in GENERIC_CLOUD:
        if h.endswith("." + base):
            first, rest = host.split(".", 1)
            return f"{name(first, 'HOST', 'host')}.{rest}"
    if not force and labels[-1] not in TLDS:
        return host
    return map_domain(host)


def sub_email(m: re.Match) -> str:
    local, ext, domain = m.groups()
    if M.is_placeholder(local):
        return m.group(0)
    if ext:
        home = ext[1:-len("#EXT#")] if ext.startswith("_") else ""
        user = M.get("user", f"{local}{ext}@{domain}", "GUEST")
        home_out = "_" + sub_host(home, force=True) if home else ""
        return f"{user}{home_out}#EXT#@{sub_host(domain, force=True)}"
    user = M.get("user", f"{local}@{domain}", "USER")
    return f"{user}@{sub_host(domain, force=True)}"


def sub_ipv4(m: re.Match) -> str:
    ip = m.group(1)
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if not addr.is_global or ip in ("0.0.0.0", "255.255.255.255"):
        return ip
    octets = [int(x) for x in ip.split(".")]
    if octets[0] <= 20 and max(octets) <= 40:
        return ip   # a CIS section number such as 6.1.2.3, not an address
    return M.get("ip", ip, "IP")


def sub_ipv6(m: re.Match) -> str:
    ip = m.group(1)
    if ip.count(":") < 2:
        return ip
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if not addr.is_global:
        return ip
    return M.get("ip6", ip, "IPV6")


def sub_param(m: re.Match) -> str:
    k, v = m.groups()
    if v.startswith("arn:") or v.startswith("[") or v.isdigit() or M.is_placeholder(v):
        return m.group(0)
    if k == "Bucket":
        return f"{k}={name(v, 'BUCKET', 'bucket')}"
    return f"{k}={name(v)}"


def redact(text: str) -> str:
    if not text:
        return text
    t = WIN_USER.sub(lambda m: m.group(1) + M.get("osuser", m.group(2), "OSUSER"), text)
    t = NIX_USER.sub(lambda m: m.group(1) + M.get("osuser", m.group(2), "OSUSER"), t)
    t = ONEDRIVE.sub(lambda m: m.group(1) + name(m.group(2).strip(), "ORG", "client"), t)
    t = ARN.sub(sub_arn, t)
    t = S3_URI.sub(lambda m: "s3://" + name(m.group(1), "BUCKET", "bucket"), t)
    t = AZ_ID.sub(sub_azure_id, t)
    t = PARAM.sub(sub_param, t)
    t = EMAIL.sub(sub_email, t)
    t = HOST.sub(lambda m: sub_host(m.group(1)), t)
    t = ACCESS_KEY.sub(lambda m: M.get("accesskey", m.group(0), "ACCESSKEY"), t)
    t = AWS_ID.sub(aws_id, t)
    t = GUID.sub(lambda m: guid(m.group(0)), t)
    t = ACCOUNT.sub(lambda m: account(m.group(0)), t)
    t = IPV4.sub(sub_ipv4, t)
    t = IPV6.sub(sub_ipv6, t)
    if M.literal_re:
        t = M.literal_re.sub(literal_sub, t)
    if M.client_re:
        t = M.client_re.sub(lambda m: m.group(0) if M.is_placeholder(m.group(0))
                            else M.map.get(("client", _norm_client(m.group(0))), "CLIENT"), t)
    return t


def _norm_client(s: str) -> str:
    return re.sub(r"[\s_\-.]+", "", s.lower())


def trie_regex(words) -> str:
    """One regex for many words, built as a trie so a long list stays fast."""
    root: dict = {}
    for w in words:
        node = root
        for ch in w:
            node = node.setdefault(ch, {})
        node[""] = {}

    def emit(node):
        end = "" in node
        alts = [re.escape(ch) + emit(sub) for ch, sub in sorted(node.items()) if ch]
        if not alts:
            return ""
        body = alts[0] if len(alts) == 1 else "(?:" + "|".join(alts) + ")"
        return f"(?:{body})?" if end else body
    return emit(root)


def literal_sub(m: re.Match) -> str:
    v = m.group(0)
    return v if M.is_placeholder(v) else M.literals.get(v.lower(), v)


def build_literal_patterns():
    terms = [k for k in M.literals if k]
    if terms:
        M.literal_re = re.compile(r"(?i)(?<![A-Za-z0-9])" + trie_regex(terms) + r"(?![A-Za-z0-9])")
    if M.client_terms:
        pats = []
        for term in sorted(M.client_terms, key=len, reverse=True):
            words = [re.escape(w) for w in re.split(r"[\s_\-.]+", term) if w]
            pats.append(r"[\s_\-.]?".join(words))
        M.client_re = re.compile("(?i)(?:" + "|".join(pats) + ")")


# ---------------------------------------------------------------------------
# Discovery from findings.json, so names are known before any file is written
# ---------------------------------------------------------------------------
def discover(data: dict):
    meta = data.get("meta", {}) if isinstance(data, dict) else {}
    for s in meta.get("scopes", []) or []:
        cloud, sid, label = s.get("cloud"), str(s.get("id", "")), str(s.get("label", ""))
        if cloud == "azure":
            if GUID.fullmatch(sid):
                guid(sid, "sub")
            if label:
                name(label, "SUBNAME", "subname")
            t = str(s.get("tenant", ""))
            if GUID.fullmatch(t):
                guid(t, "tenant")
            for rg in s.get("resource_groups") or []:
                name(str(rg), "RG", "rg")
        elif cloud == "entra":
            if GUID.fullmatch(sid):
                guid(sid, "tenant")
            if label:
                name(label, "TENANTNAME", "tenantname")
        elif cloud == "aws":
            if re.fullmatch(r"\d{12}", sid):
                account(sid)
            if label and label != "default credentials":
                name(label, "PROFILE", "name")
    for f in data.get("findings", []) or []:
        cid, res, detail = str(f.get("check_id", "")), str(f.get("resource", "")), str(f.get("detail", ""))
        if cid.startswith("entra."):
            if res and not ENTRA_FIXED.match(res) and "@" not in res and not keep(res):
                if HOST.fullmatch(res) and "." in res:
                    sub_host(res, force=True)
                else:
                    name(res, "ENTRA", "entra")
            for m in ENTRA_LISTS.finditer(detail):
                for item in m.group(1).split(", "):
                    item = item.strip().rstrip(".")
                    if item and "@" not in item and item.lower() != "none" and not re.match(r"^\d+ ", item):
                        name(item, "ENTRA", "entra")
            for m in ENTRA_EXCLUDES.finditer(detail):
                name(m.group(1).strip(), "ENTRA", "entra")
        elif cid.startswith("aws."):
            if (res and not res.startswith(("arn:", "s3://")) and not ACCOUNT.fullmatch(res)
                    and not AWS_ID.fullmatch(res) and not re.fullmatch(r"[a-z0-9-]+/[a-z0-9-]+", res)):
                name(res.split(" key ")[0], "NAME")
        elif cid.startswith("azure."):
            if res and not res.startswith("/subscriptions/"):
                segs = res.split("/")
                for i, seg in enumerate(segs):
                    prev = segs[i - 1].lower() if i else ""
                    if GUID.fullmatch(seg):
                        guid(seg, "sub")
                    elif prev == "pricings" or keep(seg):
                        continue
                    else:
                        name(seg, "AZRES")


def walk_json(obj):
    if isinstance(obj, str):
        return redact(obj)
    if isinstance(obj, list):
        return [walk_json(x) for x in obj]
    if isinstance(obj, dict):
        return {redact(k) if isinstance(k, str) else k: walk_json(v) for k, v in obj.items()}
    return obj


# ---------------------------------------------------------------------------
# File handling
# ---------------------------------------------------------------------------
BINARY_EXT = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".pdf", ".zip", ".7z", ".gz", ".tar", ".rar",
              ".docx", ".xlsx", ".pptx", ".exe", ".dll", ".pyc", ".msg", ".eml"}


def read_text(p: Path):
    raw = p.read_bytes()
    if p.suffix.lower() in BINARY_EXT:
        return None
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16")
    if raw[:2000].count(b"\x00") > 10:
        try:
            return raw.decode("utf-16-le")
        except UnicodeDecodeError:
            return None
    for enc in ("utf-8-sig", "cp1252", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return None


def process_file(p: Path):
    text = read_text(p)
    if text is None:
        return None
    if p.suffix.lower() == ".json":
        try:
            data = json.loads(text)
        except ValueError:
            return redact(text)
        return json.dumps(walk_json(data), indent=2, ensure_ascii=False) + "\n"
    return redact(text)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Redact a CloudReview output folder into a new folder.")
    ap.add_argument("input", help="the CloudReview output folder the client sent back")
    ap.add_argument("--out", help="where to write the redacted copy (default: a folder called cloudreview-redacted next to the input)")
    ap.add_argument("--map", help="where to write the private mapping file (default: next to the redacted folder)")
    ap.add_argument("--client", action="append", default=[],
                    help="client name to remove anywhere it appears, any case. Repeat for short names and brands")
    ap.add_argument("--term", action="append", default=[], help="any other word or phrase to remove. Repeatable")
    ap.add_argument("--terms-file", help="text file with one extra word or phrase per line")
    ap.add_argument("--force", action="store_true", help="replace the output folder if it already exists")
    a = ap.parse_args(argv)

    src = Path(a.input).expanduser().resolve()
    if not src.is_dir():
        sys.exit(f"Folder not found: {src}")
    out = Path(a.out).expanduser().resolve() if a.out else src.parent / "cloudreview-redacted"
    mapfile = Path(a.map).expanduser().resolve() if a.map else out.parent / "cloudreview-redaction-map-PRIVATE.csv"
    if out == src or src in out.parents:
        sys.exit("The output folder must not be inside the input folder.")
    if out in mapfile.parents:
        sys.exit("The mapping file must not be inside the redacted folder, as that folder is shared.")
    if out.exists():
        if not a.force:
            sys.exit(f"{out} already exists. Delete it or add --force.")
        shutil.rmtree(out)

    terms = list(a.term)
    if a.terms_file:
        terms += [x.strip() for x in Path(a.terms_file).read_text(encoding="utf-8-sig").splitlines() if x.strip()]
    for c in a.client:
        if c.strip():
            M.client_terms.append(c.strip())
            M.real[M.get("client", _norm_client(c), "CLIENT")] = ("client", c.strip())
    for t in terms:
        ph = M.get("term", t, "TERM")
        M.literals[t.lower()] = ph
        M.literals[html.escape(t).lower()] = ph

    files = sorted(p for p in src.rglob("*") if p.is_file())
    for p in files:
        if p.name.lower().endswith("findings.json"):
            try:
                discover(json.loads(p.read_text(encoding="utf-8-sig")))
            except (ValueError, UnicodeDecodeError):
                pass
    # First pass learns every name, second pass writes with the full list.
    for p in files:
        process_file(p)
        redact(str(p.relative_to(src)))
    build_literal_patterns()

    skipped = []
    out.mkdir(parents=True)
    for p in files:
        rel = Path(*[redact(part) for part in p.relative_to(src).parts])
        result = process_file(p)
        if result is None:
            skipped.append(p.relative_to(src))
            continue
        dst = out / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(result, encoding="utf-8", newline="")

    with mapfile.open("w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh)
        w.writerow(["placeholder", "type", "real value"])
        for ph, (kind, real) in sorted(M.real.items(), key=lambda x: (x[0].rsplit("-", 1)[0], len(x[0]), x[0])):
            w.writerow([ph, kind, real])

    # Self check: look for any real value still present in the redacted copy.
    leaks = {}
    by_real = {r.lower(): ph for ph, (k, r) in M.real.items() if _literal_ok(r)}
    check_re = re.compile(r"(?i)(?<![A-Za-z0-9])" + trie_regex(by_real) + r"(?![A-Za-z0-9])") if by_real else None
    for p in out.rglob("*"):
        if not p.is_file():
            continue
        body = p.read_text(encoding="utf-8")
        hits = leaks.setdefault(str(p.relative_to(out)), set())
        if check_re:
            for m in check_re.finditer(body):
                if not M.is_placeholder(m.group(0)):
                    hits.add(by_real[m.group(0).lower()])
        for rx, label in ((EMAIL, "email address"), (GUID, "GUID"), (ACCOUNT, "12 digit number")):
            for m in rx.finditer(body):
                v = m.group(0)
                if not M.is_placeholder(v) and not WELL_KNOWN_GUID.match(v) and not re.match(r"(USER|GUEST)-\d", v):
                    hits.add(f"{label} {v[:6]}...")
    leaks = {k: v for k, v in leaks.items() if v}

    print(f"CloudReview redaction {VERSION}")
    print(f"Read {len(files)} file(s) from {src}")
    print(f"Wrote redacted copy to   {out}")
    print(f"Wrote PRIVATE mapping to {mapfile}  (do not share this file)")
    print(f"Replaced {len(M.real)} distinct values.")
    if skipped:
        print("\nNot copied, because they are not text (check them yourself and redact by hand if needed):")
        for s in skipped:
            print(f"  {s}")
    if leaks:
        print("\nWARNING. These files may still hold a real value. Check them before sharing:")
        for f, phs in sorted(leaks.items()):
            print(f"  {f}: {', '.join(sorted(phs))[:300]}")
        return 1
    print("\nSelf check passed. No mapped value was found in the redacted copy.")
    print("Please still open report.html in the redacted folder and skim it before you share it.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

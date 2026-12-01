# Copyright (c) 2026 [COPYRIGHT HOLDER]. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""CIS Microsoft Azure Storage, Database and Compute Services checks."""

from __future__ import annotations

from ..engine import FAIL, PASS, check
from .checks_foundations import COMPUTE, DATABASE, STORAGE, _p

# Storage -----------------------------------------------------------------------------

SA = ["storage_accounts"]


def _accounts(ctx):
    return ctx.list("storage_accounts")


def _sa_check(id, title, sev, test, describe, remediation, calls=SA):
    @check(id=f"azure.storage.{id}", cloud="azure", service="Storage", title=title, severity=sev,
           benchmarks=[(STORAGE, None)], calls=calls, remediation=remediation)
    def _f(ctx):
        out = []
        for a in _accounts(ctx):
            p = _p(a)
            out.append((PASS if test(p) else FAIL, a.get("location", ""), a["id"], describe(p)))
        return out
    return _f


_sa_check("secure_transfer", "Secure transfer required is enabled", "high",
          lambda p: p.get("supportsHttpsTrafficOnly", True),
          lambda p: f"HTTPS only {p.get('supportsHttpsTrafficOnly', True)}",
          "Configuration, set Secure transfer required to Enabled.")
_sa_check("min_tls", "Minimum TLS version is 1.2 or higher", "medium",
          lambda p: p.get("minimumTlsVersion") in ("TLS1_2", "TLS1_3"),
          lambda p: f"Minimum TLS {p.get('minimumTlsVersion')}",
          "Configuration, set Minimum TLS version to 1.2.")
_sa_check("no_anonymous_blob", "Anonymous blob access is disabled", "high",
          lambda p: p.get("allowBlobPublicAccess") is False,
          lambda p: f"allowBlobPublicAccess {p.get('allowBlobPublicAccess')}",
          "Configuration, set Allow Blob anonymous access to Disabled.")
_sa_check("no_shared_key", "Shared key authorisation is disabled", "medium",
          lambda p: p.get("allowSharedKeyAccess") is False,
          lambda p: f"allowSharedKeyAccess {p.get('allowSharedKeyAccess')}",
          "Configuration, set Allow storage account key access to Disabled once apps use Entra ID.")
_sa_check("default_deny", "Default network access rule is Deny", "medium",
          lambda p: (p.get("networkAcls") or {}).get("defaultAction") == "Deny" or p.get("publicNetworkAccess") == "Disabled",
          lambda p: f"Default action {(p.get('networkAcls') or {}).get('defaultAction')}, public network access {p.get('publicNetworkAccess')}",
          "Networking, allow access from selected networks only, or disable public access.")
_sa_check("trusted_services", "Trusted Azure services can access the account when the firewall is on", "low",
          lambda p: "AzureServices" in ((p.get("networkAcls") or {}).get("bypass") or ""),
          lambda p: f"Bypass {(p.get('networkAcls') or {}).get('bypass')}",
          "Networking, Exceptions, allow trusted Microsoft services.")
_sa_check("infrastructure_encryption", "Infrastructure (double) encryption is enabled", "low",
          lambda p: (p.get("encryption") or {}).get("requireInfrastructureEncryption") is True,
          lambda p: f"requireInfrastructureEncryption {(p.get('encryption') or {}).get('requireInfrastructureEncryption')}",
          "Set at creation only. Create a new account with infrastructure encryption and migrate.")
_sa_check("cross_tenant_replication", "Cross tenant replication is disabled", "medium",
          lambda p: p.get("allowCrossTenantReplication") is False,
          lambda p: f"allowCrossTenantReplication {p.get('allowCrossTenantReplication')}",
          "Object replication, Advanced settings, disable cross tenant replication.")
_sa_check("key_rotation_reminder", "Access key rotation reminders are set", "low",
          lambda p: bool((p.get("keyPolicy") or {}).get("keyExpirationPeriodInDays")),
          lambda p: f"Key expiration {(p.get('keyPolicy') or {}).get('keyExpirationPeriodInDays')} days",
          "Access keys, Set rotation reminder, 90 days.")
_sa_check("sas_expiry_policy", "A SAS expiration policy is set", "low",
          lambda p: bool((p.get("sasPolicy") or {}).get("sasExpirationPeriod")),
          lambda p: f"SAS expiration {(p.get('sasPolicy') or {}).get('sasExpirationPeriod')}",
          "Configuration, set a SAS expiration period.")
_sa_check("private_endpoints", "Storage accounts use private endpoints", "low",
          lambda p: bool(p.get("privateEndpointConnections")),
          lambda p: f"{len(p.get('privateEndpointConnections') or [])} private endpoint(s)",
          "Networking, Private endpoint connections, add a private endpoint.")


def _blob(ctx, a):
    return _p(ctx.get("blob_service", id=a["id"]))


@check(id="azure.storage.blob_soft_delete", cloud="azure", service="Storage",
       title="Soft delete for blobs is enabled (7 days or more)", severity="medium",
       benchmarks=[(STORAGE, None)], calls=SA + ["blob_service"],
       remediation="Data protection, enable soft delete for blobs.")
def blob_soft(ctx):
    out = []
    for a in _accounts(ctx):
        rp = _blob(ctx, a).get("deleteRetentionPolicy") or {}
        ok = rp.get("enabled") and rp.get("days", 0) >= 7
        out.append((PASS if ok else FAIL, a.get("location", ""), a["id"], f"Enabled {rp.get('enabled')}, days {rp.get('days')}"))
    return out


@check(id="azure.storage.container_soft_delete", cloud="azure", service="Storage",
       title="Soft delete for containers is enabled (7 days or more)", severity="medium",
       benchmarks=[(STORAGE, None)], calls=SA + ["blob_service"],
       remediation="Data protection, enable soft delete for containers.")
def container_soft(ctx):
    out = []
    for a in _accounts(ctx):
        rp = _blob(ctx, a).get("containerDeleteRetentionPolicy") or {}
        ok = rp.get("enabled") and rp.get("days", 0) >= 7
        out.append((PASS if ok else FAIL, a.get("location", ""), a["id"], f"Enabled {rp.get('enabled')}, days {rp.get('days')}"))
    return out


# Azure SQL ----------------------------------------------------------------------------

def _sql(ctx):
    return ctx.list("sql_servers")


def _sql_check(id, title, sev, calls, evaluate, remediation):
    @check(id=f"azure.sql.{id}", cloud="azure", service="Azure SQL", title=title, severity=sev,
           benchmarks=[(DATABASE, None)], calls=["sql_servers"] + calls, remediation=remediation)
    def _f(ctx):
        out = []
        for s in _sql(ctx):
            ok, detail = evaluate(ctx, s)
            out.append((PASS if ok else FAIL, s.get("location", ""), s["id"], detail))
        return out
    return _f


def _auditing(ctx, s):
    v = ctx.list("sql_auditing", scoped=False, id=s["id"])
    p = _p(v[0]) if v else {}
    return p.get("state") == "Enabled", p


_sql_check("auditing", "Auditing is enabled on SQL servers", "medium", ["sql_auditing"],
           lambda ctx, s: (lambda ok, p: (ok, f"Auditing {p.get('state')}"))(*_auditing(ctx, s)),
           "SQL server, Auditing, enable server level auditing.")


def _retention(ctx, s):
    ok, p = _auditing(ctx, s)
    days = p.get("retentionDays", 0)
    good = ok and (days == 0 or days > 90)
    return good, f"Auditing {p.get('state')}, retention {days} days (0 means unlimited)"


_sql_check("audit_retention", "SQL auditing retention is greater than 90 days", "low", ["sql_auditing"], _retention,
           "Set auditing retention above 90 days, or use a Log Analytics workspace with suitable retention.")


def _defender(ctx, s):
    v = ctx.list("sql_alert_policies", scoped=False, id=s["id"])
    st = _p(v[0]).get("state") if v else None
    return st == "Enabled", f"Advanced threat protection {st}"


_sql_check("defender", "Microsoft Defender for SQL is on for each server", "medium", ["sql_alert_policies"], _defender,
           "SQL server, Microsoft Defender for Cloud, enable.")


def _admin(ctx, s):
    v = ctx.list("sql_admins", scoped=False, id=s["id"])
    return bool(v), f"{len(v)} Entra ID administrator(s)"


_sql_check("entra_admin", "An Entra ID administrator is configured", "medium", ["sql_admins"], _admin,
           "SQL server, Microsoft Entra ID, set an admin.")


def _entra_only(ctx, s):
    v = ctx.list("sql_entra_only", scoped=False, id=s["id"])
    on = bool(v) and _p(v[0]).get("azureADOnlyAuthentication") is True
    return on, f"Entra only authentication {on}"


_sql_check("entra_only", "Microsoft Entra only authentication is enabled", "medium", ["sql_entra_only"], _entra_only,
           "SQL server, Microsoft Entra ID, support only Entra authentication.")


def _fw(ctx, s):
    bad = []
    for r in ctx.list("sql_firewall", scoped=False, id=s["id"]):
        p = _p(r)
        a, b = p.get("startIpAddress"), p.get("endIpAddress")
        if a == "0.0.0.0" and b in ("0.0.0.0", "255.255.255.255"):
            bad.append(f"{r.get('name')} {a}-{b}")
    return not bad, ("Open rules: " + ", ".join(bad)) if bad else "No any-Azure or any-internet rules"


_sql_check("firewall", "No SQL firewall rule allows all Azure services or any IP", "high", ["sql_firewall"], _fw,
           "Remove 0.0.0.0 rules and 'Allow Azure services' and use private endpoints or specific ranges.")

_sql_check("public_access", "Public network access is disabled", "medium", [],
           lambda ctx, s: (_p(s).get("publicNetworkAccess") == "Disabled", f"Public network access {_p(s).get('publicNetworkAccess')}"),
           "Networking, set Public network access to Disable and use private endpoints.")
_sql_check("min_tls", "Minimum TLS version is 1.2 or higher", "medium", [],
           lambda ctx, s: (_p(s).get("minimalTlsVersion") in ("1.2", "1.3"), f"Minimal TLS {_p(s).get('minimalTlsVersion')}"),
           "Networking, Connectivity, set minimum TLS to 1.2.")


def _tde_cmk(ctx, s):
    v = ctx.list("sql_encryption_protector", scoped=False, id=s["id"])
    kt = _p(v[0]).get("serverKeyType") if v else None
    return kt == "AzureKeyVault", f"TDE protector {kt}"


_sql_check("tde_cmk", "TDE protector uses a customer managed key", "low", ["sql_encryption_protector"], _tde_cmk,
           "Transparent data encryption, use a customer managed key from Key Vault.")


@check(id="azure.sql.tde_enabled", cloud="azure", service="Azure SQL",
       title="Transparent data encryption is on for every database", severity="high",
       benchmarks=[(DATABASE, None)], calls=["sql_servers", "sql_databases", "sql_tde"],
       remediation="Database, Transparent data encryption, turn on.")
def tde_on(ctx):
    out = []
    for s in _sql(ctx):
        for db in ctx.list("sql_databases", scoped=False, id=s["id"]):
            if db.get("name") == "master":
                continue
            v = ctx.list("sql_tde", scoped=False, id=db["id"])
            st = _p(v[0]).get("state") if v else None
            out.append((PASS if st == "Enabled" else FAIL, db.get("location", ""), db["id"], f"TDE {st}"))
    return out


# PostgreSQL and MySQL flexible servers ----------------------------------------------------

def _params(ctx, key, srv):
    return {c.get("name"): (_p(c).get("value") or "") for c in ctx.list(key, scoped=False, id=srv["id"])}


def _pg_param(id, title, sev, name, test, remediation):
    @check(id=f"azure.postgres.{id}", cloud="azure", service="PostgreSQL", title=title, severity=sev,
           benchmarks=[(DATABASE, None)], calls=["postgres_servers", "postgres_config"], remediation=remediation)
    def _f(ctx):
        out = []
        for s in ctx.list("postgres_servers"):
            v = _params(ctx, "postgres_config", s).get(name, "")
            out.append((PASS if test(v) else FAIL, s.get("location", ""), s["id"], f"{name} = {v or 'not set'}"))
        return out
    return _f


_pg_param("secure_transport", "require_secure_transport is ON", "high", "require_secure_transport",
          lambda v: v.lower() == "on", "Server parameters, set require_secure_transport to ON.")
_pg_param("connection_throttling", "Connection throttling is ON", "low", "connection_throttle.enable",
          lambda v: v.lower() == "on", "Server parameters, set connection_throttle.enable to ON.")
_pg_param("log_retention", "Log file retention is more than 3 days", "low", "logfiles.retention_days",
          lambda v: v.isdigit() and int(v) > 3, "Server parameters, set logfiles.retention_days between 4 and 7.")
_pg_param("log_connections", "log_connections is ON", "low", "log_connections",
          lambda v: v.lower() == "on", "Server parameters, set log_connections to ON.")


@check(id="azure.postgres.no_allow_all_azure", cloud="azure", service="PostgreSQL",
       title="PostgreSQL firewall does not allow all Azure services or any IP", severity="high",
       benchmarks=[(DATABASE, None)], calls=["postgres_servers", "postgres_firewall"],
       remediation="Remove 0.0.0.0 rules and use private access or specific ranges.")
def pg_fw(ctx):
    out = []
    for s in ctx.list("postgres_servers"):
        bad = [r.get("name") for r in ctx.list("postgres_firewall", scoped=False, id=s["id"])
               if _p(r).get("startIpAddress") == "0.0.0.0"]
        out.append((FAIL if bad else PASS, s.get("location", ""), s["id"],
                    ("Open rules: " + ", ".join(bad)) if bad else "No 0.0.0.0 rules"))
    return out


def _my_param(id, title, sev, name, test, remediation):
    @check(id=f"azure.mysql.{id}", cloud="azure", service="MySQL", title=title, severity=sev,
           benchmarks=[(DATABASE, None)], calls=["mysql_servers", "mysql_config"], remediation=remediation)
    def _f(ctx):
        out = []
        for s in ctx.list("mysql_servers"):
            v = _params(ctx, "mysql_config", s).get(name, "")
            out.append((PASS if test(v) else FAIL, s.get("location", ""), s["id"], f"{name} = {v or 'not set'}"))
        return out
    return _f


_my_param("secure_transport", "require_secure_transport is ON", "high", "require_secure_transport",
          lambda v: v.upper() == "ON", "Server parameters, set require_secure_transport to ON.")
_my_param("tls_version", "Only TLS 1.2 or later is allowed", "medium", "tls_version",
          lambda v: bool(v) and all(t.strip() in ("TLSv1.2", "TLSv1.3") for t in v.split(",")),
          "Server parameters, set tls_version to TLSv1.2 or TLSv1.3 only.")
_my_param("audit_log", "audit_log_enabled is ON", "medium", "audit_log_enabled",
          lambda v: v.upper() == "ON", "Server parameters, set audit_log_enabled to ON.")
_my_param("audit_connection_events", "audit_log_events includes CONNECTION", "low", "audit_log_events",
          lambda v: "CONNECTION" in v.upper(), "Server parameters, include CONNECTION in audit_log_events.")


# Cosmos DB ------------------------------------------------------------------------------

def _cosmos_check(id, title, sev, test, describe, remediation):
    @check(id=f"azure.cosmos.{id}", cloud="azure", service="Cosmos DB", title=title, severity=sev,
           benchmarks=[(DATABASE, None)], calls=["cosmos_accounts"], remediation=remediation)
    def _f(ctx):
        return [(PASS if test(_p(a)) else FAIL, a.get("location", ""), a["id"], describe(_p(a)))
                for a in ctx.list("cosmos_accounts")]
    return _f


_cosmos_check("network_restricted", "Cosmos DB restricts network access", "high",
              lambda p: p.get("publicNetworkAccess") == "Disabled" or p.get("isVirtualNetworkFilterEnabled") or bool(p.get("ipRules")),
              lambda p: f"Public {p.get('publicNetworkAccess')}, VNet filter {p.get('isVirtualNetworkFilterEnabled')}, IP rules {len(p.get('ipRules') or [])}",
              "Networking, choose selected networks or disable public access.")
_cosmos_check("entra_auth", "Cosmos DB uses Entra ID and disables local key authentication", "medium",
              lambda p: p.get("disableLocalAuth") is True,
              lambda p: f"disableLocalAuth {p.get('disableLocalAuth')}",
              "Set disableLocalAuth to true once clients use Entra ID RBAC.")
_cosmos_check("metadata_write", "Key based metadata write access is disabled", "low",
              lambda p: p.get("disableKeyBasedMetadataWriteAccess") is True,
              lambda p: f"disableKeyBasedMetadataWriteAccess {p.get('disableKeyBasedMetadataWriteAccess')}",
              "Set disableKeyBasedMetadataWriteAccess to true.")


# Compute: virtual machines and disks ---------------------------------------------------------

@check(id="azure.vm.managed_disks", cloud="azure", service="Virtual Machines",
       title="Virtual machines use managed disks", severity="medium",
       benchmarks=[(COMPUTE, None)], calls=["virtual_machines"],
       remediation="Convert the VM to managed disks.")
def vm_managed(ctx):
    out = []
    for vm in ctx.list("virtual_machines"):
        od = (_p(vm).get("storageProfile") or {}).get("osDisk") or {}
        ok = bool(od.get("managedDisk"))
        out.append((PASS if ok else FAIL, vm.get("location", ""), vm["id"], "Managed" if ok else "Unmanaged VHD"))
    return out


@check(id="azure.vm.trusted_launch", cloud="azure", service="Virtual Machines",
       title="Virtual machines use Trusted Launch with Secure Boot and vTPM", severity="medium",
       benchmarks=[(COMPUTE, None)], calls=["virtual_machines"],
       remediation="Enable Trusted Launch (Secure Boot and vTPM) on supported VMs.")
def vm_trusted(ctx):
    out = []
    for vm in ctx.list("virtual_machines"):
        sp = _p(vm).get("securityProfile") or {}
        uefi = sp.get("uefiSettings") or {}
        ok = sp.get("securityType") in ("TrustedLaunch", "ConfidentialVM") and uefi.get("secureBootEnabled") and uefi.get("vTpmEnabled")
        out.append((PASS if ok else FAIL, vm.get("location", ""), vm["id"],
                    f"Security type {sp.get('securityType', 'Standard')}, secure boot {uefi.get('secureBootEnabled')}, vTPM {uefi.get('vTpmEnabled')}"))
    return out


@check(id="azure.vm.encryption_at_host", cloud="azure", service="Virtual Machines",
       title="Encryption at host is enabled on virtual machines", severity="low",
       benchmarks=[(COMPUTE, None)], calls=["virtual_machines"],
       remediation="Stop the VM and enable encryption at host.")
def vm_eah(ctx):
    return [(PASS if (_p(vm).get("securityProfile") or {}).get("encryptionAtHost") else FAIL, vm.get("location", ""), vm["id"],
             f"Encryption at host {(_p(vm).get('securityProfile') or {}).get('encryptionAtHost', False)}")
            for vm in ctx.list("virtual_machines")]


@check(id="azure.disk.cmk_encryption", cloud="azure", service="Disks",
       title="Managed disks are encrypted with customer managed keys", severity="low",
       benchmarks=[(COMPUTE, None)], calls=["disks"],
       remediation="Use a disk encryption set with a Key Vault key.")
def disk_cmk(ctx):
    out = []
    for d in ctx.list("disks"):
        t = (_p(d).get("encryption") or {}).get("type", "EncryptionAtRestWithPlatformKey")
        ok = "CustomerKey" in t
        out.append((PASS if ok else FAIL, d.get("location", ""), d["id"], f"Encryption {t}"))
    return out


@check(id="azure.disk.no_public_access", cloud="azure", service="Disks",
       title="Managed disks do not allow public network import or export", severity="medium",
       benchmarks=[(COMPUTE, None)], calls=["disks"],
       remediation="Set network access to private (disk access) or deny all.")
def disk_public(ctx):
    out = []
    for d in ctx.list("disks"):
        p = _p(d)
        nap, pna = p.get("networkAccessPolicy", "AllowAll"), p.get("publicNetworkAccess", "Enabled")
        ok = nap in ("DenyAll", "AllowPrivate") or pna == "Disabled"
        out.append((PASS if ok else FAIL, d.get("location", ""), d["id"], f"Network access policy {nap}, public network access {pna}"))
    return out


@check(id="azure.disk.unattached", cloud="azure", service="Disks",
       title="Unattached managed disks are reviewed", severity="info",
       benchmarks=[(COMPUTE, None)], calls=["disks"], manual=True,
       remediation="Delete disks that are no longer needed, or confirm they are encrypted and required.")
def disk_unattached(ctx):
    return [("MANUAL", d.get("location", ""), d["id"], "Disk is unattached")
            for d in ctx.list("disks") if _p(d).get("diskState") == "Unattached"]


# Compute: App Service -----------------------------------------------------------------------

def _apps(ctx):
    return ctx.list("web_apps")


def _cfg(ctx, app):
    return _p(ctx.get("web_config", id=app["id"]))


def _app_check(id, title, sev, test, describe, remediation, needs_cfg=True):
    calls = ["web_apps", "web_config"] if needs_cfg else ["web_apps"]

    @check(id=f"azure.appservice.{id}", cloud="azure", service="App Service", title=title, severity=sev,
           benchmarks=[(COMPUTE, None)], calls=calls, remediation=remediation)
    def _f(ctx):
        out = []
        for app in _apps(ctx):
            cfg = _cfg(ctx, app) if needs_cfg else {}
            out.append((PASS if test(_p(app), cfg, app) else FAIL, app.get("location", ""), app["id"],
                        describe(_p(app), cfg, app)))
        return out
    return _f


_app_check("https_only", "HTTPS only is enabled", "high",
           lambda p, c, a: p.get("httpsOnly") is True, lambda p, c, a: f"httpsOnly {p.get('httpsOnly')}",
           "Configuration, General settings, HTTPS Only On.", needs_cfg=False)
_app_check("min_tls", "Minimum inbound TLS version is 1.2 or higher", "medium",
           lambda p, c, a: c.get("minTlsVersion") in ("1.2", "1.3"), lambda p, c, a: f"minTlsVersion {c.get('minTlsVersion')}",
           "Configuration, General settings, minimum inbound TLS 1.2.")
_app_check("ftp_disabled", "FTP is disabled or FTPS only", "medium",
           lambda p, c, a: c.get("ftpsState") in ("Disabled", "FtpsOnly"), lambda p, c, a: f"ftpsState {c.get('ftpsState')}",
           "Configuration, General settings, FTP state Disabled.")
_app_check("remote_debugging_off", "Remote debugging is off", "medium",
           lambda p, c, a: not c.get("remoteDebuggingEnabled"), lambda p, c, a: f"remoteDebuggingEnabled {c.get('remoteDebuggingEnabled')}",
           "Configuration, General settings, Remote debugging Off.")
_app_check("http2", "HTTP 2.0 is enabled", "low",
           lambda p, c, a: c.get("http20Enabled") is True, lambda p, c, a: f"http20Enabled {c.get('http20Enabled')}",
           "Configuration, General settings, HTTP version 2.0.")
_app_check("managed_identity", "A managed identity is assigned", "low",
           lambda p, c, a: (a.get("identity") or {}).get("type", "None") != "None",
           lambda p, c, a: f"Identity {(a.get('identity') or {}).get('type', 'None')}",
           "Identity, turn on system assigned or attach a user assigned identity.", needs_cfg=False)
_app_check("public_access", "Public network access is disabled or restricted", "low",
           lambda p, c, a: p.get("publicNetworkAccess") == "Disabled" or any(r.get("action") == "Deny" and r.get("ipAddress") == "Any" for r in (c.get("ipSecurityRestrictions") or [])),
           lambda p, c, a: f"publicNetworkAccess {p.get('publicNetworkAccess')}, {len(c.get('ipSecurityRestrictions') or [])} access restriction rule(s)",
           "Networking, restrict public access or use private endpoints.")

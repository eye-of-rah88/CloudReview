# Copyright (c) 2026 [COPYRIGHT HOLDER]. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""Least privilege permissions, generated from the checks' declared calls so they always match the code."""

from __future__ import annotations

import json

from .engine import REGISTRY

# API operation name -> IAM action, where the two differ.
IAM_ACTION_OVERRIDES = {
    "s3:ListBuckets": "s3:ListAllMyBuckets",
    "s3:GetPublicAccessBlock": "s3:GetBucketPublicAccessBlock",
    "s3control:GetPublicAccessBlock": "s3:GetAccountPublicAccessBlock",
    "efs:DescribeFileSystems": "elasticfilesystem:DescribeFileSystems",
    "accessanalyzer:ListAnalyzers": "access-analyzer:ListAnalyzers",
    "lambda:ListFunctionUrlConfigs": "lambda:ListFunctionUrlConfigs",
    "dynamodb:DescribeContinuousBackups": "dynamodb:DescribeContinuousBackups",
}

# botocore service name -> IAM action prefix, where the two differ.
IAM_PREFIX = {"elbv2": "elasticloadbalancing", "elb": "elasticloadbalancing", "efs": "elasticfilesystem",
              "accessanalyzer": "access-analyzer"}

SETUP_ACTIONS = ["sts:GetCallerIdentity", "ec2:DescribeRegions"]

# Microsoft Graph application permission needed for each Entra ID endpoint. A signed in user with the
# Global Reader directory role can read all of them.
GRAPH_PERMISSIONS = {
    "graph_organization": "Organization.Read.All",
    "graph_security_defaults": "Policy.Read.All",
    "graph_authorization_policy": "Policy.Read.All",
    "graph_conditional_access": "Policy.Read.All",
    "graph_named_locations": "Policy.Read.All",
    "graph_cross_tenant_default": "Policy.Read.All",
    "graph_admin_consent_policy": "Policy.Read.All",
    "graph_auth_methods_policy": "Policy.Read.All",
    "graph_device_registration": "Policy.Read.DeviceConfiguration",
    "graph_group_settings": "Directory.Read.All",
    "graph_dynamic_groups": "Group.Read.All",
    "graph_role_definitions": "RoleManagement.Read.Directory",
    "graph_role_assignments": "RoleManagement.Read.Directory",
    "graph_role_eligibility": "RoleManagement.Read.Directory",
    "graph_directory_object": "Directory.Read.All",
    "graph_applications": "Application.Read.All",
    "graph_service_principals": "Application.Read.All",
    "graph_app_role_assigned_to": "Application.Read.All",
    "graph_oauth2_grants": "Directory.Read.All",
    "graph_guests": "User.Read.All",
    "graph_user_registration": "AuditLog.Read.All",
    "graph_domains": "Domain.Read.All",
}

# Azure endpoint key -> RBAC read action needed. All are '/read' actions covered by the built in Reader role.
AZURE_ACTIONS = {
    "subscriptions": "Microsoft.Resources/subscriptions/read",
    "storage_accounts": "Microsoft.Storage/storageAccounts/read",
    "blob_service": "Microsoft.Storage/storageAccounts/blobServices/read",
    "sql_servers": "Microsoft.Sql/servers/read",
    "sql_auditing": "Microsoft.Sql/servers/auditingSettings/read",
    "sql_alert_policies": "Microsoft.Sql/servers/securityAlertPolicies/read",
    "sql_admins": "Microsoft.Sql/servers/administrators/read",
    "sql_entra_only": "Microsoft.Sql/servers/azureADOnlyAuthentications/read",
    "sql_firewall": "Microsoft.Sql/servers/firewallRules/read",
    "sql_encryption_protector": "Microsoft.Sql/servers/encryptionProtector/read",
    "sql_databases": "Microsoft.Sql/servers/databases/read",
    "sql_tde": "Microsoft.Sql/servers/databases/transparentDataEncryption/read",
    "postgres_servers": "Microsoft.DBforPostgreSQL/flexibleServers/read",
    "postgres_config": "Microsoft.DBforPostgreSQL/flexibleServers/configurations/read",
    "postgres_firewall": "Microsoft.DBforPostgreSQL/flexibleServers/firewallRules/read",
    "mysql_servers": "Microsoft.DBforMySQL/flexibleServers/read",
    "mysql_config": "Microsoft.DBforMySQL/flexibleServers/configurations/read",
    "cosmos_accounts": "Microsoft.DocumentDB/databaseAccounts/read",
    "key_vaults": "Microsoft.KeyVault/vaults/read",
    "web_apps": "Microsoft.Web/sites/Read",
    "web_config": "Microsoft.Web/sites/config/Read",
    "virtual_machines": "Microsoft.Compute/virtualMachines/read",
    "disks": "Microsoft.Compute/disks/read",
    "nsgs": "Microsoft.Network/networkSecurityGroups/read",
    "network_watchers": "Microsoft.Network/networkWatchers/read",
    "flow_logs": "Microsoft.Network/networkWatchers/flowLogs/read",
    "bastion_hosts": "Microsoft.Network/bastionHosts/read",
    "defender_pricings": "Microsoft.Security/pricings/read",
    "security_contacts": "Microsoft.Security/securityContacts/read",
    "security_settings": "Microsoft.Security/settings/read",
    "activity_log_alerts": "Microsoft.Insights/ActivityLogAlerts/Read",
    "subscription_diagnostics": "Microsoft.Insights/DiagnosticSettings/Read",
    "resource_diagnostics": "Microsoft.Insights/DiagnosticSettings/Read",
    "role_definitions": "Microsoft.Authorization/roleDefinitions/read",
    "role_assignments": "Microsoft.Authorization/roleAssignments/read",
    "aks_clusters": "Microsoft.ContainerService/managedClusters/read",
    "virtual_networks": "Microsoft.Network/virtualNetworks/read",
    "web_auth_v2": "Microsoft.Web/sites/config/Read",
}

# Key Vault data plane reads, only with keyvault_items = true. Covered by the built in Key Vault Reader
# role on RBAC vaults, or List permission on keys, secrets and certificates in a vault access policy.
AZURE_DATA_ACTIONS = {
    "kv_keys": "Microsoft.KeyVault/vaults/keys/read",
    "kv_secrets": "Microsoft.KeyVault/vaults/secrets/readMetadata/action",
    "kv_certificates": "Microsoft.KeyVault/vaults/certificates/read",
}


def aws_actions(checks=None) -> list[str]:
    checks = checks or [c for c in REGISTRY.values() if c.cloud == "aws" and not c.opt_in]
    acts = set(SETUP_ACTIONS)
    for c in checks:
        for call in c.calls:
            acts.add(iam_action(call))
    return sorted(acts)


def iam_action(call: str) -> str:
    if call in IAM_ACTION_OVERRIDES:
        return IAM_ACTION_OVERRIDES[call]
    svc, op = call.split(":", 1)
    return f"{IAM_PREFIX.get(svc, svc)}:{op}"


def graph_permissions(checks=None) -> list[str]:
    checks = checks or [c for c in REGISTRY.values() if c.cloud == "entra"]
    return sorted({GRAPH_PERMISSIONS[k] for c in checks for k in c.calls if k in GRAPH_PERMISSIONS})


def aws_policy(checks=None) -> dict:
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "CloudReviewReadOnly",
            "Effect": "Allow",
            "Action": aws_actions(checks),
            "Resource": "*",
        }],
    }


def azure_custom_role(checks=None) -> dict:
    checks = checks or [c for c in REGISTRY.values() if c.cloud == "azure" and not c.opt_in]
    acts = {"Microsoft.Resources/subscriptions/read"}
    data = set()
    for c in checks:
        for k in c.calls:
            if k in AZURE_ACTIONS:
                acts.add(AZURE_ACTIONS[k])
            if k in AZURE_DATA_ACTIONS:
                data.add(AZURE_DATA_ACTIONS[k])
    desc = ("Read only access for the CloudReview assessment tool. Includes Key Vault metadata reads "
            "(names and expiry dates only, never secret values)." if data else
            "Read only access for the CloudReview assessment tool. No data plane or secret access.")
    return {
        "Name": "CloudReview Read Only" + (" with Key Vault items" if data else ""),
        "IsCustom": True,
        "Description": desc,
        "Actions": sorted(acts),
        "NotActions": [],
        "DataActions": sorted(data),
        "NotDataActions": [],
        "AssignableScopes": ["/subscriptions/<subscription-id>"],
    }


def dump(obj) -> str:
    return json.dumps(obj, indent=2)

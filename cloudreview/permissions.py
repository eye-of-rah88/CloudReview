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

SETUP_ACTIONS = ["sts:GetCallerIdentity", "ec2:DescribeRegions"]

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
}


def aws_actions(checks=None) -> list[str]:
    checks = checks or [c for c in REGISTRY.values() if c.cloud == "aws"]
    acts = set(SETUP_ACTIONS)
    for c in checks:
        for call in c.calls:
            acts.add(IAM_ACTION_OVERRIDES.get(call, call))
    return sorted(acts)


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
    checks = checks or [c for c in REGISTRY.values() if c.cloud == "azure"]
    acts = {"Microsoft.Resources/subscriptions/read"}
    for c in checks:
        for k in c.calls:
            if k in AZURE_ACTIONS:
                acts.add(AZURE_ACTIONS[k])
    return {
        "Name": "CloudReview Read Only",
        "IsCustom": True,
        "Description": "Read only access for the CloudReview assessment tool. No data plane or secret access.",
        "Actions": sorted(acts),
        "NotActions": [],
        "DataActions": [],
        "NotDataActions": [],
        "AssignableScopes": ["/subscriptions/<subscription-id>"],
    }


def dump(obj) -> str:
    return json.dumps(obj, indent=2)

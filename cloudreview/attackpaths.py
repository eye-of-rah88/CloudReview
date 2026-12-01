# Copyright (c) 2026 [COPYRIGHT HOLDER]. All rights reserved except as granted in LICENSE.md.
# Licensed under the PolyForm Noncommercial License 1.0.0. See LICENSE.md and NOTICE.
"""Attack path mapping.

Reads the results of a run (findings.json) and works out which known attack
chains the failed checks make possible. Each chain is a sequence of steps an
attacker would take, with the MITRE ATT&CK technique for each step, the
findings that enable it, and the fixes that break the chain.

It runs offline on the results only. It makes no cloud calls, so it can be run
again later on a saved run folder:

    python -m cloudreview attack-paths output/cloudreview-<date>

A chain is reported when every one of its required conditions is met in the
same scope (an AWS account, an Azure subscription or an Entra ID tenant). A
condition is met when any check in it FAILED. When a condition is only met by a
MANUAL result, the chain is reported as "review", because a person needs to
confirm it. Optional conditions add evidence but are not needed.

Technique IDs were checked against MITRE ATT&CK Enterprise v20.1.
"""

from __future__ import annotations

import html
import json
from collections import defaultdict
from pathlib import Path

ATTACK_VERSION = "ATT&CK Enterprise v20.1"

TECHNIQUES = {
    "T1078.004": ("Valid Accounts: Cloud Accounts", "Initial Access, Persistence, Privilege Escalation"),
    "T1110.001": ("Brute Force: Password Guessing", "Credential Access"),
    "T1110.003": ("Brute Force: Password Spraying", "Credential Access"),
    "T1133": ("External Remote Services", "Initial Access, Persistence"),
    "T1190": ("Exploit Public-Facing Application", "Initial Access"),
    "T1021.001": ("Remote Services: Remote Desktop Protocol", "Lateral Movement"),
    "T1021.004": ("Remote Services: SSH", "Lateral Movement"),
    "T1552": ("Unsecured Credentials", "Credential Access"),
    "T1552.001": ("Unsecured Credentials: Credentials In Files", "Credential Access"),
    "T1552.005": ("Unsecured Credentials: Cloud Instance Metadata API", "Credential Access"),
    "T1530": ("Data from Cloud Storage", "Collection"),
    "T1537": ("Transfer Data to Cloud Account", "Exfiltration"),
    "T1685.002": ("Disable or Modify Tools: Disable or Modify Cloud Log", "Defense Impairment"),
    "T1098.001": ("Account Manipulation: Additional Cloud Credentials", "Persistence, Privilege Escalation"),
    "T1098.003": ("Account Manipulation: Additional Cloud Roles", "Persistence, Privilege Escalation"),
    "T1528": ("Steal Application Access Token", "Credential Access"),
    "T1550.001": ("Use Alternate Authentication Material: Application Access Token", "Lateral Movement"),
    "T1199": ("Trusted Relationship", "Initial Access"),
    "T1136.003": ("Create Account: Cloud Account", "Persistence"),
    "T1485": ("Data Destruction", "Impact"),
    "T1486": ("Data Encrypted for Impact", "Impact"),
    "T1490": ("Inhibit System Recovery", "Impact"),
    "T1555.006": ("Credentials from Password Stores: Cloud Secrets Management Stores", "Credential Access"),
    "T1525": ("Implant Internal Image", "Persistence"),
    "T1610": ("Deploy Container", "Execution"),
    "T1609": ("Container Administration Command", "Execution"),
    "T1613": ("Container and Resource Discovery", "Discovery"),
    "T1580": ("Cloud Infrastructure Discovery", "Discovery"),
    "T1484.002": ("Domain or Tenant Policy Modification: Trust Modification", "Defense Impairment, Privilege Escalation"),
    "T1556.006": ("Modify Authentication Process: Multi-Factor Authentication", "Defense Impairment, Persistence, Credential Access"),
    "T1621": ("Multi-Factor Authentication Request Generation", "Credential Access"),
    "T1566.002": ("Phishing: Spearphishing Link", "Initial Access"),
    "T1578.002": ("Modify Cloud Compute Infrastructure: Create Cloud Instance", "Defense Impairment"),
    "T1069.003": ("Permission Groups Discovery: Cloud Groups", "Discovery"),
    "T1087.004": ("Account Discovery: Cloud Account", "Discovery"),
    "T1619": ("Cloud Storage Object Discovery", "Discovery"),
    "T1538": ("Cloud Service Dashboard", "Discovery"),
    "T1651": ("Cloud Administration Command", "Execution"),
    "T1496": ("Resource Hijacking", "Impact"),
    "T1648": ("Serverless Execution", "Execution"),
}


def S(stage, technique, text):
    return {"stage": stage, "technique": technique, "text": text}


# requires: list of conditions, each a list of check IDs (any one failing meets it)
# optional: extra checks that add evidence
CHAINS = [
    # AWS ------------------------------------------------------------------------------
    {"id": "AWS-01", "cloud": "aws", "impact": "critical", "likelihood": "high",
     "title": "Internet facing EC2 instance to account takeover through instance metadata",
     "requires": [["aws.ec2.sg_admin_ports_ipv4", "aws.ec2.sg_admin_ports_ipv6", "aws.ec2.sg_high_risk_ports",
                   "aws.ec2.sg_all_ports_open"],
                  ["aws.ec2.imdsv2"],
                  ["aws.ec2.instance_admin_role"]],
     "optional": ["aws.ec2.imds_default_v2", "aws.guardduty.enabled", "aws.ec2.public_ip_instances"],
     "steps": [S("Initial access", "T1190", "Exploit a web application or exposed service on an instance reachable from the internet (for example SSRF)."),
               S("Credential access", "T1552.005", "Read the instance role's temporary credentials from the metadata service, which accepts IMDSv1 requests."),
               S("Privilege escalation", "T1078.004", "Use the role credentials from anywhere. The role is an administrator or can grant itself more rights."),
               S("Persistence", "T1098.001", "Create access keys or a new role so access survives the instance being rebuilt."),
               S("Impact", "T1530", "Read data from S3, RDS snapshots and other services across the account.")]},
    {"id": "AWS-02", "cloud": "aws", "impact": "critical", "likelihood": "medium",
     "title": "Leaked long lived access key to privilege escalation",
     "requires": [["aws.iam.key_rotation", "aws.iam.unused_credentials", "aws.iam.keys_at_setup"],
                  ["aws.iam.privilege_escalation", "aws.iam.no_full_admin_policies", "aws.iam.no_notaction_allow"]],
     "optional": ["aws.iam.user_direct_policies", "aws.monitoring.iam_policy_changes", "aws.guardduty.enabled"],
     "steps": [S("Credential access", "T1552.001", "Find an old or unused access key in source code, CI logs, laptops or a public repository."),
               S("Initial access", "T1078.004", "Sign API calls with the key. No MFA is needed for access keys."),
               S("Discovery", "T1087.004", "List users, roles and policies to find an escalation route."),
               S("Privilege escalation", "T1098.003", "Use the policy actions found (for example iam:CreatePolicyVersion or iam:AttachUserPolicy) to become an administrator."),
               S("Persistence", "T1136.003", "Create a new IAM user or role as a back door.")]},
    {"id": "AWS-03", "cloud": "aws", "impact": "high", "likelihood": "high",
     "title": "Password spraying of console users without MFA",
     "requires": [["aws.iam.console_users_mfa"]],
     "optional": ["aws.iam.password_length", "aws.iam.password_reuse", "aws.monitoring.console_no_mfa",
                  "aws.monitoring.console_auth_failures"],
     "steps": [S("Credential access", "T1110.003", "Try common passwords against the account's console sign in page."),
               S("Initial access", "T1078.004", "Sign in as a user who has a password but no MFA."),
               S("Discovery", "T1538", "Browse the console to map resources and data."),
               S("Collection", "T1530", "Download data the user can reach.")]},
    {"id": "AWS-04", "cloud": "aws", "impact": "critical", "likelihood": "medium",
     "title": "Root user takeover",
     "requires": [["aws.iam.root_mfa", "aws.iam.root_hardware_mfa", "aws.iam.root_access_keys"]],
     "optional": ["aws.iam.root_recent_use", "aws.monitoring.root_usage", "aws.account.security_contact"],
     "steps": [S("Credential access", "T1110.003", "Phish or guess the root password, or find a root access key."),
               S("Initial access", "T1078.004", "Sign in as root, which no IAM policy or SCP in the account can restrict."),
               S("Persistence", "T1098.001", "Add credentials or change the account email to lock the owner out."),
               S("Impact", "T1485", "Delete resources, backups and logs.")]},
    {"id": "AWS-05", "cloud": "aws", "impact": "high", "likelihood": "high",
     "title": "Public S3 data exposure",
     "requires": [["aws.s3.block_public_access"], ["aws.s3.policy_not_public"]],
     "optional": ["aws.cloudtrail.s3_read_events", "aws.macie.enabled", "aws.cloudfront.s3_origin_access"],
     "steps": [S("Discovery", "T1619", "Enumerate bucket contents anonymously."),
               S("Collection", "T1530", "Download objects without any credentials.")]},
    {"id": "AWS-06", "cloud": "aws", "impact": "high", "likelihood": "medium",
     "title": "Public snapshots or images copied to an attacker's account",
     "requires": [["aws.ebs.snapshots_not_public", "aws.rds.snapshots_not_public", "aws.ec2.amis_not_public",
                   "aws.ec2.account_public_sharing_blocked"]],
     "optional": ["aws.ebs.snapshots_encrypted", "aws.ec2.amis_encrypted"],
     "steps": [S("Discovery", "T1580", "Search public snapshots and AMIs for the account ID."),
               S("Exfiltration", "T1537", "Copy the snapshot or image into an attacker controlled account."),
               S("Credential access", "T1552.001", "Mount the copy and read credentials, keys and data from the disk.")]},
    {"id": "AWS-07", "cloud": "aws", "impact": "critical", "likelihood": "medium",
     "title": "Role assumed from outside through a weak trust policy",
     "requires": [["aws.iam.role_trust_public", "aws.iam.oidc_trust_restricted", "aws.iam.role_cross_account_external_id"]],
     "optional": ["aws.iam.privilege_escalation", "aws.iam.no_full_admin_policies"],
     "steps": [S("Initial access", "T1199", "Assume the role from any AWS account, or from any GitHub repository's Actions workflow when the OIDC subject is not pinned."),
               S("Credential access", "T1550.001", "Use the web identity token or role session as the authentication material."),
               S("Privilege escalation", "T1078.004", "Act with the role's permissions inside the account.")]},
    {"id": "AWS-08", "cloud": "aws", "impact": "high", "likelihood": "high",
     "title": "Attacker activity goes unseen",
     "requires": [["aws.cloudtrail.multi_region", "aws.guardduty.enabled", "aws.config.enabled"],
                  ["aws.monitoring.cloudtrail_changes", "aws.monitoring.iam_policy_changes", "aws.securityhub.enabled"]],
     "optional": ["aws.cloudtrail.log_validation", "aws.cloudtrail.kms_encryption", "aws.vpc.flow_logs"],
     "steps": [S("Defense impairment", "T1685.002", "Stop or change CloudTrail and other logs, or work in regions that are not logged."),
               S("Discovery", "T1580", "Enumerate infrastructure without triggering alerts.")]},
    {"id": "AWS-09", "cloud": "aws", "impact": "critical", "likelihood": "medium",
     "title": "Ransomware and destruction with no protected backups",
     "requires": [["aws.backup.vault_lock", "aws.backup.plans"],
                  ["aws.s3.versioning", "aws.s3.mfa_delete", "aws.rds.deletion_protection", "aws.rds.cluster_deletion_protection"]],
     "optional": ["aws.kms.pending_deletion", "aws.iam.privilege_escalation"],
     "steps": [S("Impact", "T1486", "Re-encrypt S3 objects with a customer provided key (SSE-C) or a key the attacker controls."),
               S("Impact", "T1490", "Delete backups, snapshots and object versions so the data cannot be restored."),
               S("Impact", "T1485", "Delete databases and buckets that have no deletion protection.")]},
    {"id": "AWS-10", "cloud": "aws", "impact": "high", "likelihood": "medium",
     "title": "Exposed Lambda function used to run code with a powerful role",
     "requires": [["aws.lambda.not_public", "aws.lambda.url_auth"], ["aws.lambda.admin_role"]],
     "optional": ["aws.lambda.env_secrets", "aws.lambda.supported_runtime"],
     "steps": [S("Initial access", "T1190", "Invoke the function through its public URL or resource policy."),
               S("Execution", "T1648", "Abuse the function's logic to run attacker controlled actions."),
               S("Privilege escalation", "T1078.004", "Act with the function role, which is an administrator or can escalate.")]},
    {"id": "AWS-11", "cloud": "aws", "impact": "high", "likelihood": "high",
     "title": "Database or cache reachable from the internet",
     "requires": [["aws.rds.not_public", "aws.redshift.secure", "aws.ec2.sg_high_risk_ports"]],
     "optional": ["aws.elasticache.redis_auth", "aws.rds.iam_auth", "aws.rds.encrypted"],
     "steps": [S("Initial access", "T1190", "Connect to the database port from the internet."),
               S("Credential access", "T1110.001", "Guess or reuse database passwords, or use an unauthenticated cache."),
               S("Collection", "T1530", "Read or dump the data.")]},
    {"id": "AWS-12", "cloud": "aws", "impact": "high", "likelihood": "medium",
     "title": "Public EKS API used to take over the cluster",
     "requires": [["aws.eks.endpoint_not_public"]],
     "optional": ["aws.eks.audit_logging", "aws.eks.secrets_encryption", "aws.guardduty.protection_plans"],
     "steps": [S("Initial access", "T1078.004", "Reach the API server from the internet with stolen kubeconfig or IAM credentials."),
               S("Discovery", "T1613", "List pods, secrets and service accounts."),
               S("Execution", "T1610", "Deploy a privileged pod, or exec into an existing one."),
               S("Credential access", "T1552.005", "Steal node and pod IAM credentials from the metadata service.")]},
    {"id": "AWS-13", "cloud": "aws", "impact": "high", "likelihood": "low",
     "title": "Poisoned container image deployed without detection",
     "requires": [["aws.ecr.immutable_tags", "aws.ecr.not_public"], ["aws.ecr.scan_on_push", "aws.inspector.enabled"]],
     "optional": [],
     "steps": [S("Persistence", "T1525", "Push a back doored image over a trusted tag."),
               S("Execution", "T1610", "The image runs the next time workloads pull the tag.")]},
    {"id": "AWS-14", "cloud": "aws", "impact": "high", "likelihood": "high",
     "title": "Plain text secrets in instance user data or function settings",
     "requires": [["aws.ec2.userdata_secrets", "aws.lambda.env_secrets"]],
     "optional": ["aws.secretsmanager.rotation"],
     "steps": [S("Credential access", "T1552.001", "Read user data or environment variables with read only access, or from the workload itself."),
               S("Lateral movement", "T1078.004", "Use the secrets against databases, third party services or other accounts.")]},
    {"id": "AWS-15", "cloud": "aws", "impact": "high", "likelihood": "medium",
     "title": "Resource policies open to every AWS account",
     "requires": [["aws.sns.not_public", "aws.sqs.not_public", "aws.kms.not_public", "aws.ecr.not_public", "aws.lambda.not_public"]],
     "optional": [],
     "steps": [S("Initial access", "T1078.004", "Use any AWS account to call the resource directly."),
               S("Collection", "T1530", "Read messages, pull images or use the key to decrypt data.")]},
    {"id": "AWS-16", "cloud": "aws", "impact": "medium", "likelihood": "high",
     "title": "Compromised credentials used for crypto mining or LLM abuse",
     "requires": [["aws.iam.console_users_mfa", "aws.iam.key_rotation", "aws.iam.unused_credentials"],
                  ["aws.guardduty.enabled"]],
     "optional": ["aws.organizations.member"],
     "steps": [S("Initial access", "T1078.004", "Sign in with stolen credentials."),
               S("Defense impairment", "T1578.002", "Launch large instances in unused regions."),
               S("Impact", "T1496", "Mine cryptocurrency or resell model access, billed to the victim.")]},

    # Azure ----------------------------------------------------------------------------
    {"id": "AZ-01", "cloud": "azure", "impact": "critical", "likelihood": "high",
     "title": "Internet exposed VM to subscription takeover through its managed identity",
     "requires": [["azure.network.rdp_restricted", "azure.network.ssh_restricted"],
                  ["azure.iam.privileged_service_principals"]],
     "optional": ["azure.vm.linux_ssh_keys_only", "azure.defender.servers", "azure.network.bastion_present",
                  "azure.network.subnets_have_nsg"],
     "steps": [S("Initial access", "T1133", "Reach RDP or SSH from the internet."),
               S("Credential access", "T1110.001", "Guess the local admin password, or use a leaked key."),
               S("Credential access", "T1552.005", "Request a token for the VM's managed identity from the instance metadata service."),
               S("Privilege escalation", "T1078.004", "Use the identity's Owner or Contributor role on the subscription."),
               S("Execution", "T1651", "Run commands on every other VM with Run Command.")]},
    {"id": "AZ-02", "cloud": "azure", "impact": "high", "likelihood": "high",
     "title": "Storage account data exposed to the internet",
     "requires": [["azure.storage.no_anonymous_blob", "azure.storage.default_deny", "azure.storage.public_network_disabled"]],
     "optional": ["azure.storage.no_shared_key", "azure.storage.sas_expiry_policy", "azure.defender.storage"],
     "steps": [S("Discovery", "T1619", "Enumerate containers and blobs on the public endpoint."),
               S("Collection", "T1530", "Download data anonymously or with a leaked key or SAS token.")]},
    {"id": "AZ-03", "cloud": "azure", "impact": "high", "likelihood": "medium",
     "title": "Leaked storage keys or SAS tokens give lasting data access",
     "requires": [["azure.storage.no_shared_key"], ["azure.storage.sas_expiry_policy", "azure.storage.key_rotation_reminder"]],
     "optional": ["azure.storage.default_deny"],
     "steps": [S("Credential access", "T1552", "Find an account key or long lived SAS token in code, config or a connection string."),
               S("Collection", "T1530", "Read and write data. Shared key access bypasses Entra ID and Conditional Access.")]},
    {"id": "AZ-04", "cloud": "azure", "impact": "critical", "likelihood": "medium",
     "title": "Contributor grants itself access to Key Vault secrets",
     "requires": [["azure.keyvault.rbac"]],
     "optional": ["azure.keyvault.private_access", "azure.keyvault.logging", "azure.defender.key_vault"],
     "steps": [S("Privilege escalation", "T1098.003", "Any identity with Contributor on the vault adds itself to the vault access policy."),
               S("Credential access", "T1555.006", "Read every secret, key and certificate in the vault.")]},
    {"id": "AZ-05", "cloud": "azure", "impact": "high", "likelihood": "high",
     "title": "Attacker activity in the subscription goes unseen",
     "requires": [["azure.monitor.activity_log_export"],
                  ["azure.defender.cspm", "azure.defender.servers", "azure.defender.resource_manager"]],
     "optional": ["azure.monitor.alert_nsg_create_update", "azure.monitor.alert_policy_assignment_delete"],
     "steps": [S("Defense impairment", "T1685.002", "Work knowing the activity log is kept only 90 days and is not exported or alerted on."),
               S("Discovery", "T1580", "Enumerate resources without Defender alerts.")]},
    {"id": "AZ-06", "cloud": "azure", "impact": "critical", "likelihood": "medium",
     "title": "Ransomware and destruction with no recovery",
     "requires": [["azure.keyvault.purge_protection"],
                  ["azure.storage.blob_soft_delete", "azure.storage.container_soft_delete", "azure.storage.blob_versioning"]],
     "optional": ["azure.storage.file_share_soft_delete"],
     "steps": [S("Impact", "T1486", "Encrypt or overwrite blobs and file shares."),
               S("Impact", "T1490", "Purge deleted keys and data so they cannot be recovered."),
               S("Impact", "T1485", "Delete storage containers and vaults.")]},
    {"id": "AZ-07", "cloud": "azure", "impact": "high", "likelihood": "medium",
     "title": "Public AKS API with local accounts used to take over the cluster",
     "requires": [["azure.aks.api_not_public"], ["azure.aks.entra_rbac"]],
     "optional": ["azure.aks.network_policy", "azure.aks.defender_and_policy"],
     "steps": [S("Initial access", "T1078.004", "Reach the API server with a leaked local kubeconfig, which no Conditional Access protects."),
               S("Discovery", "T1613", "List namespaces, secrets and workloads."),
               S("Execution", "T1609", "Exec into pods or deploy a privileged one."),
               S("Credential access", "T1552.005", "Steal managed identity tokens from pods and nodes.")]},
    {"id": "AZ-08", "cloud": "azure", "impact": "high", "likelihood": "low",
     "title": "Container registry abused to plant or steal images",
     "requires": [["azure.acr.admin_user_disabled", "azure.acr.no_anonymous_pull"]],
     "optional": ["azure.acr.public_network_disabled", "azure.defender.containers"],
     "steps": [S("Credential access", "T1552", "Use the shared admin password or pull anonymously."),
               S("Persistence", "T1525", "Push a back doored image that workloads will pull.")]},
    {"id": "AZ-09", "cloud": "azure", "impact": "high", "likelihood": "high",
     "title": "Database reachable from the internet with password sign in",
     "requires": [["azure.sql.firewall", "azure.sql.public_access", "azure.postgres.no_allow_all_azure",
                   "azure.cosmos.network_restricted"],
                  ["azure.sql.entra_only", "azure.cosmos.entra_auth"]],
     "optional": ["azure.sql.auditing", "azure.sql.defender"],
     "steps": [S("Initial access", "T1190", "Connect to the database endpoint from the internet or from any Azure tenant."),
               S("Credential access", "T1110.003", "Spray SQL logins, which Entra ID protections do not cover."),
               S("Collection", "T1530", "Read the data.")]},
    {"id": "AZ-10", "cloud": "azure", "impact": "medium", "likelihood": "high",
     "title": "Azure OpenAI or AI services key used for LLM abuse",
     "requires": [["azure.ai.local_auth_disabled"], ["azure.ai.network_restricted"]],
     "optional": [],
     "steps": [S("Credential access", "T1552", "Find an API key in code or a client application."),
               S("Impact", "T1496", "Run models from anywhere at the victim's cost, or read data sent to them.")]},

    # Entra ID -------------------------------------------------------------------------
    {"id": "EN-01", "cloud": "entra", "impact": "critical", "likelihood": "high",
     "title": "Password spraying succeeds because MFA is not enforced for everyone",
     "requires": [["entra.ca.mfa_all_users", "entra.ca.block_legacy_auth", "entra.security_defaults_or_ca"]],
     "optional": ["entra.ca.exclusions", "entra.lockout_threshold", "entra.banned_passwords", "entra.ca.report_only"],
     "steps": [S("Credential access", "T1110.003", "Spray common passwords, often over legacy protocols or against excluded accounts."),
               S("Initial access", "T1078.004", "Sign in as a user with no MFA requirement."),
               S("Discovery", "T1087.004", "Enumerate users, groups and roles through Microsoft Graph."),
               S("Collection", "T1530", "Read mail, files and Teams data the user can reach.")]},
    {"id": "EN-02", "cloud": "entra", "impact": "critical", "likelihood": "medium",
     "title": "Administrator account takeover",
     "requires": [["entra.ca.mfa_admins", "entra.mfa_registration.admins"]],
     "optional": ["entra.roles.global_admin_count", "entra.roles.pim_in_use", "entra.roles.no_synced_admins",
                  "entra.auth_methods.phishing_resistant"],
     "steps": [S("Credential access", "T1110.003", "Spray or phish an administrator who has no MFA."),
               S("Initial access", "T1078.004", "Sign in with a privileged directory role."),
               S("Persistence", "T1098.003", "Assign roles to attacker controlled accounts or apps."),
               S("Privilege escalation", "T1484.002", "Add a federated domain or change trust settings to sign in as anyone.")]},
    {"id": "EN-03", "cloud": "entra", "impact": "high", "likelihood": "high",
     "title": "Device code phishing steals tokens that bypass MFA",
     "requires": [["entra.ca.device_code_flow"]],
     "optional": ["entra.auth_methods.phishing_resistant", "entra.device_join_mfa"],
     "steps": [S("Initial access", "T1566.002", "Send a link and code that asks the user to sign in at microsoft.com/devicelogin."),
               S("Credential access", "T1528", "Receive the user's access and refresh tokens after they complete MFA."),
               S("Lateral movement", "T1550.001", "Use the tokens against Graph, Exchange and Azure."),
               S("Persistence", "T1098.001", "Register a device or add authentication methods to keep access.")]},
    {"id": "EN-04", "cloud": "entra", "impact": "high", "likelihood": "medium",
     "title": "Illicit consent grant gives an attacker app lasting access to user data",
     "requires": [["entra.user_consent_restricted"]],
     "optional": ["entra.admin_consent_workflow", "entra.apps.admin_consent_grants"],
     "steps": [S("Initial access", "T1566.002", "Send a link to a malicious multi tenant app."),
               S("Credential access", "T1528", "The user consents, and the app receives tokens for their mail and files."),
               S("Collection", "T1530", "Read data through Microsoft Graph without the user's password. Password resets do not remove the grant.")]},
    {"id": "EN-05", "cloud": "entra", "impact": "critical", "likelihood": "medium",
     "title": "Back door credentials on a powerful application",
     "requires": [["entra.apps.high_risk_app_permissions"]],
     "optional": ["entra.apps.sp_credentials", "entra.apps.secret_lifetime", "entra.users_cannot_register_apps",
                  "entra.roles.service_principal_admins"],
     "steps": [S("Persistence", "T1098.001", "Add a secret or certificate to an app that holds high risk Graph permissions."),
               S("Lateral movement", "T1550.001", "Sign in as the app. No user, MFA or Conditional Access is involved."),
               S("Privilege escalation", "T1098.003", "Use permissions such as RoleManagement.ReadWrite.Directory to grant Global Administrator."),
               S("Persistence", "T1136.003", "Create new accounts or apps.")]},
    {"id": "EN-06", "cloud": "entra", "impact": "high", "likelihood": "medium",
     "title": "Guest joins a privileged dynamic group",
     "requires": [["entra.dynamic_groups.rules"], ["entra.guest_invites_restricted", "entra.email_verified_join_off"]],
     "optional": ["entra.guest_access_restricted"],
     "steps": [S("Initial access", "T1078.004", "Get invited, or self sign up, with an email address chosen to match the group rule."),
               S("Discovery", "T1069.003", "Find dynamic groups whose rules match guest or user controlled attributes."),
               S("Privilege escalation", "T1098.003", "Become a member automatically and inherit the group's access and roles.")]},
    {"id": "EN-07", "cloud": "entra", "impact": "medium", "likelihood": "high",
     "title": "Guest accounts used to map the whole directory",
     "requires": [["entra.guest_access_restricted"], ["entra.guest_invites_restricted", "entra.guests.review"]],
     "optional": [],
     "steps": [S("Initial access", "T1078.004", "Use any guest account, or get invited by any member."),
               S("Discovery", "T1087.004", "List all users, including admins and service accounts."),
               S("Discovery", "T1069.003", "List groups and memberships to plan phishing and spraying.")]},
    {"id": "EN-08", "cloud": "entra", "impact": "critical", "likelihood": "medium",
     "title": "On premises compromise carried into the cloud",
     "requires": [["entra.roles.no_synced_admins", "entra.domains.federation"]],
     "optional": ["entra.hybrid_identity"],
     "steps": [S("Initial access", "T1078.004", "Use an on premises account that is synced and holds a cloud admin role."),
               S("Privilege escalation", "T1484.002", "Or forge tokens with the federation server's signing key (Golden SAML)."),
               S("Persistence", "T1098.003", "Assign cloud only admin roles to keep access after on premises recovery.")]},
    {"id": "EN-09", "cloud": "entra", "impact": "critical", "likelihood": "low",
     "title": "Global Administrator elevates to control every Azure subscription",
     "requires": [["entra.ca.mfa_admins", "entra.mfa_registration.admins", "entra.roles.global_admin_count"],
                  ["azure.iam.user_access_admin_restricted", "azure.iam.owner_count"]],
     "optional": ["azure.monitor.activity_log_export"],
     "scope": "tenant",
     "steps": [S("Initial access", "T1078.004", "Take over a Global Administrator."),
               S("Privilege escalation", "T1098.003", "Use 'Access management for Azure resources' to get User Access Administrator at root scope."),
               S("Impact", "T1485", "Grant Owner and delete or encrypt resources in every subscription.")]},
]


def _sev_score(chain):
    w = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    return w.get(chain["impact"], 1) * w.get(chain["likelihood"], 1)


def _scope_keys(data):
    """Map each finding scope to the scope used for chains, plus tenant links for cross cloud chains."""
    tenant_of = {}
    for s in data.get("meta", {}).get("scopes", []):
        if s.get("cloud") == "azure":
            tenant_of[s["id"]] = s.get("tenant", "")
        elif s.get("cloud") == "entra":
            tenant_of[s["id"]] = s["id"]
    return tenant_of


def analyse(data: dict) -> list[dict]:
    """Return the attack paths that the findings make possible."""
    titles = {c["id"]: c["title"] for c in data.get("checks", [])}
    by = defaultdict(lambda: defaultdict(list))  # scope -> check -> findings
    tenant_of = _scope_keys(data)
    for f in data.get("findings", []):
        by[f["scope"]][f["check_id"]].append(f)
        t = tenant_of.get(f["scope"])
        if t:
            by[f"tenant:{t}"][f["check_id"]].append(f)
    results = []
    for chain in CHAINS:
        scopes = [k for k in by if k.startswith("tenant:")] if chain.get("scope") == "tenant" else \
            [k for k in by if not k.startswith("tenant:")]
        for scope in scopes:
            res = by[scope]
            met, review, evidence = True, False, []
            for cond in chain["requires"]:
                fails = [(cid, f) for cid in cond for f in res.get(cid, []) if f["status"] == "FAIL"]
                manual = [(cid, f) for cid in cond for f in res.get(cid, []) if f["status"] == "MANUAL"]
                if fails:
                    evidence += fails
                elif manual:
                    review = True
                    evidence += manual
                else:
                    met = False
                    break
            if not met:
                continue
            extra = [(cid, f) for cid in chain.get("optional", []) for f in res.get(cid, []) if f["status"] in ("FAIL", "MANUAL")]
            grouped = defaultdict(list)
            for cid, f in evidence + extra:
                grouped[cid].append(f)
            breakers = []
            for cond in chain["requires"]:
                failing = {cid: len(grouped[cid]) for cid in cond if grouped.get(cid)}
                if failing:
                    breakers.append({"checks": [{"id": c, "title": titles.get(c, c), "resources": n} for c, n in failing.items()],
                                     "resources": sum(failing.values())})
            breakers.sort(key=lambda b: b["resources"])
            results.append({
                "id": chain["id"], "cloud": chain["cloud"], "title": chain["title"], "scope": scope.replace("tenant:", ""),
                "status": "review" if review else "likely", "impact": chain["impact"], "likelihood": chain["likelihood"],
                "score": _sev_score(chain),
                "steps": [dict(s, name=TECHNIQUES[s["technique"]][0], tactic=TECHNIQUES[s["technique"]][1],
                               url="https://attack.mitre.org/techniques/" + s["technique"].replace(".", "/") + "/")
                          for s in chain["steps"]],
                "evidence": [{"check": cid, "title": titles.get(cid, cid), "required": any(cid in c for c in chain["requires"]),
                              "count": len(fs), "examples": [{"resource": f["resource"], "region": f["region"], "status": f["status"],
                                                              "detail": f["detail"]} for f in fs[:5]]}
                             for cid, fs in grouped.items()],
                "break_the_chain": breakers,
            })
    results.sort(key=lambda r: (r["status"] != "likely", -r["score"], r["id"]))
    return results


# Output ------------------------------------------------------------------------------

def _e(s):
    return html.escape(str(s))


CSS = """
.ap{border:1px solid var(--line);border-radius:10px;padding:14px 16px;margin:14px 0;background:var(--card)}
.ap h3{margin:0 0 6px;font-size:1.05rem}.ap .meta{color:var(--muted);font-size:.85rem;margin-bottom:10px}
.ap ol.steps{list-style:none;padding:0;margin:8px 0;display:flex;flex-wrap:wrap;gap:6px;align-items:stretch}
.ap ol.steps li{border:1px solid var(--line);border-radius:8px;padding:8px 10px;max-width:260px;background:var(--bg);font-size:.85rem}
.ap ol.steps li .ap-stage{font-weight:600;display:block}.ap ol.steps li a{color:var(--accent);text-decoration:none;font-size:.8rem}
.ap ol.steps li.arrow{border:0;background:none;padding:8px 0;align-self:center;color:var(--muted)}
.ap table{width:100%;border-collapse:collapse;font-size:.85rem;margin-top:6px}.ap td,.ap th{border-top:1px solid var(--line);padding:5px 6px;text-align:left;vertical-align:top}
.badge{display:inline-block;border-radius:999px;padding:1px 9px;font-size:.75rem;font-weight:600;margin-right:4px}
.b-critical{background:#b42318;color:#fff}.b-high{background:#c4320a;color:#fff}.b-medium{background:#b54708;color:#fff}.b-low{background:#475467;color:#fff}
.b-likely{background:#7a271a;color:#fff}.b-review{background:#344054;color:#fff}
"""


def html_section(paths: list[dict], standalone_title: str | None = None) -> str:
    out = []
    if not paths:
        out.append("<p>No attack paths were found from this run's results.</p>")
    for p in paths:
        steps = []
        for i, s in enumerate(p["steps"]):
            if i:
                steps.append('<li class="arrow" aria-hidden="true">&#8594;</li>')
            steps.append(f'<li><span class="ap-stage">{_e(s["stage"])}</span>{_e(s["text"])}<br>'
                         f'<a href="{_e(s["url"])}">{_e(s["technique"])} {_e(s["name"])}</a></li>')
        ev = "".join(f'<tr><td>{"Required" if e["required"] else "Adds risk"}</td><td>{_e(e["title"])}<br><code>{_e(e["check"])}</code></td>'
                     f'<td>{e["count"]}</td><td>{"<br>".join(_e(x["resource"]) + " " + _e(x["detail"])[:160] for x in e["examples"])}</td></tr>'
                     for e in p["evidence"])
        brk = "".join("<li>Fix " + " or ".join(_e(c["title"]) + " (" + str(c["resources"]) + ")" for c in b["checks"]) + "</li>"
                      for b in p["break_the_chain"])
        out.append(f'<div class="ap"><h3>{_e(p["id"])} {_e(p["title"])}</h3>'
                   f'<div class="meta"><span class="badge b-{_e(p["status"])}">{"Likely" if p["status"] == "likely" else "Needs review"}</span>'
                   f'<span class="badge b-{_e(p["impact"])}">Impact {_e(p["impact"])}</span>'
                   f'<span class="badge b-{_e(p["likelihood"])}">Likelihood {_e(p["likelihood"])}</span> '
                   f'{_e(p["cloud"].upper())} scope {_e(p["scope"])}</div>'
                   f'<ol class="steps">{"".join(steps)}</ol>'
                   f'<details><summary>Evidence ({len(p["evidence"])} check(s))</summary><table><tr><th></th><th>Check</th><th>Resources</th><th>Examples</th></tr>{ev}</table></details>'
                   f'<p><strong>Break the chain.</strong> Any one of these stops the path. The first needs the fewest changes.</p><ul>{brk}</ul></div>')
    body = "\n".join(out)
    if standalone_title is None:
        return body
    return f"""<!doctype html><html lang="en-GB"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{_e(standalone_title)}</title><style>
:root{{--bg:#fff;--card:#f8f9fb;--line:#d0d5dd;--muted:#475467;--fg:#101828;--accent:#1849a9}}
@media (prefers-color-scheme:dark){{:root{{--bg:#0c111d;--card:#161b26;--line:#333741;--muted:#94969c;--fg:#f5f5f6;--accent:#84adff}}}}
body{{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--fg);margin:0 auto;max-width:1100px;padding:16px}}
{CSS}</style></head><body><h1>{_e(standalone_title)}</h1>
<p>Each path chains failed checks into the steps an attacker would take, mapped to {ATTACK_VERSION}. "Likely" means every
required condition failed. "Needs review" means at least one condition depends on a result a person must confirm.</p>
{body}</body></html>"""


def write(out_dir: Path, data: dict) -> list[dict]:
    paths = analyse(data)
    (out_dir / "attack-paths.json").write_text(json.dumps({"attack_version": ATTACK_VERSION, "paths": paths}, indent=2),
                                              encoding="utf-8")
    (out_dir / "attack-paths.html").write_text(html_section(paths, "CloudReview attack paths"), encoding="utf-8")
    return paths


def run_on_folder(folder: Path) -> list[dict]:
    data = json.loads((folder / "findings.json").read_text(encoding="utf-8"))
    return write(folder, data)

# CloudReview client guide

This guide explains what CloudReview does, what it looks at, and how to run it. It is written for the person in your organisation who will run the tool. You do not need to be a security specialist.

## What the tool does

CloudReview reads the security settings of your AWS accounts and Azure subscriptions and compares them with the security benchmarks published by the Center for Internet Security (CIS). It also runs a set of extra checks that go beyond CIS, and if you ask it to, a full review of your Microsoft Entra ID tenant. It then produces a report showing which settings meet the benchmark and which do not, with advice on how to fix each one.

At the end of the run it looks at all of the findings together and maps out the routes an attacker could realistically chain together to compromise the environment. Each route shows the steps, the matching MITRE ATT&CK techniques and the one or two fixes that would break it.

It works in much the same way as a person clicking through the AWS or Azure console and noting down settings, only faster and more consistently.

## What the tool will never do

The tool is strictly read only. In particular it

* never creates, changes or deletes anything in your cloud accounts or your Entra tenant
* never reads the contents of your data, such as files in S3 buckets or blob storage, database rows or Key Vault secret values
* never calls the Azure operations that reveal keys or connection strings (these are POST operations in Azure, and the tool can only send GET requests)
* never sends your results anywhere. Reports are written to a folder on the machine where you run it, and you decide who to share them with

These rules are enforced in the code, not just promised. Every check declares the exact read calls it needs, and the tool blocks any call that is not on that list before it leaves your machine. The full list of calls, with the matching AWS CLI or Azure CLI command for each one, is in [CHECKS.md](CHECKS.md). Your team can review the code and that list before running anything.

There is one small exception worth knowing about. AWS only provides the IAM credential report (a list of users with their password and access key ages) if one has been generated recently. If none exists, the tool asks AWS to generate it. This does not change any setting, and you can turn it off in the scope file if you prefer.

## What the tool checks

The tool has 301 checks in total. 124 cover AWS, 133 cover Azure and 44 cover Entra ID.

| Cloud | Benchmark | Newest on the CIS website at release | Numbering used by the tool |
|---|---|---|---|
| AWS | CIS Amazon Web Services Foundations | 7.1.0 | 6.0.0 |
| AWS | CIS AWS Compute Services | 2.0.0 | 2.0.0 |
| AWS | CIS AWS Database Services | 2.0.0 | 2.0.0 |
| AWS | CIS AWS Storage Services | 1.0.1 | 1.0.1 |
| Azure | CIS Microsoft Azure Foundations | 7.0.0 | 5.0.0 |
| Azure | CIS Microsoft Azure Compute Services | 2.0.1 | 2.0.1 |
| Azure | CIS Microsoft Azure Database Services | 2.0.1 | 2.0.1 |
| Azure | CIS Microsoft Azure Storage Services | 2.0.0 | 2.0.0 |
| AWS | CloudReview AWS extended checks | not a CIS benchmark | 2.0.0 |
| Azure | CloudReview Azure extended checks | not a CIS benchmark | 2.0.0 |
| Entra ID | CloudReview Entra ID review (only with `--entra`) | not a CIS benchmark | 2.0.0 |

The Foundations numbering is a version or two behind the CIS website because the recommendation numbers are taken from public sources. The settings themselves are still checked, and when newer numbering becomes available it can be added as a check pack without changing the code (see Keeping the benchmarks up to date below).

In plain terms, it looks at the following areas.

**AWS**

* Identity and access. Root user protection and MFA, password policy, unused or old access keys, overly broad admin policies, roles that anyone can assume, cross account trust without an external ID, GitHub and other OIDC trust that is not tied to a repository, and users or roles that can grant themselves more access
* Logging and threat detection. CloudTrail, AWS Config, VPC flow logs, KMS key rotation, CloudWatch alarms, Security Hub, GuardDuty, Inspector and Macie
* Storage and data. S3 public access and encryption, EBS and EFS encryption, public snapshots and AMIs, public SNS topics, SQS queues, ECR repositories and KMS keys
* Networking and compute. Security groups open to the internet including database and remote admin ports, IMDSv2, EKS endpoint exposure and logging, load balancer and CloudFront TLS, API Gateway logging and WAF, Lambda functions with admin roles
* Databases. RDS encryption, public access, backups and deletion protection, DynamoDB, ElastiCache and Redshift
* Organisation wide. AWS Organizations, backup plans and vault lock, Systems Manager coverage, expiring certificates

**Azure**

* Defender for Cloud plans and alerting
* Who holds Owner and User Access Administrator, and service principals with high privilege
* Logging and alert rules for sensitive changes, including Service Health
* Networking. Internet exposed RDP, SSH, UDP and web ports, subnets without a network security group, Application Gateway WAF, DDoS protection, Network Watcher and Bastion
* Storage accounts. Secure transfer, TLS, anonymous access, shared key access, public network access, soft delete, versioning and SMB settings
* Databases. Azure SQL, PostgreSQL, MySQL and Cosmos DB
* Compute and containers. Virtual machines, AKS clusters, Container Registry, App Service, Databricks
* Messaging and AI. Redis, Service Bus, Event Hubs and Azure AI services

**Entra ID (opt in)**

* Conditional Access. MFA for all users, admins and Azure management, legacy authentication, sign in and user risk, device code flow, report only policies, broad exclusions and trusted locations
* External and guest access. Guest permissions, who can invite guests, email verified self join, cross tenant access defaults and a list of guests to review
* Dynamic groups. Every dynamic membership rule is read and flagged where a guest or an ordinary user could make themselves match it, for example rules based on attributes users can edit
* Privileged roles. Global Administrator count, guests, disabled or synced accounts in admin roles, service principals holding admin roles, and whether PIM is used
* Applications and consent. User consent settings, admin consent workflow, apps with high risk Graph permissions, long lived client secrets
* Tenant settings. Who can register apps, create tenants or security groups, read BitLocker keys, password protection, smart lockout, phishing resistant MFA and domain federation

The full list, with what each check reads and how to fix a failure, is in [CHECKS.md](CHECKS.md).

## What you need before you start

1. A computer with Python 3.11 or newer. We recommend Python 3.14. Windows, macOS and Linux all work. You do not need administrator rights to install Python or run the tool.
2. Sign in details with read only access.
   * **AWS.** Either attach the AWS managed policy `SecurityAudit` to the role or user you will use, or create a tighter custom policy from [policies/aws-cloudreview-readonly-policy.json](../policies/aws-cloudreview-readonly-policy.json). Both are read only.
   * **Azure.** Give the account the built in **Reader** role on each subscription to be assessed. A tighter custom Azure role is provided in [policies/azure-cloudreview-readonly-role.json](../policies/azure-cloudreview-readonly-role.json).
   * **Entra ID, only if you will use `--entra`.** The account needs the Entra **Global Reader** directory role. If you run the tool as a service principal instead, grant the Microsoft Graph application permissions listed in [policies/entra-graph-permissions.txt](../policies/entra-graph-permissions.txt). All of them are read permissions.
3. For signing in, the AWS CLI and the Azure CLI are the simplest route, although they are not strictly required. [HOW_TO.md](HOW_TO.md#part-2-how-sign-in-works) explains the other options.

## How to run it

The steps below are the quick route. For a fuller walk through of access, sign in and scope for each cloud, see [HOW_TO.md](HOW_TO.md).

**Step 1. Unpack the tool and install its two dependencies**

On Windows, open Command Prompt (press the Windows key, type `cmd`, press Enter). On macOS or Linux, open a terminal. Go to the folder holding the zip, then run these lines one at a time.

Windows Command Prompt

```
tar -xf cloudreview-2.0.0.zip
cd cloudreview-2.0.0
python -m venv .venv
.venv\Scripts\activate.bat
python -m pip install -r requirements.txt
```

macOS and Linux

```
tar -xf cloudreview-2.0.0.zip
cd cloudreview-2.0.0
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

The only dependencies are the official AWS SDK (boto3) and the official Microsoft sign in library (azure-identity). HOW_TO.md has PowerShell commands, how to check the zip has not been altered, and what to do if `python` is not found.

**Step 2. Sign in**

The tool has no sign in of its own and never asks for a password or key. It reuses a sign in that already exists on the computer. When you sign in with the AWS CLI or Azure CLI, the sign in is saved in your user profile, so you can do it in any terminal window on the same computer, as the same user, and the tool picks it up.

For AWS, use whichever method you normally use. For example, with AWS IAM Identity Center run

```
aws sso login --profile your-profile-name
aws sts get-caller-identity --profile your-profile-name
```

The second command simply confirms which account you are signed in to.

For Azure and Entra ID run

```
az login --tenant your-tenant-id
az account list --output table
```

The second command lists the subscriptions you can see, with their names and IDs. If you cannot open a browser on that machine, add `--use-device-code` to the login command.

If the Azure CLI is not installed, the tool can sign you in itself during the run. Add `--azure-auth browser` to open a browser window, or `--azure-auth device` to get a code you can enter on any device such as your phone. For unattended runs a service principal can be used. All of these are covered in [HOW_TO.md](HOW_TO.md#43-sign-in).

**Step 3. Say what to assess**

Run

```
python -m cloudreview init
```

This creates a file called `scope.toml`. Open it in any text editor. The comments in the file explain each setting. The most common ones are

* `clouds` to choose AWS, Azure or both
* `profiles` or `account_ids` to choose which AWS accounts
* `regions` to limit AWS to the regions you actually use, for example `["eu-west-2", "eu-west-1"]`. Leave it empty to cover every enabled region
* `subscriptions` to choose Azure subscriptions by ID or by name. Leave it empty to cover every subscription you can see
* `resource_groups` if you only want part of a subscription
* `enabled` under `[entra]` to include the Entra ID review

**Step 4. Choose the benchmarks (optional)**

By default every benchmark for the chosen clouds is included. To pick from a menu run

```
python -m cloudreview benchmarks --choose
```

**Step 5. Check the permissions first (optional, recommended)**

```
python -m cloudreview preflight --config scope.toml
```

This signs in and makes one small read call for each permission the assessment needs, then lists any that are missing and which checks need them. It collects nothing and writes nothing. Fix anything it lists as missing, then go on to step 6. The same check also runs automatically at the start of every assessment.

Some permissions can only be tested against a real resource, for example a bucket or a key vault. Where there is none to test against, the check says the permission could not be verified. That is not a problem. It is tested again during the run.

**Step 6. Run the assessment**

```
python -m cloudreview run --config scope.toml
```

You can also override the scope file on the command line, for example

```
python -m cloudreview run --cloud aws --aws-profile prod --regions "eu-west-2,eu-west-1"
python -m cloudreview run --cloud azure --tenant your-tenant-id --subscriptions "Production,Shared Services" --entra
```

Put any list of values in double quotes, separated by commas with no spaces. Subscriptions can be given by name or by ID. Note that once `scope.toml` exists in the folder it is used for every run, and anything given on the command line takes priority over it. Every option, with an example, is listed in [HOW_TO.md](HOW_TO.md#part-9-every-command-and-option-with-examples).

A small estate takes a few minutes. Large estates with many regions or subscriptions take longer.

## Optional extras

These are all off unless you switch them on, and until you do the tool cannot make the calls involved.

| Option | What it adds | Extra access needed |
|---|---|---|
| `--entra` | The Entra ID tenant review described above | Global Reader, or the Graph permissions in `policies/entra-graph-permissions.txt` |
| `--keyvault-items` | Checks that Key Vault keys, secrets and certificates have expiry dates and are not about to expire. Only names and dates are read, never secret values | The Key Vault data actions in `policies/azure-cloudreview-readonly-role-with-keyvault-items.json` |
| `--scan-secrets` | Looks for things that look like passwords or keys in Lambda environment variables and EC2 user data. The report only names where something was found and what kind of pattern matched. The value itself is never saved | `lambda:ListFunctions` and `ec2:DescribeInstanceAttribute`, both in `policies/aws-cloudreview-readonly-policy-with-opt-ins.json` |
| `--no-attack-paths` | Turns off the attack path map if you only want the benchmark results | None |

Each of these can also be set in `scope.toml`.

## Keeping the benchmarks up to date

The CIS recommendation numbers and some of the checks live in check packs, which are small JSON files in the `packs` folder. A new pack can add new checks without any change to the code, and every check in a pack is held to the same read only rules as the rest of the tool.

To see whether CIS or CloudReview have published anything newer, run

```
python -m cloudreview benchmarks --check-updates
```

This only reads the public CIS website and the CloudReview pack list. To see which packs are installed and which one is in use for each benchmark, run

```
python -m cloudreview benchmarks --packs
```

When `--check-updates` reports a newer pack, download it, read what it contains, then approve it. A downloaded pack is never used until it has been approved, and the tool refuses any pack whose contents have changed since approval. For example, if a pack for version 7.1.0 has been published

```
python -m cloudreview benchmarks --download aws-foundations 7.1.0
python -m cloudreview benchmarks --approve aws-foundations 7.1.0
```

If your assessor sends you a pack file directly, use `--install-pack <file>` in place of `--download`.

The approve step prints every check the pack adds and every call those checks would make before it asks you to confirm. If a report has to stay on an older version, pin it in `scope.toml` under `[benchmarks.versions]`.

## What you get back

Each run creates a new dated folder inside `output`. It contains

* `report.html`, a readable report you can open in any browser. It works offline and loads nothing from the internet
* `attack-paths.html` and `attack-paths.json`, the attack path map on its own
* `findings.json`, the complete results for analysis or import into other tools
* `findings.csv`, the same results for a spreadsheet
* `preflight.json`, the result of the permissions check made before collection started
* `errors.json`, a list of anything that went wrong, such as a missing permission, with a suggested fix for each
* `run.log`, a full record of the run, including every API call the tool made

Please send the whole folder back to your assessor. It contains configuration details about your environment, so treat it as confidential and share it securely.

## Understanding the results

| Result | Meaning |
|---|---|
| PASS | The setting meets the benchmark |
| FAIL | The setting does not meet the benchmark |
| MANUAL | The tool found something a person needs to confirm |
| ERROR | The tool could not read the setting, usually because of a missing permission |
| INFO | Background information only |
| NO RESOURCES | There was nothing of that type in scope |

A failed check is not always a problem. There may be a good business reason for a setting, and your assessor will discuss these with you.

The report also lists the CIS recommendations that cannot be checked automatically, so you can see exactly what still needs a person to look at it.

**Attack paths.** Each path is marked either **likely**, where every finding it depends on failed, or **review**, where at least one step rests on a result a person needs to confirm. The paths are worked out from the findings file alone, with no extra calls to your environment, so your assessor can also rebuild them later with

```
python -m cloudreview attack-paths output/<run folder>
```

## If something goes wrong

The tool keeps going when a single check fails, so one missing permission never stops the whole assessment. Whenever something goes wrong it records

* which check was running
* which account, subscription or tenant and which region
* the exact API call that failed
* the error code returned by AWS, Azure or Microsoft Graph, the HTTP status and the request ID (useful if you need to raise a case with AWS or Microsoft support)
* a plain English hint on how to fix it, for example the exact permission that is missing

You will find this in three places.

1. **On screen.** At the end of the run the tool prints a short summary that groups similar problems together. For example, if one permission is missing in ten regions you will see it once with a count of ten, rather than ten separate errors.
2. **In the report.** The HTML report has a Run problems section listing every error and warning with its hint.
3. **In the run folder.** `errors.json` holds the same list in a structured form, and `run.log` holds the full detail, including every API call made and the full technical detail of any unexpected error.

If you want to watch every API call on screen while the tool runs, add `--debug`.

```
python -m cloudreview run --config scope.toml --debug
```

`run.log` always contains the full detail whether or not you use `--debug`.

The logs never contain passwords, access keys, session tokens or Azure access tokens. The tool does not write these anywhere, and as a safeguard every log line is also passed through a filter that removes anything that looks like a credential.

**The most common problems and their fixes**

| What you see | What it means | What to do |
|---|---|---|
| AccessDenied or AuthorizationFailed | The account you signed in with is missing a read permission | Add the permission named in the hint, or attach SecurityAudit (AWS) or Reader (Azure) |
| ExpiredToken, InvalidClientTokenId or HTTP 401 | Your sign in has expired | Sign in again and re-run |
| ProfileNotFound | The AWS profile name in scope.toml does not exist on this computer | Check the name against your AWS config file |
| RegionNotEnabled or OptInRequired | A region in your list is not enabled for the account | Remove it from `regions` or add it to `exclude_regions` |
| HTTP 403 on the Entra ID checks only | The account cannot read tenant settings | Grant the Global Reader directory role, or leave out `--entra` |
| Skipping pack ... not trusted or approved | A pack has been added or changed but not approved | Run the `benchmarks --approve` command shown in the message, after reading what it prints |
| ConnectionError or EndpointConnectionError | The computer cannot reach AWS or Azure | Check your network or proxy. If you use a proxy, set the `HTTPS_PROXY` environment variable |

If you are not sure what an error means, send the whole run folder to your assessor. `run.log` and `errors.json` usually show the cause straight away.

## Common questions

**Will this affect performance or cost anything?**
The tool makes ordinary read requests at a modest rate and backs off automatically if a cloud provider asks it to slow down. These read requests carry no charge in normal use.

**Can we see exactly what it does first?**
Yes. Read [CHECKS.md](CHECKS.md) for every call it makes, and [REVIEWER_NOTES.md](REVIEWER_NOTES.md) for how the read only protection works. You can also run `python -m cloudreview permissions aws`, `python -m cloudreview permissions azure` or `python -m cloudreview permissions entra` to print the exact permissions it needs.

**Can we run it ourselves without the assessor present?**
Yes. That is how it is designed to be used.

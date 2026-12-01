# CloudReview client guide

This guide explains what CloudReview does, what it looks at, and how to run it. It is written for the person in your organisation who will run the tool. You do not need to be a security specialist.

## What the tool does

CloudReview reads the security settings of your AWS accounts and Azure subscriptions and compares them with the security benchmarks published by the Center for Internet Security (CIS). It then produces a report showing which settings meet the benchmark and which do not, with advice on how to fix each one.

It works in much the same way as a person clicking through the AWS or Azure console and noting down settings, only faster and more consistently.

## What the tool will never do

The tool is strictly read only. In particular it

* never creates, changes or deletes anything in your cloud accounts
* never reads the contents of your data, such as files in S3 buckets or blob storage, database rows or Key Vault secrets
* never calls the Azure operations that reveal keys or connection strings (these are POST operations in Azure, and the tool can only send GET requests)
* never sends your results anywhere. Reports are written to a folder on the machine where you run it, and you decide who to share them with

These rules are enforced in the code, not just promised. Every check declares the exact read calls it needs, and the tool blocks any call that is not on that list before it leaves your machine. The full list of calls, with the matching AWS CLI or Azure CLI command for each one, is in [CHECKS.md](CHECKS.md). Your team can review the code and that list before running anything.

There is one small exception worth knowing about. AWS only provides the IAM credential report (a list of users with their password and access key ages) if one has been generated recently. If none exists, the tool asks AWS to generate it. This does not change any setting, and you can turn it off in the scope file if you prefer.

## What the tool checks

The tool covers 164 checks across the following CIS benchmarks.

| Cloud | Benchmark | Version on CIS website at release |
|---|---|---|
| AWS | CIS Amazon Web Services Foundations | 7.1.0 |
| AWS | CIS AWS Compute Services | 2.0.0 |
| AWS | CIS AWS Database Services | 2.0.0 |
| AWS | CIS AWS Storage Services | 1.0.1 |
| Azure | CIS Microsoft Azure Foundations | 7.0.0 |
| Azure | CIS Microsoft Azure Compute Services | 2.0.1 |
| Azure | CIS Microsoft Azure Database Services | 2.0.1 |
| Azure | CIS Microsoft Azure Storage Services | 2.0.0 |

In plain terms, it looks at the following areas.

**AWS (71 checks)**

* Identity and access. Root user protection and MFA, password policy, unused or old access keys, users with direct permissions, overly broad admin policies, IAM Access Analyzer
* Logging and monitoring. CloudTrail coverage and protection, AWS Config, VPC flow logs, KMS key rotation, CloudWatch alarms for sensitive changes, Security Hub
* Storage. S3 public access, encryption in transit, versioning and MFA delete, EBS and EFS encryption, public snapshots
* Networking and compute. Security groups and network ACLs open to the internet, default security groups, IMDSv2 on EC2, public AMIs, Lambda exposure and runtimes
* Databases. RDS encryption, public access, backups, Multi AZ and patching, DynamoDB recovery, ElastiCache and Redshift encryption

**Azure (93 checks)**

* Entra ID tenant settings. Security defaults or Conditional Access, guest access and invitations, who can register apps or create tenants and groups
* Defender for Cloud. Which Defender plans are on, and whether alerts reach the right people
* Logging and monitoring. Activity log export and alert rules for sensitive changes, Key Vault audit logging
* Networking. Internet exposed RDP, SSH, UDP and web ports, Network Watcher, flow log retention, Azure Bastion
* Storage accounts. Secure transfer, TLS version, anonymous access, shared key access, firewall, soft delete and more
* Databases. Azure SQL auditing, Defender, Entra authentication, firewall rules and encryption, plus PostgreSQL, MySQL and Cosmos DB settings
* Compute. Virtual machine disks, Trusted Launch and encryption, and App Service HTTPS, TLS, FTP and debugging settings

The full list, with what each check reads and how to fix a failure, is in [CHECKS.md](CHECKS.md).

## What you need before you start

1. A computer with Python 3.11 or newer. Windows, macOS and Linux all work.
2. Sign in details with read only access.
   * **AWS.** Either attach the AWS managed policy `SecurityAudit` to the role or user you will use, or create a tighter custom policy from [policies/aws-cloudreview-readonly-policy.json](../policies/aws-cloudreview-readonly-policy.json). Both are read only.
   * **Azure.** Give the account the built in **Reader** role on each subscription to be assessed. For the Entra ID tenant checks the account also needs the Entra **Global Reader** role. If you would rather not grant that, the tenant checks can be switched off. A tighter custom Azure role is provided in [policies/azure-cloudreview-readonly-role.json](../policies/azure-cloudreview-readonly-role.json).
3. For signing in, the AWS CLI and the Azure CLI are the simplest route, although they are not strictly required.

## How to run it

**Step 1. Unpack the tool and install its two dependencies**

Open a terminal in the CloudReview folder and run

```
python -m venv .venv
```

Then activate it. On Windows run `.venv\Scripts\activate`. On macOS or Linux run `source .venv/bin/activate`. Then run

```
pip install -r requirements.txt
```

The only dependencies are the official AWS SDK (boto3) and the official Microsoft sign in library (azure-identity).

**Step 2. Sign in**

For AWS, use whichever method you normally use. For example, with AWS IAM Identity Center run

```
aws sso login --profile your-profile-name
aws sts get-caller-identity --profile your-profile-name
```

The second command simply confirms which account you are signed in to.

For Azure run

```
az login --tenant your-tenant-id
az account show
```

If you cannot open a browser on that machine, add `--use-device-code` to the login command.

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

**Step 4. Choose the benchmarks (optional)**

By default every benchmark is included. To pick from a menu run

```
python -m cloudreview benchmarks --choose
```

To see whether CIS has published newer versions than the tool was built against, run

```
python -m cloudreview benchmarks --check-updates
```

This only reads the public CIS website. If a newer version exists, the tool still runs as normal and tells you which benchmark has moved on so it can be updated.

**Step 5. Run the assessment**

```
python -m cloudreview run --config scope.toml
```

You can also override the scope file on the command line, for example

```
python -m cloudreview run --cloud aws --aws-profile prod --regions eu-west-2,eu-west-1
python -m cloudreview run --cloud azure --subscriptions "Production,Shared Services"
```

A small estate takes a few minutes. Large estates with many regions or subscriptions take longer.

## What you get back

Each run creates a new dated folder inside `output`. It contains

* `report.html`, a readable report you can open in any browser. It works offline and loads nothing from the internet
* `findings.json`, the complete results for analysis or import into other tools
* `findings.csv`, the same results for a spreadsheet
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

## If something goes wrong

The tool keeps going when a single check fails, so one missing permission never stops the whole assessment. Whenever something goes wrong it records

* which check was running
* which account or subscription and which region
* the exact API call that failed
* the error code returned by AWS or Azure, the HTTP status and the request ID (useful if you need to raise a case with AWS or Microsoft support)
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
| Errors on the Entra ID checks only | The account cannot read tenant settings | Grant the Global Reader directory role, or add `--no-entra` |
| ConnectionError or EndpointConnectionError | The computer cannot reach AWS or Azure | Check your network or proxy. If you use a proxy, set the `HTTPS_PROXY` environment variable |

If you are not sure what an error means, send the whole run folder to your assessor. `run.log` and `errors.json` usually show the cause straight away.

## Common questions

**Will this affect performance or cost anything?**
The tool makes ordinary read requests at a modest rate and backs off automatically if a cloud provider asks it to slow down. These read requests carry no charge in normal use.

**Can we see exactly what it does first?**
Yes. Read [CHECKS.md](CHECKS.md) for every call it makes, and [REVIEWER_NOTES.md](REVIEWER_NOTES.md) for how the read only protection works. You can also run `python -m cloudreview permissions aws` or `python -m cloudreview permissions azure` to print the exact permissions it needs.

**Can we run it ourselves without the assessor present?**
Yes. That is how it is designed to be used.

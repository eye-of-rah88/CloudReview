# CloudReview compared with ScoutSuite and Powerpipe

Written 1 December 2026, against CloudReview 2.0.0.

## At a glance

CloudReview 2.0.0 covers every automated CIS AWS Foundations 6.0.0 item and about 100 of the 114 automated CIS Azure Foundations 5.0.0 items. Read only access is enforced in its code and it depends on only two official vendor SDKs. ScoutSuite and Powerpipe still cover more cloud providers and more compliance frameworks, and Powerpipe still has more checks overall.

|  | CloudReview 2.0.0 | ScoutSuite | Powerpipe with Turbot compliance mods |
| --- | --- | --- | --- |
| Purpose | CIS review of AWS, Azure and Entra ID, built for handing to clients | Multi cloud configuration audit | Dashboards and compliance benchmarks over SQL queries |
| Clouds | AWS, Azure, Entra ID | AWS, Azure, GCP, Alibaba Cloud, Oracle Cloud, DigitalOcean, Kubernetes | Anything with a Steampipe plugin, including AWS, Azure, Entra ID, GCP and Kubernetes |
| Automated checks for AWS and Azure | 301 (124 AWS, 133 Azure, 44 Entra ID) | 228 rules (147 AWS, 81 Azure) | 1,156 controls (680 AWS, 476 Azure) |
| Newest CIS Foundations implemented | AWS 6.0.0, Azure 5.0.0 | AWS 1.2.0, Azure 1.2.0 | AWS 6.0.0, Azure 5.0.0 |
| CIS service benchmarks | AWS and Azure Compute, Database and Storage | None | AWS Compute 1.0.0 only |
| Attack path mapping | 35 chains mapped to MITRE ATT&CK | None | None |
| Read only enforcement | Every API call allowlisted per check and blocked in code otherwise | Relies on the credentials given | Relies on the credentials given and plugin behaviour |
| Third party code the client must trust | boto3 and azure-identity only | About 55 Python packages | Powerpipe and Steampipe binaries, plugins and an embedded PostgreSQL |
| Licence | PolyForm Noncommercial 1.0.0, commercial licence from the owner | GPL 2.0 | AGPL 3.0 for Powerpipe, Apache 2.0 for the mods |
| Last updated | December 2026 | May 2024 | October to December 2026 |

## Feature by feature

The table takes each main feature of ScoutSuite and Powerpipe in turn and shows how CloudReview handles it.

| Feature | ScoutSuite | Powerpipe | CloudReview 2.0.0 |
| --- | --- | --- | --- |
| Choose what to assess | One account or subscription per run, with region and service filters | Steampipe connections and aggregators across accounts, regions and subscriptions | One scope file covering several AWS accounts, a region restrictor, Azure subscriptions by name or ID, resource groups and locations |
| Several AWS accounts in one run | No, one run per profile | Yes, through aggregator connections | Yes, through several profiles or by assuming one read only role in each listed account |
| Choose which benchmarks run | Pick a ruleset file | Pick a benchmark or framework | Pick benchmarks from a menu, and pin a version per benchmark |
| Keep benchmarks current | Rules change only with a new ScoutSuite release, last in 2024 | Update the mod | Check the CIS website for newer versions, then download, review and approve a hash checked check pack. No code change is needed |
| Write your own checks | JSON rule files | HCL and SQL | Python checks, or declarative rules inside a check pack |
| Tune a check | Rule arguments in the ruleset | Mod variables | Edit the values in a pack rule and approve it again. Python checks need a code change |
| Accept known exceptions | Exceptions file | Not built in, filter in SQL or with tags | Not built in yet |
| Reports | Offline HTML viewer with JSON results | Terminal, dashboard server, and export to HTML, Markdown, CSV, JSON, ASFF and NUnit3 | Offline HTML report, separate attack path page, JSON, CSV, errors file and full run log |
| Items CIS says must be checked by hand | Not listed | Listed as manual controls | Listed in the report so the assessor can see what is left |
| Least privilege permissions | Documents broad read only policies | Uses whatever the plugin credentials allow | Generates a least privilege IAM policy, Azure custom role and Graph permission list from the code |
| Proof of what it does | Read the source | Read the source and the SQL | CHECKS.md lists every API call per check with the matching AWS CLI or Azure CLI command, and REVIEWER_NOTES.md explains the enforcement |
| Error handling | Console output and log | Control errors in the output | Each failure records the check, account, region, API call, error code, request ID and a fix hint, grouped on screen and saved in errors.json |
| Credential safety in logs | Standard logging | Standard logging | Every log line passes through a filter that strips anything resembling a credential |
| Secrets in configuration | Flags possible secrets in EC2 user data | Flags secrets in user data and ECS task definitions | Opt in scan of Lambda variables and EC2 user data that reports only where and what kind, never the value |
| Entra ID | Two rules | 35 controls inside the Azure mod | 44 opt in checks, including Conditional Access gaps, dynamic group rules users can abuse, PIM and app consent |
| Attack paths | None | Relationship graphs in the separate insights mods, not attack chains | 35 attack chains built from the findings, each with ATT&CK techniques and the fixes that break it |

## Check coverage

### CIS benchmarks

CloudReview now matches Powerpipe on the newest public CIS Foundations versions and is the only tool of the three with the CIS service benchmarks. The Foundations counts below use the automated items in Powerpipe's own benchmark lists as the yardstick.

| Benchmark | CloudReview 2.0.0 | Powerpipe | ScoutSuite |
| --- | --- | --- | --- |
| AWS Foundations 6.0.0, 60 automated items | All 60 | All 60 | Not implemented, stops at 1.2.0 |
| Azure Foundations 5.0.0, 114 automated items | About 100, plus three items Powerpipe leaves manual (5.2.3 device code flow, 5.2.5 risky sign ins, 5.28 passwordless methods) | All 114 | Not implemented, stops at 1.2.0 |
| AWS Compute Services | Version 2.0.0 | Version 1.0.0 | None |
| AWS Database Services 2.0.0 | Yes | None | None |
| AWS Storage Services 1.0.1 | Yes | None | None |
| Azure Compute Services 2.0.1 | Yes | None | None |
| Azure Database Services 2.0.1 | Yes | None | None |
| Azure Storage Services 2.0.0 | Yes | None | None |
| Newer CIS Foundations (AWS 7.1.0, Azure 7.0.0) | Detected by the update check, numbering to follow as a check pack | Not yet | No |

Other frameworks are a different story. Powerpipe also maps its controls to NIST 800-53, NIST CSF, PCI DSS, HIPAA, SOC 2, GDPR, FedRAMP, ISO style regulatory sets and AWS Foundational Security Best Practices. CloudReview maps only to CIS plus its own extended checks.

### Services

The counts are automated checks per area. Powerpipe's figures come from its all_controls benchmark and ScoutSuite's from its finding rules.

| Area | CloudReview 2.0.0 | Powerpipe | ScoutSuite |
| --- | --- | --- | --- |
| AWS IAM, Access Analyzer and Organizations | 23 | 58 | 44 |
| AWS EC2, EBS and VPC | 23 | 107 | 37 |
| AWS S3, Macie and storage | 7 | 36 | 9 |
| AWS CloudTrail, CloudWatch, Config and Security Hub | 23 | 39 | 24 |
| AWS GuardDuty and Inspector | 3 | 17 | 0 |
| AWS databases (RDS, DynamoDB, ElastiCache, Redshift) | 15 | 78 | 16 |
| AWS containers (EKS, ECR) | 6 | 27 | 0 |
| AWS edge and APIs (ELB, CloudFront, API Gateway, ACM) | 8 | 65 | 15 |
| AWS Lambda, KMS, Secrets Manager, SSM, SNS, SQS, Backup | 15 | 51 | 7 |
| Other AWS services such as OpenSearch, EMR, SageMaker, Glue and WAF | 0 | over 200 | 3 |
| Azure Defender for Cloud | 17 | 26 | 9 |
| Azure access control and Entra ID | 49 (5 plus 44 opt in) | 35 | 4 |
| Azure Monitor and logging | 12 | 28 | 6 |
| Azure networking | 16 | 49 | 7 |
| Azure storage | 20 | 38 | 7 |
| Azure Key Vault | 8 | 19 | 4 |
| Azure databases (SQL, PostgreSQL, MySQL, Cosmos DB) | 22 | 62 | 31 |
| Azure compute (VMs, disks, App Service) | 17 | 99 | 17 |
| Azure containers and data (AKS, Container Registry, Databricks) | 10 | 34 | 0 |
| Azure messaging and AI (Redis, Service Bus, Event Hubs, AI services) | 6 | 25 | 0 |
| Other Azure services such as Synapse, Data Factory, HDInsight and API Management | 0 | over 60 | 0 |

Many Powerpipe controls are narrow variations of one idea, for example a separate control per database port or per IAM permission group. The raw counts therefore overstate the difference in what is actually reviewed, but the breadth of services is a real gap.

## What CloudReview does better, and what is extra

### Better

1. **Read only is enforced, not assumed.** Each check declares the exact API calls it needs. The AWS side blocks any other call before it leaves the machine, and the Azure and Entra side can only send HTTPS GET requests. ScoutSuite and Powerpipe are only as read only as the credentials they are given.
2. **Far less third party code to approve.** CloudReview has two dependencies, both official vendor SDKs. ScoutSuite pulls in about 55 Python packages across seven cloud providers. Powerpipe needs its own binary, Steampipe, a plugin per cloud and an embedded PostgreSQL database.
3. **Easy for a client to review before use.** CHECKS.md lists every call each check makes with the equivalent CLI command, so a reviewer can repeat any check by hand. The least privilege IAM policy, Azure role and Graph permission list are generated from the same code, so they cannot drift.
4. **Current CIS coverage.** ScoutSuite's CIS content stopped at version 1.2.0 and the project has not changed since May 2024. CloudReview implements the same Foundations versions as Powerpipe and adds the CIS service benchmarks neither of the others has.
5. **Benchmark updates without code changes.** New CIS numbering and new checks arrive as check packs that are hash checked, shown to the user in full and approved before they run. A report can also be pinned to an older version.
6. **Simple to run.** Python 3.11, a virtual environment, two packages and one scope file. There is no database, plugin install or server to start.
7. **Clearer failure reporting.** Every error records the account or subscription, region, API call, error code, request ID and a plain English fix, so a client can resolve permission problems without the assessor.
8. **Deeper Entra ID review.** The 44 opt in checks go beyond what either tool reads, for example dynamic group rules that a guest or ordinary user can make themselves match, Conditional Access exclusions and report only policies, PIM use, service principals in admin roles and long lived app secrets.

### Extra

- **Attack path mapping.** 35 attack chains are built from the findings and mapped to MITRE ATT&CK. Each chain shows the steps, the findings it depends on and the one or two fixes that break it, marked likely or for review. It needs no extra API calls and can be rebuilt later from the results file.
- **Opt in Key Vault expiry review** that reads only names and dates, never secret values.
- **Opt in secret pattern scan** of Lambda variables and EC2 user data that never stores the value it finds.
- **Manual CIS items listed in the report**, so the assessor and client can see exactly what still needs a person.
- **A plain English client guide** written for the person who runs the tool, not for a security specialist.

## Remaining gaps

These are the areas where CloudReview still falls short. Most of them are things ScoutSuite or Powerpipe already do.

| Gap | Who has it | Effect |
| --- | --- | --- |
| Not yet run against a live AWS account, Azure subscription or Entra tenant. Testing so far uses simulated AWS responses and recorded Azure responses | Both tools have years of field use | The first live runs may need small fixes. A pilot on a test estate is advisable before a client engagement |
| CIS item numbers come from public sources and stop at AWS 6.0.0 and Azure 5.0.0, two versions behind the CIS website | Same limit in Powerpipe | Numbers should be confirmed against the licensed PDFs, then shipped as a 7.x check pack |
| About 14 automated Azure Foundations 5.0.0 items are not covered. These are Databricks subnet NSGs, diagnostic logs, CMK and private endpoints, per user MFA status, activity log storage CMK, flow logs and App Service HTTP logs sent to Log Analytics, Application Insights, VPN Gateway Entra only authentication, Defender attack path notifications, Key Vault automatic key rotation and storage key regeneration | Powerpipe | A small Azure pack would close them |
| Only AWS, Azure and Entra ID | ScoutSuite adds GCP, Alibaba Cloud, Oracle Cloud, DigitalOcean and Kubernetes. Powerpipe covers any Steampipe plugin | Other clouds need a different tool for now |
| Only CIS and CloudReview's own checks | Powerpipe maps to NIST, PCI DSS, HIPAA, SOC 2, GDPR, FedRAMP and AWS Foundational Security Best Practices | Clients wanting a framework report other than CIS would need the results mapped by hand |
| Fewer services. Nothing yet for OpenSearch, EMR, SageMaker, Glue, WAF, Network Firewall, Synapse, Data Factory, API Management and others | Powerpipe | These are usually lower priority, but matter for data platform clients |
| No exceptions or accepted risk file | ScoutSuite | Known accepted findings appear in every run |
| No interactive dashboard or live querying | Powerpipe | The offline HTML report covers most needs and avoids running a local server |
| No ASFF, NUnit or SARIF export for Security Hub or CI pipelines | Powerpipe | JSON and CSV exports can be converted if a client needs it |
| No automatic discovery of every account in an AWS Organization | Neither tool does this natively, though Powerpipe aggregators make many accounts easy to query once configured | Accounts have to be listed in the scope file |
| No comparison between two runs | Powerpipe snapshots can be saved and shared, though comparison is also manual | Progress between assessments has to be compared by hand from the CSV |

The first three rows matter most before a client engagement. The rest are product choices and could be added later if clients ask for them.

## Sources

All three were read from source on 1 December 2026. CloudReview 2.0.0 was taken from the release package. The others were the latest commits of [ScoutSuite](https://github.com/nccgroup/ScoutSuite), [Powerpipe](https://github.com/turbot/powerpipe), [steampipe-mod-aws-compliance](https://github.com/turbot/steampipe-mod-aws-compliance) and [steampipe-mod-azure-compliance](https://github.com/turbot/steampipe-mod-azure-compliance). None of the tools was run against a live estate for this comparison.

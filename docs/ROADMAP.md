# CloudReview roadmap

Written December 2026, against CloudReview 2.0.0.

## Summary

CloudReview 2.0.0 already leads every open source tool surveyed on enforced read only access, small dependency footprint and CIS service benchmark coverage, but Prowler and Powerpipe still lead on breadth of services, compliance frameworks and workflow features. This roadmap sets out six milestones, from v2.1 to v4.0, that close those gaps without giving up what makes CloudReview acceptable to cautious clients.

CloudReview stays a single, reviewable Python tool with two vendor SDKs and no server, database or third party rule content. Everything new, such as framework mapping, exceptions, run comparison and graph based attack paths, is built in house and shipped as code or hash checked check packs.

Development is driven by live engagement use. Each client engagement produces run logs, errors and assessor notes that feed the next release, starting with milestone 1.

## Landscape

Prowler is now the tool to beat. It is the most starred, the most active and the broadest, with 662 AWS checks, 191 Azure checks and 50 AWS compliance frameworks, and it has added graph based attack paths. Powerpipe remains the strongest on framework mapping, and the Microsoft focused tools (Monkey365, Maester, ScubaGear) set the bar for Entra ID and Microsoft 365.

Figures were read from each project's GitHub page, README, changelog or package registry on 3 December 2026. Star counts are rounded as GitHub shows them. Two figures come from an ecosyste.ms snapshot and are marked as older.

| Tool | Type | Clouds | Size of check set | Latest version | Stars | Licence |
| --- | --- | --- | --- | --- | --- | --- |
| [Prowler](https://github.com/prowler-cloud/prowler) | Posture checks and compliance | AWS, Azure, GCP, Kubernetes, M365, GitHub, OCI, Alibaba and nine others | 662 AWS, 191 Azure, 144 M365 | 5.53.0, 27 Nov 2026 | 15.1k | Apache 2.0 |
| [ScoutSuite](https://github.com/nccgroup/ScoutSuite) | Posture checks | AWS, Azure, GCP, others in alpha | 228 AWS and Azure rules | 5.14.0, May 2024 | 7.9k | GPL 2.0 |
| [Powerpipe](https://github.com/turbot/powerpipe) with [AWS](https://github.com/turbot/steampipe-mod-aws-compliance) and [Azure](https://github.com/turbot/steampipe-mod-azure-compliance) compliance mods | SQL benchmarks and dashboards over Steampipe | Any Steampipe plugin | 680 AWS, 476 Azure controls | Powerpipe 1.6.0 (13 Nov 2026), AWS mod 1.14.0, Azure mod 2.6.0 (2 Dec 2026) | 525 | AGPL 3.0, mods Apache 2.0 |
| [CloudSploit](https://github.com/aquasecurity/cloudsploit) | Posture checks | AWS, Azure, GCP, OCI, GitHub | Not stated | 2.0.0, last push April 2025 | 3.5k (2025 snapshot) | GPL 3.0 |
| [Cloud Custodian](https://github.com/cloud-custodian/cloud-custodian) | Policy as code with enforcement actions | AWS, Azure, GCP | Policy library, not a fixed set | c7n 0.9.53, 1 Oct 2026 | 5.8k (2025 snapshot) | Apache 2.0 |
| [Cartography](https://github.com/cartography-cncf/cartography) | Asset and relationship graph in Neo4j | AWS, Azure, GCP, Entra ID, Kubernetes, GitHub, Okta and 30 more | Rules via cartography-rules | 0.145.0, 19 Nov 2026 | 4.2k | Apache 2.0 |
| [PMapper](https://github.com/nccgroup/PMapper) | AWS IAM privilege escalation graph | AWS | Preset privesc queries | 1.1.5, January 2022 | 1.6k | AGPL 3.0 |
| [CloudFox](https://github.com/BishopFox/CloudFox) | Offensive enumeration of attack surface | AWS, Azure, GCP | 34 AWS, 4 Azure, 8 GCP commands | Not shown | Not shown | Not shown |
| [AzureHound](https://github.com/SpecterOps/AzureHound) | Entra ID and Azure collector for BloodHound | Azure, Entra ID | Collector only | Rolling builds | 997 | GPL 3.0 |
| [ROADtools](https://dirkjanm.io/introducing-roadtools-and-roadrecon-azure-ad-exploration-framework/) | Entra ID exploration and offline database | Entra ID | Collector and GUI | roadrecon 2.0.0, 21 May 2026 | Not checked | MIT |
| [Monkey365](https://github.com/silverhack/monkey365/releases) | Posture checks in PowerShell | Azure, Entra ID, M365 | 200+ checks | 1.0.5, 23 Oct | Not shown | Not shown |
| [Maester](https://github.com/maester365/maester) | Entra and M365 test framework on Pester | Entra ID, M365 | Not counted | 3.0.0 preview, 2.3.0 stable | 1.2k | MIT |
| [ScubaGear](https://github.com/cisagov/ScubaGear) | CISA baselines for M365 with OPA | M365 and Entra ID | Per product baselines | Not shown | 2.8k | CC0 |
| [Checkov](https://pypi.org/project/checkov/) | Infrastructure as code scanner, not live config | Terraform, CloudFormation, Bicep and others | Not counted here | 3.4.14, 1 Dec 2026 | Not checked | Apache 2.0 |

### What the leaders offer

- **Prowler.** Output in CSV, JSON OCSF, ASFF and HTML, plus SARIF through its GitHub Action. A mutelist for accepted findings, optional fixers that change resources, a ThreatScore for prioritising, a local dashboard and web app, and attack paths built from Cartography data in Neo4j after each AWS scan. Its pyproject lists about 100 dependency entries.
- **Powerpipe.** The widest framework mapping on AWS (CIS, NIST 800-53, 800-171, CSF, PCI DSS 3.2.1 and 4.0, HIPAA, SOC 2, GDPR, FedRAMP, Essential Eight, AWS Foundational Security and more), dashboards as code, snapshots and relationship diagrams.
- **ScubaGear.** YAML configuration for exclusions and annotations, NIST 800-53 and ATT&CK mapping per control, and a diff command that compares two runs.
- **Monkey365.** CIS Azure Foundations 6.0.0, Azure Compute 2.0 and Database 2.0, CIS M365 7.0.0 and a separate Entra ruleset of over 100 rules.
- **Maester.** Custom tests, CI pipelines for GitHub, Azure DevOps and GitLab, and alerts to email, Teams and Slack.
- **Cartography, PMapper, AzureHound and CloudFox.** Graph models of identity and reachability, which is where privilege escalation and lateral movement findings come from.

## Gap analysis

The biggest gaps are service breadth, framework mapping and workflow features such as exceptions, run comparison and standard export formats. CloudReview already leads on the things a cautious client asks about first.

### Where CloudReview already leads

| Area | CloudReview 2.0.0 | Best of the others |
| --- | --- | --- |
| Read only enforcement | Every API call allowlisted per check and blocked in code | All others rely on the credentials given. Prowler ships fixers that write to the estate |
| Code the client must trust | Two vendor SDKs | Prowler about 100 dependency entries, Powerpipe needs binaries, plugins and PostgreSQL, Cartography needs Neo4j |
| CIS service benchmarks | AWS and Azure Compute, Database and Storage | Monkey365 has Azure Compute and Database, Powerpipe has AWS Compute 1.0.0 |
| Proof of behaviour | CHECKS.md lists every call with the matching CLI command, permissions generated from code | None offer this |
| Benchmark updates | Hash checked check packs, approved before use, no code change | Rule changes need a new release in every other tool |
| Attack paths without extra software | 35 chains mapped to ATT&CK, built offline from findings | Prowler needs Neo4j and its API worker, and covers AWS only |

### Where CloudReview is behind

| Gap | Who does it | Priority |
| --- | --- | --- |
| Proven across many live estates | All mature tools | Critical, under way through live engagements |
| Newest CIS Foundations (AWS 7.1.0, Azure 7.0.0) | Prowler has CIS AWS 7.0 and Azure 6.0. No surveyed tool has AWS 7.1.0 or Azure 7.0.0 yet | High |
| About 14 automated Azure Foundations 5.0.0 items | Powerpipe | High |
| Accepted risk or exceptions file | Prowler mutelist, ScubaGear YAML, CloudSploit suppress | High |
| Comparison between two runs | ScubaGear diff | High |
| Frameworks beyond CIS (NIST, PCI DSS, ISO 27001, SOC 2, NIS2, Essential Eight, Cyber Essentials) | Prowler, Powerpipe | High |
| Standard exports (OCSF, ASFF, SARIF, JUnit) | Prowler, Powerpipe, CloudSploit | Medium |
| Service breadth (about 300 AWS and Azure checks against Prowler's 853) | Prowler, Powerpipe | Medium, ongoing |
| Identity graph and privilege escalation analysis | PMapper, Cartography, AzureHound, CloudFox | Medium |
| Discovery of all accounts in an AWS Organization or all subscriptions under a management group | Powerpipe aggregators, Prowler | Medium |
| Risk scoring to rank findings | Prowler ThreatScore | Medium |
| Microsoft 365 workloads (Exchange, SharePoint, Teams) | Monkey365, Maester, ScubaGear, Prowler | Low, a separate product decision |
| GCP and Kubernetes | Prowler, ScoutSuite, Powerpipe | Low, a separate product decision |

Remediation that changes resources is deliberately left out. It conflicts with the read only promise and is the main reason a client would refuse Prowler. CloudReview instead gives the exact CLI, portal step or Terraform snippet for the client to apply themselves.

## Guiding principles

Every milestone has to pass these five tests before it ships. They are what make CloudReview acceptable where Prowler and ScoutSuite are not.

1. **Read only, always.** No feature may add a write, delete or tag call. New checks declare their API calls and the allowlist and generated permissions update with them.
2. **No new third party runtime code.** The runtime stays at boto3 and azure-identity. Graph analysis, framework mapping, exports and the report are written in the standard library. Development tools such as pytest and moto are fine because they never ship to the client.
3. **Reviewable in an afternoon.** Each release updates CHECKS.md, REVIEWER_NOTES.md and the generated policies, so a client reviewer can see exactly what changed since the version they approved.
4. **One command for the client.** New features are opt in or on by default without extra setup. No server, database, container or browser session is ever required.
5. **Mapped content, not copied content.** CIS and framework text stays out of the repo. Packs hold item numbers, titles and CloudReview's own rationale, which keeps licensing clean.

## Milestones

Six milestones take CloudReview from field proven to the broadest read only AWS, Azure and Entra reviewer available. Dates are indicative. Each milestone ends with a tagged release, an updated comparison table and a client guide refresh.

| Milestone | Version | Theme | Indicative target |
| --- | --- | --- | --- |
| 1 | 2.1 | Field hardening from live engagement use | December 2026 |
| 2 | 2.2 | Current CIS and full Foundations coverage | January to February 2027 |
| 3 | 2.3 | Assessor workflow with exceptions, run comparison and exports | March 2027 |
| 4 | 3.0 | Framework mapping and risk scoring | April to May 2027 |
| 5 | 3.1 | Identity graph and deeper attack paths | June to July 2027 |
| 6 | 4.0 | Breadth across services, organisation discovery and Microsoft 365 | Second half of 2027 |

### Milestone 1. Field hardening (v2.1)

The goal is a tool that runs cleanly on real client estates with no assessor in the room, shaped by what live engagements show.

- [ ] Collect run logs, errors.json and assessor notes from each live AWS and Azure engagement, with client identifiers removed
- [ ] Fix every error, false positive and false negative found, and add each one as a regression test with recorded responses
- [ ] Add retry with backoff for throttled calls and a per service timeout, reported in errors.json
- [x] Add a pre flight check that tests credentials and permissions before collection starts, and tells the client exactly what is missing
- [ ] Add a progress indicator and an estimated finish time for large estates
- [ ] Keep a LocalStack and moto suite as the baseline that every live fix is tested against

Exit criteria. Two live engagements run end to end with no unhandled errors, and every disputed finding is either fixed or explained.

### Milestone 2. Current CIS and full coverage (v2.2)

The goal is to be the first tool in the survey with CIS AWS Foundations 7.1.0 and CIS Azure Foundations 7.0.0.

- [ ] Map item numbers for AWS Foundations 7.1.0 and Azure Foundations 7.0.0 from the licensed PDFs and ship them as check packs
- [ ] Close the 14 remaining automated Azure Foundations 5.0.0 items (Databricks, flow logs to Log Analytics, Application Insights, VPN Gateway Entra auth, Key Vault rotation, storage key regeneration and the rest)
- [ ] Re check the CIS service benchmarks for newer versions and update the packs
- [ ] Add a CIS coverage page to the report showing automated, manual and not implemented items per benchmark

Exit criteria. Every automated item in the newest Foundations benchmarks is implemented or listed with a reason, and the update check reports nothing newer.

### Milestone 3. Assessor workflow (v2.3)

The goal is to match Prowler, ScubaGear and CloudSploit on the features assessors use every engagement.

- [ ] Exceptions file in TOML, matching on check, account or subscription, region and resource, with a reason, owner and expiry date. Excepted findings stay visible but marked
- [ ] Run comparison command that shows new, fixed, unchanged and excepted findings between two result folders, in HTML and CSV
- [ ] Exports in JSON OCSF, ASFF for Security Hub import, SARIF and JUnit, all written with the standard library
- [ ] Remediation guidance per check as CLI, portal steps and a Terraform or Bicep snippet, never run by the tool
- [ ] Executive summary page for the client with counts by severity, benchmark and account

Exit criteria. An assessor can run a retest, suppress agreed exceptions and hand over a comparison report with no manual spreadsheet work.

### Milestone 4. Frameworks and scoring (v3.0)

The goal is to match Powerpipe and Prowler on compliance reporting without pulling in their content.

- [ ] Framework packs that map existing checks to NIST 800-53 rev 5, NIST CSF 2.0, ISO 27001 2022 Annex A, PCI DSS 4.0.1, SOC 2, NIS2, Cyber Essentials and Essential Eight
- [ ] Framework selection in the scope file and the benchmark menu, with a per framework report
- [ ] Risk score per finding using severity, exposure (public, internet facing, cross account) and attack path membership, so the client sees the ten fixes that matter most
- [ ] Map every check to MITRE ATT&CK techniques, not only the attack chains

Exit criteria. A single run produces CIS plus at least four framework reports, and each mapping is traceable to a published control list.

### Milestone 5. Identity graph and attack paths (v3.1)

The goal is to bring PMapper, AzureHound and Cartography style analysis inside CloudReview with no graph database.

- [ ] In memory graph of principals, roles, policies, trust and resources for AWS, using the IAM data already collected
- [ ] AWS privilege escalation detection for the known techniques (PassRole chains, policy version abuse, role trust abuse and similar)
- [ ] Entra and Azure RBAC graph covering role assignments, app ownership, managed identities and group nesting, opt in with the Entra review
- [ ] Cross cloud paths, for example an Entra app with rights over an AWS role through federation
- [ ] Interactive offline graph view in the HTML report, written without external JavaScript libraries

Exit criteria. Attack paths are derived from the graph rather than fixed chains, and results match PMapper on a seeded test account.

### Milestone 6. Breadth (v4.0)

The goal is to pass Prowler's AWS and Azure check count while keeping every check declared and reviewable.

- [ ] AWS services added in priority order. WAF and Network Firewall, OpenSearch, SageMaker and Bedrock, Glue and EMR, Step Functions and EventBridge, Transfer Family
- [ ] Azure services added in priority order. Application Gateway and Front Door WAF, API Management, Synapse, Data Factory, Azure OpenAI and AI Foundry, Logic Apps
- [ ] Optional discovery of all accounts in an AWS Organization and all subscriptions under a management group, still filtered by the scope file
- [ ] Microsoft 365 review as a separate opt in, starting with Exchange Online and SharePoint settings readable through Graph GET calls
- [ ] Decide on GCP as a separate product question once AWS and Azure are complete

Exit criteria. More than 850 AWS and Azure checks, each with declared calls, CLI equivalents and generated permissions.

## Open items

These are questions still being weighed. They are not commitments.

- **A Go port.** A single static Go binary would remove the Python install step for clients and could make the code smaller to review. It would also mean rewriting the AWS and Azure collection and changing the dependency story, since the official Go SDKs would replace boto3 and azure-identity. The case for it will be assessed once milestone 1 is complete, against what live engagements show about installation friction.
- **GCP support.** See milestone 6.

## Ongoing practices

These run alongside every milestone so the lead does not slip once it is gained.

- **Benchmark watch.** Check cisecurity.org for new AWS and Azure benchmark versions each month, and ship a pack within four weeks of a release.
- **Competitor watch.** Re run this survey each quarter against the Prowler, Powerpipe, Monkey365 and Maester changelogs and update [COMPARISON.md](COMPARISON.md).
- **Testing.** Every new check gets a moto or recorded response test for pass, fail and error. A LocalStack run and one live test estate run happen before each release.
- **Release hygiene.** Every release carries a SHA-256 hash, release notes, a CHECKS.md diff and regenerated permissions, so client reviewers only need to read what changed.
- **Live engagement feedback.** Each live engagement ends with a short review of errors, disputed findings and client questions. Each item becomes an issue with a recorded test, with client names and identifiers removed, and is fixed in the next release.

## Sources

All pages were read on 3 December 2026.

- [Prowler repository](https://github.com/prowler-cloud/prowler), [CIS compliance files](https://github.com/prowler-cloud/prowler/tree/master/prowler/compliance), [mutelist docs](https://github.com/prowler-cloud/prowler/blob/master/docs/user-guide/cli/tutorials/mutelist.mdx), [fixer docs](https://github.com/prowler-cloud/prowler/blob/master/docs/user-guide/cli/tutorials/fixer.mdx), [reporting docs](https://github.com/prowler-cloud/prowler/blob/master/docs/user-guide/cli/tutorials/reporting.mdx), [PyPI](https://pypi.org/project/prowler/)
- [ScoutSuite](https://github.com/nccgroup/ScoutSuite)
- [Powerpipe](https://github.com/turbot/powerpipe), [AWS compliance mod](https://github.com/turbot/steampipe-mod-aws-compliance), [Azure compliance mod](https://github.com/turbot/steampipe-mod-azure-compliance)
- [CloudSploit on ecosyste.ms](https://awesome.ecosyste.ms/projects/github.com%2Faquasecurity%2Fcloudsploit)
- [Cloud Custodian on ecosyste.ms](https://awesome.ecosyste.ms/projects/github.com%2Fcloud-custodian%2Fcloud-custodian)
- [Cartography](https://github.com/cartography-cncf/cartography), [PyPI](https://pypi.org/project/cartography/)
- [PMapper](https://github.com/nccgroup/PMapper), [PyPI](https://pypi.org/project/principalmapper/)
- [CloudFox](https://github.com/BishopFox/CloudFox)
- [AzureHound](https://github.com/SpecterOps/AzureHound)
- [ROADtools introduction](https://dirkjanm.io/introducing-roadtools-and-roadrecon-azure-ad-exploration-framework/), [roadrecon on PyPI](https://pypi.org/project/roadrecon/)
- [Monkey365 releases](https://github.com/silverhack/monkey365/releases), [Monkey365 checks overview](https://silverhack.github.io/monkey365/security_checks/overview)
- [Maester](https://github.com/maester365/maester)
- [ScubaGear](https://github.com/cisagov/ScubaGear)
- [Checkov on PyPI](https://pypi.org/project/checkov/)
- [COMPARISON.md](COMPARISON.md) in this repository

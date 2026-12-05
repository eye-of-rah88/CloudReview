# Notes for code reviewers

This page is for the team reviewing CloudReview before it is approved to run. It explains where to look and how the read only promise is enforced.

## Size and dependencies

The tool is about 7,300 lines of Python in the `cloudreview` folder, plus the check packs in `packs`, which are JSON. It needs Python 3.11 or newer. It has two direct runtime dependencies, both official vendor libraries, pinned in `requirements.txt`.

| Package | Publisher | Used for |
|---|---|---|
| boto3 1.44.16 | Amazon Web Services | Signing and sending AWS API requests |
| azure-identity 1.27.0 | Microsoft | Obtaining an access token from the Azure CLI, a device code, a browser sign in or environment variables |

Azure, Microsoft Graph and Key Vault calls are made with the Python standard library (`urllib`), not with the Azure SDKs. This keeps the dependency tree small and means every request is a URL you can read in `cloudreview/azure/client.py`.

The test suite additionally uses `pytest` and `moto` (a local fake of AWS). These are only in `requirements-dev.txt` and are not needed to run an assessment.

## Where to look

| Path | What it holds |
|---|---|
| `cloudreview/engine.py` | The check registry and how checks are selected, including opt in checks |
| `cloudreview/aws/` | The AWS read only guard and the AWS checks |
| `cloudreview/azure/` | The GET only HTTP client, the endpoint table and the Azure checks |
| `cloudreview/entra/` | The Entra ID review, which reuses the Azure client |
| `cloudreview/rules.py` | The interpreter for declarative checks in packs, and the rules a pack must follow |
| `cloudreview/packs.py` | Loading, hash checking, downloading and approving packs |
| `cloudreview/attackpaths.py` | The attack path map, worked out offline from findings |
| `cloudreview/exceptions.py` | Reads the exceptions file of accepted risks and marks matching FAIL results. Makes no cloud calls |
| `cloudreview/compare.py` | The `diff` command, which compares two saved run folders offline |
| `cloudreview/permissions.py` | Generates the IAM policy, Azure role and Graph permission list from the checks |

## How read only is enforced

**AWS, two layers.**

1. `cloudreview/aws/context.py` registers a botocore `before-call` hook on every session. Before any request is signed, the hook checks the operation against an allowlist built from the calls declared by the selected checks plus three setup calls (`sts:GetCallerIdentity`, `sts:AssumeRole` and `ec2:DescribeRegions`). Anything else raises an exception and is never sent.
2. `AwsContext.call()` also refuses any operation that the currently running check has not declared. This means the per check list in `docs/CHECKS.md` is complete.

A test (`tests/test_aws.py`) confirms that every declared operation exists in the botocore service models and starts with `Get`, `List` or `Describe`. There are two documented exceptions. `iam:GenerateCredentialReport` is covered below. `inspector2:BatchGetAccountStatus` is the only way Amazon Inspector offers to read whether it is switched on, and it is a read despite its name. Another test confirms that write calls such as `CreateBucket` and `DeleteUser` are refused.

**Azure and Entra ID, three layers.**

1. `HttpGetClient` in `cloudreview/azure/client.py` only builds GET requests over HTTPS, and only to `management.azure.com` and `graph.microsoft.com`. Any other host is refused. Key Vault hosts (`<name>.vault.azure.net`) are added only when the `keyvault_items` option is on.
2. Every endpoint the tool can reach is listed once in the `ENDPOINTS` table with a fixed API version.
3. `AzureContext` refuses any endpoint the running check has not declared.

Azure operations that return secrets, such as storage account `listKeys`, App Service `config/appsettings/list` or connection string listing, are POST operations, so they cannot be reached. With `keyvault_items` on, the tool lists keys, secrets and certificates to read their names and expiry dates. The secret list operation returns metadata only and never the value, and the tool never calls the operation that reads a secret value.

Graph is called on `/v1.0/` paths only. The Entra review needs read permissions only, listed in `policies/entra-graph-permissions.txt`.

**Pre-flight permissions check.** `cloudreview/preflight.py` runs before collection (and on its own as `cloudreview preflight`). It goes through the same guards as a real run. It runs as a synthetic check that declares the union of the selected checks' calls, so it can make no call a selected check could not. It makes one call per needed permission, asking for the smallest page the API allows, and uses `DryRun` for EC2. Calls that need a resource use a real one where the account has one (S3 buckets, GuardDuty detectors) and otherwise a placeholder name inside the client's own account or subscription (`cloudreview-preflight`), so a probe never touches another account's resource. A refusal is reported as missing. A "not found" answer on a placeholder means the identity was allowed to ask. `iam:GenerateCredentialReport` is never probed, and Key Vault data plane permissions are reported as not verified because they are set per vault. Expect a few `AccessDenied` or not found entries in CloudTrail and the Azure activity log from these probes.

**Opt in checks.** Checks for Entra ID, Key Vault items and secret scanning are flagged as opt in. Until their option is switched on they are not selected, so their calls are not on the allowlist and the guards above refuse them. The default IAM policy and Azure role leave them out. Separate policy files that include them are in `policies`.

**Secret scanning.** With `scan_for_secrets` on, Lambda environment variables and EC2 user data are matched against a small set of patterns in memory. Only the variable names, or for user data the pattern types, are written to the findings. The matched value is never stored or logged.

## Check packs

CIS content is licensed, so the tool does not ship the CIS documents. Recommendation numbers and some checks are held in check packs (`packs/<benchmark>/<version>.json`). A pack can hold three things.

* `references` maps an existing check to a recommendation number
* `manual` lists recommendations that need a person to confirm, so they appear in the report
* `rules` are declarative checks. Each names one read call, which items to look at and a condition to test

Packs cannot contain code. `cloudreview/rules.py` validates every rule before it is registered. An AWS rule may only use a Get, List or Describe operation that exists in botocore. An Azure rule may only use a `/subscriptions/` path or a child of a resource the tool already lists, with a fixed API version and an RBAC action ending in `/read`. Query strings and action paths are refused. An Entra rule may only use a Graph `/v1.0/` path and a permission ending in `.Read.All`. Rule calls then go through the same guards as every other check.

A pack is only loaded if its SHA256 hash is trusted. Shipped packs are listed in `cloudreview/trusted_packs.json`. Downloaded or installed packs go into `packs/pending` and are not loaded until someone runs `benchmarks --approve`, which prints the full contents first and records the hash in `packs/APPROVED.json`. A pack that changes after approval is refused. Downloads must be HTTPS and must match the hash in the published index.

## Attack paths

`cloudreview/attackpaths.py` holds a fixed list of attack chains for AWS, Azure and Entra ID. Each chain names the check results that would make it possible, the attacker's steps, MITRE ATT&CK techniques (Enterprise v20.1) and the fixes that break it. It reads `findings.json` only and makes no calls to any cloud.

## Where each API version came from

The Azure API versions in `ENDPOINTS` were taken from the request builders in the current official Azure SDK for Python packages and checked against the published REST API reference. Graph paths and properties were checked against the official Microsoft Graph v1.0 OpenAPI description (`microsoftgraph/msgraph-metadata`).

AWS operation names and response shapes are checked against the botocore models shipped with the pinned boto3 version by the test suite.

## Network traffic

* AWS. Standard regional and global AWS API endpoints for the services listed in `docs/CHECKS.md`.
* Azure. `management.azure.com` and the Microsoft sign in endpoints used by azure-identity.
* Entra ID, only with `--entra`. `graph.microsoft.com`.
* Key Vault, only with `--keyvault-items`. The vaults found in the subscriptions in scope.
* Optional. `www.cisecurity.org` and the pack index, only when someone runs `benchmarks --check-updates` or `benchmarks --download`. These are plain page reads.

No telemetry is sent. Reports and logs are written to local disk only.

## Logging

`run.log` is written at DEBUG level for every run. It records each AWS API call (operation, region and parameters such as bucket names or ARNs) and each Azure or Graph GET request (host and path), plus error codes, HTTP status and request IDs. It does not record request headers, credentials or tokens. The logging setup is in `cloudreview/cli.py`. Points to note for review

* boto3, botocore, urllib3 and azure library loggers are held at WARNING, so their request and header logging is never enabled
* a `RedactFilter` on every handler removes anything resembling a bearer token, JWT, AWS access key ID, secret key or session token, as a second line of defence
* `external_id` from the scope file is replaced with `[set]` in the log and in findings.json

## Things to be aware of

* `iam:GenerateCredentialReport` asks IAM to build its credential report if none is current. It changes no configuration. Set `generate_credential_report = false` to only read an existing report.
* The Entra ID review is off by default. With a user sign in it needs a directory role such as Global Reader. With a service principal it needs the Graph application permissions in `policies/entra-graph-permissions.txt`. If these are missing those checks report ERROR and everything else still runs.
* CIS recommendation numbers come from the active pack for each benchmark, which `benchmarks --packs` lists. They are matched by section and title from public sources. Confirm numbering against the licensed CIS PDFs before quoting numbers in a formal report.

## How to run the tests

```
pip install -r requirements-dev.txt
python -m pytest -q
```

The tests use local fakes only and make no calls to real AWS, Azure or Microsoft Graph.

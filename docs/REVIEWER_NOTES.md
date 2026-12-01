# Notes for code reviewers

This page is for the team reviewing CloudReview before it is approved to run. It explains where to look and how the read only promise is enforced.

## Size and dependencies

The tool is about 3,000 lines of Python in the `cloudreview` folder. It has two direct runtime dependencies, both official vendor libraries, pinned in `requirements.txt`.

| Package | Publisher | Used for |
|---|---|---|
| boto3 1.44.16 | Amazon Web Services | Signing and sending AWS API requests |
| azure-identity 1.27.0 | Microsoft | Obtaining an Azure access token from the Azure CLI, a device code, a browser sign in or environment variables |

Azure API calls are made with the Python standard library (`urllib`), not with the Azure management SDKs. This keeps the dependency tree small and means every Azure request is a URL you can read in `cloudreview/azure/client.py`.

The test suite additionally uses `pytest` and `moto` (a local fake of AWS). These are only in `requirements-dev.txt` and are not needed to run an assessment.

## How read only is enforced

**AWS, two layers.**

1. `cloudreview/aws/context.py` registers a botocore `before-call` hook on every session. Before any request is signed, the hook checks the operation against an allowlist built from the calls declared by the selected checks plus three setup calls (`sts:GetCallerIdentity`, `sts:AssumeRole` and `ec2:DescribeRegions`). Anything else raises an exception and is never sent.
2. `AwsContext.call()` also refuses any operation that the currently running check has not declared. This means the per check list in `docs/CHECKS.md` is complete.

A test (`tests/test_aws.py`) confirms that every declared operation exists in the botocore service models and starts with `Get`, `List` or `Describe`, with the single documented exception of `iam:GenerateCredentialReport`. Another test confirms that write calls such as `CreateBucket` and `DeleteUser` are refused.

**Azure, three layers.**

1. `HttpGetClient` in `cloudreview/azure/client.py` only builds GET requests and only to `management.azure.com` and `graph.microsoft.com` over HTTPS. Any other host is refused.
2. Every endpoint the tool can reach is listed once in the `ENDPOINTS` table with a fixed API version.
3. `AzureContext` refuses any endpoint the running check has not declared.

Azure operations that return secrets, such as storage account `listKeys`, App Service `config/appsettings/list` or connection string listing, are POST operations, so they cannot be reached. The tool reads Key Vault metadata through Azure Resource Manager only. It never contacts the vault data plane, so it cannot read keys, secrets or certificates.

## Where each API version came from

The Azure API versions in `ENDPOINTS` were taken from the request builders in the current official Azure SDK for Python packages (for example `azure-mgmt-storage` 25.3.0, `azure-mgmt-sql` 4.0.0, `azure-mgmt-network` 33.2.0, `azure-mgmt-compute` 39.0.0, `azure-mgmt-web` 11.0.1). The subscription diagnostic settings version came from `azure-mgmt-monitor` 6.0.2 because version 7 no longer ships that operation. The subscription list version came from `azure-mgmt-resource` 23.1.1.

AWS operation names are checked against the botocore models shipped with the pinned boto3 version by the test suite.

## Network traffic

* AWS. Standard regional and global AWS API endpoints for the services listed in `docs/CHECKS.md`.
* Azure. `management.azure.com`, `graph.microsoft.com` and the Microsoft sign in endpoints used by azure-identity.
* Optional. `www.cisecurity.org`, only when someone runs `python -m cloudreview benchmarks --check-updates`. This is a plain page read to compare version numbers.

No telemetry is sent. Reports and logs are written to local disk only.

## Logging

`run.log` is written at DEBUG level for every run. It records each AWS API call (operation, region and parameters such as bucket names or ARNs) and each Azure GET request (host and path), plus error codes, HTTP status and request IDs. It does not record request headers, credentials or tokens. The logging setup is in `cloudreview/cli.py`. Points to note for review

* boto3, botocore, urllib3 and azure library loggers are held at WARNING, so their request and header logging is never enabled
* a `RedactFilter` on every handler removes anything resembling a bearer token, JWT, AWS access key ID, secret key or session token, as a second line of defence
* `external_id` from the scope file is replaced with `[set]` in the log and in findings.json

## Things to be aware of

* `iam:GenerateCredentialReport` asks IAM to build its credential report if none is current. It changes no configuration. Set `generate_credential_report = false` to only read an existing report.
* The Entra ID checks read `policies/identitySecurityDefaultsEnforcementPolicy`, `policies/authorizationPolicy` and `identity/conditionalAccess/policies` from Microsoft Graph. With a user sign in this needs a directory role such as Global Reader. With a service principal it needs the `Policy.Read.All` application permission. If neither is in place these checks report ERROR and everything else still runs. They can be switched off with `include_entra_checks = false` or `--no-entra`.
* CIS recommendation numbers for AWS Foundations follow the 5.0.0 numbering, which AWS publishes in its Security Hub documentation. The other benchmarks are mapped by section and title. Confirm numbering against the licensed CIS PDFs before quoting numbers in a formal report.

## How to run the tests

```
pip install -r requirements-dev.txt
python -m pytest -q
```

The tests use local fakes only and make no calls to real AWS or Azure.

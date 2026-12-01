# CloudReview

A read only security review tool for AWS and Azure, mapped to the CIS benchmarks.

* 164 checks across CIS AWS Foundations 7.1.0, AWS Compute, Database and Storage Services, and CIS Microsoft Azure Foundations 7.0.0, Compute, Database and Storage Services
* Strictly read only. Every API call is declared per check and anything else is blocked in code
* Easy scoping by AWS account, AWS region, Azure subscription and resource group
* Choose which benchmarks to include, and check the CIS website for newer versions
* Self contained HTML report plus JSON and CSV
* Clear error logging. Every failure records the check, account or subscription, region, API call, error code, request ID and a fix hint, in `errors.json`, `run.log` and the report
* Two dependencies only, both official vendor SDKs

## Quick start

```
python -m venv .venv
source .venv/bin/activate          (on Windows run .venv\Scripts\activate)
pip install -r requirements.txt
python -m cloudreview init
python -m cloudreview run --config scope.toml
```

Then open `output/cloudreview-<date>/report.html`.

## Documents

| Document | For |
|---|---|
| [docs/CLIENT_GUIDE.md](docs/CLIENT_GUIDE.md) | The person running the tool. What it does, what it checks and how to run it |
| [docs/CHECKS.md](docs/CHECKS.md) | Every check, the exact API calls it makes and the equivalent AWS CLI or Azure CLI command |
| [docs/REVIEWER_NOTES.md](docs/REVIEWER_NOTES.md) | Code reviewers. How read only is enforced, dependencies and network traffic |
| [policies/](policies/) | Least privilege AWS IAM policy and Azure custom role, generated from the code |

## Commands

| Command | What it does |
|---|---|
| `python -m cloudreview run` | Run an assessment |
| `python -m cloudreview init` | Create `scope.toml` from the example |
| `python -m cloudreview benchmarks` | List benchmarks and how many checks each has |
| `python -m cloudreview benchmarks --choose` | Pick benchmarks from a menu and save the choice |
| `python -m cloudreview benchmarks --check-updates` | Compare with the versions on the CIS website |
| `python -m cloudreview checks` | List every check |
| `python -m cloudreview permissions aws` | Print the least privilege IAM policy |
| `python -m cloudreview permissions azure` | Print the least privilege Azure custom role |
| `python -m cloudreview docs` | Regenerate `docs/CHECKS.md` and the policy files after changing checks |

Run any command with `--help` for its options.

## Scoping examples

```
# One AWS profile, two regions only
python -m cloudreview run --cloud aws --aws-profile prod --regions eu-west-2,eu-west-1

# Several AWS accounts through a read only role
python -m cloudreview run --cloud aws --aws-profile audit --aws-role CloudReviewReadOnly --aws-accounts 111111111111,222222222222

# Two Azure subscriptions by name, skipping the Entra ID tenant checks
python -m cloudreview run --cloud azure --subscriptions "Production,Shared Services" --no-entra

# Only the storage benchmarks
python -m cloudreview run --benchmarks aws-storage,azure-storage
```

## Logs and troubleshooting

Each run folder contains

| File | Contents |
|---|---|
| `run.log` | Full debug log. Every API call with its region and parameters, timings per check, every error with its code and request ID, and tracebacks for unexpected errors |
| `errors.json` | Structured list of every error and warning, with check, scope, region, API call, error code, HTTP status, request ID and a hint |
| `report.html` | Includes a Run problems section with the same information |

At the end of a run the console prints a grouped summary, so one missing permission across many regions shows as a single line with a count. Add `--debug` to see every API call on screen as well.

Credentials and tokens are never logged. As a safeguard all log output passes through a redaction filter that removes anything resembling a bearer token, AWS access key, secret or session token. Third party library logging is held at WARNING so request headers are never written.

## Granting access

**AWS.** Attach the AWS managed `SecurityAudit` policy, or create the tighter custom policy

```
aws iam create-policy --policy-name CloudReviewReadOnly --policy-document file://policies/aws-cloudreview-readonly-policy.json
```

**Azure.** Assign the built in Reader role on each subscription

```
az role assignment create --assignee <user-sign-in-name-or-object-id> --role "Reader" --scope /subscriptions/<subscription-id>
```

Or create the tighter custom role first, after replacing `<subscription-id>` in the file

```
az role definition create --role-definition @policies/azure-cloudreview-readonly-role.json
```

For the Entra ID tenant checks the account also needs the Global Reader directory role, or `Policy.Read.All` for a service principal.

## Adding or updating checks

Checks live in `cloudreview/aws/checks_*.py` and `cloudreview/azure/checks_*.py`. Each one is a short function with an `@check` decorator that declares its title, severity, CIS mapping and the exact API calls it may use. After a change, run `python -m cloudreview docs` and `python -m pytest -q`.

When CIS publishes a new benchmark version, update `cloudreview/benchmarks.json` and adjust the affected checks.

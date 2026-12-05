# CloudReview

A read only security review tool for AWS, Azure and Microsoft Entra ID, mapped to the CIS benchmarks.

* 301 checks. 124 for AWS, 133 for Azure and 44 for Entra ID, covering the CIS Foundations, Compute, Database and Storage benchmarks for both clouds plus extended checks that go beyond CIS
* An opt in Entra ID review covering Conditional Access, guest and external access, dynamic group membership rules, privileged roles, PIM and app consent
* Attack path mapping. The findings are joined into likely attack chains with MITRE ATT&CK techniques and the fixes that break each one
* Check packs. New CIS versions and new checks can be added as reviewed JSON packs that are hash checked and must be approved before they run
* Strictly read only. Every API call is declared per check and anything else is blocked in code
* Easy scoping by AWS account, AWS region, Azure subscription and resource group
* Choose which benchmarks to include, pin a benchmark version, and check for newer versions
* Self contained HTML report plus JSON and CSV
* Clear error logging. Every failure records the check, account or subscription, region, API call, error code, request ID and a fix hint, in `errors.json`, `run.log` and the report
* Two dependencies only, both official vendor SDKs

## Quick start

**New to CloudReview? [docs/QUICKSTART.md](docs/QUICKSTART.md) gets an AWS, Azure or Entra ID review running in about five minutes.**

The short version

Python 3.11 or newer is needed, and we recommend 3.14. Run these from inside the CloudReview folder.

Windows Command Prompt

```
python -m venv .venv
.venv\Scripts\activate.bat
python -m pip install -r requirements.txt
python -m cloudreview init
python -m cloudreview run
```

Linux and macOS

```
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m cloudreview init
python -m cloudreview run
```

Edit `scope.toml` before the last command. Then open `output/cloudreview-<date>-<time>/report.html`.

CloudReview has no sign in of its own. It reuses an existing `az login` or AWS CLI sign in from any terminal on the same computer and user account, or signs you in to Azure itself with `--azure-auth browser` or `--azure-auth device`. For the full setup, including PowerShell, access, every sign in option and worked examples for every command, follow [docs/HOW_TO.md](docs/HOW_TO.md).

## Documents

| Document | For |
|---|---|
| [docs/QUICKSTART.md](docs/QUICKSTART.md) | Anyone who wants a first report fast. Sign in, scope and run in a few steps |
| [docs/HOW_TO.md](docs/HOW_TO.md) | Step by step setup for AWS, Azure and Entra ID. Access, sign in, scope, running and troubleshooting |
| [docs/CLIENT_GUIDE.md](docs/CLIENT_GUIDE.md) | The person running the tool. What it does, what it checks and how to run it |
| [docs/CHECKS.md](docs/CHECKS.md) | Every check, the exact API calls it makes and the equivalent AWS CLI or Azure CLI command |
| [docs/REVIEWER_NOTES.md](docs/REVIEWER_NOTES.md) | Code reviewers. How read only is enforced, dependencies and network traffic |
| [docs/COMPARISON.md](docs/COMPARISON.md) | Anyone choosing a tool. How CloudReview compares with ScoutSuite and Powerpipe, including the remaining gaps |
| [docs/ROADMAP.md](docs/ROADMAP.md) | Anyone following development. Planned milestones and how CloudReview will match and pass other open source tools |
| [policies/](policies/) | Least privilege AWS IAM policy, Azure custom role and Entra Graph permissions, generated from the code. Versions that include the opt in checks are alongside |

## Commands

| Command | What it does |
|---|---|
| `python -m cloudreview run` | Run an assessment. It starts with the pre-flight permissions check (`--skip-preflight` to leave it out, `--strict-preflight` to stop if anything is missing) |
| `python -m cloudreview preflight` | Check every permission the assessment needs and list what is missing, without collecting anything. Takes the same scope options as `run` |
| `python -m cloudreview init` | Create `scope.toml` from the example |
| `python -m cloudreview benchmarks` | List benchmarks and how many checks each has |
| `python -m cloudreview benchmarks --choose` | Pick benchmarks from a menu and save the choice |
| `python -m cloudreview benchmarks --check-updates` | Compare with the versions on the CIS website and the pack index |
| `python -m cloudreview benchmarks --packs` | List installed check packs and which one is active |
| `python -m cloudreview benchmarks --download <benchmark> <version>` | Download a pack into `packs/pending` after checking its hash |
| `python -m cloudreview benchmarks --install-pack <file>` | Add a pack file you were sent into `packs/pending` |
| `python -m cloudreview benchmarks --approve <benchmark> <version>` | Show what a pending pack contains and approve it so it can run |
| `python -m cloudreview attack-paths <run folder>` | Rebuild the attack path map from an earlier run |
| `python -m cloudreview run --exceptions exceptions.toml` | Mark accepted risks in the results, each with a reason, owner and expiry date |
| `python -m cloudreview exceptions <file>` | Check an exceptions file for mistakes and list each accepted risk and when it expires |
| `python -m cloudreview diff <earlier run> <later run>` | Compare a retest with the first run: new, fixed, unchanged, excepted and not retested findings, in HTML, CSV and JSON |
| `python -m cloudreview checks` | List every check |
| `python -m cloudreview permissions aws` | Print the least privilege IAM policy |
| `python -m cloudreview permissions azure` | Print the least privilege Azure custom role |
| `python -m cloudreview permissions entra` | Print the Microsoft Graph permissions for the Entra review |
| `python -m cloudreview docs` | Regenerate `docs/CHECKS.md` and the policy files after changing checks |

Run any command with `--help` for its options.

## Scoping examples

```
# One AWS profile, two regions only
python -m cloudreview run --cloud aws --aws-profile prod --regions eu-west-2,eu-west-1

# Several AWS accounts through a read only role
python -m cloudreview run --cloud aws --aws-profile audit --aws-role CloudReviewReadOnly --aws-accounts 111111111111,222222222222

# Two Azure subscriptions by name, plus the Entra ID tenant review
python -m cloudreview run --cloud azure --subscriptions "Production,Shared Services" --entra

# Everything, including Key Vault expiry and secret scanning
python -m cloudreview run --entra --keyvault-items --scan-secrets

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

### Sharing a run folder safely

To share a run folder for troubleshooting without exposing the environment, make a redacted copy first. Every subscription, account, resource, user, domain and public IP is replaced with a consistent placeholder, and a private mapping file is written next to the copy, never inside it.

```
python tools/redact_output.py output/cloudreview-20261203-140500 --client "Example Organisation" --client "ExampleOrg"
```

The first argument is the results folder from a run. Each `--client` is a name the organisation goes by, so it can be removed even where it is part of a resource name.

See [Part 11 of HOW_TO.md](docs/HOW_TO.md#part-11-redact-a-run-folder-before-sharing-it) for the full steps.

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

For the Entra ID review (`--entra`) a user account also needs the Global Reader directory role. A service principal needs the Graph application permissions in `policies/entra-graph-permissions.txt`.

The opt in Key Vault item checks need the data actions in `policies/azure-cloudreview-readonly-role-with-keyvault-items.json`.

## Adding or updating checks

Checks live in `cloudreview/aws/checks_*.py`, `cloudreview/azure/checks_*.py` and `cloudreview/entra/checks_entra.py`. Each one is a short function with an `@check` decorator that declares its title, severity, benchmark mapping and the exact API calls it may use. After a change, run `python -m cloudreview docs` and `python -m pytest -q`.

When CIS publishes a new benchmark version, add a pack at `packs/<benchmark>/<version>.json`. It maps existing checks to the new numbers, lists the manual recommendations and can add declarative rules for anything new. The format and the limits on rules are described at the top of `cloudreview/rules.py`. Maintainers then run `python -m cloudreview benchmarks --publish-packs` to refresh `packs/index.json` and the trusted hashes.

## Licence

Copyright (c) 2026 eye-of-rah88. All rights reserved except as granted below.

CloudReview is licensed under the [PolyForm Noncommercial License 1.0.0](LICENSE.md). You may download, change and share it for any noncommercial purpose. Clients of the copyright holder may also run it to assess their own environments during an engagement, as set out in [NOTICE](NOTICE). Any other commercial use, including selling it or offering it as a service, needs a separate written licence from the copyright holder.

Contributions are welcome on the terms in [CONTRIBUTING.md](CONTRIBUTING.md).


# How to set up and run CloudReview

This guide takes you from a fresh download to a finished report for AWS, Azure and Microsoft Entra ID. Each part starts with the short version, which is all most people need. The detail sits underneath for anyone who wants to know exactly what is happening or who is setting the tool up for a team.

You only need the parts for the clouds you are assessing. Part 1 applies to everyone.

* [Part 1. Install the tool](#part-1-install-the-tool)
* [Part 2. AWS](#part-2-aws)
* [Part 3. Azure](#part-3-azure)
* [Part 4. Entra ID](#part-4-entra-id)
* [Part 5. Set the scope](#part-5-set-the-scope)
* [Part 6. Run the assessment](#part-6-run-the-assessment)
* [Part 7. Read the results](#part-7-read-the-results)
* [Part 8. Troubleshooting](#part-8-troubleshooting)

If you want to know how CloudReview differs from ScoutSuite and Powerpipe, see [COMPARISON.md](COMPARISON.md). For a full list of what each check reads, see [CHECKS.md](CHECKS.md).

## How sign in works

CloudReview never asks for, stores or saves credentials of its own. It reuses a sign in you have already made with the official AWS and Azure tools, in the same way as the AWS CLI and Azure CLI do.

* **AWS.** It uses the standard AWS credential chain through boto3. That covers AWS IAM Identity Center (SSO), named profiles, temporary credentials in environment variables and roles assumed from another account. Long lived access keys work but are not needed.
* **Azure and Entra ID.** By default it reuses your `az login` session through Microsoft's own sign in library, azure-identity. A device code, a browser sign in or a service principal can be used instead.

Everything the tool does with that sign in is read only, and it blocks any call that a check has not declared in advance. [REVIEWER_NOTES.md](REVIEWER_NOTES.md) explains how.

## Part 1. Install the tool

**Short version**

```
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m cloudreview --version
```

On Windows replace the second line with `.venv\Scripts\activate`. The last command should print `2.0.0`.

**Detail**

* You need Python 3.11 or newer. Check with `python --version`. On some systems the command is `python3`.
* Run the commands from inside the CloudReview folder, the one that contains `requirements.txt`.
* The virtual environment (`.venv`) keeps the tool's two dependencies separate from anything else on the machine. You need to activate it again each time you open a new terminal.
* The only packages installed are `boto3` and `azure-identity`, at the versions pinned in `requirements.txt`, plus the libraries they depend on.
* You will also want the AWS CLI for AWS, and the Azure CLI for Azure and Entra ID. They are used only to sign in. The tool itself does not call them.

## Part 2. AWS

### 2.1 Give the tool read only access

**Short version.** Attach the AWS managed policy `SecurityAudit` to the user or role you will sign in with.

**Detail.** You have two choices.

1. **SecurityAudit.** This AWS managed policy is read only and covers everything the tool reads. It is the simplest option. For a role, for example

   ```
   aws iam attach-role-policy --role-name CloudReviewReadOnly --policy-arn arn:aws:iam::aws:policy/SecurityAudit
   ```

2. **The tighter custom policy.** `policies/aws-cloudreview-readonly-policy.json` lists only the actions the checks use. It is generated from the code, so it always matches. Create it once and attach it in place of SecurityAudit.

   ```
   aws iam create-policy --policy-name CloudReviewReadOnly --policy-document file://policies/aws-cloudreview-readonly-policy.json
   ```

   If you will use the optional secret scan (`--scan-secrets`), use `policies/aws-cloudreview-readonly-policy-with-opt-ins.json` instead. You can print the policy at any time with `python -m cloudreview permissions aws`.

If you use IAM Identity Center, create a permission set with SecurityAudit or the custom policy and assign it to the accounts in scope.

### 2.2 Sign in

**Short version**

```
aws sso login --profile audit
aws sts get-caller-identity --profile audit
```

The second command shows which account you are signed in to. Change `audit` to your own profile name.

**Detail.** Any normal AWS sign in method works.

| How you sign in | What to give CloudReview |
|---|---|
| IAM Identity Center (SSO) profile | `--aws-profile <profile>` or `profiles = ["<profile>"]` in scope.toml |
| Named profile with a role or keys | The same as above |
| Temporary credentials already in the environment | Nothing. Leave the profile empty |
| One profile per account | A comma separated list, for example `--aws-profile prod,dev,shared` |
| One audit account that assumes a role in every other account | `--aws-profile <audit profile> --aws-role <role name> --aws-accounts <id>,<id>` |

### 2.3 Several accounts through one role (optional)

**Short version.** Create the same read only role in every account to be assessed, let your audit account assume it, then list the accounts.

```
python -m cloudreview run --cloud aws --aws-profile audit --aws-role CloudReviewReadOnly --aws-accounts 111111111111,222222222222
```

**Detail.** In each target account, the role needs SecurityAudit (or the custom policy) and a trust policy that lets your audit identity assume it. A typical trust policy looks like this. Replace the account ID, and keep the external ID if your organisation uses one.

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": {"AWS": "arn:aws:iam::<audit-account-id>:root"},
    "Action": "sts:AssumeRole",
    "Condition": {"StringEquals": {"sts:ExternalId": "<external-id>"}}
  }]
}
```

Put the external ID in `scope.toml` as `external_id`. It is masked in the log and in the report. `sts:AssumeRole` is only called when `assume_role_name` (or `--aws-role`) is set.

### 2.4 Choose regions

Set `regions` in scope.toml or use `--regions eu-west-2,eu-west-1`. If you leave it empty, the tool covers every region enabled for the account. Use `exclude_regions` or `--exclude-regions` to skip some.

## Part 3. Azure

### 3.1 Give the tool read only access

**Short version.** Give the account the built in **Reader** role on each subscription to be assessed.

```
az role assignment create --assignee <user-or-object-id> --role "Reader" --scope /subscriptions/<subscription-id>
```

**Detail.** Reader covers every Azure check. If you would rather use a tighter role, `policies/azure-cloudreview-readonly-role.json` lists only the actions the checks use. Replace `<subscription-id>` in the file, then create it and assign it in place of Reader.

```
az role definition create --role-definition @policies/azure-cloudreview-readonly-role.json
```

The optional Key Vault expiry checks (`--keyvault-items`) also need Key Vault data actions. These are in `policies/azure-cloudreview-readonly-role-with-keyvault-items.json`. They allow names and expiry dates to be read but never secret values. You can print the role at any time with `python -m cloudreview permissions azure`.

### 3.2 Sign in

**Short version**

```
az login --tenant <tenant-id>
az account show
```

If there is no browser on the machine, add `--use-device-code` to the first command.

**Detail.** The sign in method is the `auth` setting in scope.toml, or `--azure-auth` on the command line.

| Setting | What it does |
|---|---|
| `cli` (the default) | Reuses your `az login` session |
| `device` | Shows a code on screen to enter at the Microsoft sign in page |
| `browser` | Opens a browser window to sign in |
| `environment` | Uses a service principal from environment variables (see 4.3) |
| `default` | Tries the azure-identity default chain, which includes environment variables, managed identity and the Azure CLI |

Set `tenant_id` in scope.toml, or use `--tenant`, when your account can see more than one tenant.

### 3.3 Choose subscriptions

Set `subscriptions` in scope.toml or use `--subscriptions`. You can use subscription IDs or display names, for example `--subscriptions "Production,Shared Services"`. Leave it empty to cover every subscription the account can see. You can also narrow to `resource_groups` or `locations`, and skip some with `exclude_subscriptions`.

## Part 4. Entra ID

The Entra ID review is **off by default**. It only runs when you add `--entra` or set `enabled = true` under `[entra]` in scope.toml. It reads tenant settings through Microsoft Graph and uses the same sign in as Azure, so if you have done Part 3.2 you are already signed in.

### 4.1 Give the tool read only access as a user

**Short version.** Assign the **Global Reader** directory role to the account that will run the tool.

**Detail.**

1. Sign in to the Microsoft Entra admin centre at https://entra.microsoft.com as at least a Privileged Role Administrator.
2. Go to **Identity**, then **Roles & admins**.
3. Select the name **Global Reader**. Select the name itself rather than the tick box beside it.
4. Select **Add assignments**, choose the user, then select **Add**.

Global Reader can read every tenant setting the review looks at and cannot change anything. With a user sign in, the tool uses your existing Azure CLI session, so no app registration is needed.

### 4.2 Run the Entra review

```
python -m cloudreview run --cloud azure --entra
```

To run the Entra review on its own, without any subscription checks

```
python -m cloudreview run --cloud entra --entra
```

### 4.3 Run as a service principal instead (optional)

Use this for scheduled or unattended runs.

**Short version.** Register an app, give it the Microsoft Graph application permissions in `policies/entra-graph-permissions.txt`, grant admin consent, give it Reader on the subscriptions, then set three environment variables and use `--azure-auth environment`.

**Detail.**

1. In the Microsoft Entra admin centre, go to **Entra ID**, then **App registrations**, and create a new registration. Note its **Application (client) ID** and your **Directory (tenant) ID**.
2. Under **Certificates & secrets**, add a certificate (preferred) or a client secret.
3. Under **API permissions**, select **Add a permission**, then **Microsoft Graph**, then **Application permissions**. Add each permission listed in `policies/entra-graph-permissions.txt` and select **Add permissions**.
4. Ask a Privileged Role Administrator or Global Administrator to grant admin consent for the tenant on the same page.
5. If the same service principal will run the Azure checks too, give it Reader on each subscription as in 3.1.

Then set these environment variables in the terminal where you will run the tool, and run with `--azure-auth environment`.

| Variable | Value |
|---|---|
| `AZURE_TENANT_ID` | The Directory (tenant) ID |
| `AZURE_CLIENT_ID` | The Application (client) ID |
| `AZURE_CLIENT_SECRET` | The client secret, if you used one |
| `AZURE_CLIENT_CERTIFICATE_PATH` | The path to a PEM or PKCS12 certificate including the private key, if you used a certificate |

Set either the secret or the certificate path, not both. For example, on macOS or Linux

```
export AZURE_TENANT_ID=<tenant-id>
export AZURE_CLIENT_ID=<client-id>
export AZURE_CLIENT_CERTIFICATE_PATH=/path/to/cert.pem
python -m cloudreview run --cloud azure --entra --azure-auth environment
```

Treat a client secret like a password. Do not save it in scope.toml or in the repository.

Print the Graph permissions at any time with `python -m cloudreview permissions entra`. Every one of them is a read permission.

## Part 5. Set the scope

**Short version**

```
python -m cloudreview init
```

This creates `scope.toml` from the example. Open it in any text editor, change the values you need and save it. Every setting has a note above it.

**Detail.** These are the settings most people change. Anything you set on the command line overrides the file.

| Setting | Section | Command line | Example |
|---|---|---|---|
| Which clouds | `[general] clouds` | `--cloud` | `["aws", "azure"]` |
| Where reports go | `[general] output_dir` | `--output` | `"output"` |
| Which benchmarks | `[benchmarks] include` | `--benchmarks` | `["all"]` or `["aws-foundations", "azure-storage"]` |
| AWS profiles | `[aws] profiles` | `--aws-profile` | `["audit"]` |
| AWS accounts | `[aws] account_ids` | `--aws-accounts` | `["111111111111"]` |
| Role to assume in each account | `[aws] assume_role_name` | `--aws-role` | `"CloudReviewReadOnly"` |
| AWS regions | `[aws] regions` | `--regions` | `["eu-west-2", "eu-west-1"]` |
| Azure sign in | `[azure] auth` | `--azure-auth` | `"cli"` |
| Azure tenant | `[azure] tenant_id` | `--tenant` | `"<tenant-id>"` |
| Azure subscriptions | `[azure] subscriptions` | `--subscriptions` | `["Production"]` |
| Entra ID review | `[entra] enabled` | `--entra` or `--no-entra` | `false` |
| Key Vault expiry checks | `[azure] keyvault_items` | `--keyvault-items` | `false` |
| Secret scan of Lambda and EC2 user data | `[aws] scan_for_secrets` | `--scan-secrets` | `false` |
| Attack path map | `[general] attack_paths` | `--no-attack-paths` | `true` |

To pick benchmarks from a menu and save the choice into scope.toml, run

```
python -m cloudreview benchmarks --choose
```

To see every benchmark and how many checks it has, run `python -m cloudreview benchmarks`. To list every check, run `python -m cloudreview checks`.

## Part 6. Run the assessment

**Short version**

```
python -m cloudreview run --config scope.toml
```

If `scope.toml` is in the current folder you can leave out `--config scope.toml`.

**Detail.** Some common examples.

```
# AWS only, one profile, two regions
python -m cloudreview run --cloud aws --aws-profile audit --regions eu-west-2,eu-west-1

# Azure subscriptions by name, plus the Entra ID review
python -m cloudreview run --cloud azure --subscriptions "Production,Shared Services" --entra

# Everything in one run
python -m cloudreview run --cloud aws,azure --aws-profile audit --entra

# Only the storage benchmarks
python -m cloudreview run --benchmarks aws-storage,azure-storage

# Watch every API call on screen
python -m cloudreview run --config scope.toml --debug
```

A small estate takes a few minutes. Many regions or subscriptions take longer. The tool keeps going if a single check fails, so a missing permission never stops the whole run.

## Part 7. Read the results

Each run creates a new folder named `output/cloudreview-<date>-<time>`, for example `output/cloudreview-20261201-140500`.

| File | What it is |
|---|---|
| `report.html` | The main report. Open it in any browser. It works offline |
| `attack-paths.html` | The attack path map on its own |
| `findings.json` | Every result in full, for analysis or import into other tools |
| `findings.csv` | The same results for a spreadsheet |
| `attack-paths.json` | The attack paths in a structured form |
| `errors.json` | Anything that went wrong, with a hint on how to fix it |
| `run.log` | A full record of the run, including every API call made |

| Result | Meaning |
|---|---|
| PASS | The setting meets the benchmark |
| FAIL | The setting does not meet the benchmark |
| MANUAL | A person needs to confirm this one |
| ERROR | The tool could not read the setting, usually a missing permission |
| INFO | Background information only |
| NO RESOURCES | There was nothing of that type in scope |

Attack paths marked **likely** rest only on failed checks. Those marked **needs review** depend on at least one result a person must confirm. You can rebuild the attack path map from an earlier run without touching the cloud.

```
python -m cloudreview attack-paths output/cloudreview-20261201-140500
```

The run folder describes your environment in detail, so treat it as confidential and share it securely.

## Part 8. Troubleshooting

At the end of every run the tool prints a short summary of problems, grouped so that one missing permission across ten regions shows once. The same list, with a hint for each, is in the report, in `errors.json` and in `run.log`. Credentials and tokens are never written to any of them.

| What you see | What it means | What to do |
|---|---|---|
| `AccessDenied` or `AuthorizationFailed` | The account is missing a read permission | Add the permission named in the hint, or use SecurityAudit (AWS) or Reader (Azure) |
| `ExpiredToken`, `InvalidClientTokenId` or HTTP 401 | The sign in has expired | Sign in again with `aws sso login` or `az login`, then run again |
| `CredentialUnavailableError` | No Azure sign in was found | Run `az login`, or check the `auth` setting |
| `ProfileNotFound` | The AWS profile name does not exist on this computer | Check the name against your AWS config file |
| `RegionNotEnabled` or `OptInRequired` | A listed region is not enabled for the account | Remove it from `regions` or add it to `exclude_regions` |
| `SubscriptionNotVisible` | A listed subscription cannot be seen by the account | Check the name or ID, the tenant and the Reader assignment |
| HTTP 403 on the Entra checks only | The account cannot read tenant settings | Assign Global Reader, or for a service principal grant the Graph permissions and admin consent |
| `Skipping pack ... not trusted or approved` | A check pack was added or changed but not approved | Run the `benchmarks --approve` command shown in the message after reading what it prints |
| `ConnectionError` or `EndpointConnectionError` | The computer cannot reach AWS or Azure | Check the network. If you use a proxy, set `HTTPS_PROXY` |

If you are unsure what an error means, send the whole run folder to your assessor. `run.log` and `errors.json` usually show the cause straight away.

## Keeping the benchmarks up to date

```
python -m cloudreview benchmarks --check-updates
python -m cloudreview benchmarks --packs
```

The first command compares the tool with the CIS website and the CloudReview pack list. The second shows which check pack each benchmark is using. When a newer pack is published, download it, read what it prints, then approve it. A pack never runs until it is approved.

```
python -m cloudreview benchmarks --download <benchmark> <version>
python -m cloudreview benchmarks --approve <benchmark> <version>
```

If your assessor sends you a pack file, use `--install-pack <file>` in place of `--download`. To keep a report on an older version, pin it under `[benchmarks.versions]` in scope.toml.

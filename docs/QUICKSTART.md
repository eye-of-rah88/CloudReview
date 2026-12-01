# CloudReview quick start

Follow these steps to get your first report in about five minutes. Do step 1, then the section for the cloud you are reviewing. Everything the tool does is read only.

For more detail on any step, see [HOW_TO.md](HOW_TO.md).

## Step 1. Install (everyone)

You need Python 3.11 or newer. Download the code from GitHub (use the green **Code** button, then **Download ZIP**, and unzip it), or clone it.

```
git clone https://github.com/eye-of-rah88/cloudreview
cd cloudreview
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

On Windows, use `.venv\Scripts\activate` in place of the `source` line.

## AWS

**What access you need.** The AWS managed policy `SecurityAudit` on the user or role you sign in with.

**1. Sign in**

```
aws sso login --profile <your-profile>
aws sts get-caller-identity --profile <your-profile>
```

The second command shows the account you are signed in to. If you do not have a profile yet, run `aws configure sso` first and follow the prompts.

**2. Run the review**

```
python -m cloudreview run --cloud aws --aws-profile <your-profile> --regions eu-west-2,eu-west-1
```

**Choosing regions.** List the regions you use after `--regions`, separated by commas. Leave out `--regions` to cover every region enabled for the account.

**Several accounts.** List one profile per account, for example `--aws-profile prod,dev,shared`.

## Azure

**What access you need.** The built in **Reader** role on each subscription you want reviewed.

**1. Sign in**

```
az login --tenant <your-tenant-id>
az account show
```

If there is no browser on the machine, add `--use-device-code` to the first command.

**2. Run the review**

```
python -m cloudreview run --cloud azure --subscriptions "Production,Shared Services"
```

**Choosing subscriptions.** List subscription names or IDs after `--subscriptions`, separated by commas, inside quotes. Leave out `--subscriptions` to cover every subscription you can see.

## Entra ID (optional)

The Entra ID review is off unless you ask for it. It uses the same sign in as Azure.

**What access you need.** The **Global Reader** directory role in Entra ID.

**Run it alongside Azure**

```
python -m cloudreview run --cloud azure --subscriptions "Production" --entra
```

**Or run it on its own**

```
python -m cloudreview run --cloud entra --entra
```

## Everything in one run

```
python -m cloudreview run --cloud aws,azure --aws-profile <your-profile> --regions eu-west-2 --subscriptions "Production" --entra
```

## Where to find the results

Each run creates a new folder inside `output`, named with the date and time, for example

```
output/cloudreview-20261201-140500/
```

| File | What it is |
|---|---|
| `report.html` | The report. Open it in any browser |
| `attack-paths.html` | How an attacker could chain the findings together |
| `findings.csv` | Every result, for a spreadsheet |
| `findings.json` | Every result, in full |
| `errors.json` | Anything that went wrong, with a fix for each |
| `run.log` | A full record of the run |

The last lines on screen also show the exact folder. Send the whole folder back to your assessor, and treat it as confidential.

## If something goes wrong

| What you see | What to do |
|---|---|
| `AccessDenied` or `AuthorizationFailed` | Check the access listed above for that cloud |
| `ExpiredToken` or HTTP 401 | Sign in again, then run again |
| `CredentialUnavailableError` | Run `az login` first |
| `ProfileNotFound` | Check the profile name matches your AWS config |
| HTTP 403 on Entra checks only | Ask for the Global Reader role, or leave out `--entra` |

Everything else is in `errors.json`, and [HOW_TO.md](HOW_TO.md) covers service principals, assuming roles across many accounts, tighter custom permissions and saving your settings in a scope file.

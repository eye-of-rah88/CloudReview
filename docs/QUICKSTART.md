# CloudReview quick start

Follow these steps to get your first report. Do step 1, then the section for the cloud you are reviewing. Everything the tool does is read only.

If you have never used Python or a command line before, or anything here goes wrong, follow [HOW_TO.md](HOW_TO.md) instead. It explains every step in more detail, including how to install Python and the AWS and Azure command line tools.

On Windows, open **Command Prompt** (press the Windows key, type `cmd`, press Enter). Where PowerShell needs something different, HOW_TO.md shows it.

## Step 1. Install (everyone)

You need Python 3.11 or newer. We recommend Python 3.14. On Windows, install it from https://www.python.org/downloads/windows/ with the **Windows installer (64-bit)** and tick the box that adds python.exe to PATH.

Unpack the CloudReview zip, go into its folder and set it up.

**Windows CMD**

```
tar -xf cloudreview-2.0.0.zip
cd cloudreview-2.0.0
python -m venv .venv
.venv\Scripts\activate.bat
python -m pip install -r requirements.txt
python -m cloudreview --version
```

**Linux and macOS**

```
tar -xf cloudreview-2.0.0.zip
cd cloudreview-2.0.0
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m cloudreview --version
```

The last command prints `2.0.0`. In every new terminal window, go back to the folder and run the activate line again before using the tool.

## How sign in works, in short

CloudReview has no sign in of its own. It reuses a sign in that already exists on the computer.

* `az login` and `aws sso login` save the sign in in your user profile, so you can sign in in one window and run CloudReview in another. It just has to be the same computer and the same user account.
* No Azure CLI? Add `--azure-auth browser` (a browser opens during the run) or `--azure-auth device` (you get a code to enter on any device).
* Keys or service principal details set as environment variables only exist in the window where you set them, so run the tool in that same window.

[Part 2 of HOW_TO.md](HOW_TO.md#part-2-how-sign-in-works) explains this fully.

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
python -m cloudreview run --cloud aws --aws-profile <your-profile> --regions "eu-west-2,eu-west-1"
```

**Choosing regions.** List the regions you use after `--regions`, separated by commas, inside double quotes. Leave out `--regions` to cover every region enabled for the account.

**Several accounts.** List one profile per account, for example `--aws-profile "prod,dev,shared"`.

## Azure

**What access you need.** The built in **Reader** role on each subscription you want reviewed.

**1. Sign in**

```
az login --tenant <your-tenant-id>
az account list --output table
```

The second command lists the subscriptions you can see, with their names and IDs. If there is no browser on the machine, add `--use-device-code` to the first command.

**2. Run the review**

```
python -m cloudreview run --cloud azure --tenant <your-tenant-id> --subscriptions "Production,Shared Services"
```

**Choosing subscriptions.** List subscription names or IDs after `--subscriptions`, separated by commas, inside double quotes. Leave out `--subscriptions` to cover every subscription you can see.

**Without the Azure CLI**

```
python -m cloudreview run --cloud azure --tenant <your-tenant-id> --azure-auth browser
```

## Entra ID (optional)

The Entra ID review is off unless you ask for it. It uses the same sign in as Azure.

**What access you need.** The **Global Reader** directory role in Entra ID.

**Run it alongside Azure**

```
python -m cloudreview run --cloud azure --tenant <your-tenant-id> --subscriptions "Production" --entra
```

**Or run it on its own**

```
python -m cloudreview run --cloud entra --tenant <your-tenant-id> --entra
```

## Everything in one run

```
python -m cloudreview run --cloud "aws,azure" --aws-profile <your-profile> --regions "eu-west-2" --tenant <your-tenant-id> --subscriptions "Production" --entra
```

## Where to find the results

Each run creates a new folder inside `output`, named with the date and time in UTC, for example

```
output/cloudreview-20261203-140500/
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
| `'python' is not recognized` or `Python was not found` | Reinstall Python with the PATH box ticked, then open a new window |
| `AccessDenied` or `AuthorizationFailed` | Check the access listed above for that cloud |
| `ExpiredToken` or HTTP 401 | Sign in again, then run again |
| `Azure CLI not found on path` | Install the Azure CLI and open a new window, or use `--azure-auth browser` |
| `CredentialUnavailableError` | Run `az login` as the same user on the same computer |
| `ProfileNotFound` | Check the profile name with `aws configure list-profiles` |
| HTTP 403 on Entra checks only | Ask for the Global Reader role, or leave out `--entra` |

Everything else is in `errors.json`, and [HOW_TO.md](HOW_TO.md) covers every option with examples, service principals, assuming roles across many accounts, tighter custom permissions and saving your settings in a scope file.

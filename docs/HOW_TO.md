# How to set up and run CloudReview

This guide takes you from nothing installed to a finished report for AWS, Azure and Microsoft Entra ID. It assumes no previous experience with Python, the AWS CLI or the Azure CLI. Every step shows the exact commands for Windows and for Linux and macOS.

You only need the parts for the clouds you are assessing. Parts 1 and 2 apply to everyone.

* [Before you start](#before-you-start)
* [Part 1. Install the tool](#part-1-install-the-tool)
* [Part 2. How sign in works](#part-2-how-sign-in-works)
* [Part 3. AWS](#part-3-aws)
* [Part 4. Azure](#part-4-azure)
* [Part 5. Entra ID (optional)](#part-5-entra-id-optional)
* [Part 6. Choose what to assess](#part-6-choose-what-to-assess)
* [Part 7. Run the assessment](#part-7-run-the-assessment)
* [Part 8. Read the results](#part-8-read-the-results)
* [Part 9. Every command and option with examples](#part-9-every-command-and-option-with-examples)
* [Part 10. Troubleshooting](#part-10-troubleshooting)
* [Part 11. Redact a run folder before sharing it](#part-11-redact-a-run-folder-before-sharing-it)

For a shorter version, see [QUICKSTART.md](QUICKSTART.md). For a list of what each check reads, see [CHECKS.md](CHECKS.md).

## Before you start

**Which terminal to use on Windows.** This guide uses the Command Prompt (CMD) for Windows. To open it, press the Windows key, type `cmd` and press Enter. PowerShell works too. Where a PowerShell command is different, it is shown separately. You do not need to run anything as administrator unless a step says so.

**Linux and macOS.** Use any terminal. On macOS this is the Terminal app.

**Typing the commands.** Type or paste one line at a time and press Enter after each. Text in angle brackets, such as `<your-profile>`, is a placeholder. Replace the whole thing, including the brackets, with your own value.

**Lists of values.** Wherever a command takes more than one value, such as several regions, separate them with commas and no spaces, and put the whole list in double quotes, for example `--regions "eu-west-2,eu-west-1"`. The quotes are optional in CMD and on Linux and macOS, but PowerShell splits an unquoted list into separate words and the tool then sees only part of it. Using quotes everywhere keeps the commands the same in every terminal.

## Part 1. Install the tool

### 1.1 Install Python

CloudReview needs Python 3.11 or newer. We recommend Python 3.14, which is the version we test with.

**Windows**

1. Go to https://www.python.org/downloads/windows/ and find the newest **Python 3.14** release in the list.
2. Select **Download Windows installer (64-bit)**. The file is called something like `python-3.14.10-amd64.exe`.
3. Run the file. On the first screen, **tick the box to add python.exe to PATH**. It is at the bottom of the window and is not ticked by default. Without it, the `python` command will not be found.
4. Select **Install Now**. This installs Python for your own user account and normally does not need administrator rights.
5. When it finishes, close any CMD or PowerShell windows you already had open and open a new one. Windows only picks up the new PATH in windows opened after the install.
6. Check it worked.

   ```
   python --version
   ```

   You should see `Python 3.14` followed by the patch number.

The python.org page also offers the **Python install manager**, which is the newer way to install Python on Windows. It works too, but the standalone installer above is simpler to follow on a single machine. We do not use `winget` in this guide because it is often missing on locked down builds and on Windows Server.

If `python --version` opens the Microsoft Store or says Python was not found, see [Part 10](#part-10-troubleshooting).

**macOS**

Download the macOS installer for Python 3.14 from https://www.python.org/downloads/macos/ and run it. Then, in a new Terminal window,

```
python3 --version
```

On macOS and Linux the command is usually `python3`, not `python`. This guide uses `python3` for those systems.

**Linux**

Most current distributions already include Python 3.11 or newer. Check with

```
python3 --version
```

On Debian and Ubuntu you also need the package that creates virtual environments.

```
sudo apt install python3-venv
```

If your version is older than 3.11, install a newer one with your distribution's package manager or from https://www.python.org/downloads/.

### 1.2 Install the AWS CLI and Azure CLI

The tool does not call these programs to read anything. They are only the simplest way to sign in. Install the AWS CLI if you are assessing AWS, and the Azure CLI if you are assessing Azure or Entra ID. [Part 2](#part-2-how-sign-in-works) explains how to work without them.

**Windows**

* **AWS CLI.** Download and run https://awscli.amazonaws.com/AWSCLIV2.msi. AWS also offers a version for your own account only, without administrator rights, on its install page at https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html.
* **Azure CLI.** Download and run https://aka.ms/installazurecliwindowsx64. This is the 64-bit MSI from Microsoft's install page at https://learn.microsoft.com/cli/azure/install-azure-cli-windows.

Close and reopen CMD after installing, then check both.

```
aws --version
az version
```

**macOS and Linux**

Follow the official instructions for your system.

* AWS CLI. https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html
* Azure CLI. https://learn.microsoft.com/cli/azure/install-azure-cli

Then check them in a new terminal with `aws --version` and `az version`.

### 1.3 Download CloudReview and check it has not been altered

You will have the CloudReview zip from your assessor, or from the Releases page at https://github.com/eye-of-rah88/cloudreview/releases. Download both `cloudreview-2.0.0.zip` and `cloudreview-2.0.0.zip.sha256`. The second file holds the fingerprint (SHA-256 hash) of the zip.

Go to the folder you saved them in. For the Downloads folder this is

**Windows CMD**

```
cd %USERPROFILE%\Downloads
```

**PowerShell, Linux and macOS**

```
cd ~/Downloads
```

Now work out the hash of the zip.

**Windows (CMD or PowerShell)**

```
certutil -hashfile cloudreview-2.0.0.zip SHA256
```

Open `cloudreview-2.0.0.zip.sha256` in Notepad and compare the long string of letters and numbers with the one `certutil` printed. They must match exactly. If they do not, do not use the file. Download it again or ask your assessor.

**Linux**

```
sha256sum -c cloudreview-2.0.0.zip.sha256
```

**macOS**

```
shasum -a 256 -c cloudreview-2.0.0.zip.sha256
```

On Linux and macOS the command compares the hashes for you and prints `cloudreview-2.0.0.zip: OK` when they match.

### 1.4 Unpack it

**Windows (CMD or PowerShell), Linux and macOS**

```
tar -xf cloudreview-2.0.0.zip
cd cloudreview-2.0.0
```

`tar` is built into Windows 10 and 11 and Windows Server 2019 and later. You can also right click the zip in File Explorer and choose **Extract All**, then `cd` into the folder it creates. If you used `git clone` instead of the zip, the folder is called `cloudreview`.

Every command from here on is run from inside this folder, the one that contains `requirements.txt`.

### 1.5 Create a virtual environment and install the two dependencies

A virtual environment is a private folder called `.venv` that holds the libraries CloudReview needs, so nothing else on the computer is touched. You create it once.

**Windows CMD**

```
python -m venv .venv
.venv\Scripts\activate.bat
python -m pip install -r requirements.txt
python -m cloudreview --version
```

**PowerShell**

```
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m cloudreview --version
```

**Linux and macOS**

```
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m cloudreview --version
```

After the second line your prompt starts with `(.venv)`. That tells you the virtual environment is active. Inside it, `python` is the right command on every system, including Linux and macOS. The last command should print `2.0.0`.

The install step downloads `boto3` and `azure-identity`, at the versions pinned in `requirements.txt`, and the libraries they depend on, from the Python Package Index (pypi.org). If your network blocks pypi.org, ask your IT team to allow it or to set a proxy.

If PowerShell refuses to run `Activate.ps1` because running scripts is disabled, either use CMD instead, or allow scripts for the current window only.

```
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope Process
.venv\Scripts\Activate.ps1
```

That setting ends when you close the window and does not change anything for the rest of the computer.

### 1.6 Each time you come back

The virtual environment has to be activated again in every new terminal window. Go to the CloudReview folder and run the activate line.

**Windows CMD**

```
cd %USERPROFILE%\Downloads\cloudreview-2.0.0
.venv\Scripts\activate.bat
```

**PowerShell**

```
cd ~\Downloads\cloudreview-2.0.0
.venv\Scripts\Activate.ps1
```

**Linux and macOS**

```
cd ~/Downloads/cloudreview-2.0.0
source .venv/bin/activate
```

If you would rather not activate it, you can run the Python inside the virtual environment directly. For example on Windows `.venv\Scripts\python.exe -m cloudreview --version`, or on Linux and macOS `.venv/bin/python -m cloudreview --version`. This behaves in exactly the same way.

## Part 2. How sign in works

CloudReview has no sign in screen and never asks for a password or key. Instead it asks Amazon's and Microsoft's own libraries (boto3 and azure-identity) for access, and those libraries look for a sign in that already exists on the computer. This is the same way the AWS CLI and Azure CLI work.

The important point is **where** that sign in is kept, because that decides which terminal windows can use it.

### 2.1 Sign ins saved in your user profile work in every window

When you run `az login` or `aws sso login`, the result is saved in a folder in your user profile, not in the terminal window.

| Sign in | Where it is saved on Windows | Where it is saved on Linux and macOS |
|---|---|---|
| `az login` | `%USERPROFILE%\.azure` | `~/.azure` |
| `aws sso login` and AWS profiles | `%USERPROFILE%\.aws` | `~/.aws` |

So you can sign in in one window and run CloudReview in another. You can even close the first window. There is nothing to link between them. The only requirements are

* the same computer
* the same user account on that computer. If you sign in as yourself and then run the tool from a window opened with **Run as administrator** under a different account, or as another user, the tool will not see the sign in
* the sign in has not expired. Azure CLI sign ins usually last for days. AWS SSO sessions last for the session length your organisation sets, often 8 or 12 hours

For Azure, when the sign in method is `cli` (the default), CloudReview runs `az account get-access-token` in the background each time it needs a token. That is the whole link. It means the Azure CLI must be installed and the `az` command must work in the window where you run CloudReview. If you installed the Azure CLI after opening that window, close it and open a new one.

It does not matter which subscription the Azure CLI has selected with `az account set`. CloudReview lists every subscription your account can see and then uses `--subscriptions` to decide which to assess. The tenant does matter, see [4.3](#43-sign-in).

### 2.2 Environment variables only work in the window where you set them

Some sign in methods use environment variables, such as a service principal for Azure or temporary keys for AWS. These are different. A variable set with `set` in CMD, `$env:` in PowerShell or `export` on Linux and macOS exists only in that one window, and disappears when you close it. If you use one of these methods, set the variables and run CloudReview **in the same window**.

### 2.3 Every sign in option at a glance

| Cloud | Method | You need the CLI installed | You sign in | Works across windows |
|---|---|---|---|---|
| AWS | SSO profile (`aws sso login`) | Yes | Once, in any window | Yes |
| AWS | Profile with an IAM role or access keys in your AWS config | Only to create the profile | Not needed | Yes |
| AWS | Temporary keys copied from the AWS access portal | No | Paste them in the window you use | No |
| Azure and Entra | `cli` (default), reusing `az login` | Yes | Once, in any window | Yes |
| Azure and Entra | `browser` | No | During every run, in a browser that opens | Not needed |
| Azure and Entra | `device` | No | During every run, with a code on any device | Not needed |
| Azure and Entra | `environment` (service principal) | No | Not needed | No |
| Azure and Entra | `default` (includes Azure PowerShell `Connect-AzAccount`) | No | Depends on the source found | Depends on the source found |

The details and the exact commands for each are in Part 3 for AWS and Part 4 for Azure.

## Part 3. AWS

### 3.1 Give the account read only access

Attach the AWS managed policy `SecurityAudit` to the user, role or IAM Identity Center permission set you will sign in with. It is read only and covers everything the tool reads.

If you want something tighter, `policies/aws-cloudreview-readonly-policy.json` lists only the actions the checks use. It is generated from the code, so it always matches. An administrator can create it with

```
aws iam create-policy --policy-name CloudReviewReadOnly --policy-document file://policies/aws-cloudreview-readonly-policy.json
```

and then attach it in place of SecurityAudit. If you will use the optional secret scan (`--scan-secrets`), use `policies/aws-cloudreview-readonly-policy-with-opt-ins.json` instead. You can print the policy at any time with `python -m cloudreview permissions aws`.

### 3.2 Sign in with IAM Identity Center (SSO)

This is the most common method. You set up a named profile once, then sign in to it whenever it expires.

**Set up the profile (once).** You need your organisation's AWS access portal URL (it looks like `https://<name>.awsapps.com/start`) and the region it is hosted in. Your AWS administrator can give you both.

```
aws configure sso
```

The AWS CLI asks a series of questions.

| Question | What to enter |
|---|---|
| SSO session name | Any short name, for example `audit` |
| SSO start URL | Your access portal URL |
| SSO region | The region of the access portal, for example `eu-west-2` |
| SSO registration scopes | Press Enter to accept `sso:account:access` |

Your browser then opens and asks you to sign in and allow access. Back in the terminal, choose the account and the role (permission set) to use. If you only have one of either, it is chosen for you. It then asks for a default region and output format, which you can leave as they are, and finally a **profile name**. Pick something short, such as `audit`. That is the name you give CloudReview.

**Sign in (each time it expires)**

```
aws sso login --profile audit
aws sts get-caller-identity --profile audit
```

The second command proves the sign in worked. It prints the account ID and the role you are using. If there is no browser on the machine, add `--use-device-code` to the first command and the CLI prints a code to enter on any other device.

**Run CloudReview with that profile**

```
python -m cloudreview run --cloud aws --aws-profile audit
```

### 3.3 Other ways to sign in to AWS

**A profile that already exists.** Any profile in your AWS config file (`%USERPROFILE%\.aws\config` on Windows, `~/.aws/config` on Linux and macOS) works with `--aws-profile`. To see your profiles

```
aws configure list-profiles
```

**One profile for each account.** List them with commas.

```
python -m cloudreview run --cloud aws --aws-profile "prod,dev,shared"
```

**Without the AWS CLI, using temporary keys.** Sign in to your AWS access portal in a browser, select the account, then **Access keys** for the role. The portal shows ready made commands for Windows, PowerShell and macOS or Linux. Copy the ones for your terminal and paste them into the window where you will run CloudReview. Then run it **without** `--aws-profile`.

```
python -m cloudreview run --cloud aws
```

These keys usually last an hour or so, and they only exist in that window, as explained in [2.2](#22-environment-variables-only-work-in-the-window-where-you-set-them).

**Choosing a profile with an environment variable.** Instead of `--aws-profile` you can set `AWS_PROFILE` for the current window.

**Windows CMD**

```
set AWS_PROFILE=audit
python -m cloudreview run --cloud aws
```

**PowerShell**

```
$env:AWS_PROFILE = "audit"
python -m cloudreview run --cloud aws
```

**Linux and macOS**

```
export AWS_PROFILE=audit
python -m cloudreview run --cloud aws
```

### 3.4 Many accounts through one role (optional)

If you have a central audit account, you can create the same read only role in every account to be assessed and let CloudReview assume it in each one.

In each target account, the role needs SecurityAudit (or the custom policy) and a trust policy that lets your audit identity assume it. A typical trust policy looks like this. Replace the account ID, and keep the external ID if your organisation uses one.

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

Then sign in to the audit account and run

```
python -m cloudreview run --cloud aws --aws-profile audit --aws-role CloudReviewReadOnly --aws-accounts "111111111111,222222222222"
```

The external ID can only be set in `scope.toml`, as `external_id` under `[aws]`. It is masked in the log and in the report. `sts:AssumeRole` is only ever called when a role name is set.

### 3.5 Choose regions

By default the tool covers every region enabled for the account. To limit it

```
python -m cloudreview run --cloud aws --aws-profile audit --regions "eu-west-2,eu-west-1"
```

To cover everything except some regions

```
python -m cloudreview run --cloud aws --aws-profile audit --exclude-regions "ap-east-1,me-south-1"
```

To see which regions are enabled for an account

```
aws ec2 describe-regions --query "Regions[].RegionName" --output text --profile audit
```

Global services such as IAM and Organizations are always checked once per account, whatever regions you choose.

## Part 4. Azure

### 4.1 Give the account read only access

Give the account the built in **Reader** role on each subscription to be assessed. Someone with Owner or User Access Administrator on the subscription can do this in the Azure portal under **Subscriptions**, then the subscription, then **Access control (IAM)**, or with

```
az role assignment create --assignee <user-email-or-object-id> --role "Reader" --scope /subscriptions/<subscription-id>
```

If you would rather use a tighter role, `policies/azure-cloudreview-readonly-role.json` lists only the actions the checks use. Replace `<subscription-id>` in the file, then create it and assign it in place of Reader.

```
az role definition create --role-definition @policies/azure-cloudreview-readonly-role.json
```

The optional Key Vault expiry checks (`--keyvault-items`) also need Key Vault data actions. These are in `policies/azure-cloudreview-readonly-role-with-keyvault-items.json`. They allow names and expiry dates to be read but never secret values. You can print the role at any time with `python -m cloudreview permissions azure`.

### 4.2 Find your tenant ID and subscription IDs

After signing in with the Azure CLI (see 4.3), list the subscriptions you can see

```
az account list --output table
```

This shows the name and the subscription ID of each one. To show the tenant ID of the subscription currently selected

```
az account show --query tenantId --output tsv
```

Without the Azure CLI, you can find the same details in the Azure portal. The tenant ID is on the **Overview** page of **Microsoft Entra ID**, and the subscription IDs are on the **Subscriptions** page.

### 4.3 Sign in

**Option A. Azure CLI (the default and the simplest)**

```
az login --tenant <tenant-id>
```

What you will see. On Windows a Microsoft sign in window appears. On Linux and macOS your browser opens. Sign in with the account that has Reader. If the account can see more than one subscription, the CLI then shows a numbered list and asks you to pick one. It does not matter which you choose for CloudReview, so just press Enter.

If there is no browser on the machine, for example a server you reach over SSH, use

```
az login --tenant <tenant-id> --use-device-code
```

The CLI prints a web address and a code. Open the address on any device, such as your laptop or phone, enter the code and sign in.

Then confirm which account and tenant you are signed in as

```
az account show
```

Now run CloudReview in this window or any other window on the same computer, under the same user account.

```
python -m cloudreview run --cloud azure --tenant <tenant-id>
```

**Why give the tenant.** If your account belongs to more than one tenant, for example as a guest in a client tenant, always pass `--tenant` to CloudReview with the same tenant you used for `az login`. CloudReview passes it on to the Azure CLI when asking for a token, and it also uses it to ignore subscriptions in other tenants. If your account belongs to only one tenant, you can leave it out.

**Option B. A browser window, no Azure CLI needed**

```
python -m cloudreview run --cloud azure --azure-auth browser --tenant <tenant-id>
```

What you will see. Your default browser opens at the Microsoft sign in page. Sign in, and the page then tells you that authentication is complete and you can close the tab. The run carries on in the terminal. This needs a desktop browser on the same computer. The sign in is held in memory for that run only, so you sign in again on the next run.

**Option C. A code on any device, no Azure CLI and no local browser needed**

```
python -m cloudreview run --cloud azure --azure-auth device --tenant <tenant-id>
```

What you will see. The terminal prints a message like this, with your own code.

```
To sign in, use a web browser to open the page https://microsoft.com/devicelogin and enter the code ABCD12345 to authenticate.
```

Open that page on any device, enter the code and sign in. The run then carries on. As with the browser option, you sign in once per run. Some organisations block this kind of sign in with a Conditional Access policy. If yours does, use Option A or B.

**Option D. A service principal, for unattended or scheduled runs**

See [5.3](#53-run-as-a-service-principal-optional) for creating the service principal. Set its details as environment variables, then run the tool **in the same window**.

**Windows CMD**

```
set AZURE_TENANT_ID=<tenant-id>
set AZURE_CLIENT_ID=<application-client-id>
set AZURE_CLIENT_CERTIFICATE_PATH=C:\certs\cloudreview.pem
python -m cloudreview run --cloud azure --azure-auth environment
```

**PowerShell**

```
$env:AZURE_TENANT_ID = "<tenant-id>"
$env:AZURE_CLIENT_ID = "<application-client-id>"
$env:AZURE_CLIENT_CERTIFICATE_PATH = "C:\certs\cloudreview.pem"
python -m cloudreview run --cloud azure --azure-auth environment
```

**Linux and macOS**

```
export AZURE_TENANT_ID=<tenant-id>
export AZURE_CLIENT_ID=<application-client-id>
export AZURE_CLIENT_CERTIFICATE_PATH=/path/to/cloudreview.pem
python -m cloudreview run --cloud azure --azure-auth environment
```

| Variable | Value |
|---|---|
| `AZURE_TENANT_ID` | The Directory (tenant) ID |
| `AZURE_CLIENT_ID` | The Application (client) ID |
| `AZURE_CLIENT_CERTIFICATE_PATH` | Path to a PEM or PKCS12 certificate file including the private key, if you use a certificate |
| `AZURE_CLIENT_CERTIFICATE_PASSWORD` | The certificate file's password, if it has one |
| `AZURE_CLIENT_SECRET` | The client secret, if you use a secret instead of a certificate |

Use either a certificate or a secret. A certificate is preferred. Treat a client secret like a password and never save it in `scope.toml` or in the CloudReview folder. With this option the tenant comes from `AZURE_TENANT_ID`, so `--tenant` is not needed.

**Option E. Reuse another existing sign in, such as Azure PowerShell**

```
python -m cloudreview run --cloud azure --azure-auth default
```

This uses Microsoft's standard search order (`DefaultAzureCredential`). It tries, in turn, the service principal environment variables from Option D, workload identity, a managed identity (when running on an Azure VM), the Azure CLI, Azure PowerShell and the Azure Developer CLI, and uses the first one that works. So if you already use Azure PowerShell and have run `Connect-AzAccount`, this option picks that up without the Azure CLI. Because it searches several places, it is less obvious which identity was used, so prefer one of the other options when you can. If the Option D environment variables are set in the window, they are always used first.

### 4.4 Choose subscriptions

By default the tool covers every subscription the signed in account can see. To choose, give subscription IDs or names, separated by commas, in double quotes.

By ID

```
python -m cloudreview run --cloud azure --subscriptions "00000000-1111-2222-3333-444444444444,55555555-6666-7777-8888-999999999999"
```

By name

```
python -m cloudreview run --cloud azure --subscriptions "Production,Shared Services"
```

Names are not case sensitive, but they must match the whole name shown by `az account list --output table`. IDs are safer because they never change and cannot contain a comma. If a subscription you list cannot be seen, the run carries on with the others and reports `SubscriptionNotVisible`.

To cover everything except some subscriptions

```
python -m cloudreview run --cloud azure --exclude-subscriptions "Sandbox,Dev Test"
```

To look only at some resource groups inside the chosen subscriptions

```
python -m cloudreview run --cloud azure --subscriptions "Production" --resource-groups "rg-web,rg-data"
```

You can also limit Azure to some locations with `locations` in `scope.toml`. There is no command line option for that one.

## Part 5. Entra ID (optional)

The Entra ID review is **off by default**. It only runs when you add `--entra`, or set `enabled = true` under `[entra]` in `scope.toml`. It reads tenant settings through Microsoft Graph and uses exactly the same sign in as Azure (Part 4.3). There is nothing extra to sign in to.

### 5.1 Give the account read only access

Assign the **Global Reader** directory role to the account that will run the tool.

1. Sign in to the Microsoft Entra admin centre at https://entra.microsoft.com as at least a Privileged Role Administrator.
2. Go to **Identity**, then **Roles & admins**.
3. Select the name **Global Reader**. Select the name itself rather than the tick box beside it.
4. Select **Add assignments**, choose the user, then select **Add**.

Global Reader can read every tenant setting the review looks at and cannot change anything.

### 5.2 Run the Entra review

Alongside the Azure subscription checks

```
python -m cloudreview run --cloud azure --tenant <tenant-id> --entra
```

On its own, without any subscription checks

```
python -m cloudreview run --cloud entra --tenant <tenant-id> --entra
```

All the sign in options in 4.3 work for Entra too. For example, with a browser sign in and no Azure CLI

```
python -m cloudreview run --cloud entra --entra --azure-auth browser --tenant <tenant-id>
```

### 5.3 Run as a service principal (optional)

Use this for scheduled or unattended runs.

1. In the Microsoft Entra admin centre, go to **Entra ID**, then **App registrations**, and create a new registration. Note its **Application (client) ID** and your **Directory (tenant) ID**.
2. Under **Certificates & secrets**, add a certificate (preferred) or a client secret.
3. Under **API permissions**, select **Add a permission**, then **Microsoft Graph**, then **Application permissions**. Add each permission listed in `policies/entra-graph-permissions.txt` and select **Add permissions**.
4. Ask a Privileged Role Administrator or Global Administrator to grant admin consent for the tenant on the same page.
5. If the same service principal will run the Azure checks too, give it Reader on each subscription as in 4.1.

Then follow Option D in [4.3](#43-sign-in) and add `--entra` to the run command. You can print the Graph permissions at any time with `python -m cloudreview permissions entra`. Every one of them is a read permission.

## Part 6. Choose what to assess

You can give every setting on the command line, as in the examples above, or save them in a scope file so the run command stays short. The two work together, and anything given on the command line wins over the file.

### 6.1 Create a scope file

```
python -m cloudreview init
```

This creates `scope.toml` in the current folder. Open it in a text editor, for example `notepad scope.toml` on Windows or `nano scope.toml` on Linux and macOS. Every setting has a note above it. Change the values you need and save it.

**Important.** Once `scope.toml` exists in the CloudReview folder, every `run` uses it automatically, even if you do not mention it. The example file assesses both AWS and Azure and limits AWS to `eu-west-2` and `eu-west-1`. Check those values before your first run, or override them on the command line.

### 6.2 The settings and their command line equivalents

| What | In scope.toml | On the command line | Example |
|---|---|---|---|
| Which clouds | `[general] clouds` | `--cloud` | `["aws", "azure"]` |
| Where reports go | `[general] output_dir` | `--output` | `"output"` |
| Which benchmarks | `[benchmarks] include` | `--benchmarks` | `["all"]` |
| AWS profiles | `[aws] profiles` | `--aws-profile` | `["audit"]` |
| AWS accounts | `[aws] account_ids` | `--aws-accounts` | `["111111111111"]` |
| Role to assume in each account | `[aws] assume_role_name` | `--aws-role` | `"CloudReviewReadOnly"` |
| External ID for that role | `[aws] external_id` | none | `"<external-id>"` |
| AWS regions | `[aws] regions` | `--regions` | `["eu-west-2", "eu-west-1"]` |
| AWS regions to skip | `[aws] exclude_regions` | `--exclude-regions` | `["ap-east-1"]` |
| Azure sign in | `[azure] auth` | `--azure-auth` | `"cli"` |
| Azure tenant | `[azure] tenant_id` | `--tenant` | `"<tenant-id>"` |
| Azure subscriptions | `[azure] subscriptions` | `--subscriptions` | `["Production"]` |
| Subscriptions to skip | `[azure] exclude_subscriptions` | `--exclude-subscriptions` | `["Sandbox"]` |
| Resource groups | `[azure] resource_groups` | `--resource-groups` | `["rg-web"]` |
| Azure locations | `[azure] locations` | none | `["uksouth"]` |
| Entra ID review | `[entra] enabled` | `--entra` or `--no-entra` | `false` |
| Key Vault expiry checks | `[azure] keyvault_items` | `--keyvault-items` | `false` |
| Secret scan of Lambda and EC2 user data | `[aws] scan_for_secrets` | `--scan-secrets` | `false` |
| Attack path map | `[general] attack_paths` | `--no-attack-paths` | `true` |
| Accepted risks | `[general] exceptions` | `--exceptions` | `"exceptions.toml"` |

In `scope.toml`, lists use square brackets and every text value is in double quotes, for example `regions = ["eu-west-2", "eu-west-1"]`.

### 6.3 Choose the benchmarks

To pick from a menu and save the choice in `scope.toml`

```
python -m cloudreview benchmarks --choose
```

To see every benchmark key and how many checks each has

```
python -m cloudreview benchmarks
```

The keys are `aws-foundations`, `aws-compute`, `aws-database`, `aws-storage`, `azure-foundations`, `azure-compute`, `azure-database`, `azure-storage`, `aws-extended`, `azure-extended` and `entra-review`.

## Part 7. Run the assessment

With a scope file

```
python -m cloudreview run
```

That uses `scope.toml` in the current folder. To use a scope file with another name or in another place

```
python -m cloudreview run --config client-a.toml
```

Without a scope file, put everything on the command line. Some typical runs follow.

```
python -m cloudreview run --cloud aws --aws-profile audit --regions "eu-west-2,eu-west-1"
python -m cloudreview run --cloud azure --tenant <tenant-id> --subscriptions "Production,Shared Services"
python -m cloudreview run --cloud azure --tenant <tenant-id> --entra
python -m cloudreview run --cloud "aws,azure" --aws-profile audit --tenant <tenant-id> --entra
```

**What you will see.** The tool prints which clouds, benchmarks and check packs it is using, then a line for each AWS account or Azure subscription as it starts. At the end it prints a summary of any problems, the number of results and failed checks, and the folder the report was written to.

A small estate takes a few minutes. Many regions or subscriptions take longer. The tool keeps going if a single check fails, so a missing permission never stops the whole run.

## Part 8. Read the results

Each run creates a new folder named `output/cloudreview-<date>-<time>`, for example `output\cloudreview-20261203-140500` on Windows. The date and time are in UTC.

To open the report

**Windows CMD**

```
start output\cloudreview-20261203-140500\report.html
```

**macOS**

```
open output/cloudreview-20261203-140500/report.html
```

**Linux**

```
xdg-open output/cloudreview-20261203-140500/report.html
```

You can also double click `report.html` in File Explorer or Finder.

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

Attack paths marked **likely** rest only on failed checks. Those marked **needs review** depend on at least one result a person must confirm.

The run folder describes your environment in detail, so treat it as confidential and share it securely. Send the whole folder to your assessor.

## Part 9. Every command and option with examples

All commands start with `python -m cloudreview`, run from the CloudReview folder with the virtual environment active.

### 9.1 General options

| Option | What it does | Example |
|---|---|---|
| `--version` | Prints the version | `python -m cloudreview --version` |
| `-v` or `--verbose` | Shows debug output on screen. It goes before the command name | `python -m cloudreview -v run` |
| `--help` | Lists the commands. Put it after a command to list that command's options | `python -m cloudreview run --help` |

### 9.2 run

| Option | What it does | Example |
|---|---|---|
| `--config` | The scope file to use. Without it, `scope.toml` in the current folder is used if it exists | `--config client-a.toml` |
| `--cloud` | Which clouds. `aws`, `azure`, `entra`, or a list | `--cloud "aws,azure"` |
| `--benchmarks` | Which benchmarks, by key, or `all` | `--benchmarks "aws-foundations,aws-storage"` |
| `--output` | The folder the run folder is created in | `--output "C:\Reviews\ClientA"` |
| `--aws-profile` | One AWS profile, or one per account | `--aws-profile "prod,dev"` |
| `--aws-accounts` | With `--aws-role`, the accounts to assume into. With profiles, a safety filter that skips any profile resolving to another account | `--aws-accounts "111111111111,222222222222"` |
| `--aws-role` | The role name to assume in each account in `--aws-accounts` | `--aws-role CloudReviewReadOnly` |
| `--regions` | Only these AWS regions | `--regions "eu-west-2,eu-west-1"` |
| `--exclude-regions` | Every enabled AWS region except these | `--exclude-regions "ap-east-1"` |
| `--subscriptions` | Only these Azure subscriptions, by ID or name | `--subscriptions "Production,00000000-1111-2222-3333-444444444444"` |
| `--exclude-subscriptions` | Every visible Azure subscription except these | `--exclude-subscriptions "Sandbox"` |
| `--resource-groups` | Only these resource groups inside each subscription | `--resource-groups "rg-web,rg-data"` |
| `--tenant` | The Azure tenant ID | `--tenant 00000000-aaaa-bbbb-cccc-111111111111` |
| `--azure-auth` | How to sign in to Azure and Entra. `cli`, `browser`, `device`, `environment` or `default` | `--azure-auth device` |
| `--entra` | Also run the Entra ID review | `--entra` |
| `--no-entra` | Do not run the Entra review, even if `scope.toml` turns it on | `--no-entra` |
| `--keyvault-items` | Check Key Vault key, secret and certificate expiry dates. Names and dates only | `--keyvault-items` |
| `--scan-secrets` | Look for secret patterns in Lambda settings and EC2 user data. Values are never saved | `--scan-secrets` |
| `--no-attack-paths` | Skip the attack path map | `--no-attack-paths` |
| `--exceptions` | An exceptions file of accepted risks to mark in the results (section 9.8) | `--exceptions exceptions.toml` |
| `--debug` | Show every API call on screen. `run.log` always has them | `--debug` |
| `--skip-preflight` | Do not run the pre-flight permissions check before collection | `--skip-preflight` |
| `--strict-preflight` | Stop before collection, with exit code 2, if the pre-flight check finds a missing permission or a sign in problem | `--strict-preflight` |

A full example that uses many of these together

```
python -m cloudreview run --cloud "aws,azure" --aws-profile audit --regions "eu-west-2" --tenant 00000000-aaaa-bbbb-cccc-111111111111 --subscriptions "Production" --entra --output "C:\Reviews\ClientA"
```

### 9.2a preflight

Checks every permission the assessment needs and lists what is missing, without collecting anything. It takes the same scope options as `run` (everything from `--config` to `--scan-secrets` above). It exits with 0 when nothing is missing and 1 when a permission is missing or sign in failed.

| Option | What it does | Example |
|---|---|---|
| `--json` | Also write the results to a JSON file | `--json preflight.json` |

```
python -m cloudreview preflight --config scope.toml
python -m cloudreview -v preflight --cloud aws --aws-profile audit --regions "eu-west-2"
```

Each permission is reported as allowed, missing, or not verified. Not verified means there was nothing safe to test against, such as a Key Vault or, in an account with no buckets, an S3 bucket. It is tested again during the run.

### 9.3 init

Creates a scope file from the example.

```
python -m cloudreview init
python -m cloudreview init client-a.toml
python -m cloudreview init --force
```

The second form uses a different file name. `--force` overwrites a file that already exists.

### 9.4 benchmarks

| Command | What it does |
|---|---|
| `python -m cloudreview benchmarks` | Lists every benchmark and how many checks it has |
| `python -m cloudreview benchmarks --choose` | Pick benchmarks from a menu and save them in `scope.toml` |
| `python -m cloudreview benchmarks --check-updates` | Compares the versions in use with the CIS website and the CloudReview pack list |
| `python -m cloudreview benchmarks --packs` | Lists the check packs installed and which one is in use |
| `python -m cloudreview benchmarks --download aws-foundations 7.1.0` | Downloads a published pack into `packs/pending`. It does not run until approved |
| `python -m cloudreview benchmarks --install-pack C:\Downloads\aws-foundations-7.1.0.json` | Adds a pack file you were sent into `packs/pending` |
| `python -m cloudreview benchmarks --approve aws-foundations 7.1.0` | Shows what a pending pack contains and asks you to type `yes` to approve it |
| `python -m cloudreview benchmarks --approve aws-foundations 7.1.0 --yes` | Approves without asking. Only use this once you have read the pack |
| `python -m cloudreview benchmarks --check-updates --source <url-or-file>` | Uses another pack list, for example one your assessor hosts |
| `python -m cloudreview benchmarks --choose --config client-a.toml` | Saves the menu choice into a different scope file |

To keep a report on an older benchmark version, pin it under `[benchmarks.versions]` in `scope.toml`, for example `aws-foundations = "5.0.0"`.

### 9.5 checks

Lists every check, with its severity and title.

```
python -m cloudreview checks
python -m cloudreview checks --cloud aws
python -m cloudreview checks --cloud entra
```

### 9.6 permissions

Prints the least privilege permissions the tool needs.

```
python -m cloudreview permissions aws
python -m cloudreview permissions azure
python -m cloudreview permissions entra
```

### 9.7 attack-paths

Rebuilds the attack path map from an earlier run folder, without contacting AWS or Azure.

```
python -m cloudreview attack-paths output/cloudreview-20261203-140500
```

### 9.8 Exceptions (accepted risks)

When the client accepts a risk, record it in an exceptions file so the agreed findings are marked in every later run instead of being argued again. Start from the example

```
cp exceptions.example.toml exceptions.toml
```

Each accepted risk is one `[[exception]]` table

```
[[exception]]
id = "EX-001"
check = "aws.s3.block_public_access"
scope = "123456789012"
resource = "s3://example-public-website*"
reason = "Hosts the public marketing website. Content is reviewed before upload."
owner = "Head of Platform"
expires = 2027-06-30
```

| Field | Meaning | Needed |
|---|---|---|
| `check` | The check id, as shown in the report or by `python -m cloudreview checks` | Yes |
| `scope` | The AWS account id, Azure subscription id or Entra tenant id | No, default every scope |
| `region` | The AWS region or Azure location, as shown in the report | No, default every region |
| `resource` | The resource exactly as shown in the report, such as `s3://name`, an ARN or an Azure resource id | No, default every resource |
| `reason` | Why the risk is accepted | Yes |
| `owner` | Who accepted it | Yes |
| `expires` | The last day it applies, written as a date without quotes | Yes |
| `id` | A short reference shown in the report | No, default `EX-001`, `EX-002` and so on |

`check`, `scope`, `region` and `resource` accept `*` for anything and `?` for one character. Matching ignores upper and lower case. An entry that would match every finding is refused.

Check the file before a run. Any mistake, such as a missing owner or a misspelt field name, is reported with the entry number

```
python -m cloudreview exceptions exceptions.toml
```

Then run with it, or set `exceptions = "exceptions.toml"` under `[general]` in `scope.toml`

```
python -m cloudreview run --exceptions exceptions.toml
```

What changes in the results

- Only FAIL results are excepted. They keep the FAIL status, so nothing is hidden, and gain the exception id, owner, expiry and reason in `report.html`, `findings.json` and the `exception_` columns of `findings.csv`.
- A check whose only failures are excepted shows as EXCEPTED and is left out of the benchmark score, like manual results.
- The report lists every exception with how many results it covered. Exceptions that matched nothing are worth removing.
- From the day after its expiry date an exception is ignored, the result shows as FAIL again, and the report and console say it has expired.
- A copy of the exceptions file is saved in the run folder, and its hash is in `findings.json`, so the run records exactly what was accepted.
- Attack paths still use excepted failures, because accepting a risk does not remove the path.

### 9.9 diff

Compares two run folders, usually the first assessment and the retest, without contacting AWS or Azure. Give the earlier folder first.

```
python -m cloudreview diff output/cloudreview-20261203-140500 output/cloudreview-20270115-093000
```

Each failed result is matched on check, scope, region and resource and put in one group.

| Group | Meaning |
|---|---|
| New | Fails in the later run and did not fail before |
| Unchanged | Fails in both runs |
| Excepted | Fails in the later run and is covered by an exception |
| Fixed | Failed before, and the later run assessed the same check in the same scope without failing it. Either it passed or the resource no longer exists |
| Not retested | Failed before, but the later run did not assess it: the scope or check was not in the run, or it gave an ERROR or MANUAL result. These are not counted as fixed |

It writes `comparison.html`, `comparison.csv` and `comparison.json` into the later run folder, and prints the counts. It also notes scopes missing from the later run, different benchmark selections and folders given in the wrong order.

| Option | What it does | Example |
|---|---|---|
| `--exceptions` | Apply this exceptions file to the later run, instead of the marks saved when it ran. Useful when exceptions were agreed after the retest | `--exceptions exceptions.toml` |
| `--output` | Write the comparison files to this folder instead | `--output comparisons/client-a` |
| `--fail-on-new` | Exit with status 1 when there are new findings, for use in a pipeline | `--fail-on-new` |

### 9.10 docs

Regenerates `docs/CHECKS.md` and the files in `policies/` from the code. This is for people changing the tool and is not needed to run an assessment.

```
python -m cloudreview docs
```

## Part 10. Troubleshooting

At the end of every run the tool prints a short summary of problems, grouped so that one missing permission across ten regions shows once. The same list, with a hint for each, is in the report, in `errors.json` and in `run.log`. Credentials and tokens are never written to any of them.

### 10.1 Installing

| What you see | What to do |
|---|---|
| `'python' is not recognized` or `Python was not found` in CMD | Python is not on PATH. Run the Python installer again, choose **Modify** or reinstall, and make sure the PATH box is ticked. Then open a new CMD window. You can also try `py` in place of `python` |
| `python` opens the Microsoft Store | Press the Windows key, search for **Manage app execution aliases**, and turn off the two entries for `python.exe` and `python3.exe` that belong to App Installer. Then open a new window |
| `No module named venv` on Linux | Install the venv package, for example `sudo apt install python3-venv` |
| PowerShell says running scripts is disabled | Use CMD, or run `Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope Process` in that window first |
| `No module named cloudreview` | You are not in the CloudReview folder. `cd` into the folder that holds `requirements.txt` |
| `No module named boto3` or `azure` | The virtual environment is not active in this window. Run the activate line from 1.6 |
| `pip install` cannot connect | Your network blocks pypi.org. Ask IT to allow it, or set `HTTPS_PROXY` in that window |

### 10.2 Signing in

| What you see | What it means | What to do |
|---|---|---|
| `Azure CLI not found on path` | The method is `cli` but the `az` command does not work in this window | Install the Azure CLI and open a new window, or use `--azure-auth browser` or `device` |
| `Please run 'az login' to set up an account` or `CredentialUnavailableError` | No Azure CLI sign in was found for this user | Run `az login` as the same user on the same computer, then run again |
| HTTP 401, `ExpiredToken` or `InvalidClientTokenId` | The sign in has expired | Sign in again with `az login` or `aws sso login --profile <name>`, then run again |
| `AADSTS` errors mentioning the tenant | The token was asked for a tenant you are not signed in to | Run `az login --tenant <tenant-id>` with the same tenant you pass to `--tenant` |
| `SubscriptionNotVisible` | A listed subscription cannot be seen by the account | Check the name or ID with `az account list --output table`, the tenant, and the Reader assignment |
| `ProfileNotFound` | The AWS profile name does not exist for this user | Run `aws configure list-profiles` and check the spelling |
| `NoCredentials` on AWS | No AWS profile was given and no keys were found in this window | Add `--aws-profile`, or paste the temporary keys into this window |
| The device code sign in is blocked | A Conditional Access policy blocks device code sign in | Use `cli` or `browser` |

### 10.3 Running

| What you see | What it means | What to do |
|---|---|---|
| `AccessDenied` or `AuthorizationFailed` | The account is missing a read permission | Add the permission named in the hint, or use SecurityAudit (AWS) or Reader (Azure) |
| `RegionNotEnabled` or `OptInRequired` | A listed region is not enabled for the account | Remove it from `--regions`, or add it to `--exclude-regions` |
| HTTP 403 on the Entra checks only | The account cannot read tenant settings | Assign Global Reader, or for a service principal grant the Graph permissions and admin consent |
| The run covers clouds or regions you did not ask for | `scope.toml` in the folder is being used | Edit `scope.toml`, or pass `--cloud` and `--regions` on the command line |
| `Skipping pack ... not trusted or approved` | A check pack was added or changed but not approved | Run the `benchmarks --approve` command shown in the message after reading what it prints |
| `ConnectionError` or `EndpointConnectionError` | The computer cannot reach AWS or Azure | Check the network. If you use a proxy, set `HTTPS_PROXY` in that window |

If you are unsure what an error means, send the whole run folder to your assessor. `run.log` and `errors.json` usually show the cause straight away.

## Part 11. Redact a run folder before sharing it

### 11.1 What this is for

Every time CloudReview runs it creates a results folder, for example `cloudreview-20261203-140500`. That folder holds the report, the findings and the log, and it names real subscriptions, accounts, resources, users and domains.

If you want someone outside the organisation to look at those results, for example to help with an error, make a redacted copy first. The redaction tool reads the results folder and writes a second folder in which every real name and ID has been swapped for a placeholder such as `SUB-1`, `USER-3` or `RG-2`. The original folder is never changed.

The tool is the file `redact_output.py` in the `tools` folder of CloudReview. It needs Python but nothing else, so you do not need the virtual environment or a sign in to any cloud.

### 11.2 What you point it at

You give the tool one thing, the path to the **results folder**. That is the folder whose name starts with `cloudreview-` and contains `report.html`, `findings.json` and `run.log`. Do not point it at the CloudReview program folder or at the `output` folder above it.

If the results came to you as a zip file, right click it, choose **Extract All**, and use the extracted folder.

### 11.3 Worked example on Windows

In this example

* CloudReview is installed in `C:\Tools\cloudreview`
* The results folder is `cloudreview-20261203-140500` and sits in your Downloads folder
* The organisation that was assessed is called Northwind Traders Ltd, and staff also call it NWT

Open CMD and go to the folder that **holds** the results folder

```
cd /d "%USERPROFILE%\Downloads"
```

Check you can see the results folder

```
dir cloudreview-*
```

Run the tool. The first part is the path to the tool, the second is the results folder, and the rest is explained in 11.4

```
python C:\Tools\cloudreview\tools\redact_output.py cloudreview-20261203-140500 --client "Northwind Traders" --client "Northwind" --client "NWT"
```

If `python` is not found, use `py` in its place.

On macOS or Linux the same steps are

```
cd ~/Downloads
python3 ~/cloudreview/tools/redact_output.py cloudreview-20261203-140500 --client "Northwind Traders" --client "Northwind" --client "NWT"
```

### 11.4 What --client and --term do

The tool finds most sensitive values by itself, because it knows the shape of subscription IDs, account IDs, email addresses, resource paths, ARNs and so on. What it cannot know is the organisation's own name, because that can turn up anywhere as plain text, for example inside a storage account called `northwindprodlogs`, a resource group called `rg-northwind-web`, or a folder called `OneDrive - Northwind Traders`.

`--client` tells the tool the organisation's name so it can remove it wherever it appears, in any mix of capitals and even when it is joined to other words. Each name is matched exactly as you write it, so `"Northwind Traders"` on its own does not catch `northwindprodlogs`. Add one `--client` for each form people use, such as the full name, the short name on its own and any abbreviation. With the three names in the example above, `northwindprodlogs` becomes `CLIENT-2prodlogs`, and each name keeps its own number.

`--term` does the same for any other word or phrase you want gone, such as a project code name, a product name or a person's name. It only matches whole words.

```
--term "Project Falcon" --term "Jane Smith"
```

For a long list, put one word or phrase on each line of a text file and pass it with `--terms-file`

```
--terms-file words.txt
```

Both are optional. Without them the tool still removes IDs, names, users, domains and addresses, but the organisation's name may be left inside resource names.

### 11.5 What you get

When it finishes, CMD shows something like this

```
CloudReview redaction 1.0.0
Read 7 file(s) from C:\Users\you\Downloads\cloudreview-20261203-140500
Wrote redacted copy to   C:\Users\you\Downloads\cloudreview-redacted
Wrote PRIVATE mapping to C:\Users\you\Downloads\cloudreview-redaction-map-PRIVATE.csv  (do not share this file)
Replaced 2732 distinct values.

Self check passed. No mapped value was found in the redacted copy.
Please still open report.html in the redacted folder and skim it before you share it.
```

Your Downloads folder now holds three things

| Name | What it is | Share it? |
|---|---|---|
| `cloudreview-20261203-140500` | The original results, unchanged | No |
| `cloudreview-redacted` | The same files with every real value replaced | Yes, this is the one to send |
| `cloudreview-redaction-map-PRIVATE.csv` | A list of every placeholder and the real value behind it | **Never**. Keep it so you can read the redacted results back |

The map file opens in Excel and looks like this

| placeholder | type | real value |
|---|---|---|
| ACCOUNT-1 | account | 123456789012 |
| SUB-1 | sub | 3f2a9c1e-... |
| RG-2 | rg | rg-northwind-web |
| USER-1 | user | admin@northwind.example |
| CLIENT-1 | client | Northwind Traders |

Inside the redacted folder the results read the same as before, with placeholders in place of real values. For example, a line in `findings.csv` that said

```
Global Administrator, 2 active holder(s): admin@northwind.co.uk, jo@northwind.co.uk
```

now says

```
Global Administrator, 2 active holder(s): USER-1@DOMAIN-1.example, USER-2@DOMAIN-1.example
```

The same value always gets the same placeholder in every file, so results can still be matched up. Regions, private IP ranges, check IDs, benchmark references and Microsoft built in names are left as they are so the results still make sense.

### 11.6 Before you share it

1. If CMD says **Self check passed**, the tool found none of the real values it replaced in the redacted copy. If it prints a **WARNING** instead, it lists the files to look at.
2. Files that are not text, such as images, are not copied. CMD lists them so you can deal with them yourself.
3. Open `report.html` in the `cloudreview-redacted` folder and skim it for anything the tool could not know about, such as a person's name in a group or policy name.
4. Right click the `cloudreview-redacted` folder and choose **Compress to ZIP file** (on Windows 10, **Send to** then **Compressed (zipped) folder**). Share that zip.

To run it again, for example with an extra `--client`, delete the `cloudreview-redacted` folder first or add `--force` to the command.
